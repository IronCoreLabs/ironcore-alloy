//! A stand-in for the IronCore subscription console. It leases to every access key, records the
//! check-ins and usage it receives, and verifies no request signature.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::{Signer, SigningKey};
use ironcore_subscription_client::{
    ACCESS_KEY_PREFIX, AccessKeyId, CounterName, LeasePayload, MetricBatch, Product,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::sync::{Arc, Mutex, PoisonError};
use uuid::Uuid;

const SIGNING_SEED: [u8; 32] = [42; 32];
const LEASE_HOURS: i64 = 72;

/// An `ak_` access key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AccessKey(String);

impl AccessKey {
    /// A key no earlier call returned.
    pub fn random() -> Self {
        Self::from_key_id(&Uuid::new_v4().simple().to_string())
    }

    /// `key_id` is what follows `ak_`, and what the console's paths carry.
    fn from_key_id(key_id: &str) -> Self {
        Self(format!("{ACCESS_KEY_PREFIX}{key_id}"))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AccessKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// What one access key has sent.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Activity {
    pub lease_requests: u64,
    pub usage_reports: u64,
    /// Per counter, with a batch id that arrived more than once counted once.
    pub usage: HashMap<CounterName, u64>,
}

impl Activity {
    pub fn usage(&self, counter: &CounterName) -> u64 {
        self.usage.get(counter).copied().unwrap_or(0)
    }
}

#[derive(Default)]
struct Received {
    lease_requests: u64,
    usage_reports: u64,
    batches: HashMap<Uuid, HashMap<CounterName, u64>>,
}

impl Received {
    fn activity(&self) -> Activity {
        let mut usage = HashMap::new();
        for (counter, count) in self.batches.values().flatten() {
            *usage.entry(counter.clone()).or_insert(0) += count;
        }
        Activity {
            lease_requests: self.lease_requests,
            usage_reports: self.usage_reports,
            usage,
        }
    }
}

struct Shared {
    signing_key: SigningKey,
    received: Mutex<HashMap<AccessKey, Received>>,
}

impl Shared {
    fn record(&self, access_key: AccessKey, record: impl FnOnce(&mut Received)) {
        let mut received = self.received.lock().unwrap_or_else(PoisonError::into_inner);
        record(received.entry(access_key).or_default());
    }

    fn activity(&self, access_key: &AccessKey) -> Activity {
        self.received
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(access_key)
            .map(Received::activity)
            .unwrap_or_default()
    }
}

#[derive(Deserialize)]
struct LeaseRequest {
    product_id: Product,
}

#[derive(Serialize)]
struct LeaseResponse {
    lease: String,
    expires: DateTime<Utc>,
}

#[derive(Deserialize)]
struct UsageReport {
    metrics: Vec<MetricBatch>,
}

async fn lease(
    State(shared): State<Arc<Shared>>,
    Path(key_id): Path<String>,
    Json(request): Json<LeaseRequest>,
) -> Result<Json<LeaseResponse>, StatusCode> {
    shared.record(AccessKey::from_key_id(&key_id), |received| {
        received.lease_requests += 1
    });
    let now = Utc::now();
    let expires = now + Duration::hours(LEASE_HOURS);
    let payload = serde_json::to_vec(&LeasePayload {
        access_key_id: AccessKeyId(1),
        product_id: request.product_id,
        issued_at: now.timestamp(),
        expires: expires.timestamp(),
        entitlement_expires: None,
    })
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let signature = shared.signing_key.sign(&payload);
    Ok(Json(LeaseResponse {
        lease: format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(&payload),
            URL_SAFE_NO_PAD.encode(signature.to_bytes())
        ),
        expires,
    }))
}

async fn usage(
    State(shared): State<Arc<Shared>>,
    Path(key_id): Path<String>,
    Json(report): Json<UsageReport>,
) -> StatusCode {
    shared.record(AccessKey::from_key_id(&key_id), |received| {
        received.usage_reports += 1;
        for batch in report.metrics {
            received.batches.insert(batch.batch_id, batch.counters);
        }
    });
    StatusCode::OK
}

async fn activity(
    State(shared): State<Arc<Shared>>,
    Path(access_key): Path<String>,
) -> Json<Activity> {
    Json(shared.activity(&AccessKey(access_key)))
}

pub struct MockConsole {
    addr: SocketAddr,
    shared: Arc<Shared>,
}

impl MockConsole {
    /// Serves on an unused loopback port until the process ends.
    ///
    /// Besides the console's lease and usage endpoints, `GET /mock/access-keys/{access_key}`
    /// answers with that key's [`Activity`] as JSON.
    pub fn start() -> std::io::Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let shared = Arc::new(Shared {
            signing_key: SigningKey::from_bytes(&SIGNING_SEED),
            received: Mutex::default(),
        });
        let app = Router::new()
            .route("/api/1/access-keys/{key_id}/leases", post(lease))
            .route("/api/1/access-keys/{key_id}/metrics", post(usage))
            .route("/mock/access-keys/{access_key}", get(activity))
            .with_state(shared.clone());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        std::thread::Builder::new()
            .name("mock-console".to_string())
            .spawn(move || {
                let served = runtime.block_on(async {
                    let listener = tokio::net::TcpListener::from_std(listener)?;
                    axum::serve(listener, app).await
                });
                if let Err(e) = served {
                    eprintln!("mock console stopped: {e}");
                }
            })?;
        Ok(Self { addr, shared })
    }

    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// The lease signing key, as `IRONCORE_ALLOY_DEV_CONSOLE_PUBLIC_KEY` takes it.
    pub fn public_key(&self) -> String {
        format!(
            "ed25519:{}",
            URL_SAFE_NO_PAD.encode(self.shared.signing_key.verifying_key().to_bytes())
        )
    }

    /// The environment that points an alloy built with `dev-subscription` at this console.
    pub fn env(&self) -> [(&'static str, String); 2] {
        [
            ("IRONCORE_ALLOY_DEV_CONSOLE_URL", self.url()),
            ("IRONCORE_ALLOY_DEV_CONSOLE_PUBLIC_KEY", self.public_key()),
        ]
    }

    pub fn activity(&self, access_key: &AccessKey) -> Activity {
        self.shared.activity(access_key)
    }
}
