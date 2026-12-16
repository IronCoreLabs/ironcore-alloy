use super::config::SubscriptionConfiguration;
use crate::errors::{AlloyError, SubscriptionProduct, SubscriptionRefusalReason};
use ironcore_subscription_client::{
    CheckinConfig, LeaseStatus, Product, Refusal, SubscriptionClient, SubscriptionClientError,
};
use once_cell::race::OnceBox;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

const PRODUCTION_CONSOLE_URL: &str = "https://subscription.ironcorelabs.com";
#[cfg(feature = "dev-subscription")]
const CONSOLE_URL_VAR: &str = "IRONCORE_ALLOY_DEV_CONSOLE_URL";
#[cfg(feature = "dev-subscription")]
const PUBLIC_KEY_VAR: &str = "IRONCORE_ALLOY_DEV_CONSOLE_PUBLIC_KEY";

/// The environment that points a `dev-subscription` build at the console at `url`. `public_keys`
/// is that console's lease signing keys, newest first, as comma-separated
/// `[<alg>:]<base64url key>`.
#[cfg(feature = "dev-subscription")]
pub fn dev_console_env(url: String, public_keys: String) -> [(&'static str, String); 2] {
    [(CONSOLE_URL_VAR, url), (PUBLIC_KEY_VAR, public_keys)]
}

/// Usage past a `hard` cap runs until the first check-in after the console has received it: up to
/// this interval plus the client's reporting lag of up to 5 minutes.
const CHECKIN_INTERVAL_HOURS: u64 = 1;

/// Lease length plus this bounds usage past a `hard` cap only while the console is unreachable.
const GRACE_PERIOD_HOURS: u64 = 48;

/// How long a check-in that got no answer stands for the ones after it.
const FAILED_CHECKIN_MEMORY: Duration = Duration::from_secs(30);

/// The counter the console caps and bills Cloaked AI on.
const OPERATIONS: &str = "operations";

const NO_RUNTIME_TO_START_ON: &str = "`Standalone` checks in with the IronCore subscription console and reports usage in the background, which needs a Tokio runtime. Make this call inside one, or enable ironcore-alloy's `owned-runtime` cargo feature to have `Standalone` run its own.";
const NO_RUNTIME_TO_REPORT_ON: &str = "Usage could not be reported: the Tokio runtime this `Standalone` was constructed in has shut down, or is a current_thread runtime and this call was made outside it. What was pending stays in the cache directory for the next run.";
const NO_RUNTIME_TO_CHECK_IN_ON: &str = "the Tokio runtime this `Standalone` was constructed in has shut down, or is a current_thread runtime and this call was made outside it.";
const CLOSED: &str = "This `Standalone` was closed, or was dropped or garbage collected while its clients were still in use. Keep it open and referenced until its clients are done.";

/// The client's `NoRuntime` as `msg`, and its other errors unchanged.
fn no_runtime_as(msg: &'static str) -> impl Fn(SubscriptionClientError) -> AlloyError {
    move |error| match error {
        SubscriptionClientError::NoRuntime => AlloyError::SubscriptionError {
            msg: msg.to_string(),
        },
        other => other.into(),
    }
}

pub(crate) struct Console {
    url: String,
    #[cfg(feature = "dev-subscription")]
    public_keys: Vec<ironcore_subscription_client::TrustedKey>,
}

impl Console {
    #[cfg(not(feature = "dev-subscription"))]
    pub(crate) fn resolve() -> Result<Self, AlloyError> {
        Ok(Self {
            url: PRODUCTION_CONSOLE_URL.to_string(),
        })
    }

    #[cfg(feature = "dev-subscription")]
    pub(crate) fn resolve() -> Result<Self, AlloyError> {
        let public_keys =
            std::env::var(PUBLIC_KEY_VAR).map_err(|_| AlloyError::InvalidConfiguration {
                msg: format!(
                    "This is a `dev-subscription` build of ironcore-alloy, which needs {PUBLIC_KEY_VAR} set to the lease signing keys of the subscription console it should trust. To run against the mock console: `cargo run --example mock-console -- <command>`."
                ),
            })?;
        let url =
            std::env::var(CONSOLE_URL_VAR).unwrap_or_else(|_| PRODUCTION_CONSOLE_URL.to_string());
        Self::new(url, &public_keys)
    }

    #[cfg(feature = "dev-subscription")]
    pub(crate) fn new(url: String, public_keys: &str) -> Result<Self, AlloyError> {
        let public_keys =
            ironcore_subscription_client::parse_trusted_keys(public_keys).map_err(|e| {
                AlloyError::InvalidConfiguration {
                    msg: format!("{PUBLIC_KEY_VAR}: {e}"),
                }
            })?;
        Ok(Self { url, public_keys })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct ProcessId(u32);

impl ProcessId {
    fn current() -> Self {
        Self(std::process::id())
    }
}

impl From<SubscriptionProduct> for Product {
    fn from(product: SubscriptionProduct) -> Self {
        match product {
            SubscriptionProduct::CloakedAi => Product::CloakedAi,
        }
    }
}

/// Why a process may not run an operation.
enum Refused {
    ByConsole(Refusal),
    /// There is no lease to run on, and the check-in for one got no answer.
    CheckinFailed(String),
}

impl Refused {
    fn into_error(self, product: SubscriptionProduct) -> AlloyError {
        let (reason, msg) = match self {
            Refused::ByConsole(refusal) => {
                let reason = match &refusal {
                    Refusal::AccessKeyRevoked => SubscriptionRefusalReason::AccessKeyRevoked,
                    Refusal::AccessKeyExpired => SubscriptionRefusalReason::AccessKeyExpired,
                    Refusal::ProductNotAllowed => SubscriptionRefusalReason::ProductNotAllowed,
                    Refusal::NoActiveSubscription => {
                        SubscriptionRefusalReason::NoActiveSubscription
                    }
                    Refusal::UsageCapReached(_) => SubscriptionRefusalReason::UsageCapReached,
                    _ => SubscriptionRefusalReason::Unrecognized,
                };
                (
                    reason,
                    format!(
                        "The IronCore subscription console refused the last check-in: {refusal}."
                    ),
                )
            }
            Refused::CheckinFailed(error) => (
                SubscriptionRefusalReason::CheckinFailed,
                format!(
                    "No lease is held and the check-in with the IronCore subscription console failed: {error}"
                ),
            ),
        };
        AlloyError::SubscriptionRefused {
            product,
            reason,
            msg,
        }
    }
}

struct FailedCheckin {
    at: Instant,
    error: String,
}

/// A lease to run on, the console's refusal, or `None` when the client holds neither.
async fn held(client: &SubscriptionClient) -> Option<Result<(), Refused>> {
    match client.status().await {
        LeaseStatus::Valid | LeaseStatus::Grace => Some(Ok(())),
        LeaseStatus::Invalid => client
            .refusal()
            .await
            .map(|refusal| Err(Refused::ByConsole(refusal))),
    }
}

/// One process's client, locked only by the process that made the link. A lock another thread held
/// at a fork stays held in the child, and `OnceLock` waits on a thread that is mid-initialization.
struct Link {
    process: ProcessId,
    client: Mutex<Option<Arc<SubscriptionClient>>>,
    /// Held while an operation with no lease checks in. Carries the last check-in that got no
    /// answer.
    checkin: futures::lock::Mutex<Option<FailedCheckin>>,
    next: OnceBox<Link>,
}

impl Link {
    /// Whether `client` has a lease to run on. With neither a lease nor a refusal it checks in:
    /// one operation asks, and the ones waiting behind it take its answer.
    async fn lease(&self, client: &SubscriptionClient) -> Result<(), Refused> {
        if let Some(held) = held(client).await {
            return held;
        }
        let mut failed = self.checkin.lock().await;
        if let Some(held) = held(client).await {
            return held;
        }
        if let Some(recent) = failed
            .as_ref()
            .filter(|failed| failed.at.elapsed() < FAILED_CHECKIN_MEMORY)
        {
            return Err(Refused::CheckinFailed(recent.error.clone()));
        }
        // A background check-in that answered since `held` looked is asked again.
        match client.checkin().await {
            Ok(_) => Ok(()),
            Err(SubscriptionClientError::Refused(refusal)) => Err(Refused::ByConsole(refusal)),
            Err(error) => {
                let error = match error {
                    SubscriptionClientError::NoRuntime => NO_RUNTIME_TO_CHECK_IN_ON.to_string(),
                    other => other.to_string(),
                };
                *failed = Some(FailedCheckin {
                    at: Instant::now(),
                    error: error.clone(),
                });
                Err(Refused::CheckinFailed(error))
            }
        }
    }
}

/// Leave for one operation to run. The operation reports what it did through `count`.
pub(crate) struct Permit {
    client: Arc<SubscriptionClient>,
}

impl Permit {
    /// Adds `operations` to the usage reported to the console.
    pub(crate) async fn count(&self, operations: usize) {
        if operations > 0 {
            self.client
                .record_metric(OPERATIONS, operations as u64)
                .await;
        }
    }
}

/// Gives each process its own subscription client for one product, until it is closed.
pub(crate) struct Subscription {
    product: SubscriptionProduct,
    config: CheckinConfig,
    links: OnceBox<Link>,
    /// Set by the first close, for good. Kept outside the links, where a forked child inherits it
    /// without taking its parent's lock.
    closed: AtomicBool,
}

impl Subscription {
    /// Loads the cached lease and starts the check-in and usage loops. Does not wait on the
    /// network.
    pub(crate) fn start(
        product: SubscriptionProduct,
        configuration: &SubscriptionConfiguration,
        console: Console,
    ) -> Result<Self, AlloyError> {
        let subscription = Self {
            product,
            config: CheckinConfig {
                credential: configuration.credential.clone(),
                product_id: product.into(),
                product_version: env!("CARGO_PKG_VERSION").to_string(),
                fingerprint: None,
                server_url: console.url,
                #[cfg(feature = "dev-subscription")]
                public_keys: console.public_keys,
                cache_dir: configuration.cache_dir.clone(),
                grace_period_hours: GRACE_PERIOD_HOURS,
                checkin_interval_hours: CHECKIN_INTERVAL_HOURS,
            },
            links: OnceBox::new(),
            closed: AtomicBool::new(false),
        };
        subscription.client()?;
        Ok(subscription)
    }

    fn link(&self) -> Option<&Link> {
        let process = ProcessId::current();
        std::iter::successors(self.links.get(), |link| link.next.get())
            .find(|link| link.process == process)
    }

    fn link_or_new(&self) -> &Link {
        let process = ProcessId::current();
        let mut slot = &self.links;
        loop {
            let link = slot.get_or_init(|| {
                Box::new(Link {
                    process,
                    client: Mutex::new(None),
                    checkin: futures::lock::Mutex::new(None),
                    next: OnceBox::new(),
                })
            });
            if link.process == process {
                return link;
            }
            slot = &link.next;
        }
    }

    /// This process's client, started here in a forked child. An error once closed.
    pub(crate) fn client(&self) -> Result<Arc<SubscriptionClient>, AlloyError> {
        let mut client = lock(&self.link_or_new().client);
        if self.closed.load(Ordering::Relaxed) {
            return Err(AlloyError::SubscriptionError {
                msg: CLOSED.to_string(),
            });
        }
        match client.as_ref() {
            Some(running) => Ok(running.clone()),
            None => {
                let started = Arc::new(
                    SubscriptionClient::new(self.config.clone())
                        .map_err(no_runtime_as(NO_RUNTIME_TO_START_ON))?,
                );
                *client = Some(started.clone());
                Ok(started)
            }
        }
    }

    /// Leave for one operation to run, or the refusal. Waits for a first lease.
    pub(crate) async fn permit(&self) -> Result<Permit, AlloyError> {
        let client = self.client()?;
        match self.link_or_new().lease(&client).await {
            Ok(()) => Ok(Permit { client }),
            Err(refused) => Err(refused.into_error(self.product)),
        }
    }

    /// Closes the subscription in this process and takes its client, if it has one.
    fn end(&self) -> Option<Arc<SubscriptionClient>> {
        let mut client = lock(&self.link_or_new().client);
        self.closed.store(true, Ordering::Relaxed);
        client.take()
    }

    /// Reports pending usage and closes, blocking until both are done. Starts no client in a
    /// process that has none.
    pub(crate) fn close(&self) -> Result<(), AlloyError> {
        if tokio::runtime::Handle::try_current().is_ok() {
            return Err(AlloyError::SubscriptionError {
                msg: "`close()` blocks, so it can't be called inside a Tokio runtime. Await `shutdown()` there."
                    .to_string(),
            });
        }
        match self.end() {
            Some(client) => client
                .shutdown_blocking()
                .map_err(no_runtime_as(NO_RUNTIME_TO_REPORT_ON)),
            None => Ok(()),
        }
    }

    /// `close()` that awaits the report.
    pub(crate) async fn shutdown(&self) -> Result<(), AlloyError> {
        match self.end() {
            Some(client) => client
                .shutdown()
                .await
                .map_err(no_runtime_as(NO_RUNTIME_TO_REPORT_ON)),
            None => Ok(()),
        }
    }

    /// `close()` for a destructor. Inside a Tokio runtime it leaves the report to a task there.
    pub(crate) fn close_on_drop(&self) {
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => {
                if let Some(client) = self.end() {
                    runtime.spawn(async move { client.shutdown().await });
                }
            }
            Err(_) => {
                let _ = self.close();
            }
        }
    }

    /// Reports pending usage and leaves this process's client running.
    pub(crate) async fn flush_usage(&self) -> Result<(), AlloyError> {
        let client = self.link().and_then(|link| lock(&link.client).clone());
        match client {
            Some(client) => client
                .flush_metrics()
                .await
                .map_err(no_runtime_as(NO_RUNTIME_TO_REPORT_ON)),
            None => Ok(()),
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use ironcore_subscription_client::mock::{AccessKey, Activity, LeaseScript, MockConsole};
    use ironcore_subscription_client::{ACCESS_KEY_PREFIX, SECRET_KEY_PREFIX};
    use std::sync::LazyLock;

    static CONSOLE: LazyLock<MockConsole> =
        LazyLock::new(|| MockConsole::start().expect("the mock console binds a loopback port"));

    pub(crate) fn console() -> Console {
        Console::new(CONSOLE.url(), &CONSOLE.public_key()).expect("the mock console's key parses")
    }

    /// A credential no other test holds, so the mock console's record of it is this test's alone.
    pub(crate) struct TestSubscription {
        access_key: AccessKey,
        pub(crate) configuration: Arc<SubscriptionConfiguration>,
        _cache_dir: tempfile::TempDir,
    }

    impl TestSubscription {
        pub(crate) fn new() -> Self {
            let access_key = AccessKey::random();
            let secret_key = format!(
                "{SECRET_KEY_PREFIX}{}",
                URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>())
            );
            let cache_dir = tempfile::tempdir().expect("a temporary cache directory");
            let configuration = SubscriptionConfiguration::new(
                access_key.to_string(),
                secret_key,
                cache_dir.path().to_string_lossy().into_owned(),
            )
            .expect("a well-formed credential");
            Self {
                access_key,
                configuration,
                _cache_dir: cache_dir,
            }
        }

        pub(crate) fn activity(&self) -> Activity {
            CONSOLE.activity(&self.access_key)
        }

        pub(crate) fn script(&self, script: LeaseScript) {
            CONSOLE.script_leases(&self.access_key, script);
        }
    }

    /// For tests that need a vector client and nothing of its subscription. Started on a plain
    /// thread, where the client takes the owned runtime, which outlives the test that asks first.
    pub(crate) fn shared() -> Arc<Subscription> {
        static SHARED: LazyLock<Arc<Subscription>> = LazyLock::new(|| {
            std::thread::spawn(|| {
                let configuration = SubscriptionConfiguration::new(
                    format!("{ACCESS_KEY_PREFIX}shared-by-unit-tests"),
                    format!("{SECRET_KEY_PREFIX}{}", URL_SAFE_NO_PAD.encode([7; 32])),
                    std::env::temp_dir()
                        .join("ironcore-alloy-unit-tests")
                        .to_string_lossy()
                        .into_owned(),
                )
                .expect("a well-formed credential");
                Arc::new(
                    Subscription::start(SubscriptionProduct::CloakedAi, &configuration, console())
                        .expect("the subscription starts on the owned runtime"),
                )
            })
            .join()
            .expect("the thread starting the shared subscription finishes")
        });
        SHARED.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{TestSubscription, console};
    use crate::deterministic::{DeterministicFieldOps, PlaintextField};
    use crate::errors::{AlloyError, SubscriptionProduct, SubscriptionRefusalReason};
    use crate::standalone::config::{
        RotatableSecret, StandaloneConfiguration, StandaloneSecret, StandardSecrets, VectorSecret,
    };
    use crate::standard::{PlaintextDocument, StandardDocumentOps};
    use crate::vector::{
        EncryptedVector, EncryptedVectors, PlaintextVector, PlaintextVectors, VectorId, VectorOps,
    };
    use crate::{
        AlloyMetadata, DerivationPath, EncryptedBytes, FieldId, PlaintextBytes, Secret, SecretPath,
        Standalone, TenantId,
    };
    use futures::executor::block_on;
    use ironcore_subscription_client::mock::{LeaseAnswer, LeaseScript};
    use ironcore_subscription_client::{
        CapReached, CounterName, ErrorCode, ErrorResponse, Product,
    };
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    const PATIENCE: Duration = Duration::from_secs(10);
    const HELD: Duration = Duration::from_millis(300);

    fn operations_reported(test: &TestSubscription) -> u64 {
        test.activity().usage(&CounterName::from("operations"))
    }

    fn path() -> SecretPath {
        SecretPath("path".to_string())
    }

    /// The vector key at `path()` is mid-rotation, so a query yields two encrypted vectors.
    fn standalone(test: &TestSubscription) -> Arc<Standalone> {
        let secret = |id| StandaloneSecret::new(id, Secret::new(vec![7; 32]).unwrap());
        let rotating = || RotatableSecret::new(Some(secret(2)), Some(secret(1))).unwrap();
        let config = StandaloneConfiguration::new(
            StandardSecrets::new(Some(1), vec![secret(1)]).unwrap(),
            [(path(), rotating())].into(),
            [(path(), VectorSecret::new(2.0, rotating()))].into(),
        );
        Standalone::with_console(&config, &test.configuration, console()).unwrap()
    }

    fn metadata() -> Arc<AlloyMetadata> {
        AlloyMetadata::new_simple(TenantId("tenant".to_string()))
    }

    fn plaintext(secret_path: &str) -> PlaintextVector {
        PlaintextVector {
            plaintext_vector: vec![0.1, 0.2, 0.3],
            secret_path: SecretPath(secret_path.to_string()),
            derivation_path: DerivationPath("derivation".to_string()),
        }
    }

    fn undecryptable() -> EncryptedVector {
        EncryptedVector {
            encrypted_vector: vec![0.1, 0.2, 0.3],
            secret_path: path(),
            derivation_path: DerivationPath("derivation".to_string()),
            paired_icl_info: EncryptedBytes(vec![]),
        }
    }

    fn by_id<V>(vectors: impl IntoIterator<Item = V>) -> HashMap<VectorId, V> {
        vectors
            .into_iter()
            .enumerate()
            .map(|(id, vector)| (VectorId(id.to_string()), vector))
            .collect()
    }

    async fn encrypt_a_vector(vector: &impl VectorOps) -> Result<EncryptedVector, AlloyError> {
        vector.encrypt(plaintext("path"), &metadata()).await
    }

    async fn encrypt_vectors(vector: &impl VectorOps, count: usize) {
        for _ in 0..count {
            encrypt_a_vector(vector).await.unwrap();
        }
    }

    fn wait_until(what: &str, holds: impl Fn() -> bool) {
        let deadline = Instant::now() + PATIENCE;
        while !holds() {
            assert!(Instant::now() < deadline, "timed out waiting until {what}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn answering(answer: LeaseAnswer) -> LeaseScript {
        LeaseScript {
            answer,
            ..LeaseScript::default()
        }
    }

    fn held_for(delay: Duration) -> LeaseScript {
        LeaseScript {
            delay,
            ..LeaseScript::default()
        }
    }

    fn refusing(code: ErrorCode) -> LeaseScript {
        answering(LeaseAnswer::Refuse(ErrorResponse {
            error: "refused by the test".to_string(),
            code: Some(code),
            cap_reached: (code == ErrorCode::UsageCapReached).then(|| CapReached {
                product: Product::CloakedAi,
                counter_name: CounterName::from("operations"),
                window_end: None,
            }),
        }))
    }

    /// Why Cloaked AI refused `result`, or `None` if it is anything else.
    fn refusal<T>(result: Result<T, AlloyError>) -> Option<SubscriptionRefusalReason> {
        match result {
            Err(AlloyError::SubscriptionRefused {
                product: SubscriptionProduct::CloakedAi,
                reason,
                ..
            }) => Some(reason),
            _ => None,
        }
    }

    #[test]
    fn standalone_built_outside_a_runtime_checks_in() {
        let test = TestSubscription::new();
        let _standalone = standalone(&test);

        wait_until("the console gets a lease request", || {
            test.activity().lease_requests == 1
        });
    }

    #[test]
    fn close_reports_one_operation_per_vector_encrypted_and_decrypted() {
        let test = TestSubscription::new();
        let standalone = standalone(&test);
        let vector = standalone.vector();
        let encrypted = block_on(encrypt_a_vector(&*vector)).unwrap();
        block_on(vector.decrypt(encrypted, &metadata())).unwrap();
        block_on(encrypt_vectors(&*vector, 2));

        standalone.close().unwrap();

        assert_eq!(operations_reported(&test), 4);
    }

    #[test]
    fn a_batch_counts_only_its_successes() {
        let test = TestSubscription::new();
        let standalone = standalone(&test);
        let vector = standalone.vector();

        let encrypted = block_on(vector.encrypt_batch(
            PlaintextVectors(by_id([
                plaintext("path"),
                plaintext("path"),
                plaintext("no such path"),
            ])),
            &metadata(),
        ))
        .unwrap();
        let decrypted = block_on(vector.decrypt_batch(
            EncryptedVectors(by_id(
                encrypted.successes.0.into_values().chain([undecryptable()]),
            )),
            &metadata(),
        ))
        .unwrap();
        standalone.close().unwrap();

        assert_eq!(decrypted.successes.0.len(), 2);
        assert_eq!(operations_reported(&test), 4);
    }

    #[test]
    fn a_query_counts_once_per_plaintext_vector_while_a_key_rotates() {
        let test = TestSubscription::new();
        let standalone = standalone(&test);

        let query = block_on(standalone.vector().generate_query_vectors(
            PlaintextVectors(by_id([plaintext("path"), plaintext("path")])),
            &metadata(),
        ))
        .unwrap();
        standalone.close().unwrap();

        assert!(query.0.values().all(|per_key| per_key.len() == 2));
        assert_eq!(operations_reported(&test), 2);
    }

    #[test]
    fn rotation_and_failed_operations_are_not_counted() {
        let test = TestSubscription::new();
        let standalone = standalone(&test);
        let vector = standalone.vector();
        let encrypted = block_on(encrypt_a_vector(&*vector)).unwrap();

        block_on(vector.rotate_vectors(
            EncryptedVectors(by_id([encrypted])),
            &metadata(),
            Some(TenantId("another tenant".to_string())),
        ))
        .unwrap();
        assert!(block_on(vector.encrypt(plaintext("no such path"), &metadata())).is_err());
        assert!(block_on(vector.decrypt(undecryptable(), &metadata())).is_err());
        assert!(
            block_on(vector.generate_query_vectors(
                PlaintextVectors(by_id([plaintext("no such path")])),
                &metadata()
            ))
            .is_err()
        );
        standalone.close().unwrap();

        assert_eq!(operations_reported(&test), 1);
    }

    /// The Python, Kotlin and Java suites make these calls and expect this count.
    #[test]
    fn the_calls_every_binding_makes_report_eight_operations() {
        let test = TestSubscription::new();
        let standalone = standalone(&test);
        let vector = standalone.vector();

        let encrypted = block_on(encrypt_a_vector(&*vector)).unwrap();
        let batch = block_on(vector.encrypt_batch(
            PlaintextVectors(by_id([
                plaintext("path"),
                plaintext("path"),
                plaintext("no such path"),
            ])),
            &metadata(),
        ))
        .unwrap();
        block_on(vector.decrypt(encrypted.clone(), &metadata())).unwrap();
        block_on(vector.decrypt_batch(
            EncryptedVectors(by_id(
                batch.successes.0.into_values().chain([undecryptable()]),
            )),
            &metadata(),
        ))
        .unwrap();
        block_on(vector.generate_query_vectors(
            PlaintextVectors(by_id([plaintext("path"), plaintext("path")])),
            &metadata(),
        ))
        .unwrap();
        block_on(vector.rotate_vectors(
            EncryptedVectors(by_id([encrypted])),
            &metadata(),
            Some(TenantId("another tenant".to_string())),
        ))
        .unwrap();
        standalone.close().unwrap();

        assert_eq!(operations_reported(&test), 8);
    }

    #[test]
    fn flush_usage_reports_and_keeps_checking_in() {
        let test = TestSubscription::new();
        let standalone = standalone(&test);
        block_on(encrypt_vectors(&*standalone.vector(), 2));
        let asked = test.activity().lease_requests;

        block_on(standalone.flush_usage()).unwrap();
        assert_eq!(operations_reported(&test), 2);

        block_on(encrypt_vectors(&*standalone.vector(), 1));
        block_on(standalone.flush_usage()).unwrap();
        assert_eq!(operations_reported(&test), 3);
        assert_eq!(
            test.activity().lease_requests,
            asked,
            "a restarted client checks in again"
        );
    }

    #[test]
    fn vector_operation_after_close_is_an_error() {
        let test = TestSubscription::new();
        let standalone = standalone(&test);
        standalone.close().unwrap();
        standalone.close().unwrap();

        assert!(matches!(
            block_on(encrypt_a_vector(&*standalone.vector())),
            Err(AlloyError::SubscriptionError { .. })
        ));
        block_on(standalone.flush_usage()).unwrap();
    }

    #[test]
    fn dropping_the_standalone_reports_and_closes_its_clients() {
        let test = TestSubscription::new();
        let standalone = standalone(&test);
        let vector = standalone.vector();
        block_on(encrypt_vectors(&*vector, 5));

        drop(standalone);

        assert_eq!(operations_reported(&test), 5);
        assert!(matches!(
            block_on(encrypt_a_vector(&*vector)),
            Err(AlloyError::SubscriptionError { .. })
        ));
    }

    #[tokio::test]
    async fn close_inside_a_runtime_is_an_error_and_flush_usage_reports() {
        let test = TestSubscription::new();
        let standalone = standalone(&test);
        encrypt_vectors(&*standalone.vector(), 4).await;

        assert!(matches!(
            standalone.close(),
            Err(AlloyError::SubscriptionError { .. })
        ));
        standalone.flush_usage().await.unwrap();

        assert_eq!(operations_reported(&test), 4);
    }

    #[tokio::test]
    async fn shutdown_inside_a_runtime_reports_and_closes() {
        let test = TestSubscription::new();
        let standalone = standalone(&test);
        encrypt_vectors(&*standalone.vector(), 4).await;

        standalone.shutdown().await.unwrap();

        assert_eq!(operations_reported(&test), 4);
        assert!(matches!(
            encrypt_a_vector(&*standalone.vector()).await,
            Err(AlloyError::SubscriptionError { .. })
        ));
    }

    #[tokio::test]
    async fn dropping_inside_a_runtime_reports_and_closes_its_clients() {
        let test = TestSubscription::new();
        let standalone = standalone(&test);
        let vector = standalone.vector();
        encrypt_vectors(&*vector, 6).await;

        drop(standalone);

        assert!(matches!(
            encrypt_a_vector(&*vector).await,
            Err(AlloyError::SubscriptionError { .. })
        ));
        let deadline = Instant::now() + PATIENCE;
        while operations_reported(&test) != 6 {
            assert!(
                Instant::now() < deadline,
                "the dropped `Standalone` never reported"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// A client on a runtime of its own would check in while nothing drives the host's.
    #[test]
    fn host_runtime_runs_the_client() {
        let test = TestSubscription::new();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _standalone = runtime.block_on(async { standalone(&test) });

        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(test.activity().lease_requests, 0);

        runtime.block_on(async {
            let deadline = Instant::now() + PATIENCE;
            while test.activity().lease_requests == 0 {
                assert!(
                    Instant::now() < deadline,
                    "the host runtime never checked in"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
    }

    #[test]
    fn a_first_vector_operation_waits_for_the_first_lease() {
        let test = TestSubscription::new();
        test.script(held_for(HELD));
        let asked = Instant::now();
        let standalone = standalone(&test);

        block_on(encrypt_a_vector(&*standalone.vector())).unwrap();

        assert!(asked.elapsed() >= HELD);
        assert_eq!(test.activity().lease_requests, 1);
    }

    #[test]
    fn operations_waiting_together_share_one_lease_request() {
        let test = TestSubscription::new();
        test.script(held_for(HELD));
        let standalone = standalone(&test);
        let vector = standalone.vector();

        let encrypted = block_on(futures::future::join_all(
            (0..10).map(|_| encrypt_a_vector(&*vector)),
        ));

        assert!(encrypted.iter().all(Result::is_ok));
        assert_eq!(test.activity().lease_requests, 1);
    }

    #[test]
    fn dropping_a_waiting_operation_leaves_its_check_in_to_finish() {
        let test = TestSubscription::new();
        test.script(held_for(HELD));
        let standalone = standalone(&test);
        let vector = standalone.vector();
        block_on(async {
            let mut waiting = Box::pin(encrypt_a_vector(&*vector));
            assert!(futures::poll!(waiting.as_mut()).is_pending());
        });

        block_on(encrypt_a_vector(&*vector)).unwrap();

        assert_eq!(test.activity().lease_requests, 1);
    }

    #[test]
    fn a_refused_check_in_refuses_vector_operations_and_no_others() {
        let test = TestSubscription::new();
        test.script(refusing(ErrorCode::NoActiveSubscription));
        let standalone = standalone(&test);
        let vector = standalone.vector();
        let refused = Some(SubscriptionRefusalReason::NoActiveSubscription);

        assert_eq!(refusal(block_on(encrypt_a_vector(&*vector))), refused);
        assert_eq!(
            refusal(block_on(vector.decrypt(undecryptable(), &metadata()))),
            refused
        );
        assert_eq!(
            refusal(block_on(vector.encrypt_batch(
                PlaintextVectors(by_id([plaintext("path")])),
                &metadata()
            ))),
            refused
        );
        assert_eq!(
            refusal(block_on(vector.decrypt_batch(
                EncryptedVectors(by_id([undecryptable()])),
                &metadata()
            ))),
            refused
        );
        assert_eq!(
            refusal(block_on(vector.generate_query_vectors(
                PlaintextVectors(by_id([plaintext("path")])),
                &metadata()
            ))),
            refused
        );
        block_on(standalone.standard().encrypt(
            PlaintextDocument([(FieldId("field".to_string()), PlaintextBytes(vec![1]))].into()),
            &metadata(),
        ))
        .unwrap();
        block_on(standalone.deterministic().encrypt(
            PlaintextField {
                plaintext_field: PlaintextBytes(vec![1]),
                secret_path: path(),
                derivation_path: DerivationPath("derivation".to_string()),
            },
            &metadata(),
        ))
        .unwrap();
        standalone.close().unwrap();

        assert_eq!(operations_reported(&test), 0);
    }

    #[test]
    fn each_refusal_code_reaches_the_caller_as_its_reason() {
        for (code, reason) in [
            (
                ErrorCode::AccessKeyRevoked,
                SubscriptionRefusalReason::AccessKeyRevoked,
            ),
            (
                ErrorCode::AccessKeyExpired,
                SubscriptionRefusalReason::AccessKeyExpired,
            ),
            (
                ErrorCode::ProductNotAllowed,
                SubscriptionRefusalReason::ProductNotAllowed,
            ),
            (
                ErrorCode::NoActiveSubscription,
                SubscriptionRefusalReason::NoActiveSubscription,
            ),
            (
                ErrorCode::UsageCapReached,
                SubscriptionRefusalReason::UsageCapReached,
            ),
        ] {
            let test = TestSubscription::new();
            test.script(refusing(code));
            let standalone = standalone(&test);

            assert_eq!(
                refusal(block_on(encrypt_a_vector(&*standalone.vector()))),
                Some(reason),
                "{code:?}"
            );
        }
    }

    #[test]
    fn without_a_lease_or_an_answer_operations_are_refused_from_one_failed_check_in() {
        let test = TestSubscription::new();
        test.script(answering(LeaseAnswer::Unavailable));
        let standalone = standalone(&test);
        let vector = standalone.vector();
        let failed = Some(SubscriptionRefusalReason::CheckinFailed);

        assert_eq!(refusal(block_on(encrypt_a_vector(&*vector))), failed);
        let asked = test.activity().lease_requests;
        for _ in 0..5 {
            assert_eq!(refusal(block_on(encrypt_a_vector(&*vector))), failed);
        }

        assert_eq!(test.activity().lease_requests, asked);
    }

    #[test]
    fn a_lease_in_grace_runs_vector_operations_while_the_console_is_unreachable() {
        let test = TestSubscription::new();
        test.script(answering(LeaseAnswer::Grant {
            lifetime: Duration::from_secs(1),
        }));
        let standalone = standalone(&test);
        block_on(encrypt_a_vector(&*standalone.vector())).unwrap();
        let asked = test.activity().lease_requests;
        test.script(answering(LeaseAnswer::Unavailable));
        wait_until("the client asks to replace its lease", || {
            test.activity().lease_requests > asked
        });
        // The client asks at the second the lease expires in, and counts it expired from the next.
        std::thread::sleep(Duration::from_secs(1));

        block_on(encrypt_a_vector(&*standalone.vector())).unwrap();
    }
}
