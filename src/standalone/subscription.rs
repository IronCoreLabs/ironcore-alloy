use super::config::SubscriptionConfiguration;
use crate::errors::AlloyError;
use ironcore_subscription_client::{
    CheckinConfig, Product, SubscriptionClient, SubscriptionClientError,
};
use once_cell::race::OnceBox;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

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

const NO_RUNTIME_TO_START_ON: &str = "`Standalone` checks in with the IronCore subscription console and reports usage in the background, which needs a Tokio runtime. Make this call inside one, or enable ironcore-alloy's `owned-runtime` cargo feature to have `Standalone` run its own.";
const NO_RUNTIME_TO_REPORT_ON: &str = "Usage could not be reported: the Tokio runtime this `Standalone` was constructed in has shut down, or is a current_thread runtime and this call was made outside it. What was pending stays in the cache directory for the next run.";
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

/// One process's client, locked only by the process that made the link. A lock another thread held
/// at a fork stays held in the child, and `OnceLock` waits on a thread that is mid-initialization.
struct Link {
    process: ProcessId,
    client: Mutex<Option<Arc<SubscriptionClient>>>,
    next: OnceBox<Link>,
}

/// Gives each process its own subscription client, until it is closed.
pub(crate) struct Subscription {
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
        configuration: &SubscriptionConfiguration,
        console: Console,
    ) -> Result<Self, AlloyError> {
        let subscription = Self {
            config: CheckinConfig {
                credential: configuration.credential.clone(),
                product_id: Product::CloakedAi,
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
    use ironcore_subscription_client::mock::{AccessKey, Activity, MockConsole};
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
                    Subscription::start(&configuration, console())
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
    use crate::errors::AlloyError;
    use crate::standalone::config::{
        RotatableSecret, StandaloneConfiguration, StandaloneSecret, StandardSecrets, VectorSecret,
    };
    use crate::vector::{PlaintextVector, VectorOps};
    use crate::{AlloyMetadata, DerivationPath, Secret, SecretPath, Standalone, TenantId};
    use futures::executor::block_on;
    use ironcore_subscription_client::CounterName;
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    fn counter() -> CounterName {
        CounterName::from("operations")
    }
    const PATIENCE: Duration = Duration::from_secs(10);

    fn standalone(test: &TestSubscription) -> Arc<Standalone> {
        let secret = StandaloneSecret::new(1, Secret::new(vec![7; 32]).unwrap());
        let vector_secret =
            VectorSecret::new(2.0, RotatableSecret::new(Some(secret), None).unwrap());
        let config = StandaloneConfiguration::new(
            StandardSecrets::new(None, vec![]).unwrap(),
            HashMap::new(),
            [(SecretPath("path".to_string()), vector_secret)].into(),
        );
        Standalone::with_console(&config, &test.configuration, console()).unwrap()
    }

    async fn encrypt_a_vector(vector: &impl VectorOps) -> Result<(), AlloyError> {
        vector
            .encrypt(
                PlaintextVector {
                    plaintext_vector: vec![0.1, 0.2, 0.3],
                    secret_path: SecretPath("path".to_string()),
                    derivation_path: DerivationPath("derivation".to_string()),
                },
                &AlloyMetadata::new_simple(TenantId("tenant".to_string())),
            )
            .await
            .map(|_| ())
    }

    async fn record_usage(standalone: &Standalone, count: u64) {
        standalone
            .subscription
            .client()
            .unwrap()
            .record_metric(counter().as_str(), count)
            .await;
    }

    fn wait_until(what: &str, holds: impl Fn() -> bool) {
        let deadline = Instant::now() + PATIENCE;
        while !holds() {
            assert!(Instant::now() < deadline, "timed out waiting until {what}");
            std::thread::sleep(Duration::from_millis(10));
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
    fn close_reports_pending_usage() {
        let test = TestSubscription::new();
        let standalone = standalone(&test);
        block_on(record_usage(&standalone, 3));

        standalone.close().unwrap();

        assert_eq!(test.activity().usage(&counter()), 3);
    }

    #[test]
    fn flush_usage_reports_and_keeps_checking_in() {
        let test = TestSubscription::new();
        let standalone = standalone(&test);
        wait_until("the client's lease request arrives", || {
            test.activity().lease_requests == 1
        });
        block_on(record_usage(&standalone, 2));

        block_on(standalone.flush_usage()).unwrap();
        assert_eq!(test.activity().usage(&counter()), 2);

        block_on(encrypt_a_vector(&*standalone.vector())).unwrap();
        block_on(record_usage(&standalone, 1));
        block_on(standalone.flush_usage()).unwrap();
        let activity = test.activity();
        assert_eq!(activity.usage(&counter()), 3);
        assert_eq!(
            activity.lease_requests, 1,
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
        block_on(record_usage(&standalone, 5));
        let vector = standalone.vector();

        drop(standalone);

        assert_eq!(test.activity().usage(&counter()), 5);
        assert!(matches!(
            block_on(encrypt_a_vector(&*vector)),
            Err(AlloyError::SubscriptionError { .. })
        ));
    }

    #[tokio::test]
    async fn close_inside_a_runtime_is_an_error_and_flush_usage_reports() {
        let test = TestSubscription::new();
        let standalone = standalone(&test);
        record_usage(&standalone, 4).await;

        assert!(matches!(
            standalone.close(),
            Err(AlloyError::SubscriptionError { .. })
        ));
        standalone.flush_usage().await.unwrap();

        assert_eq!(test.activity().usage(&counter()), 4);
    }

    #[tokio::test]
    async fn shutdown_inside_a_runtime_reports_and_closes() {
        let test = TestSubscription::new();
        let standalone = standalone(&test);
        record_usage(&standalone, 4).await;

        standalone.shutdown().await.unwrap();

        assert_eq!(test.activity().usage(&counter()), 4);
        assert!(matches!(
            encrypt_a_vector(&*standalone.vector()).await,
            Err(AlloyError::SubscriptionError { .. })
        ));
    }

    #[tokio::test]
    async fn dropping_inside_a_runtime_reports_and_closes_its_clients() {
        let test = TestSubscription::new();
        let standalone = standalone(&test);
        record_usage(&standalone, 6).await;
        let vector = standalone.vector();

        drop(standalone);

        assert!(matches!(
            encrypt_a_vector(&*vector).await,
            Err(AlloyError::SubscriptionError { .. })
        ));
        let deadline = Instant::now() + PATIENCE;
        while test.activity().usage(&counter()) != 6 {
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
}
