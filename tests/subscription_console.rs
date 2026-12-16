//! `Standalone` against a real subscription console.
//!
//! Needs a build pointed at that console with `IRONCORE_ALLOY_DEV_CONSOLE_URL` and
//! `IRONCORE_ALLOY_DEV_CONSOLE_PUBLIC_KEY`, and an access key the console leases Cloaked AI to.

#![cfg(feature = "subscription_integration_tests")]

use futures::executor::block_on;
use ironcore_alloy::standalone::config::{
    RotatableSecret, StandaloneConfiguration, StandaloneSecret, StandardSecrets,
    SubscriptionConfiguration, VectorSecret,
};
use ironcore_alloy::vector::{PlaintextVector, VectorOps};
use ironcore_alloy::{AlloyMetadata, DerivationPath, Secret, SecretPath, Standalone, TenantId};

fn from_env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"))
}

fn plaintext_vector() -> PlaintextVector {
    PlaintextVector {
        plaintext_vector: vec![0.1, 0.2, 0.3],
        secret_path: SecretPath("path".to_string()),
        derivation_path: DerivationPath("derivation".to_string()),
    }
}

/// The cache directory starts empty, so an operation runs only if the console took a signed
/// check-in and its lease verified. `flush_usage()` and `close()` are `Ok` only if it took their
/// usage reports, though what those counted is visible only against the mock console.
#[test]
fn vector_operations_get_a_lease_and_the_console_takes_their_usage() {
    let secret = StandaloneSecret::new(1, Secret::new(vec![7; 32]).unwrap());
    let vector_secret = VectorSecret::new(2.0, RotatableSecret::new(Some(secret), None).unwrap());
    let config = StandaloneConfiguration::new(
        StandardSecrets::new(None, vec![]).unwrap(),
        Default::default(),
        [(SecretPath("path".to_string()), vector_secret)].into(),
    );
    let cache_dir = tempfile::tempdir().unwrap();
    let subscription = SubscriptionConfiguration::new(
        from_env("IRONCORE_ALLOY_TEST_ACCESS_KEY"),
        from_env("IRONCORE_ALLOY_TEST_SECRET_KEY"),
        cache_dir.path().to_string_lossy().into_owned(),
    )
    .unwrap();
    let standalone = Standalone::new(&config, &subscription).unwrap();
    let vector = standalone.vector();
    let metadata = AlloyMetadata::new_simple(TenantId("tenant".to_string()));

    block_on(vector.encrypt(plaintext_vector(), &metadata)).unwrap();
    block_on(standalone.flush_usage()).unwrap();

    block_on(vector.encrypt(plaintext_vector(), &metadata)).unwrap();
    standalone.close().unwrap();
}
