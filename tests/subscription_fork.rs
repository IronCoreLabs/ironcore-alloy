//! `Standalone` across a fork. Its own binary, so no other test's thread holds a lock the child needs.

#![cfg(unix)]

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use futures::executor::block_on;
use ironcore_alloy::standalone::config::{
    RotatableSecret, StandaloneConfiguration, StandaloneSecret, StandardSecrets,
    SubscriptionConfiguration, VectorSecret,
};
use ironcore_alloy::standalone::dev_console_env;
use ironcore_alloy::vector::{PlaintextVector, VectorOps};
use ironcore_alloy::{AlloyMetadata, DerivationPath, Secret, SecretPath, Standalone, TenantId};
use ironcore_subscription_client::CounterName;
use ironcore_subscription_client::mock::{AccessKey, MockConsole};
use std::sync::Arc;
use std::time::{Duration, Instant};

const PATIENCE: Duration = Duration::from_secs(10);

struct Checked {
    standalone: Arc<Standalone>,
    access_key: AccessKey,
    _cache_dir: tempfile::TempDir,
}

fn checked_in_standalone(console: &MockConsole) -> Checked {
    let secret = StandaloneSecret::new(1, Secret::new(vec![7; 32]).unwrap());
    let vector_secret = VectorSecret::new(2.0, RotatableSecret::new(Some(secret), None).unwrap());
    let config = StandaloneConfiguration::new(
        StandardSecrets::new(None, vec![]).unwrap(),
        Default::default(),
        [(SecretPath("path".to_string()), vector_secret)].into(),
    );
    let access_key = AccessKey::random();
    let cache_dir = tempfile::tempdir().unwrap();
    let subscription = SubscriptionConfiguration::new(
        access_key.to_string(),
        format!("sk_{}", URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>())),
        cache_dir.path().to_string_lossy().into_owned(),
    )
    .unwrap();
    let standalone = Standalone::new(&config, &subscription).unwrap();
    wait_until("the parent's lease request arrives", || {
        console.activity(&access_key).lease_requests == 1
    });
    Checked {
        standalone,
        access_key,
        _cache_dir: cache_dir,
    }
}

fn wait_until(what: &str, holds: impl Fn() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !holds() {
        assert!(Instant::now() < deadline, "timed out waiting until {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// A forked child, killed and reaped when dropped.
struct Child(libc::pid_t);

impl Child {
    /// Runs `in_child` in a forked child, which then exits with the status it returns.
    fn fork(in_child: impl FnOnce() -> i32) -> Self {
        // SAFETY: the child runs only `in_child` and leaves through `_exit`.
        let child = unsafe { libc::fork() };
        if child == 0 {
            let status =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(in_child)).unwrap_or(101);
            // SAFETY: ends the child without running the parent's destructors.
            unsafe { libc::_exit(status) }
        }
        assert!(
            child > 0,
            "fork failed: {}",
            std::io::Error::last_os_error()
        );
        Self(child)
    }

    /// The wait status the child ends with. Panics if it outlasts `PATIENCE`.
    fn wait(self) -> i32 {
        let deadline = Instant::now() + PATIENCE;
        let mut status = 0;
        loop {
            // SAFETY: `self.0` is this process's child and `status` outlives the call.
            match unsafe { libc::waitpid(self.0, &mut status, libc::WNOHANG) } {
                0 => {
                    assert!(Instant::now() < deadline, "the forked child hung");
                    std::thread::sleep(Duration::from_millis(10));
                }
                waited if waited == self.0 => {
                    std::mem::forget(self);
                    return status;
                }
                _ => panic!("waitpid failed: {}", std::io::Error::last_os_error()),
            }
        }
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        // SAFETY: signals and reaps only the child this test forked.
        unsafe {
            libc::kill(self.0, libc::SIGKILL);
            libc::waitpid(self.0, std::ptr::null_mut(), 0);
        }
    }
}

fn encrypt_vectors(standalone: &Standalone, count: usize) {
    for _ in 0..count {
        block_on(standalone.vector().encrypt(
            PlaintextVector {
                plaintext_vector: vec![0.1, 0.2, 0.3],
                secret_path: SecretPath("path".to_string()),
                derivation_path: DerivationPath("derivation".to_string()),
            },
            &AlloyMetadata::new_simple(TenantId("tenant".to_string())),
        ))
        .unwrap();
    }
}

fn operations_reported(console: &MockConsole, access_key: &AccessKey) -> u64 {
    console
        .activity(access_key)
        .usage(&CounterName::from("operations"))
}

fn assert_exited_cleanly(child: Child, what: &str) {
    let status = child.wait();
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        "{what} ended with wait status {status}"
    );
}

/// One test, so the environment is set before anything reads it and each fork sees only this
/// test's threads.
#[test]
fn forked_child_checks_in_and_reports_on_its_own_and_closes_at_once_when_idle() {
    let console = MockConsole::start().unwrap();
    for (name, value) in dev_console_env(console.url(), console.public_key()) {
        // SAFETY: the only other threads are the test harness's and the mock console's, and
        // neither reads the environment.
        unsafe { std::env::set_var(name, value) };
    }

    let working = checked_in_standalone(&console);
    let child = Child::fork(|| {
        encrypt_vectors(&working.standalone, 1);
        loop {
            std::thread::sleep(PATIENCE);
        }
    });
    wait_until("the child's own lease request arrives", || {
        console.activity(&working.access_key).lease_requests >= 2
    });
    drop(child);

    let counted = checked_in_standalone(&console);
    encrypt_vectors(&counted.standalone, 2);
    let child = Child::fork(|| {
        encrypt_vectors(&counted.standalone, 3);
        match counted.standalone.close() {
            Ok(()) => 0,
            Err(_) => 1,
        }
    });
    assert_exited_cleanly(child, "the child that closed after its operations");
    assert_eq!(
        operations_reported(&console, &counted.access_key),
        3,
        "the child reports its own operations and none of its parent's"
    );
    counted.standalone.close().unwrap();
    assert_eq!(operations_reported(&console, &counted.access_key), 5);

    let idle = checked_in_standalone(&console);
    let child = Child::fork(|| match idle.standalone.close() {
        Ok(()) => 0,
        Err(_) => 1,
    });
    assert_exited_cleanly(child, "close() in the idle child");
    assert_eq!(console.activity(&idle.access_key).lease_requests, 1);
}
