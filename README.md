# IronCore Labs Alloy SDK
```
██╗██████╗  ██████╗ ███╗   ██╗ ██████╗ ██████╗ ██████╗ ███████╗     █████╗ ██╗     ██╗      ██████╗ ██╗   ██╗
██║██╔══██╗██╔═══██╗████╗  ██║██╔════╝██╔═══██╗██╔══██╗██╔════╝    ██╔══██╗██║     ██║     ██╔═══██╗╚██╗ ██╔╝
██║██████╔╝██║   ██║██╔██╗ ██║██║     ██║   ██║██████╔╝█████╗      ███████║██║     ██║     ██║   ██║ ╚████╔╝ 
██║██╔══██╗██║   ██║██║╚██╗██║██║     ██║   ██║██╔══██╗██╔══╝      ██╔══██║██║     ██║     ██║   ██║  ╚██╔╝  
██║██║  ██║╚██████╔╝██║ ╚████║╚██████╗╚██████╔╝██║  ██║███████╗    ██║  ██║███████╗███████╗╚██████╔╝   ██║   
╚═╝╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═╝╚══════╝    ╚═╝  ╚═╝╚══════╝╚══════╝ ╚═════╝    ╚═╝
```

[![Mentioned in Awesome Security Solutions for AI Systems](https://awesome.re/mentioned-badge-flat.svg)](https://github.com/zmre/awesome-security-for-ai/)
![Crates.io Version](https://img.shields.io/crates/v/ironcore-alloy)

The Alloy SDK brings together a set of tools that you can use for your different Application Layer Encryption needs. It
unifies functionality that was provided in our [SaaS Shield](https://ironcorelabs.com/products/saas-shield/) [Tenant Security Client (TSC) SDKs](https://ironcorelabs.com/docs/saas-shield/tenant-security-client/overview/) and our new [Cloaked AI](https://ironcorelabs.com/products/cloaked-ai/) tools
in a single library that you can include in your application. This library provides tools to encrypt data using
_standard_, _deterministic_, and _vector_ encryption algorithms.

Whether you are handling structured or unstructured documents, fields that are stored in a relational database or key value
store, vectors that are stored in a vector database, or some combination of these, the Alloy SDK provides the tools you need
to protect the private or sensitive data your apps process.

## Language Support

- [Java](https://central.sonatype.com/artifact/com.ironcorelabs/ironcore-alloy-java)
- [Kotlin](https://central.sonatype.com/artifact/com.ironcorelabs/ironcore-alloy)
- [Python](https://pypi.org/project/ironcore-alloy)
- [Rust](https://crates.io/crates/ironcore-alloy)

This SDK was written in Rust and is using [uniffi](https://github.com/mozilla/uniffi-rs) to generate the foreign language bindings. If your language is not listed above, feel free to open an issue and we can take a look!

## Getting Started

Follow the links above to get the latest version for the appropriate language.
You can see the examples on our main docs site [here](https://ironcorelabs.com/docs/). We also have specific [vector database integration examples](https://ironcorelabs.com/docs/cloaked-ai/integrations/) for our Cloaked AI functionality showing how to protect embeddings in various vector databases.

### Prerequisites

Across all languages:

- glibc 2.29+

## Subscription

`Standalone` requires an IronCore subscription to run. Construct it with a `SubscriptionConfiguration` holding your access key, your secret key and a writable cache directory. Evaluation uses a subscription's 30-day free trial, which includes 100,000 operations. AGPL use needs keys as well: they come from a free AGPL account, which IronCore creates on request, so [email us](mailto:info@ironcorelabs.com) for one. `SaasShield` takes no subscription configuration.

Constructing `Standalone` never waits on the network. In the background the SDK checks in with the IronCore subscription console at `https://subscription.ironcorelabs.com`, once when it starts and then hourly, and reports usage there. The cache directory holds the encrypted lease from the last check-in and any usage not yet reported. Several processes can share one directory.

The subscription covers vector operations, as the Cloaked AI product. Each vector encrypted or decrypted counts as one operation, and so does each plaintext vector passed to query generation. A batch counts the vectors that succeeded. `rotate_vectors` is not counted, and standard, standard-attached and deterministic operations are neither counted nor refused.

Vector encryption, decryption and query generation need a lease from a check-in. With no lease cached, the first one waits for the first check-in, for up to 30 seconds. After that they do not wait on the network. While the console cannot be reached they keep running until the held lease expires and for 48 hours after that.

They fail with `SubscriptionRefused` when the console refused the last check-in, or when no lease is held and a check-in fails. The error carries the product, a message and a `reason`. The console's refusals are `AccessKeyRevoked`, `AccessKeyExpired`, `ProductNotAllowed`, `NoActiveSubscription` and `UsageCapReached`, and `CheckinFailed` means no lease could be fetched. After a refusal the SDK checks in again after 5 minutes and then at growing intervals up to an hour, and vector operations run again once a check-in succeeds. After a failed check-in they fail at once for 30 seconds, and then the next one tries again.

Close the `Standalone` before the process exits so that usage it has not reported yet is sent:

| Language | Report and stop | Report and keep running |
| --- | --- | --- |
| Python | `sdk.close()`, a `with` block, or `atexit.register(sdk.close)` | `await sdk.flush_usage()` |
| Kotlin | `sdk.close()`, `use { }`, or a JVM shutdown hook | `sdk.flushUsage()` |
| Java | `sdk.close()`, try-with-resources, or a JVM shutdown hook | `sdk.flushUsage()` |
| Rust | `standalone.close()`, `standalone.shutdown().await` inside a Tokio runtime, or dropping the `Standalone` | `standalone.flush_usage().await` |

- Usage that could not be delivered stays in the cache directory and is sent by the next `Standalone` that uses it.
- Kotlin and Java: `close()` releases the object and cannot report a failed delivery. `flushUsage()` can.
- Closing is final, and a `Standalone` that is dropped or garbage collected is closed. Vector operations on its clients then return an error, so keep the `Standalone` referenced for as long as its clients are in use.
- A forked child, such as a gunicorn worker under `--preload`, starts its own check-in on its first vector operation and reports only its own usage. Closing in a child that ran no vector operation returns at once.
- Rust: the background work runs on the Tokio runtime `Standalone::new` is called in, and stops when that runtime is dropped. `close()` blocks, so inside a runtime it returns an error and `shutdown().await` takes its place. A `Standalone` dropped inside a runtime reports from a task on that runtime, which nothing waits for. To construct `Standalone` outside a Tokio runtime, enable the `owned-runtime` cargo feature, which gives that work a thread of its own. The Python, Kotlin and Java libraries are built with it.

## Building Locally

- `cargo t --release` will build Kotlin and Python bindings as well as run Rust and foreign code integration tests. This requires Python and Kotlin infrastructure to be installed.
- `cargo t` will do almost the same faster with an unoptimized library.
- Both leave a `dev-subscription` build of the library in the binding project's directories, which must not be released. Release builds come from `cargo b --release --features owned-runtime`.
- `cargo t --lib` will build and run only the Rust tests, not integration tests. This doesn't require any Python or Kotlin infrastructure to be installed. This is used in Rust CI.

This project defaults to compiling with the `metadata` feature on for now, but `--no-default-features` will turn it off and the resulting foreign library will not have the metadata ops in it. `--no-default-features` could be used by a Rust SDK consumer if they don't want `metadata` functionality.

After either of the non-`--lib` `cargo` commands have been run, the Kotlin and Python project directories will be in a state that you can play around with them as though they were native libraries of that language.

The tests, benchmarks and examples run against a mock of the IronCore subscription console: `subscription-console-mock`, a git dev-dependency on IronCore's private subscription-console repository. Cargo fetches it for every build, so building this repository from a checkout needs ssh access to that one. The `dev-subscription` cargo feature makes the SDK take the console's URL and lease signing keys from `IRONCORE_ALLOY_DEV_CONSOLE_URL` and `IRONCORE_ALLOY_DEV_CONSOLE_PUBLIC_KEY`, and `cargo run --example mock-console -- <command>` starts the mock and runs a command with both set. `cargo t` turns the feature on and starts the mock console itself. Release artifacts are built without the feature.

- `cd kotlin; cargo run --example mock-console -- ./gradlew test` will manually run only the Kotlin tests.
- `cd java; cargo run --example mock-console -- ./gradlew test` will manually run only the Java tests.
- `cd python/ironcore-alloy; cargo run --example mock-console -- hatch test --all` will manually run only the Python tests.
- See `python/ironcore-alloy/README.md` for more information about manually releasing that package and other available `hatch` commands.

## Integration Tests

Running tests with the `integration_tests` feature flag enables SaaS Shield integration tests. These require a TSP running at `http://localhost:32804` with the configuration provided in `tests/demo-tsp.conf`. This can be started by running `docker compose up` from the `tests` directory.

Run tests:

```bash
cargo test --features integration_tests -- --nocapture
```

## Benchmarks

We provide benchmarks of ironcore-alloy in [Rust](./benches/README.md), [Kotlin](./kotlin/benchmarks/src/README.md), [Java](https://github.com/IronCoreLabs/ironcore-alloy/tree/main/java/src/jmh/java/com/ironcorelabs/ironcore_alloy_java), and [Python](https://github.com/IronCoreLabs/ironcore-alloy/blob/main/python/ironcore-alloy/bench.py). These benchmark folders each contain a Docker Compose file that will start up a TSP with a predefined configuration for testing purposes.

# Cryptography Notice

This repository includes cryptographic software. The country in which you currently reside may have restrictions on the import, possession, use, and/or re-export to another country, of encryption software. BEFORE using any encryption software, please check your country's laws, regulations and policies concerning the import, possession, or use, and re-export of encryption software, to see if this is permitted. See https://www.wassenaar.org/ for more information.

The U.S. Government Department of Commerce, Bureau of Industry and Security (BIS), has classified this software as Export Commodity Control Number (ECCN) 5D002, which includes information security software using or performing cryptographic functions. The form and manner of this distribution makes it eligible for export under the License Exception ENC (see the BIS Export Administration Regulations, Section 740.17.B.3.i.B and also the publicly available source code exemption, under 742.15; notice has been given to BIS and NSA).

## License

`ironcore-alloy` is licensed under the [GNU Affero General Public License](LICENSE). We also offer commercial licenses - [email](mailto:info@ironcorelabs.com) for more information or check pricing on our [website](https://ironcorelabs.com/).
