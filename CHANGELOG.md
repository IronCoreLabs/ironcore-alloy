## 0.17.0

- Update to uniffi 0.33.0 and uniffi-bindgen-java 0.6.1.
- Java: a call that returns an error no longer leaks native memory, and an object passed as an argument can no longer be freed by the garbage collector during the call.
- Python: `from ironcore_alloy import *` now also imports the type aliases, such as `TenantId`, `FieldId` and `PlaintextBytes`.
- Streaming chunks are no longer copied across the language boundary, or copied again inside Rust to authenticate them.
- `Standalone` reports usage to the IronCore subscription console: `close()` reports what is pending and stops the background check-in for good, and `flush_usage()` reports and keeps running. Python's `Standalone` is a context manager. In Kotlin and Java `close()` is the one every generated class already has, so `use { }`, try-with-resources and a shutdown hook report too. Rust has `shutdown().await` for callers inside a Tokio runtime.
- `Standalone` counts vector operations as Cloaked AI usage: one per vector encrypted or decrypted and one per plaintext vector passed to query generation.
- The Python, Java and Kotlin packages now declare their license as `AGPL-3.0-only`, matching the Rust crate. They previously declared AGPL v3 or later.

### Breaking Changes

- `Standalone` now needs an IronCore subscription. Its constructor takes a `SubscriptionConfiguration` (access key, secret key, cache directory) after the `StandaloneConfiguration`, and returns an error where it could not fail before. AGPL use and evaluation need keys too: a free AGPL account for AGPL use, and a subscription's 30-day trial for evaluation. See [Subscription](README.md#subscription) to see where to get them and what the SDK sends.
- A `Standalone` has to outlive its clients. Dropping it, or letting it be garbage collected, closes it, and vector operations on its clients then return `SubscriptionError`. Code that builds a `Standalone` and keeps only `sdk.vector()` has to keep the `Standalone` as well.
- `Standalone` vector encryption, decryption and query generation need a lease from the subscription console. With no lease cached, the first one waits for the first check-in. They return the new `SubscriptionRefused` error when the console refuses a check-in, or when no lease is held and a check-in fails. See [Subscription](README.md#subscription).
- `AlloyError` has new `SubscriptionError` and `SubscriptionRefused` variants. `SubscriptionRefused` carries the new `SubscriptionProduct` and `SubscriptionRefusalReason` enums.
- Rust: `Standalone::new` has to be called inside a Tokio runtime, or with the new `owned-runtime` cargo feature enabled.
- The native library in the Python, Kotlin and Java packages is larger: it now carries the subscription client's HTTP and TLS stack.
- Rust: the minimum supported Rust version is now 1.95.0, the minimum uniffi 0.33 supports.
- Streaming encryption, and streaming standard decryption, now work in place on the caller's buffer:
  - `encrypt_chunk(chunk)` on `StreamingStandardEncryptor` and `StreamingStandardAttachedEncryptor` encrypts `chunk` in place and returns nothing. Write the new `header()` before the first chunk; `encrypt_chunk` and `finish()` return `InvalidInput` until `header()` has been called. `finish()` returns only the authentication tag.
  - `StreamingStandardDecryptor.decrypt_chunk(chunk)` decrypts `chunk` in place and returns the length of the plaintext now at its front. The bytes after it are not plaintext.
  - Java and Kotlin pass a direct `java.nio.ByteBuffer`, and the chunk is the bytes between its position and limit, which the call doesn't move. A heap buffer throws `IllegalArgumentException`, as does a read-only one in Java. Python passes a `bytearray`, not a `memoryview`, and the call leaves the `bytearray` unresizable until the next garbage collection.
  - `StreamingStandardAttachedDecryptor.decrypt_chunk` still takes and returns bytes: it is async, and uniffi lends a buffer only to a synchronous call.
- `finish()` on `StreamingStandardDecryptor` and `StreamingStandardAttachedDecryptor` returns nothing. It only verifies the tag.
- Python: the generated module's `uniffi_set_event_loop` is renamed `uniffi_set_default_event_loop`.

## 0.16.4

- TSP error code 212 now decodes as `KmsError::KmsRoleAssumptionMisconfigured` instead of `ServiceError::UnknownError`. TSP 6.1.0 returns it when a tenant's IAM role configuration fails a check before the TSP assumes the role.
- TSP error code 211 now decodes as `KmsError::UnprocessableRequest` instead of `ServiceError::UnknownError`. The TSP has been able to return it for a while.
- The `msg` of `AlloyError::TspError` is now the TSP's own message instead of the error variant's description. For IAM role configurations, the TSP's message names the role and external ID and says whether the problem is in the tenant's trust policy or the TSP's own setup.

## 0.16.3

- Standard document encryption no longer copies each field's plaintext before encrypting it.

## 0.16.2

- Update `rustls-webpki` to 0.103.16 and `webpki-roots` to 1.0.11 to distrust the compromised eMudhra (emSign) intermediate CAs. See the [advisory](https://emudhra.we-have-a-problem.com/).
- TSP error code 210 now decodes as `KmsError::KmsAccountIssue` instead of `ServiceError::UnknownError`.

## 0.16.1

- Update to uniffi-bindgen-java 0.5.2, which fixes a race in Java async cancellation that could double-free or use-after-free the Rust future.

## 0.16.0

- Dependency updates.
- Added streaming encryption and decryption for standard and standard-attached documents. Deterministic and vector encryption do not support streaming.

### Streaming

New methods on `StandardDocumentOps`:

- `create_streaming_encryptor(metadata)` returns a `StreamingStandardEncryptor`. Call `edek()` for the EDEK to store alongside the output, `encrypt_chunk(bytes)` for each chunk of plaintext, and `finish()` to flush the final bytes and the authentication tag.
- `create_streaming_decryptor(edek, metadata)` returns a `StreamingStandardDecryptor`. Feed the encrypted document to `decrypt_chunk(bytes)` and call `finish()` once at the end to verify authentication.

New methods on `StandardAttachedDocumentOps`:

- `create_streaming_attached_encryptor(metadata)` returns a `StreamingStandardAttachedEncryptor`. The EDEK is written inline at the front of the stream, so there is nothing separate to store. Use `encrypt_chunk(bytes)` and `finish()` as above.
- `create_streaming_attached_decryptor(metadata)` returns a `StreamingStandardAttachedDecryptor`. Feed the attached document to `decrypt_chunk(bytes)` exactly as it comes off the wire (the inline EDEK and IV are parsed off the front of the stream for you) and call `finish()` at the end.

Things to know:

- **⚠️ Streaming decryption releases UNVERIFIED plaintext.** The authentication tag is at the very end of the stream, so `decrypt_chunk` returns plaintext _before_ it can be verified. If `finish()` returns an error, every chunk already produced was never authenticated and may have been attacker-controlled. Callers that act on decrypted chunks as they arrive **must be able to roll those effects back**, for example by writing decrypted chunks to a temporary file and only committing it after `finish()` succeeds.
- **The streaming output is byte-identical to the one-shot format**, so streaming and one-shot encrypt/decrypt interoperate in any combination.
- **The constructors are async; the chunk methods are synchronous**, because the constructor does the DEK acquisition (a TSP call for SaaS Shield). The exception is `StreamingStandardAttachedDecryptor`, whose `decrypt_chunk`/`finish` are async: the EDEK embedded in the stream can only be unwrapped once enough of the stream has arrived. Each language uses its usual async shape (Kotlin `suspend`, Python `async`, Java `CompletableFuture`).
- **Legacy format:** SaaS Shield standard streaming honors `legacy_tsc_write_format` exactly like one-shot `encrypt`, and streaming decryption reads both V5 and legacy V3. Standard-attached has no legacy format and always uses V5.
- New `streaming-roundtrip` examples show file-to-file streaming in Rust (`examples/rust/standalone/streaming-roundtrip`) and Python (`examples/python/standalone/streaming-roundtrip.py`), including the temp-file-and-commit pattern for the rollback contract above.

## 0.15.2

- Fix a check on API key that was too strict

## 0.15.1

- Fix to Rust doc.rs build.

## 0.15.0

- Dependency updates
- Added `legacy_tsc_write_format` option to `SaasShieldConfiguration`. When enabled, standard encryption writes in the legacy `tenant-security-client-*` V3 data format, allowing in-place migration from TSC SDKs to alloy without changing the encrypted data format. Only affects `StandardDocumentOps`. Attached, deterministic, and vector encryption are unaffected. See [the TSC-> Alloy migration guide](./TSC_ALLOY_MIGRATION_GUIDE.md)` for details.

### Breaking Changes
- Update to uniffi-bindgen-java 0.4.0, uniffi 0.31.0.
  - `List<Float>` -> `float[]`, same for all other primitive lists
  - Switched from JNA to FFM, which requires [enabling native acces](https://docs.oracle.com/en/java/javase/25/core/restricted-methods.html)
  - Java 22+ required
- `StandardDocumentOps::get_searchable_edek_prefix` will not match V3 EDEKs, but may still be useful if the store contains V5 data alongside V3 data.
- `SaasShieldConfiguration::new` and `new_with_scaling_factor` have a new `legacy_tsc_write_format: bool` parameter (defaults to `false` in languages with defaults).
- `encrypt_with_existing_edek` now matches its field format to the provided EDEK's format, ignoring the `legacy_tsc_write_format` setting. To upgrade a document from V3 to V5, first rekey the EDEK via `rekey_edeks`.

## 0.14.0

- Dependency updates

### Breaking Changes

- All SaaSShield configs now require an `allow_insecure_http` setting, which specifies whether or not the connection to the TSP must be via HTTPS. This defaults to `false` in languages with defaults.

## 0.13.1

- Fix a bug in SaaS Shield clients using the default HttpClient that would cause TSP requests to fail with a bad auth header.

## 0.13.0

- Dependency updates
- Added a `new_seeded_for_testing` constructor for `StandaloneConfiguration` which allows for testing with deterministic known values. DO NOT USE IN PRODUCTION CODE.

### Breaking Changes

- Default constructors for `VectorSecret` and `SaasShieldConfiguration` now set the scaling factor to 1. If you want to continuing using the scaling factor you can call the `new_with_scaling_factor` on the respective classes.

## 0.12.0

- Dependency updates
- Async functionality now runs fully in the host language's async runtime; there is no longer sometimes a Tokio (a Rust async runtime) runtime created to manage async tasks.

### Breaking Changes

- Updated SaaS Shield Clients to take a native http client as an argument. The client must implement HttpClient, which requires only a `postJson` function. See tests in the various languages for example implementations.

## 0.11.2

- Dependency updates
- Dropped build for Mac OS 12 and replaced it with Mac OS 13.

## 0.11.1

Breaking changes:

- Dropped support for Python 3.8
- Reworked several type aliases into newtype structs. In Rust this will require creating structs, but Python and Kotlin are unaffected.
- Renamed `StandaloneAttachedStandardClient` to `StandaloneStandardAttachedClient`.
- Changed Standard Attached `get_searchable_edek_prefix` to be synchronous.
- Changed several constructors to require keyword arguments.

Other changes:

- Added Java bindings, `ironcore-alloy-java`
- Added batch functionality to all SDK traits.
- Fixed a bug where Standard Attached wasn't accessible for SaaS Shield clients.
- Added rekey functionality for standard_attached data.

## 0.10.2

- Added SaaS Shield security events
- Added SaaS Shield vector rotation
- Added support for standard attached documents
- Added backwards compatibility with TSC and Cloaked Search libraries
- Reworked AlloyError to allow easier matching on error responses

## 0.9.0

Initial release of Alloy. This library is intended to eventually replace the Tenant Security Client libraries, and include additional functionality. Right now this includes:

- our standard (probabilistic, fully random) encryption
- deterministic encryption
- Cloaked AI vector encryption

All three of these support standalone and SaaS Shield modes in this SDK.

Notable features coming soon:

- SaaS Shield security events
- backwards compatibility with TSC libraries
- batch APIs
- rekey and rotate functionality

### Compatibility

Requires TSP 4.12.0+.
