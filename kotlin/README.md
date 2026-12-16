# Kotlin build and publish info

## Usage

`Standalone` takes a `SubscriptionConfiguration` next to its `StandaloneConfiguration`. See [Subscription](../README.md#subscription) to see where to get the access key and secret key.

```kotlin
val subscription = SubscriptionConfiguration(
    System.getenv("ICL_ACCESS_KEY"),
    System.getenv("ICL_SECRET_KEY"),
    "/var/cache/my-app/ironcore-alloy" // a writable directory
)

Standalone(standaloneConfig, subscription).use { sdk ->
    val encrypted = sdk.vector().encrypt(plaintextVector, metadata)
}
```

Leaving the `use { }` block reports pending usage to the subscription console and stops the SDK's background check-ins. An SDK that lives as long as the process can be closed from a shutdown hook instead:

```kotlin
val sdk = Standalone(standaloneConfig, subscription)
Runtime.getRuntime().addShutdownHook(Thread { sdk.close() })
```

Closing is final: vector operations on the SDK's clients throw `AlloyException.SubscriptionException` afterwards. The garbage collector closes a `Standalone` nothing references, so keep a reference to it for as long as its clients are in use.

Vector encryption, decryption and query generation throw `AlloyException.SubscriptionRefused` when the subscription does not allow them. [Subscription](../README.md#subscription) says when, and what counts as usage.

`close()` discards a failure to deliver usage. `sdk.flushUsage()` is a suspend function that reports pending usage, throws an `AlloyException` if it could not be delivered, and keeps the SDK running.

## Build

Ensure the library and source have been created, typically done by running `cargo t` in `../`.

## Testing

The tests construct `Standalone` SDKs, which check in with a subscription console. Run them under the mock console:

`cargo run --example mock-console -- ./gradlew test`

## Benchmarking

You can run the benchmarks `cargo run --example mock-console -- ./gradlew bench`.

More information about the benchmarks is in its [README](./benchmarks/src/README.md).

## Publishing

You can test publishing `./gradlew publishToMavenLocal`.

### Signing information

The `.github/gradle.properties.iron` file contains all the signing information. It should be decrypted and put in the `kotlin` directory. It mandates that the signing key be put in `/tmp/9FA43559.asc`, which is the decrypted gpg key.
