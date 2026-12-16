# Java build and publish info

## Requirements

- Java 22+
- [enable native access](https://docs.oracle.com/en/java/javase/25/core/restricted-methods.html)

## Standalone

`Standalone` takes a `SubscriptionConfiguration`: an access key, its secret key and a writable directory for the SDK's cache. See [Subscription](/README.md#subscription) for the keys. Both constructors throw `AlloyException`.

```java
var subscription = new SubscriptionConfiguration(
    System.getenv("ICL_ACCESS_KEY"), System.getenv("ICL_SECRET_KEY"), "/var/cache/my-app/ironcore-alloy");
try (var sdk = new Standalone(config, subscription)) {
    var encrypted = sdk.vector().encrypt(plaintext, metadata).get();
}
```

`close()`, which try-with-resources calls, reports usage not yet reported and stops the SDK's background check-ins, discarding any error. `flushUsage()` returns a `CompletableFuture<Void>` that completes once usage is reported, or exceptionally if it could not be delivered, and leaves the check-ins running.

Closing is final: vector operations on the SDK's clients fail with `AlloyException.SubscriptionException` afterwards. The garbage collector closes a `Standalone` nothing references, so keep a reference to it for as long as its clients are in use.

Vector encryption, decryption and query generation fail with `AlloyException.SubscriptionRefused` when the subscription does not allow them. [Subscription](/README.md#subscription) says when, and what counts as usage.

A `Standalone` that lives as long as the process can be closed from a shutdown hook:

```java
Runtime.getRuntime().addShutdownHook(new Thread(sdk::close));
```

## Build

Ensure the library and source have been created, typically done by running `cargo t` in `../`.

## Testing

The tests need a subscription console. `mock-console` starts a local stand-in and runs the command it is given against it:

`cargo run --example mock-console -- ./gradlew test`

## Benchmarking

More information about the benchmarks is in its [README](/java/src/jmh/java/com/ironcorelabs/ironcore_alloy_java/README.md).

## Publishing

You can test publishing `./gradlew publishToMavenLocal`.

### Signing information

The `.github/gradle.properties.iron` file contains all the signing information. It should be decrypted and put in the `java` directory. It mandates that the signing key be put in `/tmp/9FA43559.asc`, which is the decrypted gpg key.
