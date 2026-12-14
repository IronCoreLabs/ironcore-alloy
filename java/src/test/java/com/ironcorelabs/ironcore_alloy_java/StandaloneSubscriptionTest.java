package com.ironcorelabs.not_ironcore_alloy_java;

import com.ironcorelabs.ironcore_alloy_java.*;
import com.ironcorelabs.not_ironcore_alloy_java.TestSubscription.LeaseScript;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;
import java.time.Duration;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

public class StandaloneSubscriptionTest {
    private static final SecretPath SECRET_PATH = new SecretPath("");

    /** The deterministic and vector secrets at {@link #SECRET_PATH} are both in rotation. */
    static StandaloneConfiguration standaloneConfiguration() throws AlloyException {
        return new StandaloneConfiguration(new StandardSecrets(null, List.of()),
                Map.of(SECRET_PATH, rotatingSecret()),
                Map.of(SECRET_PATH, new VectorSecret(1.1f, rotatingSecret())));
    }

    private static RotatableSecret rotatingSecret() throws AlloyException {
        return new RotatableSecret(randomSecret(2), randomSecret(1));
    }

    private static StandaloneSecret randomSecret(int id) throws AlloyException {
        byte[] secret = new byte[32];
        ThreadLocalRandom.current().nextBytes(secret);
        return new StandaloneSecret(id, new Secret(secret));
    }

    private static AlloyMetadata metadata() {
        return AlloyMetadata.newSimple(new TenantId("tenant"));
    }

    private static PlaintextVector plaintextVector(SecretPath secretPath) {
        return new PlaintextVector(new float[]{1.0f, 2.0f, 3.0f}, secretPath, new DerivationPath(""));
    }

    private static <T> T result(CompletableFuture<T> operation) throws Exception {
        return operation.get(10, TimeUnit.SECONDS);
    }

    static EncryptedVector encryptVector(StandaloneVectorClient vector) throws Exception {
        return result(vector.encrypt(plaintextVector(SECRET_PATH), metadata()));
    }

    @Test
    public void vectorOperationChecksInOnceAndIsReportedOnClose() throws Exception {
        TestSubscription subscription = TestSubscription.create();
        try (Standalone sdk = new Standalone(standaloneConfiguration(), subscription.configuration())) {
            EncryptedVector encrypted = encryptVector(sdk.vector());
            assertEquals(3, encrypted.encryptedVector().length);
        }
        assertEquals(1, subscription.leaseRequests());
        assertEquals(1, subscription.operations());
    }

    @Test
    public void closeReportsOneOperationPerVectorProcessed() throws Exception {
        TestSubscription subscription = TestSubscription.create();
        try (Standalone sdk = new Standalone(standaloneConfiguration(), subscription.configuration())) {
            StandaloneVectorClient vector = sdk.vector();
            EncryptedVector encrypted = encryptVector(vector);

            VectorEncryptBatchResult encryptedBatch = result(vector.encryptBatch(new PlaintextVectors(Map.of(
                    new VectorId("first"), plaintextVector(SECRET_PATH),
                    new VectorId("second"), plaintextVector(SECRET_PATH),
                    new VectorId("unconfigured"), plaintextVector(new SecretPath("unconfigured")))), metadata()));
            assertEquals(Set.of(new VectorId("first"), new VectorId("second")),
                    encryptedBatch.successes().value().keySet());

            result(vector.decrypt(encrypted, metadata()));

            Map<VectorId, EncryptedVector> toDecrypt = new HashMap<>(encryptedBatch.successes().value());
            toDecrypt.put(new VectorId("undecryptable"), new EncryptedVector(encrypted.encryptedVector(),
                    encrypted.secretPath(), encrypted.derivationPath(), new EncryptedBytes(new byte[0])));
            VectorDecryptBatchResult decryptedBatch = result(vector.decryptBatch(new EncryptedVectors(toDecrypt), metadata()));
            assertEquals(encryptedBatch.successes().value().keySet(), decryptedBatch.successes().value().keySet());

            GenerateVectorQueryResult queries = result(vector.generateQueryVectors(new PlaintextVectors(Map.of(
                    new VectorId("first"), plaintextVector(SECRET_PATH),
                    new VectorId("second"), plaintextVector(SECRET_PATH))), metadata()));
            assertEquals(2, queries.value().size());
            for (List<EncryptedVector> perPlaintext : queries.value().values()) {
                assertEquals(2, perPlaintext.size());
            }

            VectorRotateResult rotated = result(vector.rotateVectors(
                    new EncryptedVectors(Map.of(new VectorId("rotated"), encrypted)), metadata(), new TenantId("other-tenant")));
            assertEquals(Set.of(new VectorId("rotated")), rotated.successes().keySet());
        }
        assertEquals(8, subscription.operations());
    }

    @Test
    public void vectorOperationWaitsForFirstLease() throws Exception {
        TestSubscription subscription = TestSubscription.create();
        Duration leaseDelay = Duration.ofSeconds(1);
        subscription.scriptLeases(new LeaseScript.GrantAfter(leaseDelay));
        long beforeConstruction = System.nanoTime();
        try (Standalone sdk = new Standalone(standaloneConfiguration(), subscription.configuration())) {
            encryptVector(sdk.vector());
            Duration elapsed = Duration.ofNanos(System.nanoTime() - beforeConstruction);
            assertTrue(elapsed.compareTo(leaseDelay) >= 0, "the operation completed after " + elapsed);
        }
        assertEquals(1, subscription.leaseRequests());
    }

    @Test
    public void vectorOperationSucceedsAfterAnotherIsCancelledWaitingForFirstLease() throws Exception {
        TestSubscription subscription = TestSubscription.create();
        subscription.scriptLeases(new LeaseScript.GrantAfter(Duration.ofSeconds(1)));
        try (Standalone sdk = new Standalone(standaloneConfiguration(), subscription.configuration())) {
            CompletableFuture<EncryptedVector> waiting = sdk.vector().encrypt(plaintextVector(SECRET_PATH), metadata());
            assertThrows(TimeoutException.class, () -> waiting.get(200, TimeUnit.MILLISECONDS));
            assertTrue(waiting.cancel(true));
            encryptVector(sdk.vector());
        }
        assertEquals(1, subscription.leaseRequests());
        assertEquals(1, subscription.operations());
    }

    @Test
    public void refusedSubscriptionFailsVectorOperationsOnly() throws Exception {
        TestSubscription subscription = TestSubscription.create();
        subscription.scriptLeases(LeaseScript.Refuse.NO_ACTIVE_SUBSCRIPTION);
        try (Standalone sdk = new Standalone(standaloneConfiguration(), subscription.configuration())) {
            ExecutionException failure = assertThrows(ExecutionException.class, () -> encryptVector(sdk.vector()));
            AlloyException.SubscriptionRefused refused =
                    assertInstanceOf(AlloyException.SubscriptionRefused.class, failure.getCause());
            assertEquals(SubscriptionProduct.CLOAKED_AI, refused.product());
            assertEquals(SubscriptionRefusalReason.NO_ACTIVE_SUBSCRIPTION, refused.reason());

            PlaintextField field = new PlaintextField(new PlaintextBytes(new byte[]{1, 2, 3}), SECRET_PATH, new DerivationPath(""));
            result(sdk.deterministic().encrypt(field, metadata()));
        }
        assertEquals(0, subscription.operations());
    }

    @Test
    public void flushUsageReportsOperations() throws Exception {
        TestSubscription subscription = TestSubscription.create();
        try (Standalone sdk = new Standalone(standaloneConfiguration(), subscription.configuration())) {
            encryptVector(sdk.vector());
            result(sdk.flushUsage());
            assertEquals(1, subscription.operations());
        }
    }

    @Test
    public void vectorOperationAfterCloseFails() throws Exception {
        TestSubscription subscription = TestSubscription.create();
        StandaloneVectorClient vector;
        try (Standalone sdk = new Standalone(standaloneConfiguration(), subscription.configuration())) {
            vector = sdk.vector();
            subscription.awaitLeaseRequests(1);
        }
        ExecutionException failure = assertThrows(ExecutionException.class, () -> encryptVector(vector));
        assertInstanceOf(AlloyException.SubscriptionException.class, failure.getCause());
    }

    @Test
    public void malformedAccessKeyIsInvalidConfiguration() {
        TestSubscription valid = TestSubscription.create();
        String withoutPrefix = valid.accessKey().substring("ak_".length());
        for (String accessKey : List.of("", "ak_", withoutPrefix)) {
            TestSubscription malformed = new TestSubscription(accessKey, valid.secretKey(), valid.cacheDir());
            assertThrows(AlloyException.InvalidConfiguration.class, malformed::configuration, accessKey);
        }
    }

    @Test
    public void malformedSecretKeyIsInvalidConfiguration() {
        TestSubscription valid = TestSubscription.create();
        String withoutPrefix = valid.secretKey().substring("sk_".length());
        String tooShort = "sk_" + Base64.getUrlEncoder().withoutPadding().encodeToString(new byte[31]);
        String padded = "sk_" + Base64.getUrlEncoder().encodeToString(new byte[32]);
        for (String secretKey : List.of("", "sk_", withoutPrefix, tooShort, padded)) {
            TestSubscription malformed = new TestSubscription(valid.accessKey(), secretKey, valid.cacheDir());
            assertThrows(AlloyException.InvalidConfiguration.class, malformed::configuration, secretKey);
        }
    }

    @Test
    public void shutdownHookCloseReportsUsageAndLetsJvmExit() throws Exception {
        TestSubscription subscription = TestSubscription.create();
        Process child = new ProcessBuilder(
                ProcessHandle.current().info().command().orElseThrow(),
                "--enable-native-access=ALL-UNNAMED",
                "-Djava.library.path=" + System.getProperty("java.library.path"),
                "-cp", System.getProperty("java.class.path"),
                ShutdownHookMain.class.getName(),
                subscription.accessKey(), subscription.secretKey(), subscription.cacheDir().toString())
            .inheritIO()
            .start();
        try {
            assertTrue(child.waitFor(30, TimeUnit.SECONDS), "the child JVM is still running");
            assertEquals(0, child.exitValue());
            assertEquals(1, subscription.leaseRequests());
            assertEquals(ShutdownHookMain.VECTOR_OPERATIONS, subscription.operations());
        } finally {
            child.destroyForcibly().waitFor();
        }
    }
}
