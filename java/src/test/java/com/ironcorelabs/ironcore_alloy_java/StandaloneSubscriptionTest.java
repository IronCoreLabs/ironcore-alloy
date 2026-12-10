package com.ironcorelabs.not_ironcore_alloy_java;

import com.ironcorelabs.ironcore_alloy_java.*;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;

public class StandaloneSubscriptionTest {
    static StandaloneConfiguration standaloneConfiguration() throws AlloyException {
        byte[] secret = new byte[32];
        ThreadLocalRandom.current().nextBytes(secret);
        RotatableSecret vectorSecret = new RotatableSecret(new StandaloneSecret(1, new Secret(secret)), null);
        return new StandaloneConfiguration(new StandardSecrets(null, List.of()), Map.of(),
                Map.of(new SecretPath(""), new VectorSecret(1.1f, vectorSecret)));
    }

    static EncryptedVector encryptVector(StandaloneVectorClient vector) throws Exception {
        PlaintextVector plaintext = new PlaintextVector(new float[]{1.0f, 2.0f, 3.0f}, new SecretPath(""), new DerivationPath(""));
        return vector.encrypt(plaintext, AlloyMetadata.newSimple(new TenantId("tenant"))).get(10, TimeUnit.SECONDS);
    }

    @Test
    public void vectorOperationChecksInOnce() throws Exception {
        TestSubscription subscription = TestSubscription.create();
        try (Standalone sdk = new Standalone(standaloneConfiguration(), subscription.configuration())) {
            EncryptedVector encrypted = encryptVector(sdk.vector());
            assertEquals(3, encrypted.encryptedVector().length);
            subscription.awaitLeaseRequests(1);
            sdk.shutdown();
            assertEquals(1, subscription.leaseRequests());
        }
    }

    @Test
    public void flushUsageCompletes() throws Exception {
        try (Standalone sdk = new Standalone(standaloneConfiguration(), TestSubscription.create().configuration())) {
            sdk.flushUsage().get(10, TimeUnit.SECONDS);
        }
    }

    @Test
    public void closeStopsCheckingInUntilTheNextVectorOperation() throws Exception {
        TestSubscription subscription = TestSubscription.create();
        StandaloneVectorClient vector;
        try (Standalone sdk = new Standalone(standaloneConfiguration(), subscription.configuration())) {
            vector = sdk.vector();
            subscription.awaitLeaseRequests(1);
        }
        encryptVector(vector);
        subscription.awaitLeaseRequests(2);
    }

    @Test
    public void shutdownStopsCheckingInUntilTheNextVectorOperation() throws Exception {
        TestSubscription subscription = TestSubscription.create();
        try (Standalone sdk = new Standalone(standaloneConfiguration(), subscription.configuration())) {
            subscription.awaitLeaseRequests(1);
            sdk.shutdown();
            sdk.shutdown();
            encryptVector(sdk.vector());
            subscription.awaitLeaseRequests(2);
        }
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
    public void jvmExitsAfterShutdownHookClosesStandalone() throws Exception {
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
        } finally {
            child.destroyForcibly().waitFor();
        }
    }
}
