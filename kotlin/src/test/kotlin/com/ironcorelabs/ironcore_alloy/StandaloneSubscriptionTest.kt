package com.ironcorelabs.not_ironcore_alloy

import com.ironcorelabs.ironcore_alloy.*
import java.nio.file.Files
import java.util.concurrent.TimeUnit
import kotlin.io.path.readText
import kotlin.test.*
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout

class StandaloneSubscriptionTest {
    @Test
    fun standaloneChecksInOnceAcrossVectorOperationAndShutdown() {
        val subscription = TestSubscription()
        Standalone(vectorOnlyConfiguration(), subscription.configuration()).use { sdk ->
            val encrypted = runBlocking { encryptAVector(sdk.vector()) }
            assertEquals(3, encrypted.encryptedVector.size)
            awaitLeaseRequests(subscription.accessKey, 1)

            sdk.shutdown()

            assertEquals(1, leaseRequests(subscription.accessKey))
        }
    }

    @Test
    fun flushUsageCompletes() {
        Standalone(vectorOnlyConfiguration(), TestSubscription().configuration()).use { sdk ->
            runBlocking { withTimeout(10_000) { sdk.flushUsage() } }
        }
    }

    @Test
    fun vectorOperationAfterUseBlockChecksInAgain() {
        val subscription = TestSubscription()
        val vector =
                Standalone(vectorOnlyConfiguration(), subscription.configuration()).use { sdk ->
                    awaitLeaseRequests(subscription.accessKey, 1)
                    sdk.vector()
                }
        vector.use {
            runBlocking { encryptAVector(vector) }

            awaitLeaseRequests(subscription.accessKey, 2)
        }
    }

    @Test
    fun vectorOperationAfterShutdownChecksInAgain() {
        val subscription = TestSubscription()
        Standalone(vectorOnlyConfiguration(), subscription.configuration()).use { sdk ->
            awaitLeaseRequests(subscription.accessKey, 1)
            sdk.shutdown()
            sdk.shutdown()

            runBlocking { encryptAVector(sdk.vector()) }

            awaitLeaseRequests(subscription.accessKey, 2)
        }
    }

    @Test
    fun malformedAccessKeyIsInvalidConfiguration() {
        val subscription = TestSubscription()
        for (accessKey in listOf("", "ak_", subscription.accessKey.value.removePrefix("ak_"))) {
            assertFailsWith<AlloyException.InvalidConfiguration>(accessKey) {
                SubscriptionConfiguration(accessKey, subscription.secretKey.value, subscription.cacheDir.toString())
            }
        }
    }

    @Test
    fun malformedSecretKeyIsInvalidConfiguration() {
        val subscription = TestSubscription()
        val wellFormed = subscription.secretKey.value
        for (secretKey in listOf("", wellFormed.removePrefix("sk_"), wellFormed.dropLast(1), "$wellFormed=", "sk_not base64")) {
            assertFailsWith<AlloyException.InvalidConfiguration>(secretKey) {
                SubscriptionConfiguration(subscription.accessKey.value, secretKey, subscription.cacheDir.toString())
            }
        }
    }

    @Test
    fun jvmExitsWhenAShutdownHookClosesStandalone() {
        val subscription = TestSubscription()
        val output = Files.createTempFile(subscription.cacheDir.parent, "child-jvm", ".log")
        val child =
                ProcessBuilder(
                                ProcessHandle.current().info().command().get(),
                                "--enable-native-access=ALL-UNNAMED",
                                "-cp",
                                System.getProperty("java.class.path"),
                                ShutdownHookMain::class.java.name,
                                subscription.accessKey.value,
                                subscription.secretKey.value,
                                subscription.cacheDir.toString(),
                        )
                        .redirectErrorStream(true)
                        .redirectOutput(output.toFile())
                        .start()
        try {
            assertTrue(child.waitFor(30, TimeUnit.SECONDS), "The child JVM is still running. Its output:\n${output.readText()}")
            assertEquals(0, child.exitValue(), "The child JVM's output:\n${output.readText()}")
            assertEquals(1, leaseRequests(subscription.accessKey))
        } finally {
            child.destroyForcibly().waitFor()
        }
    }
}
