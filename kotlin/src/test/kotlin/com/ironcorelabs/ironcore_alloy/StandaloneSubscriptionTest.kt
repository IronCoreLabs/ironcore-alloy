package com.ironcorelabs.not_ironcore_alloy

import com.ironcorelabs.ironcore_alloy.*
import java.nio.file.Files
import java.util.concurrent.TimeUnit
import kotlin.io.path.readText
import kotlin.test.*
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout

class StandaloneSubscriptionTest {
    @Test
    fun vectorOperationAndCloseCheckInOnceAndReportOneOperation() {
        val subscription = TestSubscription()
        Standalone(testConfiguration(), subscription.configuration()).use { sdk ->
            val encrypted = runBlocking { encryptAVector(sdk.vector()) }
            assertEquals(3, encrypted.encryptedVector.size)
        }

        assertEquals(1, leaseRequests(subscription.accessKey))
        assertEquals(1, operationsReported(subscription.accessKey))
    }

    @Test
    fun closeReportsOneOperationPerVectorEncryptedDecryptedOrQueried() {
        val subscription = TestSubscription()
        val metadata = AlloyMetadata.newSimple("tenant")
        val plaintext = PlaintextVector(listOf(0.1f, 0.2f, 0.3f), "", "")
        Standalone(testConfiguration(), subscription.configuration()).use { sdk ->
            val vector = sdk.vector()
            runBlocking {
                val encrypted = vector.encrypt(plaintext, metadata)

                val unconfiguredPath = PlaintextVector(plaintext.plaintextVector, "unconfigured", "")
                val encryptedBatch =
                        vector.encryptBatch(mapOf("a" to plaintext, "b" to plaintext, "unconfiguredPath" to unconfiguredPath), metadata)
                assertEquals(setOf("a", "b"), encryptedBatch.successes.keys)
                assertEquals(setOf("unconfiguredPath"), encryptedBatch.failures.keys)

                vector.decrypt(encrypted, metadata)

                val noIclInfo = encrypted.copy(pairedIclInfo = ByteArray(0))
                val decryptedBatch = vector.decryptBatch(encryptedBatch.successes + ("noIclInfo" to noIclInfo), metadata)
                assertEquals(setOf("a", "b"), decryptedBatch.successes.keys)
                assertEquals(setOf("noIclInfo"), decryptedBatch.failures.keys)

                val queries = vector.generateQueryVectors(mapOf("q1" to plaintext, "q2" to plaintext), metadata)
                assertEquals(mapOf("q1" to 2, "q2" to 2), queries.mapValues { it.value.size })

                val rotated = vector.rotateVectors(mapOf("rotated" to encrypted), metadata, "tenant2")
                assertEquals(setOf("rotated"), rotated.successes.keys)
            }
        }

        assertEquals(8, operationsReported(subscription.accessKey))
    }

    @Test
    fun vectorOperationWaitsForTheFirstLease() {
        val subscription = TestSubscription()
        val delay = 1.seconds
        scriptLeases(subscription.accessKey, LeaseScript.GrantAfter(delay))
        val beforeConstruction = TimeSource.Monotonic.markNow()
        Standalone(testConfiguration(), subscription.configuration()).use { sdk ->
            val encrypted = runBlocking { encryptAVector(sdk.vector()) }
            val elapsed = beforeConstruction.elapsedNow()

            assertEquals(3, encrypted.encryptedVector.size)
            assertTrue(elapsed >= delay, "The operation finished after $elapsed.")
            assertEquals(1, leaseRequests(subscription.accessKey))
        }
    }

    @Test
    fun vectorOperationCancelledDuringTheFirstLeaseWaitLeavesTheCheckInRunning() {
        val subscription = TestSubscription()
        scriptLeases(subscription.accessKey, LeaseScript.GrantAfter(1.seconds))
        Standalone(testConfiguration(), subscription.configuration()).use { sdk ->
            assertFailsWith<TimeoutCancellationException> {
                runBlocking { withTimeout(200) { encryptAVector(sdk.vector()) } }
            }

            val encrypted = runBlocking { encryptAVector(sdk.vector()) }
            assertEquals(3, encrypted.encryptedVector.size)
            assertEquals(1, leaseRequests(subscription.accessKey))
        }
    }

    @Test
    fun refusedSubscriptionFailsVectorOperationsOnly() {
        val subscription = TestSubscription()
        scriptLeases(subscription.accessKey, LeaseScript.RefuseNoActiveSubscription)
        Standalone(testConfiguration(), subscription.configuration()).use { sdk ->
            val refused = assertFailsWith<AlloyException.SubscriptionRefused> { runBlocking { encryptAVector(sdk.vector()) } }
            assertEquals(SubscriptionProduct.CLOAKED_AI, refused.product)
            assertEquals(SubscriptionRefusalReason.NO_ACTIVE_SUBSCRIPTION, refused.reason)

            val metadata = AlloyMetadata.newSimple("tenant")
            val field = PlaintextField("My data".toByteArray(), "", "")
            val roundtripped = runBlocking {
                val deterministic = sdk.deterministic()
                deterministic.decrypt(deterministic.encrypt(field, metadata), metadata)
            }
            assertContentEquals(field.plaintextField, roundtripped.plaintextField)
        }

        assertEquals(0, operationsReported(subscription.accessKey))
    }

    @Test
    fun flushUsageCompletes() {
        Standalone(testConfiguration(), TestSubscription().configuration()).use { sdk ->
            runBlocking { withTimeout(10_000) { sdk.flushUsage() } }
        }
    }

    @Test
    fun vectorOperationAfterUseBlockFails() {
        val subscription = TestSubscription()
        val vector =
                Standalone(testConfiguration(), subscription.configuration()).use { sdk ->
                    awaitLeaseRequests(subscription.accessKey, 1)
                    sdk.vector()
                }
        vector.use {
            assertFailsWith<AlloyException.SubscriptionException> {
                runBlocking { encryptAVector(vector) }
            }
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
    fun shutdownHookCloseReportsUsageAndLetsTheJvmExit() {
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
            assertEquals(ShutdownHookMain.VECTOR_OPERATIONS, operationsReported(subscription.accessKey))
        } finally {
            child.destroyForcibly().waitFor()
        }
    }
}
