package com.ironcorelabs.not_ironcore_alloy

import com.ironcorelabs.ironcore_alloy.*
import kotlinx.coroutines.runBlocking

fun testConfiguration(): StandaloneConfiguration {
    fun rotatingSecret() =
            RotatableSecret(StandaloneSecret(2, Secret(ByteArray(32) { 7 })), StandaloneSecret(1, Secret(ByteArray(32) { 8 })))
    return StandaloneConfiguration(
            StandardSecrets(null, listOf()),
            mapOf("" to rotatingSecret()),
            mapOf("" to VectorSecret(2.0f, rotatingSecret()))
    )
}

suspend fun encryptAVector(vector: StandaloneVectorClient): EncryptedVector =
        vector.encrypt(PlaintextVector(listOf(0.1f, 0.2f, 0.3f), "", ""), AlloyMetadata.newSimple("tenant"))

/** Run as a child JVM by `StandaloneSubscriptionTest`. */
object ShutdownHookMain {
    const val VECTOR_OPERATIONS = 3

    @JvmStatic
    fun main(args: Array<String>) {
        val (accessKey, secretKey, cacheDir) = args
        val sdk = Standalone(testConfiguration(), SubscriptionConfiguration(accessKey, secretKey, cacheDir))
        runBlocking { repeat(VECTOR_OPERATIONS) { encryptAVector(sdk.vector()) } }
        Runtime.getRuntime().addShutdownHook(Thread { sdk.close() })
    }
}
