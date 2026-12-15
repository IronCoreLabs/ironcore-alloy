package com.ironcorelabs.not_ironcore_alloy

import com.ironcorelabs.ironcore_alloy.*
import kotlinx.coroutines.runBlocking

fun vectorOnlyConfiguration(): StandaloneConfiguration {
    val secret = StandaloneSecret(1, Secret(ByteArray(32) { 7 }))
    return StandaloneConfiguration(
            StandardSecrets(null, listOf()),
            mapOf(),
            mapOf("" to VectorSecret(2.0f, RotatableSecret(secret, null)))
    )
}

suspend fun encryptAVector(vector: StandaloneVectorClient): EncryptedVector =
        vector.encrypt(PlaintextVector(listOf(0.1f, 0.2f, 0.3f), "", ""), AlloyMetadata.newSimple("tenant"))

/** Run as a child JVM by `StandaloneSubscriptionTest`. */
object ShutdownHookMain {
    @JvmStatic
    fun main(args: Array<String>) {
        val (accessKey, secretKey, cacheDir) = args
        val sdk = Standalone(vectorOnlyConfiguration(), SubscriptionConfiguration(accessKey, secretKey, cacheDir))
        runBlocking { encryptAVector(sdk.vector()) }
        // Closing cancels a lease request still in flight.
        awaitLeaseRequests(AccessKey(accessKey), 1)
        Runtime.getRuntime().addShutdownHook(Thread { sdk.close() })
    }
}
