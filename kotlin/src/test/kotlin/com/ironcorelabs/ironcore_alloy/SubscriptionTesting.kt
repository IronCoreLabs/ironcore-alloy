package com.ironcorelabs.not_ironcore_alloy

import com.ironcorelabs.ironcore_alloy.SubscriptionConfiguration
import java.net.URI
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.file.Files
import java.nio.file.Path
import java.security.SecureRandom
import java.util.Base64
import kotlin.test.fail
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource

@JvmInline value class AccessKey(val value: String)

@JvmInline value class SecretKey(val value: String)

private val random = SecureRandom()

private fun randomBase64Url(byteCount: Int): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(byteCount).also(random::nextBytes))

private val cacheRoot: Path by lazy {
    Files.createTempDirectory("ironcore-alloy-kotlin-tests").also { root ->
        Runtime.getRuntime().addShutdownHook(Thread { root.toFile().deleteRecursively() })
    }
}

/** The mock console counts per access key, and no other test holds this one. */
class TestSubscription {
    val accessKey = AccessKey("ak_" + randomBase64Url(12))
    val secretKey = SecretKey("sk_" + randomBase64Url(32))
    val cacheDir: Path = Files.createTempDirectory(cacheRoot, "cache")

    fun configuration() = SubscriptionConfiguration(accessKey.value, secretKey.value, cacheDir.toString())
}

private val consoleHttp = java.net.http.HttpClient.newHttpClient()
private val leaseRequestsField = Regex(""""lease_requests"\s*:\s*(\d+)""")

fun leaseRequests(accessKey: AccessKey): Int {
    val consoleUrl =
            System.getenv("IRONCORE_ALLOY_DEV_CONSOLE_URL")
                    ?: error("IRONCORE_ALLOY_DEV_CONSOLE_URL is not set. Run the tests under mock-console.")
    val request = HttpRequest.newBuilder(URI.create("$consoleUrl/mock/access-keys/${accessKey.value}")).build()
    val response = consoleHttp.send(request, HttpResponse.BodyHandlers.ofString())
    check(response.statusCode() == 200) { "The mock console answered ${response.statusCode()}: ${response.body()}" }
    val count = leaseRequestsField.find(response.body()) ?: error("No lease_requests in ${response.body()}")
    return count.groupValues[1].toInt()
}

fun <T> pollUntil(timeout: Duration = 10.seconds, read: () -> T, holds: (T) -> Boolean): T {
    val deadline = TimeSource.Monotonic.markNow() + timeout
    while (true) {
        val value = read()
        if (holds(value)) return value
        if (deadline.hasPassedNow()) fail("Timed out after $timeout. The last value read was $value.")
        Thread.sleep(20)
    }
}

fun awaitLeaseRequests(accessKey: AccessKey, expected: Int) {
    pollUntil(read = { leaseRequests(accessKey) }) { it == expected }
}
