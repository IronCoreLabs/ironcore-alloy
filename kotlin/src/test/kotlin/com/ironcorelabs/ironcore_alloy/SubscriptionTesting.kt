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
private val operationsField = Regex(""""operations"\s*:\s*(\d+)""")

private fun consoleUri(accessKey: AccessKey, suffix: String = ""): URI {
    val consoleUrl =
            System.getenv("IRONCORE_ALLOY_DEV_CONSOLE_URL")
                    ?: error("IRONCORE_ALLOY_DEV_CONSOLE_URL is not set. Run the tests under mock-console.")
    return URI.create("$consoleUrl/mock/access-keys/${accessKey.value}$suffix")
}

private fun send(request: HttpRequest, expectedStatus: Int): String {
    val response = consoleHttp.send(request, HttpResponse.BodyHandlers.ofString())
    check(response.statusCode() == expectedStatus) { "The mock console answered ${response.statusCode()}: ${response.body()}" }
    return response.body()
}

private fun activity(accessKey: AccessKey): String = send(HttpRequest.newBuilder(consoleUri(accessKey)).build(), 200)

fun leaseRequests(accessKey: AccessKey): Int {
    val body = activity(accessKey)
    val count = leaseRequestsField.find(body) ?: error("No lease_requests in $body")
    return count.groupValues[1].toInt()
}

fun operationsReported(accessKey: AccessKey): Int = operationsField.find(activity(accessKey))?.groupValues?.get(1)?.toInt() ?: 0

sealed interface LeaseScript {
    val json: String

    data class GrantAfter(val delay: Duration) : LeaseScript {
        override val json
            get() = """{"delay_ms": ${delay.inWholeMilliseconds}}"""
    }

    data object RefuseNoActiveSubscription : LeaseScript {
        override val json = """{"answer": {"refuse": {"error": "refused by the test", "code": "no_active_subscription"}}}"""
    }
}

/** Applies from the access key's next lease request. A `Standalone` sends its first on construction. */
fun scriptLeases(accessKey: AccessKey, script: LeaseScript) {
    val request =
            HttpRequest.newBuilder(consoleUri(accessKey, "/lease-script"))
                    .header("Content-Type", "application/json")
                    .PUT(HttpRequest.BodyPublishers.ofString(script.json))
                    .build()
    send(request, 204)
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
