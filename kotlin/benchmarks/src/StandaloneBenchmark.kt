package test

import com.ironcorelabs.ironcore_alloy.*
import java.nio.ByteBuffer
import java.nio.file.Files
import java.nio.file.Path
import java.util.Base64
import java.util.Random
import java.util.concurrent.*
import kotlin.ByteArray
import kotlin.system.*
import kotlinx.coroutines.*
import org.openjdk.jmh.annotations.*

fun String.base64ToByteArray(): ByteArray = Base64.getDecoder().decode(this)

fun randomBase64Url(byteCount: Int): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(byteCount).also(Random()::nextBytes))

private const val STREAMED_LEN = 1024 * 1024
private const val CHUNK_LEN = 64 * 1024

@State(Scope.Benchmark)
@Fork(1)
@Warmup(iterations = 1)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.MICROSECONDS)
@Measurement(iterations = 5, time = 1, timeUnit = TimeUnit.SECONDS)
class StandaloneBenchmark {
    // See setup for initialization
    var smallWord: ByteArray = "".toByteArray()
    var mediumWord: ByteArray = "".toByteArray()
    var largeWord: ByteArray = "".toByteArray()
    val streamedPlaintext = ByteArray(STREAMED_LEN)
    var streamedEdoc = ByteArray(0)
    var streamedEdek = ByteArray(0)
    val chunk: ByteBuffer = ByteBuffer.allocateDirect(CHUNK_LEN)

    val keyByteArray = "hJdwvEeg5mxTu9qWcWrljfKs1ga4MpQ9MzXgLxtlkwX//yA=".base64ToByteArray()
    val approximationFactor = 2.5f
    val standardSecrets = StandardSecrets(10, listOf(StandaloneSecret(10, Secret(keyByteArray))))
    val deterministicSecrets =
            mapOf(
                    "" to
                            RotatableSecret(
                                    StandaloneSecret(2, Secret(keyByteArray)),
                                    StandaloneSecret(1, Secret(keyByteArray))
                            )
            )
    val vectorSecrets =
            mapOf(
                    "" to
                            VectorSecret(
                                    approximationFactor,
                                    RotatableSecret(
                                            StandaloneSecret(2, Secret(keyByteArray)),
                                            StandaloneSecret(1, Secret(keyByteArray))
                                    )
                            )
            )
    val standaloneConfig =
            StandaloneConfiguration(standardSecrets, deterministicSecrets, vectorSecrets)
    val subscriptionCacheDir: Path = Files.createTempDirectory("ironcore-alloy-benchmark")
    val subscriptionConfig =
            SubscriptionConfiguration(
                    "ak_" + randomBase64Url(12),
                    "sk_" + randomBase64Url(32),
                    subscriptionCacheDir.toString()
            )
    val standaloneSdk = Standalone(standaloneConfig, subscriptionConfig)

    val metadata = AlloyMetadata.newSimple("tenant-gcp-l")

    fun randomWord(length: Int): String {
        val source = ('A'..'Z') + ('a'..'z') + ('0'..'9')
        return (1..length).map { source.random() }.joinToString("")
    }

    @Setup
    fun setUp() {
        smallWord = randomWord(10).toByteArray()
        mediumWord = randomWord(10 * 1000).toByteArray()
        largeWord = randomWord(100 * 1000).toByteArray()

        Random().nextBytes(streamedPlaintext)
        runBlocking {
            val encryptor = standaloneSdk.standard().createStreamingEncryptor(metadata)
            val header = encryptor.header()
            val body = ByteBuffer.allocateDirect(STREAMED_LEN).put(streamedPlaintext).flip()
            encryptor.encryptChunk(body)
            val ciphertext = ByteArray(STREAMED_LEN)
            body.get(ciphertext)
            streamedEdoc = header + ciphertext + encryptor.finish()
            streamedEdek = encryptor.edek()
        }
    }

    @TearDown
    fun tearDown() {
        standaloneSdk.close()
        subscriptionCacheDir.toFile().deleteRecursively()
    }

    @State(Scope.Thread)
    open class Vector384State {
        var vector: List<Float> = (1..384).map { Random().nextFloat() }
    }

    @Benchmark
    fun standaloneVectorEncrypt384d(s: Vector384State) {
        runBlocking { standaloneSdk.vector().encrypt(PlaintextVector(s.vector, "", ""), metadata) }
    }

    @Benchmark
    fun standaloneRoundtripStandard10B() {
        runBlocking {
            val encrypted = standaloneSdk.standard().encrypt(mapOf("foo" to smallWord), metadata)
            standaloneSdk.standard().decrypt(encrypted, metadata)
        }
    }

    @Benchmark
    fun standaloneRoundtripStandard10Kb() {
        runBlocking {
            val encrypted = standaloneSdk.standard().encrypt(mapOf("foo" to mediumWord), metadata)
            standaloneSdk.standard().decrypt(encrypted, metadata)
        }
    }

    @Benchmark
    fun standaloneRoundtripStandard100Kb() {
        runBlocking {
            val encrypted = standaloneSdk.standard().encrypt(mapOf("foo" to largeWord), metadata)
            standaloneSdk.standard().decrypt(encrypted, metadata)
        }
    }

    @Benchmark
    fun standaloneStreamingEncrypt1Mb(): ByteArray = runBlocking {
        val encryptor = standaloneSdk.standard().createStreamingEncryptor(metadata)
        encryptor.header()
        for (offset in 0 until STREAMED_LEN step CHUNK_LEN) {
            chunk.clear().put(streamedPlaintext, offset, CHUNK_LEN).flip()
            encryptor.encryptChunk(chunk)
        }
        encryptor.finish()
    }

    @Benchmark
    fun standaloneStreamingDecrypt1Mb() {
        runBlocking {
            val decryptor = standaloneSdk.standard().createStreamingDecryptor(streamedEdek, metadata)
            for (offset in streamedEdoc.indices step CHUNK_LEN) {
                chunk.clear().put(streamedEdoc, offset, minOf(CHUNK_LEN, streamedEdoc.size - offset)).flip()
                decryptor.decryptChunk(chunk)
            }
            decryptor.finish()
        }
    }
}
