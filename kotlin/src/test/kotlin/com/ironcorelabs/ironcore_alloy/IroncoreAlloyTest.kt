package com.ironcorelabs.not_ironcore_alloy

import com.ironcorelabs.ironcore_alloy.*
import java.nio.ByteBuffer
import java.util.Base64
import kotlin.math.abs
import kotlin.system.*
import kotlin.test.*
import kotlin.time.*
import kotlinx.coroutines.*
import io.ktor.client.engine.cio.*
import io.ktor.client.request.*
import io.ktor.client.statement.*
import io.ktor.client.call.*
import io.ktor.http.*

fun ByteArray.toBase64(): String = String(Base64.getEncoder().encode(this))

fun String.base64ToByteArray(): ByteArray = Base64.getDecoder().decode(this)

fun Float.sameValueAs(other: Float): Boolean {
    return (abs(this - other) < 0.0000001)
}

class KotlinHttpClient: HttpClient {
    val client = io.ktor.client.HttpClient()

    override suspend fun postJson(url: String, jsonBody: String, headers: AlloyHttpClientHeaders): AlloyHttpClientResponse {
        val response = client.post(url) {
            setBody(jsonBody)
            headers {
                append(HttpHeaders.Authorization, headers.authorization)
                append(HttpHeaders.ContentType, headers.contentType)
            }
        }

        return AlloyHttpClientResponse(response.body(), response.status.value as UShort)
    }
}

class IroncoreAlloyTest {
    val keyByteArray = "hJdwvEeg5mxTu9qWcWrljfKs1ga4MpQ9MzXgLxtlkwX//yA=".toByteArray()
    val approximationFactor = 1.1f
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
    val vectorSecretsWithScaling =
        mapOf(
                "" to
                        VectorSecret.newWithScalingFactor(
                                approximationFactor,
                                RotatableSecret(
                                        StandaloneSecret(2, Secret(keyByteArray)),
                                        StandaloneSecret(1, Secret(keyByteArray))
                                )
                        )
        )
    val config = StandaloneConfiguration(standardSecrets, deterministicSecrets, vectorSecrets)
    private val standalones = mutableListOf<Standalone>()

    private fun standalone(config: StandaloneConfiguration): Standalone =
            Standalone(config, TestSubscription().configuration()).also { standalones += it }

    @AfterTest
    fun closeStandalones() {
        standalones.forEach { it.close() }
    }

    val sdk = standalone(config)
    val seededSdk = standalone(StandaloneConfiguration.newSeededForTesting(standardSecrets, deterministicSecrets, vectorSecrets,1))
    val sdkWithScaling = standalone(StandaloneConfiguration(standardSecrets, deterministicSecrets, vectorSecretsWithScaling))

    val httpClient = KotlinHttpClient()
    val integrationSdk =
            SaasShield(
                    SaasShieldConfiguration(
                            "http://localhost:32804",
                            "0WUaXesNgbTAuLwn",
                            1.1f,
                            httpClient,
                            false,
                            true
                    )
            )

    @Test
    fun sdkVectorRoundtrip() {
        val data = listOf(1.0f, 2.0f, 3.0f)
        val plaintext = PlaintextVector(data, "", "")
        val metadata = AlloyMetadata.newSimple("tenant")
        runBlocking {
            val encrypted = sdk.vector().encrypt(plaintext, metadata)
            val decrypted = sdk.vector().decrypt(encrypted, metadata)
            for (i in 0..(data.size - 1)) {
                data.get(i).sameValueAs(decrypted.plaintextVector.get(i))
            }
        }
    }

    @Test
    fun sdkVectorDecrypt() {
        val ciphertext = listOf(4422816.0f, 15091436.0f, 9409391.0f)
        val iclMetadata =
                "AAAAAoEACgxFUZiS8PORQubGnk8SIJKbkabplwXSyzEJvXKalrg+Os+OCyDFzMZ2Tf3rei8g".base64ToByteArray()
        val encrypted = EncryptedVector(ciphertext, "", "", iclMetadata)
        val metadata = AlloyMetadata.newSimple("tenant")
        runBlocking {
            val decrypted = sdkWithScaling.vector().decrypt(encrypted, metadata)
            assertContentEquals(
                    decrypted.plaintextVector,
                    listOf(1.0f, 2.0f, 3.0f),
            )
        }
    }

    @Test
    fun seededSdkVectorEncrypt() {
        val data = listOf(0.1f, -0.2f)
        val plaintext = PlaintextVector(data, "", "")
        val metadata = AlloyMetadata.newSimple("tenant")
        runBlocking {
            val encrypted = seededSdk.vector().encrypt(plaintext, metadata)
            // Note that these values should be the same in all the tests from different languages.
            assertContentEquals(encrypted.encryptedVector, listOf(0.1299239844083786f, -0.3532053828239441f))
        }
    }

    @Test
    fun sdkBatchRoundtripVector() {
        val data = listOf(1.0f, 2.0f, 3.0f)
        val plaintext = PlaintextVector(data, "", "")
        val badVector = PlaintextVector(data, "bad_path", "bad_path")
        val metadata = AlloyMetadata.newSimple("tenant")
        val plaintextVectors = mapOf("vec" to plaintext, "badVec" to badVector)
        runBlocking {
            val encrypted = sdk.vector().encryptBatch(plaintextVectors, metadata)
            assertEquals(encrypted.successes.size, 1)
            assertEquals(encrypted.failures.size, 1)
            assertEquals(
                    encrypted.failures.get("badVec")?.message,
                    "msg=Provided secret path `bad_path` does not exist in the vector configuration."
            )
            val decrypted = sdk.vector().decryptBatch(encrypted.successes, metadata)
            assertEquals(decrypted.successes.size, 1)
            assertEquals(decrypted.failures.size, 0)
            for (i in 0..(data.size - 1)) {
                data.get(i).sameValueAs(decrypted.successes.get("vec")!!.plaintextVector.get(i))
            }
        }
    }

    @Test
    fun sdkVectorRotateDifferentTenant() {
        val ciphertext = listOf(4422816.0f, 15091436.0f, 9409391.0f)
        val iclMetadata =
                "AAAAAoEACgxFUZiS8PORQubGnk8SIJKbkabplwXSyzEJvXKalrg+Os+OCyDFzMZ2Tf3rei8g".base64ToByteArray()
        val encrypted = EncryptedVector(ciphertext, "", "", iclMetadata)
        val vectors = mapOf("vector" to encrypted)
        val metadata = AlloyMetadata.newSimple("tenant")
        runBlocking {
            val rotated = sdk.vector().rotateVectors(vectors, metadata, "tenant2")
            assertEquals(rotated.successes.size, 1)
            assertEquals(rotated.failures.size, 0)
            assert(rotated.successes.containsKey("vector"))
            val newMetadata = AlloyMetadata.newSimple("tenant2")
            val decrypted = sdk.vector().decrypt(rotated.successes.get("vector")!!, newMetadata)
            val expected = listOf(1.0f, 2.0f, 3.0f)
            for (i in 0..(decrypted.plaintextVector.size - 1)) {
                decrypted.plaintextVector.get(i).sameValueAs(expected.get(i))
            }
        }
    }

    @Test
    fun sdkVectorRotateDifferentKey() {
        val vectorSecrets2 =
                mapOf(
                        "" to
                                VectorSecret.newWithScalingFactor(
                                        approximationFactor,
                                        RotatableSecret(
                                                // Switched current and in-rotation vs original sdk
                                                StandaloneSecret(1, Secret(keyByteArray)),
                                                StandaloneSecret(2, Secret(keyByteArray)),
                                        )
                                )
                )
        val config2 = StandaloneConfiguration(standardSecrets, deterministicSecrets, vectorSecrets2)
        val sdk2 = standalone(config2)
        val ciphertext = listOf(4422816.0f, 15091436.0f, 9409391.0f)
        val iclMetadata =
                "AAAAAoEACgxFUZiS8PORQubGnk8SIJKbkabplwXSyzEJvXKalrg+Os+OCyDFzMZ2Tf3rei8g".base64ToByteArray()
        val encrypted = EncryptedVector(ciphertext, "", "", iclMetadata)
        val vectors = mapOf("vector" to encrypted)
        val metadata = AlloyMetadata.newSimple("tenant")
        runBlocking {
            val rotated =
                    sdk2.vector().rotateVectors(vectors, metadata, "tenant") // unchanged tenant
            assertEquals(rotated.successes.size, 1)
            assertEquals(rotated.failures.size, 0)
            assert(rotated.successes.containsKey("vector"))
            // Now that it's rotated, sometime in the future we have an SDK with only the new
            // current
            val vectorSecrets3 =
                    mapOf(
                            "" to
                                    VectorSecret.newWithScalingFactor(
                                            approximationFactor,
                                            RotatableSecret(
                                                    StandaloneSecret(1, Secret(keyByteArray)),
                                                    null
                                            )
                                    )
                    )
            val config3 =
                    StandaloneConfiguration(standardSecrets, deterministicSecrets, vectorSecrets3)
            val sdk3 = standalone(config3)
            val decrypted = sdk3.vector().decrypt(rotated.successes.get("vector")!!, metadata)
            val expected = listOf(1.0f, 2.0f, 3.0f)
            for (i in 0..(decrypted.plaintextVector.size - 1)) {
                decrypted.plaintextVector.get(i).sameValueAs(expected.get(i))
            }
        }
    }

    @Test
    fun sdkEncryptDeterministic() {
        val field = PlaintextField("My data".toByteArray(), "", "")
        val metadata = AlloyMetadata.newSimple("tenant")
        runBlocking {
            val encrypted = sdk.deterministic().encrypt(field, metadata)
            val expected = "AAAAAoAA4hdzU2eh2aeCoUSq6NQiWYczhmQQNak=".base64ToByteArray()
            assertContentEquals(expected, encrypted.encryptedField)
        }
    }

    @Test
    fun sdkStandardRoundtrip() {
        val plaintextDocument = mapOf("foo" to "My data".toByteArray())
        val metadata = AlloyMetadata.newSimple("tenant")
        runBlocking {
            val encrypted = sdk.standard().encrypt(plaintextDocument, metadata)
            assertContains(encrypted.document, "foo")
            val decrypted = sdk.standard().decrypt(encrypted, metadata)
            assertContentEquals(decrypted.get("foo"), plaintextDocument.get("foo"))
        }
    }

    @Test
    fun seededSdkStandardEncrypt() {
        val plaintextDocument = mapOf("foo" to "My data".toByteArray())
        val metadata = AlloyMetadata.newSimple("tenant")
        runBlocking {
            val encrypted = seededSdk.standard().encrypt(plaintextDocument, metadata)
            // Same value as tests from other languages with the same seed
            assertEquals(encrypted.document.get("foo")!!.toBase64(), "AElST04OFx9g3p5TQTSIGaJrUPuq79Di9DmR0uK5/n6lXAis5Ip45Q==")
        }
    }

    @Test
    fun sdkStandardStreamingRoundtrip() {
        val plaintext = ByteArray(2048) { (it % 256).toByte() }
        val metadata = AlloyMetadata.newSimple("tenant")
        runBlocking {
            val encryptor = sdk.standard().createStreamingEncryptor(metadata)
            val header = encryptor.header()
            // Two chunks of one buffer, each addressed by the buffer's position and limit.
            val body = ByteBuffer.allocateDirect(plaintext.size).put(plaintext)
            encryptor.encryptChunk(body.position(0).limit(1000))
            encryptor.encryptChunk(body.limit(plaintext.size).position(1000))
            val ciphertext = ByteArray(plaintext.size)
            body.position(0).get(ciphertext)
            val edoc = header + ciphertext + encryptor.finish()
            val edek = encryptor.edek()
            // The streamed edoc is a normal document that one-shot decrypt reads.
            val oneShot = sdk.standard().decrypt(EncryptedDocument(edek, mapOf("foo" to edoc)), metadata)
            assertContentEquals(oneShot.get("foo"), plaintext)
            // Streaming decrypt round-trips across odd chunk boundaries.
            val decryptor = sdk.standard().createStreamingDecryptor(edek, metadata)
            val chunk = ByteBuffer.allocateDirect(13)
            var out = ByteArray(0)
            var i = 0
            while (i < edoc.size) {
                chunk.clear().put(edoc, i, minOf(13, edoc.size - i)).flip()
                val plaintextChunk = ByteArray(decryptor.decryptChunk(chunk).toInt())
                chunk.get(plaintextChunk)
                out += plaintextChunk
                i += 13
            }
            decryptor.finish()
            assertContentEquals(out, plaintext)
        }
    }

    @Test
    fun sdkStandardBatchRoundtrip() {
        val plaintextDocument = mapOf("foo" to "My data".toByteArray())
        val plaintextDocuments = mapOf("doc" to plaintextDocument)
        val metadata = AlloyMetadata.newSimple("tenant")
        runBlocking {
            val encrypted = sdk.standard().encryptBatch(plaintextDocuments, metadata)
            assertEquals(encrypted.successes.size, 1)
            assertEquals(encrypted.failures.size, 0)
            val decrypted = sdk.standard().decryptBatch(encrypted.successes, metadata)
            assertEquals(decrypted.successes.size, 1)
            assertEquals(decrypted.failures.size, 0)
        }
    }

    @Test
    fun sdkStandardAttachedRoundtrip() {
        val plaintextDocument = "My data".toByteArray()
        val metadata = AlloyMetadata.newSimple("tenant")
        runBlocking {
            val encrypted = sdk.standardAttached().encrypt(plaintextDocument, metadata)
            val decrypted = sdk.standardAttached().decrypt(encrypted, metadata)
            assertContentEquals(decrypted, plaintextDocument)
        }
    }

    @Test
    fun sdkStandardAttachedStreamingRoundtrip() {
        val plaintext = ByteArray(2048) { (it % 256).toByte() }
        val metadata = AlloyMetadata.newSimple("tenant")
        runBlocking {
            val encryptor = sdk.standardAttached().createStreamingAttachedEncryptor(metadata)
            val header = encryptor.header()
            val body = ByteBuffer.allocateDirect(plaintext.size).put(plaintext)
            encryptor.encryptChunk(body.position(0).limit(1000))
            encryptor.encryptChunk(body.limit(plaintext.size).position(1000))
            val ciphertext = ByteArray(plaintext.size)
            body.position(0).get(ciphertext)
            val blob = header + ciphertext + encryptor.finish()
            // one-shot attached decrypt reads the streamed blob.
            val oneShot = sdk.standardAttached().decrypt(blob, metadata)
            assertContentEquals(oneShot, plaintext)
            // Streaming attached decrypt: feed the whole blob; decryptChunk/finish are suspend.
            val decryptor = sdk.standardAttached().createStreamingAttachedDecryptor(metadata)
            var out = ByteArray(0)
            var i = 0
            while (i < blob.size) {
                out += decryptor.decryptChunk(blob.copyOfRange(i, minOf(i + 7, blob.size)))
                i += 7
            }
            decryptor.finish()
            assertContentEquals(out, plaintext)
        }
    }

    @Test
    fun sdkStandardAttachedRoundtripBatch() {
        val plaintextDocument = "My data".toByteArray()
        val metadata = AlloyMetadata.newSimple("tenant")
        val documents = mapOf("doc" to plaintextDocument)
        runBlocking {
            val encrypted = sdk.standardAttached().encryptBatch(documents, metadata)
            assertEquals(encrypted.successes.size, 1)
            assertEquals(encrypted.failures.size, 0)
            val newEncrypted =
                    mapOf(
                            "badDoc" to "bad".toByteArray(),
                            "doc" to encrypted.successes.get("doc")!!
                    )
            val decrypted = sdk.standardAttached().decryptBatch(newEncrypted, metadata)
            assertEquals(decrypted.successes.size, 1)
            assertEquals(decrypted.failures.size, 1)
            assertContentEquals(decrypted.successes.get("doc")!!, plaintextDocument)
        }
    }

    @Test
    fun sdkStandardAttachedDecryptV4() {
        // Document encrypted using Cloaked Search Standalone
        val encryptedDocument =
                "BElST04AdgokCiAsN4NHsRTS4bq0a6wE9QUJFbWSf67pqkIgrzHPfztA3RABEk4STBpKCgxVKAX2fYD7F4W13dwSMN6LnbYAlUgekKbpI0z9LFeoUNNJZTUDX7WqoDZSWJ+uSEOoR7U8YSnaBlTBG8tw5hoIOX50ZW5hbnRIXNdHBgvQNRD/s1lTAxgMaKrMv0CL2AwLFuNtKPpLjObeLmdAkYKpe+uwbg==".base64ToByteArray()
        val metadata = AlloyMetadata.newSimple("tenant")
        runBlocking {
            val decrypted = sdk.standardAttached().decrypt(encryptedDocument, metadata)
            val expected = """{"title":"blah"}""".toByteArray()
            assertContentEquals(decrypted, expected)
        }
    }

    @Test
    fun sdkStandardAttachedRekeyV4() {
        // Document encrypted using Cloaked Search Standalone
        val encryptedDocument =
                "BElST04AdgokCiAsN4NHsRTS4bq0a6wE9QUJFbWSf67pqkIgrzHPfztA3RABEk4STBpKCgxVKAX2fYD7F4W13dwSMN6LnbYAlUgekKbpI0z9LFeoUNNJZTUDX7WqoDZSWJ+uSEOoR7U8YSnaBlTBG8tw5hoIOX50ZW5hbnRIXNdHBgvQNRD/s1lTAxgMaKrMv0CL2AwLFuNtKPpLjObeLmdAkYKpe+uwbg==".base64ToByteArray()
        val metadata = AlloyMetadata.newSimple("tenant")
        val documents = mapOf("doc" to encryptedDocument)
        runBlocking {
            val rekeyed = sdk.standardAttached().rekeyDocuments(documents, metadata, null)
            assertEquals(rekeyed.successes.size, 1)
            assertEquals(rekeyed.failures.size, 0)
            val decrypted = sdk.standardAttached().decrypt(rekeyed.successes.get("doc")!!, metadata)
            val expected = """{"title":"blah"}""".toByteArray()
            assertContentEquals(decrypted, expected)
        }
    }

    @Test
    fun sdkStandardAttachedRekeyNewTenant() {
        val plaintextDocument = "My data".toByteArray()
        val metadata = AlloyMetadata.newSimple("tenant")
        val documents = mapOf("doc" to plaintextDocument)
        runBlocking {
            val encrypted = sdk.standardAttached().encryptBatch(documents, metadata)
            val rekeyed =
                    sdk.standardAttached()
                            .rekeyDocuments(encrypted.successes, metadata, "new_tenant")
            assertEquals(rekeyed.successes.size, 1)
            assertEquals(rekeyed.failures.size, 0)
            // Uses wrong tenant ID
            val err =
                    assertFailsWith<AlloyException.DecryptException>() {
                        sdk.standardAttached().decrypt(rekeyed.successes.get("doc")!!, metadata)
                    }
            assertContains(err.msg, "Ensure the data and key are correct.")
            val newMetadata = AlloyMetadata.newSimple("new_tenant")
            val decrypted =
                    sdk.standardAttached().decrypt(rekeyed.successes.get("doc")!!, newMetadata)
            assertContentEquals(decrypted, plaintextDocument)
        }
    }

    @Test
    fun sdkStandardRekeyEdeks() {
        val plaintextDocument = mapOf("foo" to "My data".toByteArray())
        val metadata = AlloyMetadata.newSimple("tenant")
        val newTenantId = "tenant2"
        val newMetadata = AlloyMetadata.newSimple(newTenantId)
        runBlocking {
            val encrypted = sdk.standard().encrypt(plaintextDocument, metadata)
            assertContains(encrypted.document, "foo")
            val edeks = mapOf("edek" to encrypted.edek)
            val rekeyed = sdk.standard().rekeyEdeks(edeks, metadata, newTenantId)
            assertEquals(rekeyed.successes.size, 1)
            assertEquals(rekeyed.failures.size, 0)
            val remadeDocument =
                    EncryptedDocument(rekeyed.successes.getValue("edek"), encrypted.document)
            val decrypted = sdk.standard().decrypt(remadeDocument, newMetadata)
            assertContentEquals(decrypted.get("foo"), plaintextDocument.get("foo"))
        }
    }

    @Test
    fun sdkStandardEncryptWithExistingEdek() {
        val plaintextDocument = mapOf("foo" to "My data".toByteArray())
        val plaintextDocument2 = mapOf("foo" to "My data2".toByteArray())

        val metadata = AlloyMetadata.newSimple("tenant")
        runBlocking {
            val encrypted = sdk.standard().encrypt(plaintextDocument, metadata)
            val encrypted2 =
                    sdk.standard()
                            .encryptWithExistingEdek(
                                    PlaintextDocumentWithEdek(encrypted.edek, plaintextDocument2),
                                    metadata
                            )
            val decrypted = sdk.standard().decrypt(encrypted2, metadata)
            assertContentEquals(encrypted.edek, encrypted2.edek)
            assertContentEquals(decrypted.get("foo"), plaintextDocument2.get("foo"))
        }
    }

    @Test
    fun sdkStandardEncryptWithExistingEdekBatch() {
        val plaintextDocument = mapOf("foo" to "My data".toByteArray())
        val plaintextDocument2 = mapOf("foo" to "My data2".toByteArray())

        val metadata = AlloyMetadata.newSimple("tenant")
        runBlocking {
            val encrypted = sdk.standard().encrypt(plaintextDocument, metadata)
            val plaintexts =
                    mapOf("doc" to PlaintextDocumentWithEdek(encrypted.edek, plaintextDocument2))
            val batchEncrypted = sdk.standard().encryptWithExistingEdekBatch(plaintexts, metadata)
            assertEquals(batchEncrypted.successes.size, 1)
            assertEquals(batchEncrypted.failures.size, 0)
            val encrypted2 = batchEncrypted.successes.get("doc")!!
            val decrypted = sdk.standard().decrypt(encrypted2, metadata)
            assertContentEquals(encrypted.edek, encrypted2.edek)
            assertContentEquals(decrypted.get("foo"), plaintextDocument2.get("foo"))
        }
    }

    @Test
    fun sdkDecryptDeterministic() {
        val ciphertext = "AAAAAoAA4hdzU2eh2aeCoUSq6NQiWYczhmQQNak=".base64ToByteArray()
        val encryptedField = EncryptedField(ciphertext, "", "")
        val metadata = AlloyMetadata.newSimple("tenant")
        runBlocking {
            val decrypted = sdk.deterministic().decrypt(encryptedField, metadata)
            val expected = "My data".toByteArray()
            assertContentEquals(expected, decrypted.plaintextField)
        }
    }

    @Test
    fun sdkBatchRoundtripDeterministic() {
        val plaintextInput = "My data".toByteArray()
        val field = PlaintextField(plaintextInput, "", "")
        val badField = PlaintextField("My data".toByteArray(), "bad_path", "bad_path")
        val metadata = AlloyMetadata.newSimple("tenant")
        val plaintextFields = mapOf("doc" to field, "badDoc" to badField)
        runBlocking {
            val encrypted = sdk.deterministic().encryptBatch(plaintextFields, metadata)
            assertEquals(encrypted.successes.size, 1)
            assertEquals(encrypted.failures.size, 1)
            assertEquals(
                    encrypted.failures.get("badDoc")?.message,
                    "msg=Provided secret path `bad_path` does not exist in the deterministic configuration."
            )
            val decrypted = sdk.deterministic().decryptBatch(encrypted.successes, metadata)
            assertEquals(decrypted.successes.size, 1)
            assertEquals(decrypted.failures.size, 0)
            assertContentEquals(decrypted.successes.get("doc")?.plaintextField, plaintextInput)
        }
    }

    @Test
    fun sdkStandardDecryptWrongType() {
        val err =
                assertFailsWith<AlloyException.InvalidInput>() {
                    val documentFields =
                            mapOf(
                                    "foo" to
                                            "AAAAAoAA4hdzU2eh2aeCoUSq6NQiWYczhmQQNak=".base64ToByteArray()
                            )
                    val metadata = AlloyMetadata.newSimple("tenant")
                    val edek =
                            "AAAACoAACiQKID/RxqsV0L1yky5NMwXNlNtn5s5vi+PR92RKN7Iqa5TtEAESRxJFGkMKDPgVFQkpAEd89NH8lxIwTTUTiyiyB1GgXxLRBjVwJ94065fjRYvQzwggXAQcO35ZV2CxkS2nS44xDvlHHc9GGgEx"
                    val document = EncryptedDocument(edek.base64ToByteArray(), documentFields)
                    runBlocking { sdk.standard().decrypt(document, metadata) }
                }
        assertContains(err.message, " not a Standalone Standard EDEK wrapped value.")
    }

    @Test
    fun configurationHttpsRequired() {
        val err =
            assertFailsWith<AlloyException.InvalidConfiguration>() {
                SaasShieldConfiguration(
                        "http://localhost:32804",
                        "0WUaXesNgbTAuLwn",
                        1.1f,
                        httpClient,
                        false,
                        false
                )
            }
        assertContains(err.message, "insecure")
    }

    @Test
    // This test is ignored by default because it requires the TSP from tests/docker-compose.yml to
    // be running. Uncomment to test as needed
    @Ignore
    fun integrationSdkUnknownTenant() {
        val err =
                assertFailsWith<AlloyException.TspException>() {
                    val data = listOf(1.0f, 2.0f, 3.0f)
                    val plaintext = PlaintextVector(data, "", "")
                    val metadata = AlloyMetadata.newSimple("fake-tenant")
                    runBlocking { integrationSdk.vector().encrypt(plaintext, metadata) }
                }
        assertEquals(201.toUShort(), err.tspCode)
    }
}
