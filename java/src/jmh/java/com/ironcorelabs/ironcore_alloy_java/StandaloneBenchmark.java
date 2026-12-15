package test;

import com.ironcorelabs.ironcore_alloy_java.*;
import org.openjdk.jmh.annotations.*;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.ThreadLocalRandom;

@State(Scope.Benchmark)
@Fork(1)
@Warmup(iterations = 1)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.MICROSECONDS)
@Measurement(iterations = 5, time = 1, timeUnit = TimeUnit.SECONDS)
public class StandaloneBenchmark {
    private static final int STREAMED_LEN = 1024 * 1024;
    private static final int CHUNK_LEN = 64 * 1024;

    private PlaintextBytes smallWord;
    private PlaintextBytes mediumWord;
    private PlaintextBytes largeWord;
    private final byte[] streamedPlaintext = new byte[STREAMED_LEN];
    private byte[] streamedEdoc;
    private EdekWithKeyIdHeader streamedEdek;
    private final ByteBuffer chunk = ByteBuffer.allocateDirect(CHUNK_LEN);

    private final byte[] keyByteArray = Base64.getDecoder().decode("hJdwvEeg5mxTu9qWcWrljfKs1ga4MpQ9MzXgLxtlkwX//yA=");
    private final float approximationFactor = 1.1f;

    private StandardSecrets standardSecrets;
    private Map<SecretPath, RotatableSecret> deterministicSecrets;
    private Map<SecretPath, VectorSecret> vectorSecrets;

    private StandaloneConfiguration standaloneConfig;
    private Standalone standaloneSdk;
    private final AlloyMetadata metadata = AlloyMetadata.newSimple(new TenantId("tenant-gcp-l"));

    @Setup
    public void setUp() throws Exception {
        standardSecrets = new StandardSecrets(10, java.util.List.of(new StandaloneSecret(10, new Secret(keyByteArray))));
        deterministicSecrets = 
            Map.of(new SecretPath(""), 
                new RotatableSecret(
                    new StandaloneSecret(2, new Secret(keyByteArray)),
                    new StandaloneSecret(1, new Secret(keyByteArray))
                )
            );
        vectorSecrets = 
            Map.of(new SecretPath(""), 
                new VectorSecret(
                    approximationFactor, 
                    new RotatableSecret(
                        new StandaloneSecret(2, new Secret(keyByteArray)),
                        new StandaloneSecret(1, new Secret(keyByteArray))
                    )
                )
            );

        standaloneConfig = new StandaloneConfiguration(standardSecrets, deterministicSecrets, vectorSecrets);
        standaloneSdk = new Standalone(standaloneConfig, randomSubscription());
        smallWord = new PlaintextBytes(randomWord(10).getBytes());
        mediumWord = new PlaintextBytes(randomWord(10 * 1000).getBytes());
        largeWord = new PlaintextBytes(randomWord(100 * 1000).getBytes());

        ThreadLocalRandom.current().nextBytes(streamedPlaintext);
        StreamingStandardEncryptor encryptor = standaloneSdk.standard().createStreamingEncryptor(metadata).get();
        ByteArrayOutputStream edoc = new ByteArrayOutputStream();
        edoc.writeBytes(encryptor.header());
        ByteBuffer body = ByteBuffer.allocateDirect(STREAMED_LEN).put(streamedPlaintext).flip();
        encryptor.encryptChunk(body);
        byte[] ciphertext = new byte[STREAMED_LEN];
        body.get(ciphertext);
        edoc.writeBytes(ciphertext);
        edoc.writeBytes(encryptor.finish());
        streamedEdoc = edoc.toByteArray();
        streamedEdek = encryptor.edek();
    }

    private String randomWord(int length) {
        char[] source = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789".toCharArray();
        char[] result = new char[length];
        for (int i = 0; i < length; i++) {
            result[i] = source[ThreadLocalRandom.current().nextInt(source.length)];
        }
        return new String(result);
    }

    // The mock console leases to any access key.
    private static SubscriptionConfiguration randomSubscription() throws Exception {
        Base64.Encoder encoder = Base64.getUrlEncoder().withoutPadding();
        byte[] keyId = new byte[12];
        byte[] secretKey = new byte[32];
        ThreadLocalRandom.current().nextBytes(keyId);
        ThreadLocalRandom.current().nextBytes(secretKey);
        return new SubscriptionConfiguration(
            "ak_" + encoder.encodeToString(keyId),
            "sk_" + encoder.encodeToString(secretKey),
            Files.createTempDirectory("ironcore-alloy-benchmark").toString());
    }

    @Benchmark
    public void standaloneRoundtripStandard10B() throws Exception {
        FieldId foo = new FieldId("foo");
        PlaintextDocument data = new PlaintextDocument(Map.of(foo, smallWord));

        EncryptedDocument encrypted = standaloneSdk.standard().encrypt(data, metadata).get();
        standaloneSdk.standard().decrypt(encrypted, metadata).get();
    }

    @Benchmark
    public void standaloneRoundtripStandard10Kb() throws Exception {
        FieldId foo = new FieldId("foo");
        PlaintextDocument data = new PlaintextDocument(Map.of(foo, mediumWord));

        EncryptedDocument encrypted = standaloneSdk.standard().encrypt(data, metadata).get();
        standaloneSdk.standard().decrypt(encrypted, metadata).get();
    }

    @Benchmark
    public void standaloneRoundtripStandard100Kb() throws Exception {
        FieldId foo = new FieldId("foo");
        PlaintextDocument data = new PlaintextDocument(Map.of(foo, largeWord));

        EncryptedDocument encrypted = standaloneSdk.standard().encrypt(data, metadata).get();
        standaloneSdk.standard().decrypt(encrypted, metadata).get();
    }

    @Benchmark
    public byte[] standaloneStreamingEncrypt1Mb() throws Exception {
        StreamingStandardEncryptor encryptor = standaloneSdk.standard().createStreamingEncryptor(metadata).get();
        encryptor.header();
        for (int offset = 0; offset < STREAMED_LEN; offset += CHUNK_LEN) {
            chunk.clear().put(streamedPlaintext, offset, CHUNK_LEN).flip();
            encryptor.encryptChunk(chunk);
        }
        return encryptor.finish();
    }

    @Benchmark
    public void standaloneStreamingDecrypt1Mb() throws Exception {
        StreamingStandardDecryptor decryptor = standaloneSdk.standard().createStreamingDecryptor(streamedEdek, metadata).get();
        for (int offset = 0; offset < streamedEdoc.length; offset += CHUNK_LEN) {
            chunk.clear().put(streamedEdoc, offset, Math.min(CHUNK_LEN, streamedEdoc.length - offset)).flip();
            decryptor.decryptChunk(chunk);
        }
        decryptor.finish();
    }
}
