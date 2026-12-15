from ironcore_alloy import *
import time, random, string, asyncio, statistics, secrets, tempfile
import pyperf

# Run this benchmark with `cargo run --example mock-console -- hatch run bench:bench`
# Review stats with `hatch run bench:stats`


## STANDALONE
def create_sdk_shared_key(
    key_bytes: bytearray, cache_dir: str
) -> ironcore_alloy.Standalone:
    secret = ironcore_alloy.Secret(key_bytes)
    standalone_secret = ironcore_alloy.StandaloneSecret(1, secret)
    rotatable_secret = ironcore_alloy.RotatableSecret(standalone_secret, None)
    standard_secrets = ironcore_alloy.StandardSecrets(1, [standalone_secret])
    deterministic_secrets = {"secret_path": rotatable_secret}
    vector_secrets = {"secret_path": ironcore_alloy.VectorSecret(2.5, rotatable_secret)}
    config = ironcore_alloy.StandaloneConfiguration(
        standard_secrets, deterministic_secrets, vector_secrets
    )
    # The mock console leases to any access key.
    subscription = ironcore_alloy.SubscriptionConfiguration(
        "ak_" + secrets.token_urlsafe(12),
        "sk_" + secrets.token_urlsafe(32),
        cache_dir,
    )
    sdk = ironcore_alloy.Standalone(config, subscription)
    return sdk


def random_word(length: int):
    return "".join(random.choice(string.ascii_lowercase) for i in range(length))


# This benchmark tests a single standard roundtrip call to get an idea of how much time is being added by the FFI.
async def standard_roundtrip(
    sdk: ironcore_alloy.Standalone,
    word: bytearray,
    metadata: ironcore_alloy.AlloyMetadata,
):
    encrypted = await sdk.standard().encrypt({"foo": word}, metadata)
    await sdk.standard().decrypt(encrypted, metadata)


async def vector_encrypt(
    sdk: ironcore_alloy.Standalone,
    vector: list[float],
    metadata: ironcore_alloy.AlloyMetadata,
):
    plaintext_vector = ironcore_alloy.PlaintextVector(
        plaintext_vector=vector,
        secret_path="secret_path",
        derivation_path="derivation_path",
    )
    await sdk.vector().encrypt(plaintext_vector, metadata)


async def vector_batch_encrypt(
    sdk: ironcore_alloy.Standalone,
    plaintext_vectors: dict[ironcore_alloy.FieldId, ironcore_alloy.PlaintextField],
    metadata: ironcore_alloy.AlloyMetadata,
):
    await sdk.vector().encrypt_batch(plaintext_vectors, metadata)


async def vector_roundtrip(
    sdk: ironcore_alloy.Standalone,
    vector: list[float],
    metadata: ironcore_alloy.AlloyMetadata,
):
    plaintext_vector = ironcore_alloy.PlaintextVector(
        plaintext_vector=vector,
        secret_path="secret_path",
        derivation_path="derivation_path",
    )
    encrypted_vector = await sdk.vector().encrypt(plaintext_vector, metadata)
    await sdk.vector().decrypt(encrypted_vector, metadata)


def random_floats(dimensions: int):
    return [random.uniform(-1.0, 1.0) for _ in range(dimensions)]


STREAMED_LEN = 1024 * 1024
CHUNK_LEN = 64 * 1024


async def standard_streaming_edoc(
    sdk: ironcore_alloy.Standalone,
    plaintext: bytes,
    metadata: ironcore_alloy.AlloyMetadata,
):
    encryptor = await sdk.standard().create_streaming_encryptor(metadata)
    header = encryptor.header()
    body = bytearray(plaintext)
    encryptor.encrypt_chunk(body)
    return encryptor.edek(), header + body + encryptor.finish()


async def standard_streaming_encrypt(
    sdk: ironcore_alloy.Standalone,
    plaintext: bytes,
    metadata: ironcore_alloy.AlloyMetadata,
):
    encryptor = await sdk.standard().create_streaming_encryptor(metadata)
    encryptor.header()
    source = memoryview(plaintext)
    chunk = bytearray(CHUNK_LEN)
    for offset in range(0, len(plaintext), CHUNK_LEN):
        chunk[:] = source[offset : offset + CHUNK_LEN]
        encryptor.encrypt_chunk(chunk)
    encryptor.finish()


async def standard_streaming_decrypt(
    sdk: ironcore_alloy.Standalone,
    edek: bytes,
    edoc: bytes,
    metadata: ironcore_alloy.AlloyMetadata,
):
    decryptor = await sdk.standard().create_streaming_decryptor(edek, metadata)
    source = memoryview(edoc)
    chunk = bytearray(CHUNK_LEN)
    for offset in range(0, len(edoc), CHUNK_LEN):
        piece = source[offset : offset + CHUNK_LEN]
        # A short piece can't be copied into `chunk`: the previous call still holds it unresizable.
        if len(piece) == CHUNK_LEN:
            chunk[:] = piece
            decryptor.decrypt_chunk(chunk)
        else:
            decryptor.decrypt_chunk(bytearray(piece))
    decryptor.finish()


metadata = ironcore_alloy.AlloyMetadata.new_simple("tenant")
key_bytes = "awholelotoftotallyrandomdatathatcanbeusedasasecurecryptokey".encode(
    "utf-8"
)
cache_dir = tempfile.TemporaryDirectory()
sdk = create_sdk_shared_key(key_bytes, cache_dir.name)

runner = pyperf.Runner()
runner.metadata["description"] = "Run the IronCore Alloy benchmarks."

### standalone vector
runner.bench_async_func(
    "vector encrypt d=384",
    vector_encrypt,
    sdk,
    random_floats(384),
    metadata,
)
runner.bench_async_func(
    "vector encrypt d=768",
    vector_encrypt,
    sdk,
    random_floats(768),
    metadata,
)
runner.bench_async_func(
    "vector encrypt d=1536",
    vector_encrypt,
    sdk,
    random_floats(1536),
    metadata,
)
runner.bench_async_func(
    "vector encrypt d=2048",
    vector_encrypt,
    sdk,
    random_floats(2048),
    metadata,
)
runner.bench_async_func(
    "vector batch (100) encrypt d=768",
    vector_batch_encrypt,
    sdk,
    {
        str(idx): ironcore_alloy.PlaintextVector(
            plaintext_vector=vector,
            secret_path="secret_path",
            derivation_path="derivation_path",
        )
        for idx, vector in enumerate([random_floats(768) for _ in range(100)])
    },
    metadata,
)
runner.bench_async_func(
    "vector batch (1000) encrypt d=768",
    vector_batch_encrypt,
    sdk,
    {
        str(idx): ironcore_alloy.PlaintextVector(
            plaintext_vector=vector,
            secret_path="secret_path",
            derivation_path="derivation_path",
        )
        for idx, vector in enumerate([random_floats(768) for _ in range(1000)])
    },
    metadata,
)

### standalone standard
random_small_word = random_word(10).encode("utf-8")
runner.bench_async_func(
    "standard_roundtrip_10b",
    standard_roundtrip,
    sdk,
    random_small_word,
    metadata,
)
random_medium_word = random_word(10 * 1000).encode("utf-8")
runner.bench_async_func(
    "standard_roundtrip_10kb", standard_roundtrip, sdk, random_medium_word, metadata
)
random_large_word = random_word(100 * 1000).encode("utf-8")
runner.bench_async_func(
    "standard_roundtrip_100kb", standard_roundtrip, sdk, random_large_word, metadata
)

### standalone standard streaming
streamed_plaintext = random.randbytes(STREAMED_LEN)
streamed_edek, streamed_edoc = asyncio.run(
    standard_streaming_edoc(sdk, streamed_plaintext, metadata)
)
runner.bench_async_func(
    "standard_streaming_encrypt_1mb",
    standard_streaming_encrypt,
    sdk,
    streamed_plaintext,
    metadata,
)
runner.bench_async_func(
    "standard_streaming_decrypt_1mb",
    standard_streaming_decrypt,
    sdk,
    streamed_edek,
    streamed_edoc,
    metadata,
)

sdk.close()
cache_dir.cleanup()
