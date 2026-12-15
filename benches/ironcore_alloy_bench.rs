use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use criterion::{BatchSize, Criterion, criterion_group, criterion_main};
use ironcore_alloy::saas_shield::config::SaasShieldConfiguration;
use ironcore_alloy::standalone::config::{
    RotatableSecret, StandaloneConfiguration, StandaloneSecret, StandardSecrets,
    SubscriptionConfiguration, VectorSecret,
};
use ironcore_alloy::standard::{
    EncryptedDocument, PlaintextDocument, PlaintextDocuments, StandardDocumentOps,
};
use ironcore_alloy::streaming::DEFAULT_CHUNK_SIZE;
use ironcore_alloy::vector::{PlaintextVector, VectorOps};
use ironcore_alloy::{
    AlloyMetadata, DocumentId, PlaintextBytes, SaasShield, Secret, SecretPath, Standalone, TenantId,
};
use ironcore_alloy::{DerivationPath, FieldId};
use itertools::Itertools;
use rand::Rng;
use rand::rngs::ThreadRng;
use rand_distr::{Distribution, Uniform};
use std::collections::HashMap;
use std::env;
use std::sync::Arc;
use std::time::Duration;
use tokio::runtime::{Handle, Runtime};

fn random_bytes(rng: &mut ThreadRng, length: usize) -> PlaintextBytes {
    let random_bytes = {
        let mut vec = vec![0; length];
        rng.fill_bytes(&mut vec);
        vec
    };
    PlaintextBytes(random_bytes)
}

fn benches(c: &mut Criterion) {
    let mut rng = rand::rng();
    let mut key_bytes = [0u8; 64];
    rng.fill_bytes(&mut key_bytes);
    let secret = Secret::new([1u8; 64].to_vec()).unwrap();
    let standalone_secret = StandaloneSecret::new(1, secret.clone());
    let rotatable_secret = RotatableSecret::new(Some(standalone_secret), None).unwrap();

    let standard_secrets =
        StandardSecrets::new(Some(1), vec![StandaloneSecret::new(1, secret.clone())]).unwrap();
    let deterministic_secrets = [(
        SecretPath("secret_path".to_string()),
        rotatable_secret.clone(),
    )]
    .into();
    let vector_secrets = [(
        SecretPath("secret_path".to_string()),
        VectorSecret::new(2.5, rotatable_secret),
    )]
    .into();

    let config =
        StandaloneConfiguration::new(standard_secrets, deterministic_secrets, vector_secrets);
    let cache_dir = tempfile::tempdir().unwrap();
    let mut secret_key = [0u8; 32];
    rng.fill_bytes(&mut secret_key);
    let subscription = SubscriptionConfiguration::new(
        ironcore_subscription_client::mock::AccessKey::random().to_string(),
        format!("sk_{}", URL_SAFE_NO_PAD.encode(secret_key)),
        cache_dir.path().to_string_lossy().into_owned(),
    )
    .unwrap();
    let sdk = Standalone::new(&config, &subscription)
        .expect("run under the mock console: `cargo run --example mock-console -- cargo bench`");
    let metadata = AlloyMetadata::new_simple(TenantId("tenant".to_string()));

    let range = Uniform::new(-1.0, 1.0).unwrap();
    let encrypt_vector = |values| async {
        let vector = PlaintextVector {
            plaintext_vector: values,
            secret_path: SecretPath("secret_path".to_string()),
            derivation_path: DerivationPath("derivation_path".to_string()),
        };
        sdk.vector().encrypt(vector, &metadata).await.unwrap();
    };
    c.bench_function("Standalone - vector_encrypt d=384", |b| {
        b.to_async(Runtime::new().unwrap()).iter_batched(
            || range.sample_iter(rand::rng()).take(384).collect_vec(),
            encrypt_vector,
            BatchSize::SmallInput,
        )
    });
    c.bench_function("Standalone - vector_encrypt d=768", |b| {
        b.to_async(Runtime::new().unwrap()).iter_batched(
            || range.sample_iter(rand::rng()).take(768).collect_vec(),
            encrypt_vector,
            BatchSize::SmallInput,
        )
    });
    c.bench_function("Standalone - vector_encrypt d=1536", |b| {
        b.to_async(Runtime::new().unwrap()).iter_batched(
            || range.sample_iter(rand::rng()).take(1536).collect_vec(),
            encrypt_vector,
            BatchSize::SmallInput,
        )
    });
    c.bench_function("Standalone - vector_encrypt d=2048", |b| {
        b.to_async(Runtime::new().unwrap()).iter_batched(
            || range.sample_iter(rand::rng()).take(2048).collect_vec(),
            encrypt_vector,
            BatchSize::SmallInput,
        )
    });

    let roundtrip_vector = |values| async {
        let vector = PlaintextVector {
            plaintext_vector: values,
            secret_path: SecretPath("secret_path".to_string()),
            derivation_path: DerivationPath("derivation_path".to_string()),
        };
        let encrypted = sdk.vector().encrypt(vector, &metadata).await.unwrap();
        sdk.vector().decrypt(encrypted, &metadata).await.unwrap();
    };
    c.bench_function("Standalone - vector_roundtrip d=384", |b| {
        b.to_async(Runtime::new().unwrap()).iter_batched(
            || range.sample_iter(rand::rng()).take(384).collect_vec(),
            roundtrip_vector,
            BatchSize::SmallInput,
        )
    });
    c.bench_function("Standalone - vector_roundtrip d=768", |b| {
        b.to_async(Runtime::new().unwrap()).iter_batched(
            || range.sample_iter(rand::rng()).take(768).collect_vec(),
            roundtrip_vector,
            BatchSize::SmallInput,
        )
    });
    c.bench_function("Standalone - vector_roundtrip d=1536", |b| {
        b.to_async(Runtime::new().unwrap()).iter_batched(
            || range.sample_iter(rand::rng()).take(1536).collect_vec(),
            roundtrip_vector,
            BatchSize::SmallInput,
        )
    });
    c.bench_function("Standalone - vector_roundtrip d=2048", |b| {
        b.to_async(Runtime::new().unwrap()).iter_batched(
            || range.sample_iter(rand::rng()).take(2048).collect_vec(),
            roundtrip_vector,
            BatchSize::SmallInput,
        )
    });

    let roundtrip = |value: PlaintextBytes| async {
        let encrypted = sdk
            .standard()
            .encrypt(
                PlaintextDocument([(FieldId("foo".to_string()), value)].into()),
                &metadata,
            )
            .await
            .unwrap();
        sdk.standard().decrypt(encrypted, &metadata).await.unwrap();
    };

    c.bench_function("Standalone - roundtrip 10B", |b| {
        b.to_async(Runtime::new().unwrap()).iter_batched(
            || random_bytes(&mut rng, 10),
            roundtrip,
            BatchSize::SmallInput,
        )
    });
    c.bench_function("Standalone - roundtrip 10KB", |b| {
        b.to_async(Runtime::new().unwrap()).iter_batched(
            || random_bytes(&mut rng, 10_000),
            roundtrip,
            BatchSize::SmallInput,
        )
    });
    c.bench_function("Standalone - roundtrip 100KB", |b| {
        b.to_async(Runtime::new().unwrap()).iter_batched(
            || random_bytes(&mut rng, 100_000),
            roundtrip,
            BatchSize::SmallInput,
        )
    });

    const STREAMED_LEN: usize = 1024 * 1024;
    let streamed_plaintext = random_bytes(&mut rng, STREAMED_LEN).0;
    let (streamed_edek, streamed_edoc) = Runtime::new().unwrap().block_on(async {
        let encryptor = sdk
            .standard()
            .create_streaming_encryptor(&metadata)
            .await
            .unwrap();
        let header = encryptor.header();
        let mut body = streamed_plaintext.clone();
        encryptor.encrypt_chunk(&mut body).unwrap();
        let edoc = [header, body, encryptor.finish().unwrap()].concat();
        (encryptor.edek(), edoc)
    });
    c.bench_function("Standalone - streaming encrypt 1MB", |b| {
        b.to_async(Runtime::new().unwrap()).iter(|| async {
            let encryptor = sdk
                .standard()
                .create_streaming_encryptor(&metadata)
                .await
                .unwrap();
            let header = encryptor.header();
            let mut chunk = vec![0u8; DEFAULT_CHUNK_SIZE];
            for plaintext in streamed_plaintext.chunks(DEFAULT_CHUNK_SIZE) {
                let chunk = &mut chunk[..plaintext.len()];
                chunk.copy_from_slice(plaintext);
                encryptor.encrypt_chunk(chunk).unwrap();
            }
            (header, encryptor.finish().unwrap())
        })
    });
    c.bench_function("Standalone - streaming decrypt 1MB", |b| {
        b.to_async(Runtime::new().unwrap()).iter(|| async {
            let decryptor = sdk
                .standard()
                .create_streaming_decryptor(streamed_edek.clone(), &metadata)
                .await
                .unwrap();
            let mut chunk = vec![0u8; DEFAULT_CHUNK_SIZE];
            for ciphertext in streamed_edoc.chunks(DEFAULT_CHUNK_SIZE) {
                let chunk = &mut chunk[..ciphertext.len()];
                chunk.copy_from_slice(ciphertext);
                decryptor.decrypt_chunk(chunk).unwrap();
            }
            decryptor.finish().unwrap();
        })
    });

    // This test requires `computer_auth_hash` to be `pub`, so only
    // briefly un-comment and test, then re-comment.
    // {
    //     let mut iv: [u8; 12] = [0u8; 12];
    //     rng.fill_bytes(&mut iv);
    //     let approximation_factor: f32 = u16::MAX as f32;
    //     test_function(c, &mut rng, "authentication", |values| {
    //         ironcore_alloy::util::compute_auth_hash(&key, &approximation_factor, iv, values.iter());
    //     })
    // }
}

fn tsp_benches(c: &mut Criterion) {
    let mut rng = rand::rng();
    let tsp_uri = env::var("TSP_ADDRESS").unwrap_or("http://localhost".to_string());
    let tsp_port = env::var("TSP_PORT").unwrap_or("32804".to_string());
    let tenant_id = env::var("TENANT_ID").unwrap_or("tenant-gcp-l".to_string());
    let api_key = env::var("API_KEY").unwrap_or("0WUaXesNgbTAuLwn".to_string());

    let http_client = reqwest::ClientBuilder::new()
        .danger_accept_invalid_certs(true)
        .build()
        .expect("Failed to create bench reqwest client.");
    let config = SaasShieldConfiguration::new(
        format!("{tsp_uri}:{tsp_port}"),
        api_key,
        Some(2.5),
        Arc::new(http_client),
        false,
        true,
    )
    .unwrap();
    let sdk = SaasShield::new(&config);
    let metadata = AlloyMetadata::new_simple(TenantId(tenant_id));

    let encrypt = |plaintext: PlaintextDocument| async {
        sdk.standard().encrypt(plaintext, &metadata).await.unwrap()
    };

    let decrypt = |encrypted: EncryptedDocument| async {
        sdk.standard().decrypt(encrypted, &metadata).await.unwrap()
    };

    let range = Uniform::new(-1.0, 1.0).unwrap();
    let encrypt_vector = |values| async {
        let vector = PlaintextVector {
            plaintext_vector: values,
            secret_path: SecretPath("secret_path".to_string()),
            derivation_path: DerivationPath("derivation_path".to_string()),
        };
        sdk.vector().encrypt(vector, &metadata).await.unwrap();
    };
    c.bench_function("TSP - vector_encrypt d=384", |b| {
        b.to_async(Runtime::new().unwrap()).iter_batched(
            || range.sample_iter(rand::rng()).take(384).collect_vec(),
            encrypt_vector,
            BatchSize::SmallInput,
        )
    });
    c.bench_function("TSP - vector_encrypt d=768", |b| {
        b.to_async(Runtime::new().unwrap()).iter_batched(
            || range.sample_iter(rand::rng()).take(768).collect_vec(),
            encrypt_vector,
            BatchSize::SmallInput,
        )
    });
    c.bench_function("TSP - vector_encrypt d=1536", |b| {
        b.to_async(Runtime::new().unwrap()).iter_batched(
            || range.sample_iter(rand::rng()).take(1536).collect_vec(),
            encrypt_vector,
            BatchSize::SmallInput,
        )
    });
    c.bench_function("TSP - vector_encrypt d=2048", |b| {
        b.to_async(Runtime::new().unwrap()).iter_batched(
            || range.sample_iter(rand::rng()).take(2048).collect_vec(),
            encrypt_vector,
            BatchSize::SmallInput,
        )
    });

    let roundtrip_vector = |values| async {
        let vector = PlaintextVector {
            plaintext_vector: values,
            secret_path: SecretPath("secret_path".to_string()),
            derivation_path: DerivationPath("derivation_path".to_string()),
        };
        let encrypted = sdk.vector().encrypt(vector, &metadata).await.unwrap();
        sdk.vector().decrypt(encrypted, &metadata).await.unwrap();
    };
    c.bench_function("TSP - vector_roundtrip d=384", |b| {
        b.to_async(Runtime::new().unwrap()).iter_batched(
            || range.sample_iter(rand::rng()).take(384).collect_vec(),
            roundtrip_vector,
            BatchSize::SmallInput,
        )
    });
    c.bench_function("TSP - vector_roundtrip d=768", |b| {
        b.to_async(Runtime::new().unwrap()).iter_batched(
            || range.sample_iter(rand::rng()).take(768).collect_vec(),
            roundtrip_vector,
            BatchSize::SmallInput,
        )
    });
    c.bench_function("TSP - vector_roundtrip d=1536", |b| {
        b.to_async(Runtime::new().unwrap()).iter_batched(
            || range.sample_iter(rand::rng()).take(1536).collect_vec(),
            roundtrip_vector,
            BatchSize::SmallInput,
        )
    });
    c.bench_function("TSP - vector_roundtrip d=2048", |b| {
        b.to_async(Runtime::new().unwrap()).iter_batched(
            || range.sample_iter(rand::rng()).take(2048).collect_vec(),
            roundtrip_vector,
            BatchSize::SmallInput,
        )
    });

    c.bench_function("TSP - encrypt 1B", |b| {
        b.to_async(Runtime::new().unwrap()).iter_batched(
            || generate_plaintext(1, 1, &mut rng),
            encrypt,
            BatchSize::SmallInput,
        )
    });

    c.bench_function("TSP - encrypt 100B", |b| {
        b.to_async(Runtime::new().unwrap()).iter_batched(
            || generate_plaintext(100, 1, &mut rng),
            encrypt,
            BatchSize::SmallInput,
        )
    });

    c.bench_function("TSP - encrypt 10KB", |b| {
        b.to_async(Runtime::new().unwrap()).iter_batched(
            || generate_plaintext(10_000, 1, &mut rng),
            encrypt,
            BatchSize::SmallInput,
        )
    });

    c.bench_function("TSP - encrypt 1MB", |b| {
        b.to_async(Runtime::new().unwrap()).iter_batched(
            || generate_plaintext(1_000_000, 1, &mut rng),
            encrypt,
            BatchSize::SmallInput,
        )
    });

    c.bench_function("TSP - decrypt 1B", |b| {
        b.to_async(Runtime::new().unwrap()).iter_batched(
            || preencrypt(1, sdk.clone(), metadata.clone(), &mut rng),
            decrypt,
            BatchSize::SmallInput,
        )
    });

    c.bench_function("TSP - decrypt 100B", |b| {
        b.to_async(Runtime::new().unwrap()).iter_batched(
            || preencrypt(100, sdk.clone(), metadata.clone(), &mut rng),
            decrypt,
            BatchSize::SmallInput,
        )
    });

    c.bench_function("TSP - decrypt 10KB", |b| {
        b.to_async(Runtime::new().unwrap()).iter_batched(
            || preencrypt(10_000, sdk.clone(), metadata.clone(), &mut rng),
            decrypt,
            BatchSize::LargeInput,
        )
    });

    c.bench_function("TSP - decrypt 1MB", |b| {
        b.to_async(Runtime::new().unwrap()).iter_batched(
            || preencrypt(1_000_000, sdk.clone(), metadata.clone(), &mut rng),
            decrypt,
            BatchSize::SmallInput,
        )
    });

    c.bench_function("TSP - batch encrypt 10 documents, 10 fields, 10B", |b| {
        b.to_async(Runtime::new().unwrap()).iter_batched(
            || {
                let num_documents = 10;
                let num_fields = 10;
                let field_size = 10;
                PlaintextDocuments((0..num_documents).fold(HashMap::new(), |mut acc, i| {
                    let doc = generate_plaintext(field_size, num_fields, &mut rng);
                    acc.insert(DocumentId(format!("doc{i}")), doc);
                    acc
                }))
            },
            |documents: PlaintextDocuments| async {
                sdk.standard()
                    .encrypt_batch(documents, &metadata)
                    .await
                    .unwrap()
            },
            BatchSize::SmallInput,
        )
    });
}

fn generate_plaintext(
    bytes_per_field: usize,
    num_fields: usize,
    rng: &mut ThreadRng,
) -> PlaintextDocument {
    PlaintextDocument((0..num_fields).fold(HashMap::new(), |mut acc, i| {
        acc.insert(
            FieldId(format!("field{i}")),
            random_bytes(rng, bytes_per_field),
        );
        acc
    }))
}

/// Generate a random word of the provided size and encrypt it using the SDK/metadata.
/// This should then be passed in to the `setup` stage of `iter_batched`.
fn preencrypt(
    size: usize,
    sdk: Arc<SaasShield>,
    metadata: Arc<AlloyMetadata>,
    rng: &mut ThreadRng,
) -> EncryptedDocument {
    let plaintext =
        PlaintextDocument([(FieldId("doc1".to_string()), random_bytes(rng, size))].into());
    let handle = Handle::try_current().unwrap();
    std::thread::spawn(move || {
        // Using Handle::block_on to run async code in the new thread.
        handle
            .block_on(sdk.standard().encrypt(plaintext, &metadata))
            .unwrap()
    })
    .join()
    .unwrap()
}

criterion_group! {
    name = standalone_benchmarks;
    config = Criterion::default().measurement_time(Duration::from_secs(10));
    targets = benches
}

criterion_group! {
    name = tsp_benchmarks;
    config = Criterion::default().sample_size(10);
    targets = tsp_benches
}
criterion_main!(standalone_benchmarks, tsp_benchmarks);
