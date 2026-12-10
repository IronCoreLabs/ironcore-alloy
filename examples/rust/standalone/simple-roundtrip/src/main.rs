use std::{collections::HashMap, env};

use ironcore_alloy::{
    standalone::config::{
        StandaloneConfiguration, StandaloneSecret, StandardSecrets, SubscriptionConfiguration,
    },
    standard::{EdekWithKeyIdHeader, EncryptedDocument, PlaintextDocument, StandardDocumentOps},
    AlloyMetadata, EncryptedBytes, FieldId, PlaintextBytes, Secret, Standalone, TenantId,
};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
struct Contact<'a> {
    pub name: &'a str,
    pub adddress: &'a str,
    pub ssn: &'a str,
}

#[tokio::main]
async fn main() {
    let standalone_secret =
        env::var("STANDALONE_SECRET").expect("STANDALONE_SECRET env variable must be set.");

    let config = StandaloneConfiguration::new(
        StandardSecrets::new(
            Some(1),
            vec![StandaloneSecret::new(
                1,
                Secret::new(standalone_secret.as_bytes().to_vec()).unwrap(),
            )],
        )
        .unwrap(),
        HashMap::new(),
        HashMap::new(),
    );

    let subscription = SubscriptionConfiguration::new(
        env::var("ICL_ACCESS_KEY").expect("ICL_ACCESS_KEY env variable must be set."),
        env::var("ICL_SECRET_KEY").expect("ICL_SECRET_KEY env variable must be set."),
        env::temp_dir()
            .join("ironcore-alloy")
            .to_string_lossy()
            .into_owned(),
    )
    .unwrap();
    let standalone = Standalone::new(&config, &subscription).unwrap();
    let metadata = AlloyMetadata::new_simple(TenantId("Tenant".to_string()));
    let jim_original = Contact {
        name: "Jim Bridger",
        adddress: "2825-519 Stone Creek Rd, Bozeman, MT 59715",
        ssn: "000-12-2345",
    };
    let jim_string = FieldId("jim".to_string());

    // Encrypt the Jim's personal information.
    let encrypted = standalone
        .standard()
        .encrypt(
            PlaintextDocument(
                [(
                    jim_string.clone(),
                    PlaintextBytes(serde_json::to_vec(&jim_original).unwrap()),
                )]
                .into(),
            ),
            &metadata,
        )
        .await
        .unwrap();

    // Decrypt Jim's personal information.
    let decrypted = standalone
        .standard()
        .decrypt(encrypted, &metadata)
        .await
        .unwrap();
    let parsed_jim: Contact =
        serde_json::from_slice(&decrypted.0.get(&jim_string).unwrap().0[..]).unwrap();

    // Print the decrypted record.
    println!("Decrypted SSN: {}", parsed_jim.ssn);
    println!("Decrypted address: {}", parsed_jim.adddress);
    println!("Decrypted name: {}", parsed_jim.name);

    let success_string = FieldId("success".to_string());
    let image_bytes = std::fs::read("success.jpg").expect("Couldn't read success.jpg bytes");
    let encrypted_image = standalone
        .standard()
        .encrypt(
            PlaintextDocument([(success_string.clone(), PlaintextBytes(image_bytes))].into()),
            &metadata,
        )
        .await
        .unwrap();

    // Write the encrypted data and edek.
    std::fs::write("success.jpg.edek", encrypted_image.edek.0).expect("");
    std::fs::write(
        "success.jpg.enc",
        encrypted_image
            .document
            .get(&success_string)
            .expect("String is present in map"),
    )
    .expect("Writing encrypted data to file failed.");

    // Now read back in the edek and encrypted image.
    let edek_read = EncryptedBytes(std::fs::read("success.jpg.edek").unwrap());
    let encrypted_data = std::fs::read("success.jpg.enc").unwrap();

    let decrypted_data = standalone
        .standard()
        .decrypt(
            EncryptedDocument {
                edek: EdekWithKeyIdHeader(edek_read),
                document: [(success_string.clone(), EncryptedBytes(encrypted_data))].into(),
            },
            &metadata,
        )
        .await
        .unwrap();

    std::fs::write(
        "decrypted.jpg",
        decrypted_data.0.get(&success_string).unwrap(),
    )
    .unwrap();

    // `close()` blocks, so inside a Tokio runtime usage is reported with `flush_usage()`.
    standalone
        .flush_usage()
        .await
        .expect("Failed to report usage.");
}
