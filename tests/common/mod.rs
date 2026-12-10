#![allow(dead_code)]

use cargo_metadata::{CrateType, Message};
use ironcore_alloy::{
    SaasShield, errors::AlloyError, saas_shield::config::SaasShieldConfiguration,
};
use std::{
    error::Error,
    fs,
    io::BufReader,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Arc,
};
use uniffi_bindgen::{BindgenLoader, BindgenPaths, CargoMetadataOptions, GlobalConfig};

pub type TestResult = Result<(), AlloyError>;

pub fn get_client() -> Arc<SaasShield> {
    create_client(false)
}

pub fn get_legacy_client() -> Arc<SaasShield> {
    create_client(true)
}

fn create_client(legacy_tsc_write_format: bool) -> Arc<SaasShield> {
    let http_client = reqwest::ClientBuilder::new()
        .danger_accept_invalid_certs(false)
        .build()
        .expect("Failed to create test reqwest client.");
    let config = SaasShieldConfiguration::new(
        "http://localhost:32804".to_string(),
        "0WUaXesNgbTAuLwn".to_string(),
        Some(1.1),
        Arc::new(http_client),
        legacy_tsc_write_format,
        true,
    )
    .unwrap();
    SaasShield::new(&config)
}

/// `cargo test` doesn't build the cdylib targets, so build them here and report where they landed.
///
/// The paths come from cargo's own artifact messages rather than from walking up out of
/// `current_exe()`: as of Cargo 1.100 a test binary lives in
/// `target/<profile>/build/<pkg>/<hash>/out/`, which is nowhere near the cdylib.
pub(crate) fn build_dynamic_library() -> Result<Vec<PathBuf>, Box<dyn Error>> {
    let mut args = vec![
        "build",
        "--lib",
        "--features",
        "dev-subscription,owned-runtime",
        "--message-format=json-render-diagnostics",
    ];
    if !cfg!(debug_assertions) {
        args.push("--release");
    }
    let mut cmd = Command::new("cargo")
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()?;
    let stdout = BufReader::new(cmd.stdout.take().unwrap());
    let mut paths = vec![];
    for message in Message::parse_stream(stdout) {
        if let Message::CompilerArtifact(artifact) = message?
            && artifact.target.name == "ironcore_alloy"
            && artifact.target.crate_types.contains(&CrateType::CDyLib)
        {
            paths.extend(
                artifact
                    .filenames
                    .into_iter()
                    .filter(|path| {
                        path.extension()
                            .is_some_and(|ext| ext == "dylib" || ext == "so")
                    })
                    .map(PathBuf::from),
            );
        }
    }
    if !cmd.wait()?.success() {
        return Err("Failed to build the cdylib.".into());
    }
    if paths.is_empty() {
        return Err("Cargo reported no cdylib artifacts for the library.".into());
    }
    Ok(paths)
}

/// Removes all files in a generated bindings directory to prevent stale files
/// from previous versions causing compilation issues.
pub(crate) fn clean_generated_dir(dir: &Path) -> Result<(), Box<dyn Error>> {
    if dir.exists() {
        for entry in fs::read_dir(dir)? {
            let path = entry?.path();
            if path.is_file() {
                fs::remove_file(&path)?;
            }
        }
    }
    Ok(())
}

pub(crate) fn create_bindgen_loader() -> Result<BindgenLoader, Box<dyn Error>> {
    let mut paths = BindgenPaths::default();
    paths.add_cargo_metadata_layer(CargoMetadataOptions::default())?;
    Ok(BindgenLoader::new(paths, GlobalConfig::default()))
}

pub(crate) fn generate_kotlin_bindings(
    library_path: PathBuf,
    out_dir: PathBuf,
) -> Result<(), Box<dyn Error>> {
    let camino_lib_path = camino::Utf8PathBuf::from_path_buf(library_path).unwrap();
    let camino_out_dir = camino::Utf8PathBuf::from_path_buf(out_dir).unwrap();
    uniffi_bindgen::bindings::generate(uniffi_bindgen::bindings::GenerateOptions {
        languages: vec![uniffi_bindgen::bindings::TargetLanguage::Kotlin],
        source: camino_lib_path,
        out_dir: camino_out_dir,
        format: false,
        ..Default::default()
    })?;
    Ok(())
}

pub(crate) fn generate_python_bindings(
    library_path: PathBuf,
    out_dir: PathBuf,
) -> Result<(), Box<dyn Error>> {
    let camino_lib_path = camino::Utf8PathBuf::from_path_buf(library_path).unwrap();
    let camino_out_dir = camino::Utf8PathBuf::from_path_buf(out_dir).unwrap();
    uniffi_bindgen::bindings::generate(uniffi_bindgen::bindings::GenerateOptions {
        languages: vec![uniffi_bindgen::bindings::TargetLanguage::Python],
        source: camino_lib_path,
        out_dir: camino_out_dir,
        format: false,
        ..Default::default()
    })?;
    Ok(())
}

pub(crate) fn generate_java_bindings(
    library_path: PathBuf,
    out_dir: PathBuf,
) -> Result<(), Box<dyn Error>> {
    let loader = create_bindgen_loader()?;
    let camino_lib_path = camino::Utf8PathBuf::from_path_buf(library_path).unwrap();
    let camino_out_dir = camino::Utf8PathBuf::from_path_buf(out_dir).unwrap();
    uniffi_bindgen_java::generate(
        &loader,
        &uniffi_bindgen_java::GenerateOptions {
            source: camino_lib_path,
            out_dir: camino_out_dir,
            format: false,
            crate_filter: None,
        },
    )?;
    Ok(())
}
