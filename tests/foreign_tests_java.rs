mod common;
mod test {
    use crate::common::build_dynamic_library;
    use std::error::Error;
    use std::fs;
    use std::path::Path;

    /// Run all the foreign Java library tests and fail if any of them failed.
    /// WARNING:
    ///   this test modifies the filesystem and expects the full Java project dependencies.
    ///   It will copy our dynamic library and generated Java code to the Java project structure.
    #[test]
    fn foreign_tests_java() -> Result<(), Box<dyn Error>> {
        use crate::common::generate_java_bindings;

        let dynamic_library_paths = build_dynamic_library()?;
        // copy the just compiled dynamic library to the Java directory
        let java_dir = Path::new("java");
        let main_resources_path = java_dir.join(Path::new("src/main/resources/"));
        let main_src_path = java_dir.join(Path::new("src/main/java/"));
        for library_file in dynamic_library_paths.iter() {
            fs::copy(
                library_file.clone(),
                main_resources_path.join(library_file.file_name().unwrap()),
            )?;
        }
        println!("{main_src_path:?}");
        // clean stale generated files before regenerating
        crate::common::clean_generated_dir(
            &main_src_path.join("com/ironcorelabs/ironcore_alloy_java"),
        )?;
        // generate the bindings to go with the just compiled binary
        generate_java_bindings(dynamic_library_paths[0].clone(), main_src_path)?;
        let console = ironcore_subscription_client::mock::MockConsole::start()?;
        // run the gradle test command and print the output as though it were our output
        let mut handle = std::process::Command::new("./gradlew")
            .args(["test"])
            .envs(ironcore_alloy::standalone::dev_console_env(
                console.url(),
                console.public_key(),
            ))
            .current_dir(java_dir)
            .spawn()
            .unwrap();
        let exit_code = handle.wait().unwrap();
        assert!(exit_code.success());

        Ok(())
    }
}
