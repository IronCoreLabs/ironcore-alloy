mod common;

mod test {
    use std::{error::Error, fs, path::Path, process::Command};

    use crate::common::{build_dynamic_library, generate_python_bindings};

    /// Run all the foreign Python library tests and fail if any of them failed.
    /// WARNING:
    ///   this test modifies the filesystem and expects the full Python project dependencies.
    ///   It will copy our dynamic library and generated Python code to the Python project structure.
    #[test]
    fn foreign_tests_py() -> Result<(), Box<dyn Error>> {
        let dynamic_library_paths = build_dynamic_library()?;
        // copy the just compiled dynamic library to the python directory
        let python_dir = Path::new("python/ironcore-alloy/");
        let python_module_dir = python_dir.join(Path::new("ironcore_alloy/"));
        for library_file in dynamic_library_paths.iter() {
            fs::copy(
                library_file.clone(),
                python_module_dir.join(library_file.file_name().unwrap()),
            )?;
        }
        // clean stale generated binding file before regenerating
        let _ = std::fs::remove_file(python_module_dir.join("ironcore_alloy.py"));
        // generate the bindings to go with the just compiled binary
        generate_python_bindings(dynamic_library_paths[0].clone(), python_module_dir)?;
        let console = ironcore_subscription_client::mock::MockConsole::start()?;
        // run the hatch test command and print the output as though it were our output
        let mut handle = Command::new("hatch")
            .args(["test", "--all", "--", "--color=yes", "-s"])
            .envs(ironcore_alloy::standalone::dev_console_env(
                console.url(),
                console.public_key(),
            ))
            .current_dir(python_dir)
            .spawn()
            .unwrap();
        let exit_code = handle.wait().unwrap();
        assert!(exit_code.success());

        Ok(())
    }
}
