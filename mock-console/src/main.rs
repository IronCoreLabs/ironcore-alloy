//! `mock-console [command [args...]]`
//!
//! With a command, runs it with the console's environment and exits with its status. Without one,
//! prints that environment and serves until killed.

use mock_console::MockConsole;
use std::process::{Command, ExitCode};

fn main() -> ExitCode {
    let console = match MockConsole::start() {
        Ok(console) => console,
        Err(e) => {
            eprintln!("mock-console: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut args = std::env::args_os().skip(1);
    let Some(program) = args.next() else {
        for (name, value) in console.env() {
            println!("{name}={value}");
        }
        loop {
            std::thread::park();
        }
    };
    match Command::new(&program)
        .args(args)
        .envs(console.env())
        .status()
    {
        Ok(status) => status
            .code()
            .and_then(|code| u8::try_from(code).ok())
            .map_or(ExitCode::FAILURE, ExitCode::from),
        Err(e) => {
            eprintln!("mock-console: {}: {e}", program.to_string_lossy());
            ExitCode::FAILURE
        }
    }
}
