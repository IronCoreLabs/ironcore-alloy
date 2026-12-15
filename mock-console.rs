//! `cargo run --example mock-console -- [command [args...]]`
//!
//! Starts a mock of the IronCore subscription console. With a command, runs it with the
//! environment that points a `dev-subscription` build of ironcore-alloy at the mock, and exits
//! with its status. Without one, prints that environment and serves until killed.

use ironcore_alloy::standalone::dev_console_env;
use ironcore_subscription_client::mock::MockConsole;
use std::process::{Command, ExitCode};

fn main() -> ExitCode {
    let console = match MockConsole::start() {
        Ok(console) => console,
        Err(e) => {
            eprintln!("mock-console: {e}");
            return ExitCode::FAILURE;
        }
    };
    let env = dev_console_env(console.url(), console.public_key());
    let mut args = std::env::args_os().skip(1);
    let Some(program) = args.next() else {
        for (name, value) in env {
            println!("{name}={value}");
        }
        loop {
            std::thread::park();
        }
    };
    match Command::new(&program).args(args).envs(env).status() {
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
