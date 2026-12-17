use installer::{deploy, options::Options};
use std::process::ExitCode;

fn main() -> ExitCode {
    match Options::process().and_then(deploy::run) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            if error == installer::journal::CLEANUP_FAILED {
                eprintln!("{error}");
            } else {
                eprintln!("Deployment failed: {error}");
            }
            ExitCode::FAILURE
        }
    }
}
