use proxy::{bootstrap, control};
use std::{io, path::Path, process::ExitCode};

fn main() -> ExitCode {
    if bootstrap::prepare_cli().is_err() {
        eprintln!("Container command failed. Check the local supervisor and input.");
        return ExitCode::FAILURE;
    }
    let code = control::cli(
        std::env::args_os()
            .skip(1)
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect(),
        Path::new(bootstrap::CONTROL),
        io::stdin(),
        &mut io::stdout(),
        &mut io::stderr(),
    );
    ExitCode::from(code as u8)
}
