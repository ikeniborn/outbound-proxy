use std::process::ExitCode;

mod package;
mod qualification;
mod retirement;

fn run(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    match args {
        [op] if op == "check-retirement" => retirement::check(),
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        [op, layout, phase] if op == "gateway" => xtask::gateway::run(layout.as_ref(),phase),
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        [op, volume, directory] if op == "snapshot-gateway" => {
            installer::gateway_backup::snapshot(volume, directory.as_ref())?;
            Ok(())
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        [op, volume, directory] if op == "snapshot" => {
            installer::backup::snapshot(volume, directory.as_ref())?;
            Ok(())
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        [op, layout] if matches!(op.as_str(),"smoke" | "compare" | "rehearse") => xtask::smoke::run(op, layout.as_ref()),
        [op] if op == "installers" => package::installers(false),
        [op, flag] if op == "installers" && flag == "--candidate" => package::installers(true),
        [op] if op == "image" => package::image(),
        [op, archive, layout, revision] if op == "verify-oci" => {
            let verified = xtask::oci::verify(archive.as_ref(), layout.as_ref(), revision)?;
            println!("{}", verified.index);
            Ok(())
        }
        [op] if op == "qualify" => qualification::run(false),
        [op, flag] if op == "qualify" && flag == "--publish" => qualification::run(true),
        _ => Err("Usage: xtask check-retirement | installers [--candidate] | image | verify-oci ARCHIVE LAYOUT REVISION | qualify [--publish] | snapshot VOLUME PRIVATE_DIRECTORY | snapshot-gateway VOLUME PRIVATE_DIRECTORY | gateway LAYOUT PHASE | smoke LAYOUT | rehearse LAYOUT | compare LAYOUT".into()),
    }
}

fn main() -> ExitCode {
    match run(&std::env::args().skip(1).collect::<Vec<_>>()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("xtask: {error}");
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            if error.is::<xtask::rehearsal::Reboot>() {
                return ExitCode::from(75);
            }
            ExitCode::FAILURE
        }
    }
}
