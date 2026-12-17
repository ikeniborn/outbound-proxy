use std::process::ExitCode;
#[cfg(target_os = "linux")]
use std::{future::Future, io};

#[cfg(target_os = "linux")]
async fn serve_until_shutdown(
    service: impl Future<Output = io::Result<()>>,
    term: impl Future<Output = Option<()>>,
    interrupt: impl Future<Output = Option<()>>,
) -> io::Result<()> {
    tokio::select! {
        biased;
        result = service => result,
        Some(()) = term => Ok(()),
        Some(()) = interrupt => Ok(()),
    }
}

#[cfg(target_os = "linux")]
async fn run() -> io::Result<()> {
    use std::{env, io::ErrorKind, path::Path};
    use tokio::signal::unix::{signal, SignalKind};
    let root = Path::new("/var/lib/outbound-gateway");
    let mut args = env::args_os().skip(1);
    if let Some(command) = args.next() {
        if args.next().is_some() {
            return Err(ErrorKind::InvalidInput.into());
        }
        let public = match command.to_str() {
            Some("provision") => gateway::Store::provision(root)?,
            Some("verify") => gateway::Store::verify(root)?,
            _ => return Err(ErrorKind::InvalidInput.into()),
        };
        println!("{public}");
        return Ok(());
    }
    let mut term = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let public = env::var("OP_WG_PUBLIC_KEY").map_err(|_| ErrorKind::InvalidInput)?;
    let endpoint = env::var("OP_WG_ENDPOINT")
        .map_err(|_| ErrorKind::InvalidInput)?
        .parse()
        .map_err(|_| ErrorKind::InvalidInput)?;
    let excluded = env::var("OP_WG_EXCLUDED").map_err(|_| ErrorKind::InvalidInput)?;
    let policy =
        gateway_api::Policy::deployment(endpoint, &excluded).ok_or(ErrorKind::InvalidInput)?;
    let mut store = gateway::Store::open(root, &public)?;
    store.set_endpoint(endpoint);
    serve_until_shutdown(gateway::serve(store, policy), term.recv(), interrupt.recv()).await
}

#[cfg(target_os = "linux")]
#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    if run().await.is_ok() {
        return ExitCode::SUCCESS;
    }
    eprintln!("Gateway startup failed");
    ExitCode::FAILURE
}

#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    ExitCode::FAILURE
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::future::{pending, ready};
    use std::time::Duration;

    #[tokio::test(start_paused = true)]
    async fn either_signal_stops_a_running_service() {
        for terminate in [true, false] {
            let signal = |active| async move {
                if active {
                    Some(())
                } else {
                    pending().await
                }
            };
            let run = serve_until_shutdown(pending(), signal(terminate), signal(!terminate));
            tokio::time::timeout(Duration::from_secs(1), run)
                .await
                .expect("signal ignored")
                .unwrap();
        }
    }

    #[tokio::test]
    async fn shutdown_preserves_a_ready_service_error() {
        let error = io::ErrorKind::BrokenPipe;
        let service = ready(Err(error.into()));
        let result = serve_until_shutdown(service, ready(Some(())), pending()).await;
        assert_eq!(result.unwrap_err().kind(), error);
    }
}
