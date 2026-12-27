use proxy::{
    bootstrap::{self, CONTROL, STATE},
    control::Service,
    health::Monitor,
    network::{self, Inventory},
    operations::{Action, Owner},
    panel::Panel,
    runtime::Network,
    transport::Transport,
    Error,
};
use std::{
    env, fs,
    future::Future,
    os::unix::net::UnixStream,
    path::Path,
    process::{Child, ExitCode},
    time::Duration,
};
use tokio::{
    signal::unix::{signal, SignalKind},
    task::JoinSet,
};

const DATABASE: &str = "/run/op-geoip/GeoLite2-Country.mmdb";

async fn watch_geoip(transport: Transport) {
    loop {
        tokio::time::sleep(Duration::from_secs(30)).await;
        let mut writer = transport.clone();
        if tokio::task::spawn_blocking(move || writer.load_geoip(Path::new(DATABASE)))
            .await
            .is_err()
        {
            eprintln!("GeoIP database reload worker failed.");
        }
    }
}

async fn serve(network: Network, channel: Option<UnixStream>) -> Result<(), Error> {
    let mut term = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let management = network.bind_management()?;
    let cli = bootstrap::bind_control(Path::new(CONTROL))?;
    let mut transport = Transport::system()?;
    if transport.load_geoip(Path::new(DATABASE)).is_err() {
        eprintln!("Cannot load GeoIP database. Requests requiring country rules will be refused.");
    }
    let owner = Owner::new(STATE, network, transport.clone());
    if owner.run(Action::Boot).await.is_err() {
        eprintln!("Forwarding startup failed. Inspect the local panel.");
    }
    let inventory = channel
        .map(tokio::net::UnixStream::from_std)
        .transpose()?
        .map(Inventory::new);
    let geoip = tokio::spawn(watch_geoip(transport.clone()));
    let monitor = Monitor::new(owner.entries(), transport);
    let worker = tokio::spawn(monitor.clone().run());
    let service = Service::new(owner.clone(), inventory);
    let panel = Panel::new(service.clone(), monitor, worker.abort_handle());
    let supervisor = tokio::spawn({
        let owner = owner.clone();
        async move { owner.supervise().await }
    });
    let mut sessions = JoinSet::new();
    let result = loop {
        tokio::select! {
            _ = term.recv() => break Ok(()),
            _ = interrupt.recv() => break Ok(()),
            _ = sessions.join_next(), if !sessions.is_empty() => {}
            stream = management.accept(), if sessions.len() < 256 => {
                let Ok(stream) = stream else { break Err(Error::Network) };
                let panel = panel.clone();
                sessions.spawn(async move { panel.serve(stream).await });
            }
            stream = cli.accept(), if sessions.len() < 256 => {
                let Ok((stream,_)) = stream else { break Err(Error::Network) };
                let service = service.clone();
                sessions.spawn(async move { service.serve(stream).await });
            }
        }
    };
    drop(management);
    drop(cli);
    let _ = fs::remove_file(CONTROL);
    worker.abort();
    geoip.abort();
    supervisor.abort();
    sessions.shutdown().await;
    let _ = worker.await;
    let _ = geoip.await;
    let _ = supervisor.await;
    owner.shutdown().await;
    result
}

fn start(check_https: bool) -> Result<(), Error> {
    let environment = env::vars_os()
        .filter(|(key, _)| key.as_encoded_bytes().starts_with(b"OP_"))
        .map(|(key, value)| {
            let key = key.into_string().map_err(|_| Error::InvalidSettings)?;
            let value = value.into_string().map_err(|_| Error::InvalidSettings)?;
            Ok((key, value))
        })
        .collect::<Result<_, Error>>()?;
    let mut config = network::configured(&environment)?;
    let (channel, helper) = bootstrap::prepare(&config)?.unzip();
    if let Some(dir) = environment.get("OP_SECURE_DIR") {
        config.network.enable_secure(Path::new(dir))?;
    }
    let accounts = environment.get("OP_PASSWORD_ACCOUNTS_DIR");
    match (environment.get("OP_PASSWORD_DIR"), accounts) {
        (Some(dir), Some(path)) => config
            .network
            .enable_managed_password(Path::new(dir), Path::new(path))?,
        (Some(dir), None) => config.network.enable_password(Path::new(dir))?,
        (None, Some(_)) => return Err(Error::InvalidSettings),
        (None, None) => {}
    }
    if check_https {
        if !environment.contains_key("OP_PASSWORD_DIR") {
            return Err(Error::InvalidSettings);
        }
        println!(
            "{}",
            if accounts.is_some() {
                "https-accounts-v1"
            } else {
                "https-v1"
            }
        );
        return Ok(());
    }
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(with_helper(helper, serve(config.network, channel)))
}

async fn with_helper(
    helper: Option<Child>,
    service: impl Future<Output = Result<(), Error>>,
) -> Result<(), Error> {
    let Some(mut helper) = helper else {
        return service.await;
    };
    // Subscribe before checking the child, including exits before runtime startup.
    // Wait only on the helper. Tokio manages the monitor's ping processes.
    let mut changes = signal(SignalKind::child())?;
    let reap = async {
        while matches!(helper.try_wait(), Ok(None)) {
            if changes.recv().await.is_none() {
                break;
            }
        }
    };
    tokio::pin!(service, reap);
    tokio::select! {
        () = &mut reap => service.await,
        result = &mut service => {
            // Closing the IPC socket ends a healthy helper. The service has
            // a different UID and must be able to exit without signaling it.
            let _ = tokio::time::timeout(Duration::from_secs(3), reap).await;
            result
        }
    }
}

fn write_record(login: String) -> Result<(), Error> {
    use std::io::Write;
    let mut terminal = fs::OpenOptions::new().write(true).open("/dev/tty")?;
    let (record, password) = proxy::password_record(login)?;
    writeln!(std::io::stdout().lock(), "{record}")?;
    writeln!(terminal, "One-time proxy password: {}", password.as_str())?;
    Ok(())
}

fn main() -> ExitCode {
    let mut args = env::args_os().skip(1);
    let command = args.next();
    if command.as_deref() == Some("check-geoip".as_ref()) {
        let source = match (args.next(), args.next()) {
            (None, None) => None,
            (Some(s), None) if s == "sapics" => Some("sapics"),
            (Some(s), None) if s == "maxmind" => Some("maxmind"),
            _ => return ExitCode::FAILURE,
        };
        if let Ok(digest) =
            proxy::check_geoip_for(Path::new("/run/op-geoip/.candidate.mmdb"), source)
        {
            println!("{digest}");
            return ExitCode::SUCCESS;
        }
        eprintln!("GeoIP database validation failed.");
        return ExitCode::FAILURE;
    }
    if command.as_deref() == Some("password-record".as_ref()) {
        if let (Some(login), None) = (args.next().and_then(|s| s.into_string().ok()), args.next()) {
            if write_record(login).is_ok() {
                return ExitCode::SUCCESS;
            }
        }
        eprintln!("Password record creation failed. Check the login, terminal and output.");
        return ExitCode::FAILURE;
    }
    if start(command.as_deref() == Some("check-https".as_ref())).is_ok() {
        ExitCode::SUCCESS
    } else {
        eprintln!("Container startup failed. Check the deployment settings and permissions.");
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        process::{Command, Stdio},
        sync::mpsc,
        thread,
    };

    fn helper_fixture() -> Child {
        Command::new("/bin/cat")
            .stdin(Stdio::piped())
            .spawn()
            .unwrap()
    }

    #[tokio::test]
    async fn early_helper_exit_is_reaped_without_stopping_management() {
        let mut child = helper_fixture();
        let process = format!("/proc/{}", child.id());
        let input = child.stdin.take().unwrap();
        let service = async move {
            tokio::task::yield_now().await;
            drop(input);
            for _ in 0..100 {
                if !Path::new(&process).exists() {
                    return Ok(());
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Err(Error::Timeout)
        };
        assert_eq!(with_helper(Some(child), service).await, Ok(()));
    }

    #[tokio::test]
    async fn stopped_helper_cannot_block_shutdown() {
        let mut child = helper_fixture();
        let pid = child.id() as libc::pid_t;
        let mut status = 0;
        // SAFETY: this test owns the unprivileged process waiting on stdin.
        assert_eq!(unsafe { libc::kill(pid, libc::SIGSTOP) }, 0);
        assert_eq!(
            unsafe { libc::waitpid(pid, &mut status, libc::WUNTRACED) },
            pid
        );
        assert!(libc::WIFSTOPPED(status));
        drop(child.stdin.take());
        let (finished, watchdog) = mpsc::channel();
        let cleanup = thread::spawn(move || {
            // Resume only our stopped fixture, even if a blocking wait regresses.
            let bounded = watchdog.recv_timeout(Duration::from_secs(5)).is_ok();
            // SAFETY: a stopped child retains its PID. On timeout, the
            // blocked supervisor collects it when it resumes.
            unsafe {
                assert_eq!(libc::kill(pid, libc::SIGCONT), 0);
                if bounded {
                    assert_eq!(libc::waitpid(pid, std::ptr::null_mut(), 0), pid);
                }
            }
            bounded
        });
        let result = with_helper(Some(child), async { Ok(()) }).await;
        let _ = finished.send(());
        assert!(cleanup.join().unwrap(), "helper blocked shutdown");
        assert_eq!(result, Ok(()));
    }
}
