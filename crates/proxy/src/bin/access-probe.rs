//! Disposable Docker listener and peer checks. No access to deployment state.
use std::{
    io::{BufRead, BufReader, ErrorKind, Read, Write},
    net::{TcpListener, TcpStream, ToSocketAddrs},
    process::ExitCode,
    thread,
    time::{Duration, Instant},
};
const TIMEOUT: Duration = Duration::from_secs(2);

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let result = match args.as_slice() {
        [cmd, port] if cmd == "listen" && matches!(port.as_str(), "18888" | "18890") => {
            listen(port)
        }
        [mode, port, targets @ ..]
            if matches!(mode.as_str(), "closed" | "deny") && !targets.is_empty() =>
        {
            port.parse::<u16>().is_ok_and(|port| {
                port > 0 && targets.iter().all(|target| check(mode, target, port))
            })
        }
        _ => false,
    };
    if result {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn listen(port: &str) -> bool {
    // The loopback canary must also expose a real forwarding socket on its
    // disposable bridge. A direct TCP handshake on either port fails isolation.
    let _forwarding = if port == "18890" {
        let Ok(socket) = TcpListener::bind("0.0.0.0:18888") else {
            return false;
        };
        Some(socket)
    } else {
        None
    };
    let Ok(listener) = TcpListener::bind(format!("0.0.0.0:{port}")) else {
        return false;
    };
    if listener.set_nonblocking(true).is_err() {
        return false;
    }
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(120) {
        match listener.accept() {
            Ok((mut stream, _)) => {
                if stream.set_read_timeout(Some(TIMEOUT)).is_err()
                    || stream.set_write_timeout(Some(TIMEOUT)).is_err()
                {
                    return false;
                }
                let mut request = [0; 4096];
                if stream.read(&mut request).is_ok_and(|n| n > 0) {
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 14\r\nConnection: close\r\n\r\nloopback probe",
                    );
                }
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20))
            }
            Err(_) => return false,
        }
    }
    true
}

fn check(mode: &str, target: &str, port: u16) -> bool {
    let Ok(addresses) = (target, port).to_socket_addrs() else {
        return false;
    };
    let mut resolved = false;
    for address in addresses.filter(|addr| addr.is_ipv4()) {
        resolved = true;
        match TcpStream::connect_timeout(&address, TIMEOUT) {
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::ConnectionRefused
                        | ErrorKind::ConnectionReset
                        | ErrorKind::TimedOut
                        | ErrorKind::HostUnreachable
                        | ErrorKind::NetworkUnreachable
                ) =>
            {
                continue
            }
            Ok(mut stream) if mode == "deny" => {
                if stream.set_read_timeout(Some(TIMEOUT)).is_err()
                    || stream.set_write_timeout(Some(TIMEOUT)).is_err()
                {
                    return false;
                }
                let mut line = Vec::new();
                let result = stream
                    .write_all(
                        b"GET / HTTP/1.1\r\nHost: 127.0.0.1:18890\r\nConnection: close\r\n\r\n",
                    )
                    .and_then(|_| BufReader::new(stream.take(1024)).read_until(b'\n', &mut line));
                match result {
                    Ok(0) => continue,
                    Ok(_) if denied(mode, &line) => continue,
                    Err(error)
                        if line.is_empty()
                            && matches!(
                                error.kind(),
                                ErrorKind::ConnectionReset | ErrorKind::BrokenPipe
                            ) =>
                    {
                        continue
                    }
                    _ => return false,
                }
            }
            _ => return false,
        }
    }
    resolved
}

fn denied(mode: &str, reply: &[u8]) -> bool {
    mode == "deny"
        && reply.ends_with(b"\r\n")
        && (reply.starts_with(b"HTTP/1.1 403 ") || reply.starts_with(b"HTTP/1.0 403 "))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unresolved_targets_never_count_as_isolation() {
        // A NUL fails address resolution without sending a DNS query.
        for mode in ["closed", "deny"] {
            assert!(!check(mode, "invalid\0name", 18890));
            assert!(!check(mode, "::1", 18890));
        }
    }

    #[test]
    fn only_a_live_management_check_can_accept_an_explicit_forbidden_response() {
        let forbidden = b"HTTP/1.1 403 Forbidden\r\n";
        assert!(denied("deny", forbidden));
        assert!(!denied("closed", forbidden));
        for reply in [
            b"HTTP/1.1 200 OK\r\n".as_slice(),
            b"HTTP/1.1 4030 Oops\r\n",
            b"HTTP/1.1 403",
            b"bad HTTP/1.1 403\r\n",
            b"",
        ] {
            assert!(!denied("deny", reply));
        }
    }
}
