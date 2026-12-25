//! Host operations shared by deployment, recovery and Linux boot restoration.
pub mod backup;
pub mod compose;
pub mod deploy;
pub mod gateway;
pub mod gateway_backup;
pub mod https;
pub mod journal;
pub mod linux;
pub mod macos;
pub mod options;
pub mod preflight;
pub mod windows;

pub use gateway::GatewayConfig;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::{
    fmt, fs,
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    process::{Command, Stdio},
    time::Duration,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeployError(pub &'static str);
pub type Result<T> = std::result::Result<T, DeployError>;

impl fmt::Display for DeployError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for DeployError {}
impl From<std::io::Error> for DeployError {
    fn from(_: std::io::Error) -> Self {
        Self("Host I/O operation failed.")
    }
}
impl From<serde_json::Error> for DeployError {
    fn from(_: serde_json::Error) -> Self {
        Self("Unexpected JSON response.")
    }
}

// A prior PowerShell -LocalOnly write could leave empty strings.
fn optional<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Option<String>, D::Error> {
    Ok(Option::<String>::deserialize(d)?.filter(|s| !s.is_empty()))
}
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub image: String,
    pub port: u16,
    pub clients: bool,
    pub inventory: bool,
    #[serde(default, deserialize_with = "optional")]
    pub lan: Option<String>,
    #[serde(default, deserialize_with = "optional")]
    pub subnet: Option<String>,
    #[cfg_attr(windows, serde(skip_serializing))]
    pub interface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<GatewayConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub https: Option<https::HttpsConfig>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Deployment {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub removing: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_volume: Option<gateway::Volume>,
    pub owner: String,
    pub active: Option<Config>,
    pub previous: Option<Config>,
    #[cfg_attr(not(windows), serde(skip_serializing_if = "Option::is_none"))]
    pub pending: Option<Config>,
}

pub fn uuid() -> Result<String> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|_| DeployError("No operating system entropy."))?;
    bytes[6] = bytes[6] & 15 | 64;
    bytes[8] = bytes[8] & 63 | 128;
    let s = format!("{:032x}", u128::from_be_bytes(bytes));
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &s[..8],
        &s[8..12],
        &s[12..16],
        &s[16..20],
        &s[20..]
    ))
}
pub fn valid_owner(owner: &str) -> bool {
    owner.len() == 36
        && owner.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit() && !b.is_ascii_uppercase()
            }
        })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Platform {
    Linux,
    Macos,
    Windows,
    LinuxDesktop,
}
impl Platform {
    pub fn native() -> Result<Self> {
        match std::env::consts::OS {
            "linux" => Ok(Self::Linux),
            "macos" => Ok(Self::Macos),
            "windows" => Ok(Self::Windows),
            _ => Err(DeployError("Unsupported Docker host.")),
        }
    }
}

/// Keep host calls, privileged files and network side effects behind one boundary.
pub trait Runner {
    fn udp_available(&self, _ip: Ipv4Addr, _port: u16) -> Result<()> {
        Err(DeployError("UDP binding probe unavailable."))
    }
    fn listener(&self, _port: u16) -> Result<()> {
        Err(DeployError("Listener probe unavailable."))
    }
    fn capture(
        &self,
        _args: &[&str],
        _env: &[(&str, &str)],
        _out: &mut dyn Write,
        _limit: u64,
    ) -> Result<()> {
        Err(DeployError("Archive transport unavailable."))
    }
    fn run(&self, args: &[&str], input: &str, env: &[(&str, &str)]) -> Result<String>;
    fn var(&self, key: &str) -> Option<String>;
    fn available(&self, ip: Ipv4Addr, port: u16) -> Result<()>;
    fn http(&self, ip: Ipv4Addr, port: u16, marker: &str) -> Result<()>;
    fn socket_path(&self, path: &str) -> Result<String>;
    fn system_file(&self, path: &str) -> Result<Option<String>>;
    fn write_unit(&self, content: Option<&str>) -> Result<()>;
}

pub struct System;
impl Runner for System {
    fn udp_available(&self, ip: Ipv4Addr, port: u16) -> Result<()> {
        std::net::UdpSocket::bind((ip, port))
            .map(drop)
            .map_err(|_| DeployError("The WireGuard UDP binding is unavailable."))
    }

    fn listener(&self, port: u16) -> Result<()> {
        TcpStream::connect_timeout(
            &SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            Duration::from_secs(2),
        )?;
        Ok(())
    }
    fn capture(
        &self,
        args: &[&str],
        env: &[(&str, &str)],
        out: &mut dyn Write,
        limit: u64,
    ) -> Result<()> {
        let mut child = Command::new(args[0])
            .args(&args[1..])
            .envs(env.iter().copied())
            .stdin(Stdio::null())
            .stderr(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        // GNU tar can report missing hard links on stderr with a zero exit.
        // Drain both pipes concurrently. Never forward diagnostics from the volume.
        let mut stderr = child.stderr.take().unwrap();
        let warnings = std::thread::spawn(move || std::io::copy(&mut stderr, &mut std::io::sink()));
        let result = std::io::copy(
            &mut child.stdout.take().unwrap().take(limit.saturating_add(1)),
            out,
        );
        if !matches!(result, Ok(n) if n <= limit) {
            let _ = child.kill();
        }
        let status = child.wait();
        let clean = matches!(warnings.join(), Ok(Ok(0)));
        if result? > limit || !status?.success() || !clean {
            return Err(DeployError("Private archive command failed."));
        }
        Ok(())
    }
    fn run(&self, args: &[&str], input: &str, env: &[(&str, &str)]) -> Result<String> {
        let mut command = Command::new(args[0]);
        command
            .args(&args[1..])
            .envs(env.iter().copied())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .stdin(if input.is_empty() {
                Stdio::null()
            } else {
                Stdio::piped()
            });
        let mut child = command.spawn()?;
        let sent = child
            .stdin
            .take()
            .map(|mut pipe| pipe.write_all(input.as_bytes()))
            .transpose();
        let reply = child.wait_with_output()?;
        sent?;
        if !reply.status.success() {
            return Err(DeployError("Host command failed."));
        }
        Ok(std::str::from_utf8(&reply.stdout)
            .map_err(|_| DeployError("Invalid host command output."))?
            .trim()
            .into())
    }
    fn var(&self, key: &str) -> Option<String> {
        std::env::var_os(key)
            .map(|s| s.to_string_lossy().into_owned())
            .filter(|s| !s.is_empty())
    }
    fn available(&self, ip: Ipv4Addr, port: u16) -> Result<()> {
        use socket2::{Domain, Socket, Type};
        let socket = Socket::new(Domain::IPV4, Type::STREAM, None)?;
        #[cfg(unix)]
        socket.set_reuse_address(true)?;
        socket
            .bind(&SocketAddr::from((ip, port)).into())
            .and_then(|_| socket.listen(1))
            .map_err(|_| DeployError("The requested publication address or port is unavailable."))
    }
    fn http(&self, ip: Ipv4Addr, port: u16, marker: &str) -> Result<()> {
        let timeout = Duration::from_secs(1);
        let once = || -> std::io::Result<bool> {
            let mut socket = TcpStream::connect_timeout(&(ip, port).into(), timeout)?;
            socket.set_write_timeout(Some(timeout))?;
            socket.set_read_timeout(Some(timeout))?;
            write!(
                socket,
                "GET / HTTP/1.1\r\nHost: {ip}:{port}\r\nConnection: close\r\n\r\n"
            )?;
            let mut response = Vec::new();
            socket.take(65536).read_to_end(&mut response)?;
            let response = String::from_utf8_lossy(&response);
            Ok(response
                .split_once("\r\n\r\n")
                .is_some_and(|(header, body)| {
                    matches!(
                        header.split_whitespace().next(),
                        Some("HTTP/1.0" | "HTTP/1.1")
                    ) && header.split_whitespace().nth(1) == Some("200")
                        && body.to_ascii_lowercase().contains(marker)
                }))
        };
        for attempt in 0..30 {
            if attempt != 0 {
                std::thread::sleep(Duration::from_millis(400));
            }
            if once().unwrap_or(false) {
                return Ok(());
            }
        }
        Err(DeployError(
            "The published listener failed its local HTTP check.",
        ))
    }
    fn socket_path(&self, path: &str) -> Result<String> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileTypeExt;
            if !fs::metadata(path)?.file_type().is_socket() {
                return Err(DeployError("Expected a local Docker socket."));
            }
        }
        fs::canonicalize(path)?
            .into_os_string()
            .into_string()
            .map_err(|_| DeployError("Invalid Docker socket path."))
    }
    fn system_file(&self, path: &str) -> Result<Option<String>> {
        let metadata = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if metadata.uid() != 0 || metadata.mode() & 0o022 != 0 || metadata.nlink() != 1 {
                return Err(DeployError("Expected a protected root-owned system file."));
            }
        }
        if !metadata.is_file() {
            return Err(DeployError("Expected a regular system file."));
        }
        Ok(Some(fs::read_to_string(path)?))
    }
    fn write_unit(&self, content: Option<&str>) -> Result<()> {
        linux::write_unit(content)
    }
}

pub struct Host<'a> {
    pub runner: &'a dyn Runner,
    pub platform: Platform,
    pub owner: &'a str,
    pub utility: &'a str,
    standalone: bool,
    restoring: bool,
    endpoint: String,
}

impl Host<'_> {
    /// Pin streaming utility commands to the same daemon as ownership checks.
    pub fn docker_env(&self) -> [(&'static str, &str); 2] {
        [("DOCKER_CONTEXT", ""), ("DOCKER_HOST", &self.endpoint)]
    }

    pub fn run(&self, args: &[&str]) -> Result<String> {
        if !self.endpoint.is_empty() && matches!(args.first(), Some(&"docker" | &"docker-compose"))
        {
            self.runner.run(args, "", &self.docker_env())
        } else {
            self.runner.run(args, "", &[])
        }
    }
    pub fn inspect(&self, args: &[&str]) -> Result<Value> {
        let [item]: [Value; 1] = serde_json::from_str(&self.run(args)?)?;
        Ok(item)
    }
}

pub(crate) fn array(value: &Value) -> Result<&[Value]> {
    value
        .as_array()
        .map(Vec::as_slice)
        .ok_or(DeployError("Expected a JSON array."))
}
pub(crate) fn string(value: &Value) -> Result<&str> {
    value.as_str().ok_or(DeployError("Expected a JSON string."))
}
