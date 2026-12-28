//! A single read-only projection of the bridge selected at startup.

use http_body_util::{BodyExt, Empty, Limited};
use hyper::{body::Bytes, client::conn::http1, Request, StatusCode};
use hyper_util::rt::TokioIo;
use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, io, net::Ipv4Addr, path::Path, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
    task::JoinSet,
    time::timeout,
};

pub const DAEMON: &str = "/var/run/docker.sock";
pub const REQUEST: &[u8] = b"inventory\n";
pub const RESPONSE_LIMIT: usize = 65536;

pub fn network_name(value: &str) -> Option<&str> {
    (value.len() <= 128
        && value.starts_with(|c: char| c.is_ascii_alphanumeric())
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c)))
    .then_some(value)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Member {
    pub name: String,
    pub ip: Ipv4Addr,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "lowercase", deny_unknown_fields)]
pub enum Bridge {
    Missing {
        name: String,
    },
    Unavailable {
        name: String,
    },
    Conflict {
        name: String,
    },
    Present {
        name: String,
        interface: String,
        link: String,
        subnet: String,
        gateway: Ipv4Addr,
        members: Vec<Member>,
    },
}

impl Bridge {
    pub fn matches(&self, expected: &str) -> bool {
        match self {
            Self::Missing { name } | Self::Unavailable { name } | Self::Conflict { name } => {
                name == expected
            }
            Self::Present {
                name, interface, ..
            } => name == expected && interface == expected,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Network {
    name: String,
    driver: String,
    internal: bool,
}

#[derive(Deserialize)]
struct Details {
    #[serde(rename = "IPAM")]
    ipam: Ipam,
    #[serde(rename = "Containers", deserialize_with = "Option::deserialize")]
    containers: Option<HashMap<String, Container>>,
}

#[derive(Deserialize)]
struct Ipam {
    #[serde(rename = "Config")]
    config: [Config; 1],
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Config {
    subnet: String,
    gateway: Ipv4Addr,
}

#[derive(Deserialize)]
struct Container {
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "IPv4Address")]
    address: String,
}

fn project(name: &str, body: &[u8]) -> Option<Bridge> {
    let net: Network = serde_json::from_slice(body).ok()?;
    if net.name != name || net.driver != "bridge" || !net.internal {
        return Some(Bridge::Conflict { name: name.into() });
    }

    // Other network drivers may not provide the bridge-specific fields.
    let details: Details = serde_json::from_slice(body).ok()?;
    let [config] = details.ipam.config;
    let subnet = config.subnet.parse::<Ipv4Net>().ok()?;
    if subnet.addr() != subnet.network() || !subnet.contains(&config.gateway) {
        return None;
    }
    let mut members = vec![];
    for item in details.containers.unwrap_or_default().into_values() {
        let ip = item.address.split('/').next()?.parse::<Ipv4Addr>().ok()?;
        if !subnet.contains(&ip) {
            return None;
        }
        members.push(Member {
            name: item.name,
            ip,
        });
    }
    members.sort_by(|a, b| a.name.cmp(&b.name));
    Some(Bridge::Present {
        name: name.into(),
        interface: name.into(),
        link: "Unknown".into(),
        subnet: subnet.to_string(),
        gateway: config.gateway,
        members,
    })
}

async fn inspect(name: &str, path: &Path) -> Option<Bridge> {
    let socket = UnixStream::connect(path).await.ok()?;
    let (mut client, connection) = http1::handshake(TokioIo::new(socket)).await.ok()?;
    // Dropping this set cancels the HTTP driver on all exits, including timeout.
    let mut driver = JoinSet::new();
    driver.spawn(connection);
    let request = Request::get(format!("/networks/{name}"))
        .header("Host", "localhost")
        .header("Connection", "close")
        .body(Empty::<Bytes>::new())
        .ok()?;
    let response = client.send_request(request).await.ok()?;
    match response.status() {
        StatusCode::NOT_FOUND => Some(Bridge::Missing { name: name.into() }),
        StatusCode::OK => {
            let body = Limited::new(response.into_body(), 1024 * 1024)
                .collect()
                .await
                .ok()?
                .to_bytes();
            project(name, &body)
        }
        _ => None,
    }
}

/// The channel carries only a fixed request line. Never use its contents as a path.
pub async fn serve(channel: UnixStream, name: &str, path: &Path) -> io::Result<()> {
    let name = network_name(name).ok_or(io::ErrorKind::InvalidInput)?;
    let unavailable = serde_json::to_vec(&Bridge::Unavailable { name: name.into() })?;
    let mut channel = BufReader::new(channel);
    let mut request = Vec::new();
    loop {
        request.clear();
        (&mut channel)
            .take(32)
            .read_until(b'\n', &mut request)
            .await?;
        if request.is_empty() {
            return Ok(());
        }
        if !request.ends_with(b"\n") {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let reply = if request == REQUEST {
            timeout(Duration::from_secs(2), inspect(name, path))
                .await
                .ok()
                .flatten()
        } else {
            None
        };
        let bytes = reply
            .map(|bridge| serde_json::to_vec(&bridge))
            .transpose()?;
        let data = bytes
            .as_deref()
            .filter(|v| v.len() < RESPONSE_LIMIT)
            .unwrap_or(&unavailable);
        channel.write_all(data).await?;
        channel.write_all(b"\n").await?;
    }
}
