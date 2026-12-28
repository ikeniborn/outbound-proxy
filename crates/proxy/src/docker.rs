//! Volatile counters for admitted Docker peers. Keep raw IPs out of route history.
use crate::{
    analytics::{Analytics, Attempt, Client, ProxyTraffic, Row},
    network::Inventory,
};
use serde::Serialize;
use serde_json::{json, Value};
use std::{
    collections::{HashMap, VecDeque},
    fs::OpenOptions,
    io::Read,
    net::Ipv4Addr,
    os::unix::fs::OpenOptionsExt,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

const LIMIT: usize = 500;

struct Peer {
    ip: Ipv4Addr,
    last: Mutex<Last>,
    traffic: ProxyTraffic,
}

#[derive(Default)]
struct Last {
    sequence: u64,
    method: Option<&'static str>,
    route: Option<Route>,
}

#[derive(Serialize)]
struct Route {
    profile: Option<String>,
    upstream: Option<String>,
}

#[derive(Default)]
pub(crate) struct Clients(Mutex<VecDeque<Arc<Peer>>>);

// Only the table and one handle per admitted connection own a peer.
// Dropping the future releases its handle even on a listener restart.
pub(crate) struct Connection(Arc<Peer>);

impl Connection {
    pub fn traffic(&self) -> &ProxyTraffic {
        &self.0.traffic
    }

    pub fn request(&self, connect: bool) -> u64 {
        let mut last = self.0.last.lock().unwrap();
        last.sequence += 1;
        last.method = Some(if connect { "CONNECT" } else { "HTTP" });
        last.route = None;
        last.sequence
    }

    // An earlier connection from this IP can finish after a later request.
    pub fn routed(&self, sequence: u64, attempt: &Attempt<'_>) {
        let mut last = self.0.last.lock().unwrap();
        if last.sequence == sequence {
            last.route = Some(Route {
                profile: attempt.profile.map(|profile| profile.name.clone()),
                upstream: attempt.upstream.map(str::to_owned),
            });
        }
    }
}

impl Clients {
    pub fn open(&self, ip: Ipv4Addr) -> Option<Connection> {
        let mut clients = self.0.lock().unwrap();
        let peer = if let Some(index) = clients.iter().position(|c| c.ip == ip) {
            clients.remove(index)?
        } else {
            if clients.len() == LIMIT {
                let idle = clients.iter().position(|c| Arc::strong_count(c) == 1)?;
                clients.remove(idle);
            }
            Arc::new(Peer {
                ip,
                last: Mutex::default(),
                traffic: ProxyTraffic::default(),
            })
        };
        clients.push_back(peer.clone());
        Some(Connection(peer))
    }

    pub fn rows(&self) -> Vec<Value> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .rev()
            .map(|c| {
                let last = c.last.lock().unwrap();
                json!({
                    "ip": c.ip,
                    "active": Arc::strong_count(c) - 1,
                    "method": last.method,
                    "route": last.route,
                    "rx_bytes": c.traffic.rx_bytes,
                    "tx_bytes": c.traffic.tx_bytes,
                })
            })
            .collect()
    }
}

// This optional host projection is display-only. Never resolve client IPs via DNS.
#[derive(serde::Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    network: String,
    subnet: String,
    gateway: Ipv4Addr,
    members: HashMap<Ipv4Addr, String>,
}

fn snapshot(path: &Path, network: &str, listener: &Value) -> Option<Snapshot> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.modified().ok()?.elapsed().ok()? > Duration::from_secs(30) {
        return None;
    }
    let mut raw = Vec::new();
    file.take(inventory::RESPONSE_LIMIT as u64 + 1)
        .read_to_end(&mut raw)
        .ok()?;
    if raw.len() > inventory::RESPONSE_LIMIT {
        return None;
    }
    checked(crate::strict_json(&raw)?, network, listener)
}

fn checked(mut data: Snapshot, network: &str, listener: &Value) -> Option<Snapshot> {
    let own = listener["ip"].as_str()?.parse::<Ipv4Addr>().ok()?;
    let subnet = data.subnet.parse::<ipnet::Ipv4Net>().ok()?;
    data.members.remove(&own)?;
    if data.network != network
        || data.subnet != listener["subnet"].as_str()?
        || !subnet.contains(&data.gateway)
        || data.gateway == own
        || data.members.iter().any(|(ip, name)| {
            !subnet.contains(ip) || *ip == data.gateway || inventory::network_name(name).is_none()
        })
    {
        return None;
    }
    Some(data)
}

async fn host_snapshot(network: String, listener: Value) -> Option<Snapshot> {
    tokio::task::spawn_blocking(move || {
        snapshot(
            Path::new("/run/op-inventory/clients.json"),
            &network,
            &listener,
        )
    })
    .await
    .ok()?
}

async fn membership(
    inventory: Option<&Inventory>,
    network: &str,
    listener: &Value,
) -> Option<Snapshot> {
    // When configured, the live helper is authoritative even if it cannot answer.
    let Some(inventory) = inventory else {
        return host_snapshot(network.to_owned(), listener.clone()).await;
    };
    let inventory::Bridge::Present {
        name,
        subnet,
        gateway,
        members,
        ..
    } = inventory.status(network).await?
    else {
        return None;
    };
    let mut data = Snapshot {
        network: name,
        subnet,
        gateway,
        members: HashMap::new(),
    };
    for member in members {
        if data.members.insert(member.ip, member.name).is_some() {
            return None;
        }
    }
    checked(data, network, listener)
}

pub(crate) async fn label_routes(
    stats: &Analytics,
    rows: &mut [Row],
    inventory: Option<&Inventory>,
    network: &str,
    listener: &Value,
) {
    if listener.is_null()
        || !rows
            .iter()
            .any(|row| matches!(row.client, Some(Client::Docker(_))))
    {
        return;
    }
    let Some(data) = membership(inventory, network, listener).await else {
        return;
    };
    // Spaces are not valid in member names, so this gateway label is unambiguous.
    let mut labels = HashMap::new();
    labels.insert(stats.docker(data.gateway.into()), Some("Bridge gateway"));
    for (ip, name) in &data.members {
        labels
            .entry(stats.docker((*ip).into()))
            .and_modify(|label| *label = None)
            .or_insert(Some(name));
    }
    for row in rows {
        if let Some(client @ Client::Docker(_)) = row.client {
            row.label = labels.get(&client).copied().flatten().map(str::to_owned);
        }
    }
}

pub(crate) async fn label_clients(traffic: &mut Value, network: String) {
    let listener = traffic["listener"].clone();
    if listener.is_null() || traffic["clients"].as_array().is_none_or(Vec::is_empty) {
        return;
    }
    let Some(data) = host_snapshot(network, listener).await else {
        return;
    };
    for peer in traffic["clients"].as_array_mut().unwrap() {
        let Some(ip) = peer["ip"].as_str().and_then(|s| s.parse::<Ipv4Addr>().ok()) else {
            continue;
        };
        if ip == data.gateway {
            peer["gateway"] = json!(true);
        } else if let Some(name) = data.members.get(&ip) {
            peer["name"] = json!(name);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn analytics_uses_only_current_unambiguous_members_without_retaining_names() {
        use tokio::{io::AsyncWriteExt, net::UnixStream};
        let stats = Analytics::default();
        for ip in ["172.29.241.8", "172.29.241.1", "172.29.241.9"] {
            stats.record(
                &Attempt {
                    source: "Docker",
                    host: "example.org",
                    profile: None,
                    upstream: None,
                    client: Some(stats.docker(ip.parse().unwrap())),
                },
                true,
            );
        }
        let listener = json!({"subnet":"172.29.241.0/28","ip":"172.29.241.2"});
        let (client, mut server) = UnixStream::pair().unwrap();
        let inventory = Inventory::new(client);
        for name in ["first", "replacement", "conflict"] {
            let mut members = vec![
                json!({"ip":"172.29.241.2","name":"proxy"}),
                json!({"ip":"172.29.241.8","name":name}),
            ];
            if name == "conflict" {
                members.push(json!({"ip":"172.29.241.8","name":"duplicate"}));
            }
            let bridge = json!({"status":"present","name":"site","interface":"site","link":"Unknown",
                "subnet":"172.29.241.0/28","gateway":"172.29.241.1","members":members});
            let mut rows = stats.clients();
            server
                .write_all(format!("{bridge}\n").as_bytes())
                .await
                .unwrap();
            label_routes(&stats, &mut rows, Some(&inventory), "site", &listener).await;
            let label = |ip: &str| {
                rows.iter()
                    .find(|r| r.client == Some(stats.docker(ip.parse().unwrap())))
                    .unwrap()
                    .label
                    .as_deref()
            };
            assert_eq!(label("172.29.241.8"), (name != "conflict").then_some(name));
            assert_eq!(
                label("172.29.241.1"),
                (name != "conflict").then_some("Bridge gateway")
            );
            assert_eq!(label("172.29.241.9"), None);
            assert!(!json!(rows).to_string().contains("172.29."));
            assert!(stats.clients().iter().all(|row| row.label.is_none()));
            assert!(stats.rows().iter().all(|row| row.label.is_none()));
        }
    }

    #[test]
    fn host_snapshot_requires_a_fresh_matching_bridge_and_unambiguous_ips() {
        use std::{
            fs,
            time::{Duration, SystemTime},
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("clients.json");
        let listener = json!({"subnet":"172.29.241.0/28","ip":"172.29.241.2"});
        let data = json!({"network":"site","subnet":"172.29.241.0/28","gateway":"172.29.241.1",
            "members":{"172.29.241.2":"proxy","172.29.241.8":"peer-a"}});
        let read = || snapshot(&path, "site", &listener);
        assert!(read().is_none());
        fs::write(&path, data.to_string()).unwrap();
        let names = read().unwrap();
        assert_eq!(names.members.len(), 1);
        assert_eq!(names.members[&Ipv4Addr::new(172, 29, 241, 8)], "peer-a");
        assert!(snapshot(&path, "different", &listener).is_none());
        for (key, value) in [
            ("subnet", json!("172.29.241.0/24")),
            ("gateway", json!("192.168.10.1")),
            ("members", json!({"172.29.241.8":"peer-a"})),
            (
                "members",
                json!({"172.29.241.2":"proxy","172.29.241.1":"peer-a"}),
            ),
            (
                "members",
                json!({"172.29.241.2":"proxy","10.0.0.9":"peer-a"}),
            ),
            (
                "members",
                json!({"172.29.241.2":"proxy","172.29.241.8":"<not-a-name>"}),
            ),
        ] {
            let mut bad = data.clone();
            bad[key] = value;
            fs::write(&path, bad.to_string()).unwrap();
            assert!(read().is_none(), "{key}");
        }
        fs::write(&path, data.to_string()).unwrap();
        fs::File::open(&path)
            .unwrap()
            .set_modified(SystemTime::now() - Duration::from_secs(31))
            .unwrap();
        assert!(read().is_none());
    }

    #[test]
    fn docker_clients_share_counters_and_keep_live_peers_at_capacity() {
        let clients = Clients::default();
        let addr = Ipv4Addr::LOCALHOST;
        let first = clients.open(addr).unwrap();
        let second = clients.open(addr).unwrap();
        assert!(std::ptr::eq(first.traffic(), second.traffic()));
        let earlier = first.request(false);
        assert_eq!(clients.rows()[0]["method"], "HTTP");
        assert_eq!(clients.rows()[0]["active"], 2);
        let latest = second.request(true);
        let mut actual = Attempt {
            source: "Docker",
            client: None,
            host: "private.example",
            profile: None,
            upstream: None,
        };
        second.routed(latest, &actual);
        actual.upstream = Some("old");
        first.routed(earlier, &actual);
        assert_eq!(
            clients.rows()[0]["route"],
            json!({"profile":null,"upstream":null})
        );
        drop(second);
        for id in 1..=LIMIT as u32 {
            drop(clients.open(id.into()).unwrap());
        }
        let rows = clients.rows();
        assert_eq!(rows.len(), LIMIT);
        assert_eq!(rows[LIMIT - 1]["ip"], addr.to_string());
        assert_eq!(rows[LIMIT - 1]["method"], "CONNECT");
        assert_eq!(rows[LIMIT - 1]["active"], 1);
        drop(first);
        assert_eq!(clients.rows()[LIMIT - 1]["active"], 0);
    }
}
