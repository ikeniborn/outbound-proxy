//! Volatile counters for admitted Docker peers. Keep raw IPs out of route history.
use crate::analytics::{Attempt, ProxyTraffic};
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
    let mut data: Snapshot = crate::strict_json(&raw)?;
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

pub(crate) async fn label_clients(traffic: &mut Value, network: String) {
    let listener = traffic["listener"].clone();
    if listener.is_null() || traffic["clients"].as_array().is_none_or(Vec::is_empty) {
        return;
    }
    let Ok(Some(data)) = tokio::task::spawn_blocking(move || {
        snapshot(
            Path::new("/run/op-inventory/clients.json"),
            &network,
            &listener,
        )
    })
    .await
    else {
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
