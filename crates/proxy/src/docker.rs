//! Volatile counters for admitted Docker peers. Keep raw IPs out of route history.
use crate::analytics::{Attempt, ProxyTraffic};
use serde::Serialize;
use serde_json::{json, Value};
use std::{
    collections::VecDeque,
    net::Ipv4Addr,
    sync::{Arc, Mutex},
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

#[cfg(test)]
mod tests {
    use super::*;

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
