//! Bounded, process-local route outcomes. Never store a request URI, credentials or client IP.
use serde::Serialize;
use std::{
    collections::VecDeque,
    hash::{BuildHasher, RandomState},
    net::IpAddr,
    sync::{atomic::AtomicU64, Mutex},
    time::SystemTime,
};

const LIMIT: usize = 500;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Client {
    Vpn(u64),
    Published(#[serde(serialize_with = "alias")] u64),
    Docker(#[serde(serialize_with = "alias")] u64),
    Account(#[serde(serialize_with = "alias")] u64),
    Device(#[serde(serialize_with = "alias")] u64),
}

// Keep all 64 bits when the browser parses JSON.
fn alias<S: serde::Serializer>(hash: &u64, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_str(&format_args!("{hash:016x}"))
}

pub(crate) struct Attempt<'a> {
    pub source: &'static str,
    pub client: Option<Client>,
    pub host: &'a str,
    pub profile: Option<&'a gateway_api::Profile>,
    pub upstream: Option<&'a str>,
}

#[derive(Clone, Serialize)]
pub(crate) struct Row {
    source: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client: Option<Client>,
    // Only populated on the authenticated response copy.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    host: String,
    profile: Option<String>,
    upstream: Option<String>,
    successes: u64,
    failures: u64,
    last_seen: u64,
}

const DAY_MINUTES: u64 = 24 * 60;

#[derive(Default)]
struct Minute {
    start: u64,
    successes: u64,
    failures: u64,
}

struct Series {
    row: Row,
    minutes: VecDeque<Minute>,
}

#[derive(Default)]
struct History {
    minute: u64,
    rows: VecDeque<Series>,
    clients: VecDeque<Series>,
}

impl History {
    // Drop whole minutes at the left edge, including counts on still-active routes.
    fn advance(&mut self, now: u64) {
        let minute = now / 60;
        if minute == self.minute {
            return;
        }
        let reset = minute < self.minute || minute - self.minute >= DAY_MINUTES;
        self.minute = minute;
        for rows in [&mut self.rows, &mut self.clients] {
            if reset {
                rows.clear();
                continue;
            }
            rows.retain_mut(|series| {
                while series
                    .minutes
                    .front()
                    .is_some_and(|m| m.start + DAY_MINUTES <= minute)
                {
                    let expired = series.minutes.pop_front().unwrap();
                    series.row.successes -= expired.successes;
                    series.row.failures -= expired.failures;
                }
                !series.minutes.is_empty()
            });
        }
    }

    fn record(&mut self, attempt: &Attempt<'_>, success: bool, now: u64) {
        self.advance(now);
        Self::add(&mut self.rows, attempt, None, success, now);
        // Client churn cannot evict aggregate routes.
        if matches!(attempt.source, "VPN" | "Published" | "Docker" | "Secure") {
            Self::add(&mut self.clients, attempt, attempt.client, success, now);
        }
    }

    fn add(
        rows: &mut VecDeque<Series>,
        attempt: &Attempt<'_>,
        client: Option<Client>,
        success: bool,
        now: u64,
    ) {
        let minute = now / 60;
        let host = safe_host(attempt.host);
        let host = host.strip_suffix('.').unwrap_or(host);
        let profile = attempt.profile.map(|p| p.name.as_str());
        let found = rows.iter().position(|series| {
            let row = &series.row;
            row.source == attempt.source
                && row.client == client
                && row.host.eq_ignore_ascii_case(host)
                && row.profile.as_deref() == profile
                && row.upstream.as_deref() == attempt.upstream
        });
        let mut series = found
            .and_then(|i| rows.remove(i))
            .unwrap_or_else(|| Series {
                row: Row {
                    source: attempt.source,
                    client,
                    label: None,
                    host: host.to_ascii_lowercase(),
                    profile: profile.map(str::to_owned),
                    upstream: attempt.upstream.map(str::to_owned),
                    successes: 0,
                    failures: 0,
                    last_seen: now,
                },
                minutes: VecDeque::new(),
            });
        if series.minutes.back().is_none_or(|m| m.start != minute) {
            series.minutes.push_back(Minute {
                start: minute,
                ..Minute::default()
            });
        }
        let current = series.minutes.back_mut().unwrap();
        if success {
            current.successes += 1;
            series.row.successes += 1;
        } else {
            current.failures += 1;
            series.row.failures += 1;
        }
        series.row.last_seen = now;
        if rows.len() == LIMIT {
            rows.pop_back();
        }
        rows.push_front(series);
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

// Process totals survive catalog changes and clearing the route history.
#[derive(Default, Serialize)]
pub(crate) struct ProxyTraffic {
    pub rx_bytes: AtomicU64,
    pub tx_bytes: AtomicU64,
}

#[derive(Default)]
pub(crate) struct Analytics {
    history: Mutex<History>,
    aliases: RandomState,
    pub quality: crate::quality::Quality,
    pub proxy_traffic: ProxyTraffic,
}

impl Analytics {
    // A per-instance random seed groups equal source addresses only for this process.
    pub fn published(&self, ip: IpAddr) -> Client {
        Client::Published(self.aliases.hash_one(ip.to_canonical()))
    }

    pub fn docker(&self, ip: IpAddr) -> Client {
        Client::Docker(self.aliases.hash_one(("docker", ip.to_canonical())))
    }

    pub fn device(&self, leaf: &[u8]) -> Client {
        Client::Device(self.aliases.hash_one(("device", leaf)))
    }

    pub fn account(&self, grant: u64) -> Client {
        Client::Account(self.aliases.hash_one(("password", grant)))
    }

    pub fn record(&self, attempt: &Attempt<'_>, success: bool) {
        self.history.lock().unwrap().record(attempt, success, now());
    }

    pub fn rows(&self) -> Vec<Row> {
        let mut history = self.history.lock().unwrap();
        history.advance(now());
        history
            .rows
            .iter()
            .map(|series| series.row.clone())
            .collect()
    }

    pub fn clients(&self) -> Vec<Row> {
        let mut history = self.history.lock().unwrap();
        history.advance(now());
        history
            .clients
            .iter()
            .map(|series| series.row.clone())
            .collect()
    }

    pub fn clear(&self) {
        *self.history.lock().unwrap() = History::default();
        self.quality.clear();
    }

    pub async fn expire_idle(&self) {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(60 - now() % 60)).await;
            self.history.lock().unwrap().advance(now());
        }
    }
}

pub(crate) fn safe_host(host: &str) -> &str {
    if host.len() <= 254
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        host
    } else {
        ""
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_limit_does_not_displace_totals_or_expose_source_addresses() {
        let stats = Analytics::default();
        let mut attempt = Attempt {
            source: "VPN",
            host: "",
            profile: None,
            upstream: Some("selected"),
            client: None,
        };
        for id in 1..=LIMIT as u64 + 1 {
            attempt.client = Some(Client::Vpn(id));
            stats.record(&attempt, true);
        }
        let totals = serde_json::to_value(stats.rows()).unwrap();
        assert_eq!(totals[0]["successes"], LIMIT + 1);
        assert!(totals[0].get("client").is_none());
        let details = serde_json::to_value(stats.clients()).unwrap();
        assert_eq!(details.as_array().unwrap().len(), LIMIT);
        assert_eq!(details[0]["client"]["vpn"], LIMIT + 1);
        assert_eq!(details[LIMIT - 1]["client"]["vpn"], 2);
        assert_eq!(details[0]["host"], "");
        stats.clear();
        assert!(stats.clients().is_empty() && stats.rows().is_empty());

        attempt.source = "Published";
        attempt.host = "name.test";
        for ip in ["192.0.2.1", "192.0.2.1", "192.0.2.2"] {
            attempt.client = Some(stats.published(ip.parse().unwrap()));
            stats.record(&attempt, false);
        }
        let details = serde_json::to_value(stats.clients()).unwrap();
        assert_eq!(details.as_array().unwrap().len(), 2);
        assert_eq!(details[1]["failures"], 2);
        assert_ne!(
            details[1]["client"]["published"],
            details[0]["client"]["published"]
        );
        assert!(!details.to_string().contains("192.0.2."));
        assert_eq!(stats.rows()[0].failures, 3);
    }

    #[test]
    fn expire_old_minutes_even_on_active_routes_and_while_idle() {
        let mut history = History::default();
        let route = Attempt {
            host: "work.test",
            source: "VPN",
            client: Some(Client::Vpn(7)),
            profile: None,
            upstream: Some("selected"),
        };
        let day = 24 * 60 * 60;
        history.record(&route, true, day);
        history.record(&route, true, day + 1);
        history.record(&route, false, day + 60);
        history.record(
            &Attempt {
                host: "free.test",
                ..route
            },
            true,
            day + 60,
        );
        history.advance(2 * day - 1);
        assert_eq!(history.rows[1].row.successes, 2);
        history.advance(2 * day);
        assert_eq!(history.clients[1].row.successes, 0);
        let row = &history.rows[1].row;
        assert_eq!(
            (row.successes, row.failures, row.last_seen),
            (0, 1, day + 60)
        );
        history.advance(2 * day + 60);
        assert!(history.rows.is_empty() && history.clients.is_empty());
        history.record(&route, true, day * 3);
        history.advance(day * 2);
        assert!(history.rows.is_empty() && history.clients.is_empty());
    }

    #[test]
    fn separate_actual_paths_and_evict_least_recently_used_without_retaining_private_input() {
        let stats = Analytics::default();
        let profile = gateway_api::Profile {
            disabled: false,
            member_dns: Default::default(),
            check_domain: "example.com".into(),
            dns: None,
            name: "work".into(),
            countries: vec![],
            subnets: vec![],
            domains: vec![],
            upstreams: vec![],
        };
        let mut route = Attempt {
            source: "Published",
            client: None,
            host: "API.Example.org.",
            profile: None,
            upstream: None,
        };
        stats.record(&route, true);
        route.host = "api.example.org";
        stats.record(&route, false);
        route.source = "Docker";
        stats.record(&route, true);
        route.profile = Some(&profile);
        stats.record(&route, false);
        route.upstream = Some("backup");
        stats.record(&route, true);
        route.host = "user:private@example.org/path?query";
        stats.record(&route, false);
        let rows = stats.rows();
        assert_eq!(rows.len(), 5);
        assert!(rows[0].host.is_empty());
        assert_eq!((rows[4].successes, rows[4].failures), (1, 1));
        assert_eq!(rows[4].host, "api.example.org");
        assert!(!serde_json::to_string(&rows).unwrap().contains("private"));
        stats.clear();
        let add = |i| {
            stats.record(
                &Attempt {
                    host: &format!("{i}.example.org"),
                    ..route
                },
                true,
            )
        };
        for i in 0..LIMIT {
            add(i);
        }
        add(0);
        add(LIMIT);
        let rows = stats.rows();
        assert_eq!(rows.len(), LIMIT);
        assert_eq!(rows[1].successes, 2);
        assert!(!rows.iter().any(|row| row.host == "1.example.org"));
    }
}
