//! Bounded, process-local route outcomes. Never store a request URI, credentials or client identity.
use serde::Serialize;
use std::{collections::VecDeque, sync::Mutex, time::SystemTime};

const LIMIT: usize = 500;

pub(crate) struct Attempt<'a> {
    pub source: &'static str,
    pub host: &'a str,
    pub profile: Option<&'a gateway_api::Profile>,
    pub upstream: Option<&'a str>,
}

#[derive(Clone, Serialize)]
pub(crate) struct Row {
    source: &'static str,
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
}

impl History {
    // Drop whole minutes at the left edge, including counts on still-active routes.
    fn advance(&mut self, now: u64) {
        let minute = now / 60;
        if minute == self.minute {
            return;
        }
        if minute < self.minute || minute - self.minute >= DAY_MINUTES {
            self.rows.clear();
        }
        self.minute = minute;
        self.rows.retain_mut(|series| {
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

    fn record(&mut self, attempt: &Attempt<'_>, success: bool, now: u64) {
        self.advance(now);
        let host = safe_host(attempt.host);
        let host = host.strip_suffix('.').unwrap_or(host);
        let profile = attempt.profile.map(|p| p.name.as_str());
        let found = self.rows.iter().position(|series| {
            let row = &series.row;
            row.source == attempt.source
                && row.host.eq_ignore_ascii_case(host)
                && row.profile.as_deref() == profile
                && row.upstream.as_deref() == attempt.upstream
        });
        let mut series = found
            .and_then(|i| self.rows.remove(i))
            .unwrap_or_else(|| Series {
                row: Row {
                    source: attempt.source,
                    host: host.to_ascii_lowercase(),
                    profile: profile.map(str::to_owned),
                    upstream: attempt.upstream.map(str::to_owned),
                    successes: 0,
                    failures: 0,
                    last_seen: now,
                },
                minutes: VecDeque::new(),
            });
        if series.minutes.back().is_none_or(|m| m.start != self.minute) {
            series.minutes.push_back(Minute {
                start: self.minute,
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
        if self.rows.len() == LIMIT {
            self.rows.pop_back();
        }
        self.rows.push_front(series);
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[derive(Default)]
pub(crate) struct Analytics {
    history: Mutex<History>,
    pub quality: crate::quality::Quality,
}

impl Analytics {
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

    pub fn clear(&self) {
        self.history.lock().unwrap().rows.clear();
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
    fn expire_old_minutes_even_on_active_routes_and_while_idle() {
        let mut history = History::default();
        let route = Attempt {
            host: "work.test",
            source: "VPN",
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
        let row = &history.rows[1].row;
        assert_eq!(
            (row.successes, row.failures, row.last_seen),
            (0, 1, day + 60)
        );
        history.advance(2 * day + 60);
        assert!(history.rows.is_empty());
        history.record(&route, true, day * 3);
        history.advance(day * 2);
        assert!(history.rows.is_empty());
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
            domains: vec![],
            upstreams: vec![],
        };
        let mut route = Attempt {
            source: "Published",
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
