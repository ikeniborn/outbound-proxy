//! One terminal result per observed connection. Never retain client or destination data.
use crate::analytics::Analytics;
use serde::Serialize;
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{Arc, Mutex},
};
use tokio::time::Instant;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum End {
    Complete,
    ClientIo,
    ClientClosed,
    ExitIo,
    Interrupted,
    Idle,
    Cancelled,
    Admission,
    InvalidRequest,
    Timeout,
    Refused,
    SetupError,
}

// Only the final Secure attempt can contribute to setup_error_details.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SetupFailure {
    DnsNoIpv4,
    DnsNxdomain,
    DnsFailure,
    AddressBlocked,
    TunnelFailed,
    Timeout,
    NoCandidate,
}

// Subdivide the exit_io total without adding a second terminal outcome.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ExitIo {
    Read,
    Write,
    Shutdown,
    TlsEof,
    TlsShutdown,
}

#[derive(Clone, Default, Serialize)]
pub(crate) struct Row {
    source: &'static str,
    upstream: Option<String>,
    direct: bool,
    retry_failures: u64,
    recovered: u64,
    http_errors: u64,
    setup_errors: BTreeMap<End, u64>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    setup_error_details: BTreeMap<SetupFailure, u64>,
    relay: BTreeMap<End, u64>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    exit_io_details: BTreeMap<ExitIo, u64>,
    relay_ms: u64,
}

#[derive(Default)]
pub(crate) struct Quality(Mutex<VecDeque<Row>>);

impl Quality {
    pub fn detailed_rows(&self) -> Vec<Row> {
        self.0.lock().unwrap().iter().cloned().collect()
    }

    // Existing monitoring clients require the original set of fields.
    pub fn rows(&self) -> Vec<Row> {
        let mut rows = self.detailed_rows();
        for row in &mut rows {
            row.setup_error_details.clear();
            row.exit_io_details.clear();
        }
        rows
    }

    pub fn clear(&self) {
        self.0.lock().unwrap().clear();
    }

    fn update(&self, source: &'static str, state: &State, update: impl FnOnce(&mut Row)) {
        let mut rows = self.0.lock().unwrap();
        let mut row = rows
            .iter()
            .position(|r| {
                r.source == source && r.upstream == state.upstream && r.direct == state.direct
            })
            .and_then(|i| rows.remove(i))
            .unwrap_or_else(|| Row {
                source,
                upstream: state.upstream.clone(),
                direct: state.direct,
                ..Row::default()
            });
        update(&mut row);
        rows.push_front(row);
        rows.truncate(500);
    }
}

#[derive(Default)]
struct State {
    upstream: Option<String>,
    direct: bool,
    retried: bool,
    started: Option<Instant>,
    http_error: bool,
    end: Option<End>,
    exit_io: Option<ExitIo>,
    setup_failure: Option<SetupFailure>,
}

// The HTTP service and its enclosing timer share this state. No lock spans an await.
pub(crate) struct Observation {
    analytics: Arc<Analytics>,
    pub docker: Option<crate::docker::Connection>,
    source: &'static str,
    state: Mutex<State>,
}

impl Observation {
    pub fn new(analytics: &Arc<Analytics>, source: &'static str) -> Self {
        Self {
            analytics: analytics.clone(),
            docker: None,
            source,
            state: Mutex::default(),
        }
    }

    pub fn proxy_traffic(&self) -> impl Iterator<Item = &crate::analytics::ProxyTraffic> {
        // The private failover listener and WireGuard share the client I/O path.
        matches!(self.source, "Published" | "Docker" | "Secure")
            .then_some(&self.analytics.proxy_traffic)
            .into_iter()
            .chain(self.docker.as_ref().map(|connection| connection.traffic()))
    }

    pub fn select(&self, upstream: Option<&str>) {
        let mut state = self.state.lock().unwrap();
        if state.upstream.is_some() {
            self.analytics
                .quality
                .update(self.source, &state, |row| row.retry_failures += 1);
            state.retried = true;
        }
        state.direct = upstream.is_none();
        state.upstream = upstream.map(str::to_owned);
    }

    pub fn established(&self, http_error: bool) {
        let mut state = self.state.lock().unwrap();
        state.started = Some(Instant::now());
        state.http_error = http_error;
    }

    // Record the failing client operation before a bidirectional copy loses its side.
    pub fn client_result<T>(
        &self,
        result: std::task::Poll<std::io::Result<T>>,
    ) -> std::task::Poll<std::io::Result<T>> {
        if matches!(result, std::task::Poll::Ready(Err(_))) {
            self.end(End::ClientIo);
        }
        result
    }

    pub fn setup_failed(&self, failure: SetupFailure) {
        let mut state = self.state.lock().unwrap();
        if state.end.is_none() {
            state.end = Some(End::SetupError);
            state.setup_failure = Some(failure);
        }
    }

    pub fn exit_io(&self, operation: Option<ExitIo>) {
        let mut state = self.state.lock().unwrap();
        if state.end.is_none() {
            state.end = Some(End::ExitIo);
            state.exit_io = operation;
        }
    }

    pub fn end(&self, reason: End) {
        self.state.lock().unwrap().end.get_or_insert(reason);
    }
}

impl Drop for Observation {
    fn drop(&mut self) {
        if self.source.is_empty() {
            return; // Private probe.
        }
        let state = self.state.get_mut().unwrap();
        let end = state.end.unwrap_or(End::Cancelled);
        self.analytics.quality.update(self.source, state, |row| {
            if let Some(started) = state.started {
                *row.relay.entry(end).or_default() += 1;
                if let Some(operation) = state.exit_io {
                    *row.exit_io_details.entry(operation).or_default() += 1;
                }
                row.recovered += u64::from(state.retried);
                row.http_errors += u64::from(state.http_error);
                row.relay_ms += started.elapsed().as_millis() as u64;
            } else {
                let end = if end == End::Complete {
                    End::InvalidRequest
                } else {
                    end
                };
                *row.setup_errors.entry(end).or_default() += 1;
                if let Some(detail) = state.setup_failure {
                    *row.setup_error_details.entry(detail).or_default() += 1;
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_detail_never_replaces_an_earlier_end_or_counts_twice() {
        let analytics = Arc::new(Analytics::default());
        for first in [Some(End::ClientIo), None] {
            let transfer = Observation::new(&analytics, "VPN");
            transfer.select(Some("test"));
            transfer.established(false);
            if let Some(reason) = first {
                transfer.end(reason);
            }
            transfer.exit_io(Some(ExitIo::Read));
            transfer.exit_io(Some(ExitIo::Write));
            transfer.end(End::ExitIo);
        }
        let summary = serde_json::to_value(analytics.quality.rows()).unwrap();
        assert!(summary[0].get("exit_io_details").is_none());
        let rows = serde_json::to_value(analytics.quality.detailed_rows()).unwrap();
        assert_eq!(summary[0]["relay"], rows[0]["relay"]);
        assert_eq!(
            rows[0]["relay"],
            serde_json::json!({"client_io":1,"exit_io":1})
        );
        assert_eq!(rows[0]["exit_io_details"], serde_json::json!({"read":1}));
        analytics.quality.clear();
        assert!(analytics.quality.rows().is_empty());
    }

    #[test]
    fn quality_bounds_exits_and_keeps_unassigned_direct_and_probes_separate() {
        let analytics = Arc::new(Analytics::default());
        for i in 0..501 {
            let session = Observation::new(&analytics, "Published");
            session.select(Some(&i.to_string()));
            session.end(End::SetupError);
        }
        let direct = Observation::new(&analytics, "Published");
        direct.select(None);
        direct.established(true);
        direct.end(End::Complete);
        drop(direct);
        Observation::new(&analytics, "Published").end(End::Admission);
        Observation::new(&analytics, "").end(End::Timeout);
        let rows = analytics.quality.rows();
        assert_eq!(rows.len(), 500);
        assert!(rows[0].upstream.is_none() && !rows[0].direct);
        assert_eq!(rows[0].setup_errors[&End::Admission], 1);
        assert!(rows[1].direct);
        assert_eq!(rows[1].http_errors, 1);
        assert_eq!(rows[1].relay[&End::Complete], 1);
        assert_eq!(rows.last().unwrap().upstream.as_deref(), Some("3"));
    }

    #[tokio::test(start_paused = true)]
    async fn one_final_result_after_retry_and_cancellation() {
        let analytics = Arc::new(Analytics::default());
        let session = Observation::new(&analytics, "VPN");
        session.select(Some("a"));
        session.select(Some("b"));
        session.established(false);
        tokio::time::advance(std::time::Duration::from_secs(3)).await;
        drop(session);
        let rows = serde_json::to_value(analytics.quality.rows()).unwrap();
        assert_eq!(rows[1]["retry_failures"], 1);
        assert_eq!(rows[1]["setup_errors"], serde_json::json!({}));
        assert_eq!(rows[0]["recovered"], 1);
        assert_eq!(rows[0]["relay"]["cancelled"], 1);
        assert_eq!(rows[0]["relay_ms"], 3000);
        analytics.clear();
        assert!(analytics.quality.rows().is_empty());
    }
}
