//! Panel measurements also inform profile admission. They never change the saved selection.

use crate::{
    catalog::{parse_uri, Entry, State},
    transport::{Transport, SETUP},
    Error,
};
use serde::Serialize;
use std::{
    collections::HashMap,
    future::Future,
    io,
    net::SocketAddr,
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};
use tokio::{
    net::{lookup_host, TcpStream},
    process::Command,
    sync::{watch, Notify},
    time::{sleep_until, timeout, Instant},
};

const HOUR: u64 = 3600;
const PROFILE_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const PROFILE_RETRY_DELAY: Duration = Duration::from_secs(3);

pub fn next_due(now: u64, due: u64) -> u64 {
    if now < due {
        due
    } else {
        now + HOUR
    }
}

#[derive(Serialize, Clone, Copy, Debug)]
#[serde(rename_all = "lowercase")]
enum Signal {
    Failed,
    Timeout,
    #[serde(untagged)]
    Milliseconds(f64),
}

impl Signal {
    fn elapsed(duration: Duration) -> Self {
        Self::Milliseconds((duration.as_secs_f64() * 1_000_000.).round() / 1000.)
    }

    fn failure(error: io::Error) -> Self {
        if error.kind() == io::ErrorKind::TimedOut {
            Self::Timeout
        } else {
            Self::Failed
        }
    }
}

#[derive(Serialize, Clone, Copy)]
struct Health {
    tcp: Signal,
    connect: Signal,
    icmp: Option<Signal>,
}

async fn dial<I, F>(
    addresses: impl Future<Output = io::Result<I>>,
    mut connect: impl FnMut(SocketAddr) -> F,
) -> Result<(TcpStream, Duration), Signal>
where
    I: IntoIterator<Item = SocketAddr>,
    F: Future<Output = io::Result<TcpStream>>,
{
    let addresses = addresses.await.map_err(Signal::failure)?;
    let mut last = Signal::Failed;
    for address in addresses {
        let start = Instant::now();
        last = match timeout(Duration::from_secs(5), connect(address)).await {
            Ok(Ok(socket)) => return Ok((socket, start.elapsed())),
            Ok(Err(error)) => Signal::failure(error),
            Err(_) => Signal::Timeout,
        };
    }
    Err(last)
}

async fn ping(mut command: Command, host: &str) -> Option<Signal> {
    command
        .env_clear()
        .env("LC_ALL", "C")
        .args(["-n", "-c", "1", host])
        .kill_on_drop(true);
    let output = match timeout(Duration::from_secs(3), command.output()).await {
        Ok(result) => result.ok()?,
        Err(_) => return Some(Signal::Timeout),
    };
    if !output.status.success() {
        return None;
    }
    let text = std::str::from_utf8(&output.stdout).ok()?;
    let value = text
        .split_once("time=")?
        .1
        .split_once(" ms")?
        .0
        .parse::<f64>()
        .ok()?;
    (value.is_finite() && value >= 0.).then_some(Signal::Milliseconds(value))
}

async fn observe<F>(
    tcp: Result<(TcpStream, Duration), Signal>,
    host: &str,
    connect: impl FnOnce(TcpStream) -> F,
    command: Command,
) -> Health
where
    F: Future<Output = Result<Duration, Error>>,
{
    let (tcp, connect, peer) = match tcp {
        Ok((socket, elapsed)) => {
            let peer = socket.peer_addr().ok().map(|addr| addr.ip().to_string());
            let tunnel = match connect(socket).await {
                Ok(duration) => Signal::elapsed(duration),
                Err(Error::Timeout) => Signal::Timeout,
                Err(_) => Signal::Failed,
            };
            (Signal::elapsed(elapsed), tunnel, peer)
        }
        Err(error) => (error, Signal::Failed, None),
    };
    let icmp = ping(command, peer.as_deref().unwrap_or(host)).await;
    Health { tcp, connect, icmp }
}

// Each measurement owns one immutable endpoint and its effective check settings.
// A profile lookup must never retry through another member.
pub struct Target {
    pub entry: Entry,
    profile: Option<ProbeProfile>,
}

struct ProbeProfile {
    name: String,
    domain: String,
    policy: Arc<gateway_api::Policy>,
}

impl From<Entry> for Target {
    fn from(entry: Entry) -> Self {
        Self {
            entry,
            profile: None,
        }
    }
}

impl Target {
    fn profile<'a>(state: &'a State, entry: &Entry) -> Option<&'a gateway_api::Profile> {
        if !state.routing.enabled {
            return None;
        }
        state
            .routing
            .profiles
            .iter()
            .find(|p| !p.disabled && p.upstreams.contains(&entry.name))
    }

    fn resolver(state: &State, p: &gateway_api::Profile, entry: &Entry) -> gateway_api::DnsRules {
        if p.dns.is_none() && !p.member_dns.contains_key(&entry.name) {
            return state.selected_dns().unwrap_or_default();
        }
        p.dns_for(&entry.name)
    }

    pub(crate) fn matches(&self, state: &State, entry: &Entry) -> bool {
        self.entry.name == entry.name
            && self.entry.uri == entry.uri
            && match (&self.profile, Self::profile(state, entry)) {
                (None, None) => true,
                (Some(old), Some(p)) => {
                    old.name == p.name
                        && old.domain == p.check_domain
                        && Self::resolver(state, p, entry) == self.entry.dns
                }
                _ => false,
            }
    }

    pub(crate) fn new(state: &State, entry: &Entry, policy: &Arc<gateway_api::Policy>) -> Self {
        let mut target = Self::from(entry.clone());
        if let Some(p) = Self::profile(state, entry) {
            // A legacy catalog can still omit the inherited profile policy.
            target.entry.dns = Self::resolver(state, p, entry);
            target.profile = Some(ProbeProfile {
                name: p.name.clone(),
                domain: p.check_domain.clone(),
                policy: policy.clone(),
            });
        }
        target
    }

    pub(crate) async fn probe(
        &self,
        transport: &Transport,
        frontend: Option<SocketAddr>,
    ) -> Result<(), Error> {
        match &self.profile {
            Some(p) => {
                transport
                    .probe_domain(&self.entry, &p.domain, &p.policy, frontend, SETUP)
                    .await
            }
            None => match frontend {
                Some(address) => transport.probe_via(address).await,
                None => transport.probe(&self.entry).await,
            },
        }
    }
}

async fn measure(transport: &Transport, target: &Target, host: &str, port: u16) -> Health {
    let tcp = if target.entry.uri.starts_with("vless://") {
        dial(lookup_host((host, port)), TcpStream::connect).await
    } else {
        dial(crate::upstream_dns::resolve(host, port), TcpStream::connect).await
    };
    observe(
        tcp,
        host,
        |socket| async move {
            let Some(profile) = &target.profile else {
                return transport.measure_connect(&target.entry, socket).await;
            };
            // TCP timing is independent of the DNS and HTTPS round trip.
            drop(socket);
            let start = Instant::now();
            transport
                .probe_domain(
                    &target.entry,
                    &profile.domain,
                    &profile.policy,
                    None,
                    PROFILE_PROBE_TIMEOUT,
                )
                .await?;
            Ok(start.elapsed())
        },
        Command::new("/bin/ping"),
    )
    .await
}

/// Only this projection crosses the panel boundary. A numeric CONNECT means available.
#[derive(Serialize, Clone)]
pub struct Row {
    name: String,
    host: String,
    port: u16,
    checking: bool,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub protocol: &'static str,
    health: Option<Health>,
    #[serde(skip_serializing_if = "Option::is_none")]
    profile: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    check_domain: Option<String>,
}

struct Slot {
    target: Arc<Target>,
    row: Row,
    due: u64,
    retry_at: Option<Instant>,
}

impl Slot {
    fn ready_at(&self, start: Instant) -> Instant {
        match self.retry_at {
            Some(retry) => retry,
            None if self.row.checking => start,
            None => start + Duration::from_secs(self.due),
        }
    }

    fn new(target: &Arc<Target>) -> Self {
        let endpoint = parse_uri(&target.entry.uri).expect("Owner publishes validated entries");
        Self {
            target: target.clone(),
            row: Row {
                name: target.entry.name.clone(),
                profile: target.profile.as_ref().map(|p| p.name.clone()),
                check_domain: target.profile.as_ref().map(|p| p.domain.clone()),
                host: endpoint.host.clone(),
                port: endpoint.port,
                checking: false,
                rx_bytes: 0,
                tx_bytes: 0,
                protocol: if endpoint.vless.is_some() {
                    "VLESS"
                } else {
                    "HTTPS"
                },
                health: None,
            },
            due: 0,
            retry_at: None,
        }
    }
}

#[derive(Clone)]
pub struct Monitor {
    entries: watch::Receiver<Vec<Arc<Target>>>,
    slots: Arc<Mutex<Vec<Slot>>>,
    wake: Arc<Notify>,
    transport: Transport,
}

impl Monitor {
    pub fn new(entries: watch::Receiver<Vec<Arc<Target>>>, transport: Transport) -> Self {
        Self {
            entries,
            slots: Arc::default(),
            wake: Arc::default(),
            transport,
        }
    }

    // Reconcile on reads as well as worker wakeups. A panel read immediately
    // after an edit must never see a result for the previous credentials.
    fn slots(&self) -> MutexGuard<'_, Vec<Slot>> {
        let mut slots = self.slots.lock().unwrap();
        let entries = {
            let entries = self.entries.borrow();
            if slots.len() == entries.len()
                && slots
                    .iter()
                    .zip(entries.iter())
                    .all(|(slot, target)| Arc::ptr_eq(&slot.target, target))
            {
                return slots;
            }
            entries.clone()
        };
        let mut old: HashMap<_, _> = slots
            .drain(..)
            .map(|slot| (slot.row.name.clone(), slot))
            .collect();
        slots.extend(entries.iter().map(|target| {
            old.remove(&target.entry.name)
                .filter(|slot| Arc::ptr_eq(&slot.target, target))
                .unwrap_or_else(|| Slot::new(target))
        }));
        slots
    }

    pub fn request(&self, name: Option<&str>) -> Result<(), Error> {
        let mut slots = self.slots();
        if let Some(name) = name {
            let slot = slots
                .iter_mut()
                .find(|slot| slot.row.name == name)
                .ok_or(Error::UnknownUpstream)?;
            slot.row.checking = true;
        } else {
            for slot in slots.iter_mut() {
                slot.row.checking = true;
            }
        }
        self.wake.notify_one();
        Ok(())
    }

    pub(crate) fn request_profile(&self, name: &str) -> Result<(), Error> {
        let mut slots = self.slots();
        let mut queued = false;
        for slot in slots
            .iter_mut()
            .filter(|s| s.row.profile.as_deref() == Some(name))
        {
            slot.row.checking = true;
            queued = true;
        }
        if !queued {
            return Err(Error::MissingProfile);
        }
        self.wake.notify_one();
        Ok(())
    }

    pub fn snapshot(&self) -> Vec<Row> {
        self.slots()
            .iter()
            .map(|slot| {
                let mut row = slot.row.clone();
                (row.rx_bytes, row.tx_bytes) =
                    self.transport.channels.get(&slot.target.entry).totals();
                row
            })
            .collect()
    }

    /// Spawn once after boot. Aborting this task cancels the active measurement.
    pub async fn run(self) {
        let start = Instant::now();
        let mut updates = self.entries.clone();
        let mut cursor = 0;
        loop {
            let now = Instant::now();
            let (work, next) = {
                let slots = self.slots();
                let next = slots
                    .iter()
                    .map(|slot| slot.ready_at(start))
                    .min()
                    .unwrap_or(now + Duration::from_secs(HOUR));
                // Finish a pass even when earlier rows are requested again.
                let work = slots
                    .iter()
                    .enumerate()
                    .cycle()
                    .skip(cursor)
                    .take(slots.len())
                    .find(|(_, slot)| slot.ready_at(start) <= now)
                    .map(|(index, slot)| {
                        cursor = index + 1;
                        (slot.target.clone(), slot.row.clone())
                    });
                (work, next)
            };
            let Some((target, row)) = work else {
                cursor = 0;
                tokio::select! {
                    changed = updates.changed() => if changed.is_err() { return; },
                    _ = self.wake.notified() => {},
                    _ = sleep_until(next) => {},
                }
                continue;
            };

            let channel = self.transport.channels.get(&target.entry);
            let measurement = measure(&self.transport, &target, &row.host, row.port);
            tokio::pin!(measurement);
            loop {
                // Invalidate outstanding work on removal or edit, even if a
                // subsequent addition reuses the same name and credentials.
                tokio::select! {
                    changed = updates.changed() => {
                        if changed.is_err() { return; }
                        if !self.slots().iter().any(|slot| Arc::ptr_eq(&slot.target, &target)) {
                            break;
                        }
                    }
                    health = &mut measurement => {
                        if let Some(slot) = self.slots().iter_mut().find(|slot| Arc::ptr_eq(&slot.target, &target)) {
                            // Hold the watch read lock until publishing availability. A
                            // concurrent policy edit resets the old observation under its write lock.
                            let live = self.entries.borrow();
                            if !live.iter().any(|item| Arc::ptr_eq(item, &target)) {
                                break;
                            }
                            let available = matches!(health.connect, Signal::Milliseconds(_));
                            if !available && target.profile.is_some() && slot.retry_at.is_none() {
                                // Keep the last result and let other members run during the delay.
                                slot.retry_at = Some(Instant::now() + PROFILE_RETRY_DELAY);
                                slot.row.checking = true;
                                break;
                            }
                            slot.retry_at = None;
                            channel.observed(available);
                            slot.row.health = Some(health);
                            slot.due = next_due(now.duration_since(start).as_secs(), slot.due);
                            if row.checking {
                                slot.row.checking = false;
                            }
                        }
                        break;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::{net::TcpListener, time::sleep};

    #[tokio::test(start_paused = true)]
    async fn tcp_timer_excludes_dns_and_failed_addresses() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let working = listener.local_addr().unwrap();
        let ready = TcpStream::connect(working).await.unwrap();
        let mut socket = Some(ready);
        let slow: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let resolve = async {
            sleep(Duration::from_secs(8)).await;
            Ok([slow, working])
        };
        let start = Instant::now();
        let (_, elapsed) = dial(resolve, |address| {
            let client = (address == working).then(|| socket.take().unwrap());
            async move {
                if let Some(client) = client {
                    sleep(Duration::from_millis(54)).await;
                    Ok(client)
                } else {
                    std::future::pending().await
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(elapsed, Duration::from_millis(54));
        assert_eq!(start.elapsed(), Duration::from_millis(13054));
    }

    #[tokio::test]
    async fn tcp_timeout_still_reports_numeric_icmp() {
        tokio::time::pause();
        let tcp = dial(async { Ok(["127.0.0.1:0".parse().unwrap()]) }, |_| {
            std::future::pending()
        })
        .await;
        tokio::time::resume();
        let mut cmd = Command::new("/bin/echo");
        cmd.arg("64 bytes from localhost: time=7.100 ms");
        let result = observe(tcp, "127.0.0.1", |_| async { panic!("no socket") }, cmd).await;
        assert_eq!(
            json!(result),
            json!({"tcp":"timeout","connect":"failed","icmp":7.1})
        );
    }

    #[tokio::test]
    async fn missing_or_blocked_ping_keeps_verified_connect_available() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        for program in ["/bin/false", "/nonexistent/ping"] {
            let tcp = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let result = observe(
                Ok((tcp, Duration::from_nanos(52_123))),
                "127.0.0.1",
                |_| async { Ok(Duration::from_micros(1108)) },
                Command::new(program),
            )
            .await;
            assert_eq!(
                json!(result),
                json!({"tcp":0.052,"connect":1.108,"icmp":null})
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn echo_timeout_is_distinct_from_missing_data() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "exec /bin/sleep 30"]);
        let start = Instant::now();
        let result = observe(
            Ok((tcp, Duration::from_millis(1))),
            "127.0.0.1",
            |_| async { Ok(Duration::from_millis(2)) },
            cmd,
        )
        .await;
        assert_eq!(
            json!(result),
            json!({"tcp":1.0,"connect":2.0,"icmp":"timeout"})
        );
        assert_eq!(start.elapsed(), Duration::from_secs(3));
    }
}
