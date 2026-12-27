//! Route-bound gateway requests with shared TCP and DNS profiles.

use crate::upstream::Stream;
use crate::{
    catalog::Entry,
    doh::{Pool, Resolver},
    forward,
    quality::{End, Observation},
    transport::{self, bounded, Transport, SETUP},
    Error,
};
use gateway_api::{
    dns_question, guarded, read_request, write_frame, Ack, Data, Instance, Listener, Policy, Role,
};
use hyper::body::{Buf, Bytes};
use std::{
    future::Future,
    io,
    net::SocketAddrV4,
    os::fd::AsFd,
    pin::Pin,
    sync::{Arc, Mutex, OnceLock},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{unix::AsyncFd, AsyncRead, AsyncReadExt, AsyncWrite, Interest, ReadBuf, Ready},
    net::UnixStream,
    sync::{oneshot, watch, Semaphore, SemaphorePermit},
    task::JoinSet,
};

pub struct TunnelIo {
    prefix: Bytes,
    io: Stream,
}

impl TunnelIo {
    pub(crate) async fn direct(dst: SocketAddrV4) -> Result<Self, Error> {
        transport::Phase::Tcp.enter();
        let socket = tokio::net::TcpStream::connect(dst)
            .await
            .map_err(|_| Error::Network)?;
        Ok(Self {
            io: Stream::direct(socket),
            prefix: Bytes::new(),
        })
    }
}

impl AsyncRead for TunnelIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.prefix.is_empty() {
            return Pin::new(&mut self.io).poll_read(cx, buf);
        }
        let n = buf.remaining().min(self.prefix.len());
        buf.put_slice(&self.prefix[..n]);
        self.prefix.advance(n);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for TunnelIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// The caller must authorize the target and guard the complete connection lifetime.
pub async fn open(
    transport: &Transport,
    entry: &Entry,
    target: SocketAddrV4,
) -> Result<TunnelIo, Error> {
    match open_checked(transport, entry, target).await {
        Err(Error::Refused) => Err(Error::Upstream),
        result => result,
    }
}

pub(crate) async fn open_checked(
    transport: &Transport,
    entry: &Entry,
    target: SocketAddrV4,
) -> Result<TunnelIo, Error> {
    bounded(SETUP, async {
        let (tls, auth) = transport.authenticated(entry).await?;
        let (status, parts) = transport::tunnel(tls, &target.to_string(), auth).await?;
        if !forward::tunnel_ready(status.as_u16()) {
            return Err(if status.is_server_error() {
                Error::Upstream
            } else {
                Error::Refused
            });
        }
        Ok(TunnelIo {
            prefix: parts.read_buf,
            io: parts.io.into_inner(),
        })
    })
    .await
}

const TCP_LIMIT: usize = 256;
const DNS_LIMIT: usize = 32;

struct Route {
    entry: Arc<Entry>,
    routing: Arc<crate::runtime::ProfileRoutes>,
    dns: Pool,
}

pub(crate) struct CheckRoute {
    pub(crate) id: String,
    pub(crate) entry: Arc<Entry>,
    pub(crate) paused: watch::Receiver<()>,
    pub(crate) transport: Transport,
    pub(crate) policy: Policy,
}

impl std::fmt::Debug for CheckRoute {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.debug_struct("CheckRoute").finish_non_exhaustive()
    }
}

enum Established {
    Tcp,
    IdleDns,
}

struct Setup {
    ready: oneshot::Sender<Established>,
    tcp: Arc<OnceLock<Observation>>,
}

struct Gateway {
    transport: Transport,
    policy: Policy,
    tcp: Semaphore,
    dns: Semaphore,
}

impl Gateway {
    fn new(transport: Transport, policy: Policy) -> Self {
        Self {
            transport,
            policy,
            tcp: Semaphore::new(TCP_LIMIT),
            dns: Semaphore::new(DNS_LIMIT),
        }
    }

    fn admit(&self, request: &Data) -> io::Result<(Instance, SemaphorePermit<'_>)> {
        let (peer, slots) = match request {
            Data::Tcp { peer, dst } if self.policy.allows_tcp(*dst) => (peer, &self.tcp),
            Data::Tcp { .. } => return Err(io::ErrorKind::PermissionDenied.into()),
            Data::Dns { peer, wire } if dns_question(wire).is_some() => (peer, &self.dns),
            Data::Dns { .. } => return Err(io::ErrorKind::InvalidData.into()),
        };
        Ok((
            *peer,
            slots.try_acquire().map_err(|_| io::ErrorKind::WouldBlock)?,
        ))
    }

    async fn resolve(&self, route: &Route, wire: &[u8]) -> Result<(Resolver, Vec<u8>), Error> {
        let rules = &route.routing.rules;
        if !rules.enabled {
            let mut resolver =
                Resolver::new(self.transport.clone(), route.entry.clone(), &self.policy)?;
            let reply = resolver
                .query_with_pool(wire, Some(&route.dns), SETUP)
                .await?;
            return Ok((resolver, reply));
        }
        let host = crate::doh::routing_name(wire)?;
        let profile = rules.matching_name(&host);
        // Keep the nested resolver and tunnel futures off the gateway session stack.
        let query = Box::pin(async {
            match profile {
                Some(profile) => self.profile_dns(route, wire, profile).await,
                None => self.direct_dns(route, wire).await,
            }
        });
        let (result, phase) = transport::track_setup(query).await;
        if let Err(error) = &result {
            let reason = phase.reason(*error == Error::Timeout, error);
            self.transport
                .record_failure("VPN DNS", &host, profile, &reason);
        }
        result
    }

    async fn direct_dns(&self, route: &Route, wire: &[u8]) -> Result<(Resolver, Vec<u8>), Error> {
        let mut resolver = Resolver::direct(self.transport.clone(), &self.policy)?;
        let budget = SETUP - Duration::from_secs(1);
        let reply = bounded(
            budget,
            resolver.query_with_pool(wire, Some(&route.dns), budget),
        )
        .await?;
        Ok((resolver, reply))
    }

    async fn profile_dns(
        &self,
        route: &Route,
        wire: &[u8],
        profile: &gateway_api::Profile,
    ) -> Result<(Resolver, Vec<u8>), Error> {
        let candidates = self
            .transport
            .profile_candidates(&route.routing.entries, &profile.upstreams);
        // Keep time for the reply within the existing session and grant deadline.
        let deadline = tokio::time::Instant::now() + SETUP - Duration::from_secs(1);
        let count = candidates.len();
        let mut last = Error::Upstream;
        for (index, (_, entry, channel)) in candidates.into_iter().enumerate() {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(Error::Timeout);
            }
            let mut endpoint = entry.clone();
            endpoint.dns = profile.dns_for(&entry.name);
            let mut resolver =
                Resolver::new(self.transport.clone(), Arc::new(endpoint), &self.policy)?;
            let budget = remaining / (count - index) as u32;
            let result = bounded(
                budget,
                resolver.query_with_pool(wire, Some(&route.dns), budget),
            )
            .await;
            match result {
                Ok(reply) => {
                    channel.observed(true);
                    return Ok((resolver, reply));
                }
                Err(Error::Refused) => return Err(Error::Refused),
                Err(error) => {
                    channel.observed(false);
                    last = error;
                }
            }
        }
        Err(last)
    }

    async fn forward(
        &self,
        route: Arc<Route>,
        mut stream: UnixStream,
        request: Data,
        setup: Setup,
    ) -> io::Result<()> {
        let Setup { ready, tcp } = setup;
        // Linux reports HUP on full disconnect, while SHUT_WR still allows a reply.
        // Monitor a separate registration so relay writes keep their readiness.
        let fd = stream.as_fd().try_clone_to_owned()?;
        // SAFETY: AsyncFd owns the duplicate and keeps its descriptor stable until drop.
        let monitor = unsafe { AsyncFd::register_with_interest(fd, Interest::WRITABLE)? };
        let disconnected = async move {
            loop {
                let mut event = monitor.writable().await?;
                if event.ready().is_write_closed() {
                    return Ok(());
                }
                // Only a new edge can signal closure. Ignore normal write capacity.
                event.clear_ready_matching(Ready::WRITABLE);
            }
        };
        let (dst, client) = match request {
            Data::Dns { wire, .. } => {
                let resolver = tokio::select! {
                    biased;
                    _ = disconnected => return Err(io::ErrorKind::ConnectionAborted.into()),
                    result = self.resolve(&route,&wire) => {
                        let (resolver,wire) = result.map_err(io::Error::other)?;
                        write_frame(&mut stream,&Ack::Dns{wire}).await?;
                        resolver
                    },
                };
                drop(stream);
                let _ = ready.send(Established::IdleDns);
                route.dns.park(resolver).await;
                return Ok(());
            }
            Data::Tcp { dst, peer } => (dst, Some(crate::analytics::Client::Vpn(peer.id))),
        };
        let observation = tcp.get_or_init(|| Observation::new(&self.transport.analytics, "VPN"));
        let rules = &route.routing.rules;
        if dst.port() == 853 && !rules.enabled && route.entry.dns.block_dot {
            observation.end(End::Refused);
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let setup_error = |error: &Error| {
            observation.end(match error {
                Error::Timeout => End::Timeout,
                Error::Refused => End::Refused,
                _ => End::SetupError,
            })
        };
        let mut prefix = Vec::new();
        tokio::pin!(disconnected);
        let mut tunnel = if rules.enabled {
            // The gateway waits for this grant before sending the first application bytes.
            write_frame(&mut stream, &Ack::Tcp)
                .await
                .inspect_err(|_| observation.end(End::ClientIo))?;
            let host = crate::hostname::read(&mut stream, &mut prefix)
                .await
                .inspect_err(|_| observation.end(End::ClientIo))?;
            // A numeric Host cannot replace the destination authorized by the gateway.
            let host = host.filter(|h| {
                h.trim_matches(['[', ']'])
                    .parse::<std::net::IpAddr>()
                    .is_err()
            });
            let profile = match host.as_deref() {
                Some(name) => rules.matching_name(name),
                None => self
                    .transport
                    .profile_for_ip(rules, *dst.ip())
                    .map_err(|error| {
                        setup_error(&error);
                        io::ErrorKind::PermissionDenied
                    })?,
            };
            // A hidden name must not let a client bypass an external DoT ban.
            if dst.port() == 853 {
                let blocks = |p: &gateway_api::Profile| {
                    !p.disabled && p.dns.as_ref().is_some_and(|dns| dns.block_dot)
                };
                if profile.is_some_and(blocks)
                    || (host.is_none() && rules.profiles.iter().any(blocks))
                {
                    observation.end(End::Refused);
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
            }
            // Reserve time for inspection and error reporting within the session deadline.
            let budget = SETUP - Duration::from_secs(2);
            let mut attempt = crate::analytics::Attempt {
                client,
                source: "VPN",
                host: host.as_deref().unwrap_or_default(),
                profile,
                upstream: None,
            };
            let connect = async {
                if profile.is_some() {
                    let result = self
                        .transport
                        .prepare_profile(
                            &route.routing.entries,
                            &mut attempt,
                            observation,
                            Some(&dst.to_string()),
                            budget,
                        )
                        .await
                        .inspect_err(setup_error)
                        .map_err(io::Error::other)?;
                    return match result {
                        transport::Prepared::Tunnel(status, io, prefix) if status.is_success() => {
                            Ok(TunnelIo { io, prefix })
                        }
                        transport::Prepared::Tunnel(status, ..) => {
                            observation.end(End::Refused);
                            Err(io::Error::other(status.to_string()))
                        }
                        transport::Prepared::Http(..) => unreachable!("CONNECT requested"),
                    };
                }
                // The gateway and admit() already authorized this exact numeric destination.
                observation.select(None);
                bounded(budget, TunnelIo::direct(dst))
                    .await
                    .inspect_err(setup_error)
                    .map_err(io::Error::other)
            };
            let (result, phase) = tokio::select! {
                biased;
                result = &mut disconnected => {
                    observation.end(if result.is_ok() { End::ClientClosed } else { End::Interrupted });
                    return Err(io::ErrorKind::ConnectionAborted.into());
                },
                result = transport::track_setup(connect) => result,
            };
            self.transport.analytics.record(&attempt, result.is_ok());
            result.inspect_err(|error| {
                let timed_out = error.get_ref().and_then(|e| e.downcast_ref::<Error>())
                    == Some(&Error::Timeout);
                let reason = phase.reason(timed_out, error);
                self.transport
                    .record_failure("VPN", attempt.host, profile, &reason);
            })?
        } else {
            observation.select(Some(&route.entry.name));
            let tunnel = tokio::select! {
                biased;
                result = stream.read_u8() => {
                    observation.end(if result.is_ok() { End::InvalidRequest } else { End::ClientIo });
                    return Err(io::ErrorKind::InvalidData.into());
                },
                result = open_checked(&self.transport, &route.entry, dst) => result,
            };
            // Disabled rules never inspect the TCP payload for a hostname.
            self.transport.analytics.record(
                &crate::analytics::Attempt {
                    client,
                    source: "VPN",
                    host: "",
                    profile: None,
                    upstream: Some(&route.entry.name),
                },
                tunnel.is_ok(),
            );
            let tunnel = tunnel.inspect_err(setup_error).map_err(io::Error::other)?;
            write_frame(&mut stream, &Ack::Tcp)
                .await
                .inspect_err(|_| observation.end(End::ClientIo))?;
            tunnel
        };
        observation.established(false);
        let _ = ready.send(Established::Tcp);
        let end = forward::bridge(
            stream,
            &mut tunnel,
            prefix.into(),
            disconnected,
            observation,
        )
        .await;
        if end == End::ExitIo {
            observation.exit_io(tunnel.io.failure);
        } else {
            observation.end(end);
        }
        Ok(())
    }
}

// One deadline covers the request, instance grant, TLS, CONNECT and acknowledgement.
// Keep the same guarded future alive through relay. Do not detach its upstream.
async fn session<F: Future<Output = io::Result<()>>>(
    mut paused: watch::Receiver<()>,
    start: impl FnOnce(Setup) -> F,
) {
    let (ready, established) = oneshot::channel();
    let tcp = Arc::new(OnceLock::new());
    let mut work = std::pin::pin!(start(Setup {
        ready,
        tcp: tcp.clone()
    }));
    let setup = bounded(SETUP, async {
        tokio::select! {
            biased;
            Ok(kind) = established => Ok(Some(kind)),
            _ = paused.changed() => Ok(None),
            _ = &mut work => Ok(None),
        }
    });
    match setup.await {
        Err(Error::Timeout) => {
            if let Some(observation) = tcp.get() {
                observation.end(End::Timeout);
            }
        }
        Ok(Some(Established::Tcp)) => {
            let _ = work.await;
        }
        Ok(Some(Established::IdleDns)) => tokio::select! {
            biased;
            _ = paused.changed() => {}
            _ = work => {}
        },
        _ => {}
    }
}

#[derive(Default)]
struct Admission {
    listener_bound: bool,
    period: u64,
    active: Option<(Arc<Route>, watch::Sender<()>)>,
    tasks: JoinSet<()>,
}

impl Admission {
    // An older gateway can restore its UDP listener before the catalog
    // migration completes. Never authorize a global or draft device route.
    fn admit_device(&mut self) -> Option<(Arc<Route>, watch::Receiver<()>)> {
        self.admit()
            .filter(|(route, _)| route.routing.rules.vpn_ready())
    }

    fn admit(&mut self) -> Option<(Arc<Route>, watch::Receiver<()>)> {
        while self.tasks.try_join_next().is_some() {}
        let (entry, active) = self.active.as_ref()?;
        // Bound even incomplete frames, before we know which allowance applies.
        (self.tasks.len() < TCP_LIMIT + DNS_LIMIT).then(|| (entry.clone(), active.subscribe()))
    }
}

async fn bind_data<T>(admission: &Mutex<Admission>, bind: impl Fn() -> io::Result<T>) -> T {
    loop {
        match bind() {
            Ok(listener) => {
                admission.lock().unwrap().listener_bound = true;
                return listener;
            }
            Err(_) => tokio::time::sleep(Duration::from_secs(1)).await,
        }
    }
}

async fn listen(admission: Arc<Mutex<Admission>>, gateway: Arc<Gateway>) {
    let listener = bind_data(&admission, || Listener::bind(Role::Data)).await;
    loop {
        let mut stream = match listener.accept().await {
            Ok(stream) => stream,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let mut admission = admission.lock().unwrap();
        let Some((entry, paused)) = admission.admit_device() else {
            continue;
        };
        let gateway = gateway.clone();
        admission
            .tasks
            .spawn(session(paused, move |ready| async move {
                let request = read_request::<Data>(&mut stream).await?;
                if matches!(request, Data::Tcp { .. }) {
                    ready
                        .tcp
                        .get_or_init(|| Observation::new(&gateway.transport.analytics, "VPN"));
                }
                let (peer, _permit) = gateway.admit(&request).inspect_err(|_| {
                    if let Some(observation) = ready.tcp.get() {
                        observation.end(End::Admission);
                    }
                })?;
                guarded(peer, gateway.forward(entry, stream, request, ready)).await
            }));
    }
}

#[derive(Default)]
pub(crate) struct VpnRoutes {
    admission: Arc<Mutex<Admission>>,
    listener: JoinSet<()>,
}

impl VpnRoutes {
    pub fn new(transport: Transport, policy: Policy) -> Self {
        let mut routes = Self::default();
        let gateway = Arc::new(Gateway::new(transport, policy));
        routes
            .listener
            .spawn(listen(routes.admission.clone(), gateway));
        routes
    }

    pub(crate) fn check_route(&self, transport: &Transport, policy: &Policy) -> Option<CheckRoute> {
        let (period, entry, paused) = {
            let admission = self.admission.lock().unwrap();
            if !admission.listener_bound {
                return None;
            }
            let (route, active) = admission.active.as_ref()?;
            (admission.period, route.entry.clone(), active.subscribe())
        };
        Some(CheckRoute {
            id: period.to_string(),
            entry,
            paused,
            transport: transport.clone(),
            policy: policy.clone(),
        })
    }

    pub fn pause(&mut self) {
        self.admission.lock().unwrap().active = None;
    }

    pub async fn drain(&mut self) {
        let mut retired = std::mem::take(&mut self.admission.lock().unwrap().tasks);
        retired.shutdown().await;
    }

    pub fn resume(&mut self, entry: Arc<Entry>, routing: Arc<crate::runtime::ProfileRoutes>) {
        let mut admission = self.admission.lock().unwrap();
        if admission
            .active
            .as_ref()
            .is_some_and(|(route, _)| route.entry == entry && route.routing == routing)
        {
            return;
        }
        // Panel sessions and admission periods both end on process restart.
        admission.period += 1;
        admission.active = Some((
            Arc::new(Route {
                entry,
                routing,
                dns: Pool::default(),
            }),
            watch::channel(()).0,
        ));
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use gateway_api::{read_frame, Ack};
    use tokio::net::TcpStream;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        time::{advance, Duration},
    };

    #[allow(dead_code)]
    mod support {
        use crate as proxy;
        include!("../tests/support/mod.rs");
    }

    use support::{authenticated, head, within, Fixture};

    const PEER: Instance = Instance {
        id: 7,
        nonce: [8; 16],
    };

    fn tcp(address: &str) -> Data {
        Data::Tcp {
            peer: PEER,
            dst: address.parse().unwrap(),
        }
    }

    fn gateway(transport: Transport) -> Arc<Gateway> {
        let policy =
            Policy::deployment("9.9.9.9:51821".parse().unwrap(), "9.9.9.9/32,8.8.4.0/24").unwrap();
        Arc::new(Gateway::new(transport, policy))
    }

    #[tokio::test]
    async fn forwarding_requires_a_bound_listener_and_the_same_route_can_recover() {
        let f = Fixture::new().await;
        let mut routes = VpnRoutes::default();
        routes.resume(f.entry.clone(), Default::default());
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("data");
        let socket = dir.join("proxy.sock");
        let admission = routes.admission.clone();
        let retry = tokio::spawn(async move {
            bind_data(&admission, || tokio::net::UnixListener::bind(&socket)).await
        });
        tokio::time::pause();
        tokio::task::yield_now().await;
        let gate = gateway(f.ca.transport());
        let snapshot = |routes: &VpnRoutes| routes.check_route(&gate.transport, &gate.policy);
        assert!(snapshot(&routes).is_none());
        std::fs::create_dir(dir).unwrap();
        advance(Duration::from_secs(1)).await;
        let _listener = within(retry).await.unwrap();
        let mut first = snapshot(&routes).unwrap();
        assert!(!first.id.is_empty());
        assert!(Arc::ptr_eq(&first.entry, &f.entry));
        assert!(!format!("{first:?}").contains("fixture"));
        routes.resume(f.entry.clone(), Default::default());
        assert_eq!(first.id, snapshot(&routes).unwrap().id);
        assert!(!first.paused.has_changed().unwrap());
        routes.pause();
        assert!(snapshot(&routes).is_none());
        assert!(first.paused.changed().await.is_err());
        routes.resume(f.entry.clone(), Default::default());
        let mut resumed = snapshot(&routes).unwrap();
        assert_ne!(first.id, resumed.id);
        let replacement = Fixture::new().await;
        routes.resume(replacement.entry.clone(), Default::default());
        assert!(resumed.paused.changed().await.is_err());
        let next = snapshot(&routes).unwrap();
        assert_ne!(resumed.id, next.id);
        assert!(Arc::ptr_eq(&next.entry, &replacement.entry));
    }

    #[tokio::test]
    async fn admission_checks_deployment_and_has_separate_reusable_limits() {
        let f = Fixture::new().await;
        let gate = gateway(f.ca.transport());
        for dst in [
            "9.9.9.9:443",
            "8.8.4.2:443",
            "10.83.0.1:53",
            "127.0.0.1:18890",
            "1.1.1.1:53",
        ] {
            assert!(gate.admit(&tcp(dst)).is_err());
        }
        let allowed = tcp("1.1.1.1:443");
        let dns = Data::Dns {
            peer: PEER,
            wire: QUERY.to_vec(),
        };
        let tcp_slots: Vec<_> = (0..256).map(|_| gate.admit(&allowed).unwrap()).collect();
        assert!(gate.admit(&allowed).is_err());
        let dns_slots: Vec<_> = (0..32).map(|_| gate.admit(&dns).unwrap()).collect();
        assert!(gate.admit(&dns).is_err());
        drop((tcp_slots, dns_slots));
        assert_eq!(gate.admit(&allowed).unwrap().0, PEER);
        assert!(gate.admit(&dns).is_ok());
    }

    // Exercise the post-authorization path with a private local stream pair.
    pub(crate) fn authorized(routes: &VpnRoutes, transport: Transport, dst: &str) -> UnixStream {
        let gate = gateway(transport);
        let (client, stream) = UnixStream::pair().unwrap();
        let request = tcp(dst);
        let mut admission = routes.admission.lock().unwrap();
        if let Some((entry, paused)) = admission.admit() {
            admission
                .tasks
                .spawn(session(paused, move |ready| async move {
                    let (_, _permit) = gate.admit(&request)?;
                    gate.forward(entry, stream, request, ready).await
                }));
        }
        client
    }

    fn profiles(f: &Fixture, domain: &str) -> Arc<crate::runtime::ProfileRoutes> {
        Arc::new(crate::runtime::ProfileRoutes {
            rules: serde_json::from_value(serde_json::json!({
                "enabled":true,"profiles":[{"name":"vpn","upstreams":[f.entry.name],"domains":[domain]}]
            })).unwrap(),
            entries: vec![(*f.entry).clone()],
        })
    }

    #[tokio::test]
    async fn device_traffic_waits_for_an_active_profile_during_upgrade() {
        let f = Fixture::new().await;
        let mut routes = VpnRoutes::default();
        let admitted = |r: &VpnRoutes| r.admission.lock().unwrap().admit_device().is_some();
        routes.resume(f.entry.clone(), Default::default());
        assert!(!admitted(&routes));
        let mut draft = profiles(&f, "*");
        Arc::get_mut(&mut draft).unwrap().rules.enabled = false;
        routes.resume(f.entry.clone(), draft);
        assert!(!admitted(&routes));
        routes.resume(f.entry.clone(), profiles(&f, "*"));
        assert!(admitted(&routes));
        routes.pause();
        assert!(!admitted(&routes));
    }

    #[tokio::test]
    async fn vpn_reports_the_domain_when_its_only_member_is_unreachable() {
        within(async {
            let f = Fixture::new().await;
            let mut routes = VpnRoutes::default();
            let mut rules = profiles(&f, "example.org");
            let closed = &mut Arc::get_mut(&mut rules).unwrap().entries[0];
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
            closed.uri = format!("https://test:secret@{}", socket.local_addr().unwrap());
            routes.resume(f.entry.clone(), rules);
            let transport = f.ca.transport();
            let mut client = authorized(&routes, transport.clone(), "93.184.216.34:80");
            assert_eq!(read_frame::<Ack>(&mut client).await.unwrap(), Ack::Tcp);
            client
                .write_all(b"GET /private HTTP/1.1\r\nHost: www.example.org\r\n\r\n")
                .await
                .unwrap();
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
            let failures = transport.routing_errors();
            assert_eq!(failures.len(), 1);
            assert_eq!(failures[0]["host"], "www.example.org");
            assert_eq!(failures[0]["profile"], "vpn");
            assert_eq!(failures[0]["source"], "VPN");
            assert!(!failures[0].to_string().contains("private"));
            assert!(!failures[0].to_string().contains("secret"));
            let stats = serde_json::to_value(transport.analytics.rows()).unwrap();
            assert_eq!(stats[0]["upstream"], f.entry.name);
            assert_eq!(stats[0]["failures"], 1);
            assert!(!stats.to_string().contains("private"));
            assert!(!stats.to_string().contains("secret"));
            let clients = serde_json::to_value(transport.analytics.clients()).unwrap();
            assert_eq!(clients[0]["client"], serde_json::json!({"vpn": PEER.id}));
            assert!(!clients.to_string().contains("nonce"));
            let quality = serde_json::to_value(transport.analytics.quality.rows()).unwrap();
            assert_eq!(quality[0]["setup_errors"]["setup_error"], 1);
            assert_eq!(quality[0]["upstream"], f.entry.name);
            f.no_extra_connections().await;
        })
        .await;
    }

    #[tokio::test]
    async fn vpn_catch_all_proxies_unknown_traffic_and_preserves_the_prefix() {
        within(async {
            let f = Fixture::new().await;
            let mut routes = VpnRoutes::default();
            routes.resume(f.entry.clone(), profiles(&f, "*"));
            let transport = f.ca.transport();
            let mut client = authorized(&routes, transport.clone(), "93.184.216.34:80");
            assert_eq!(read_frame::<Ack>(&mut client).await.unwrap(), Ack::Tcp);
            client.write_all(b"\x01XX").await.unwrap();
            let mut proxy = f.proxy().await;
            let headers = head(&mut proxy).await;
            assert!(headers.starts_with("CONNECT 93.184.216.34:80 HTTP/1.1"));
            assert!(authenticated(&headers));
            proxy.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
            proxy.flush().await.unwrap();
            let mut buf = [0; 3];
            proxy.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"\x01XX");
            let stats = serde_json::to_value(transport.analytics.rows()).unwrap();
            assert_eq!(stats[0]["host"], "");
            assert_eq!(stats[0]["profile"], "vpn");
            assert_eq!(stats[0]["upstream"], f.entry.name);
            assert_eq!(stats[0]["successes"], 1);
        })
        .await;
    }

    #[tokio::test]
    async fn vpn_subnets_use_the_authorized_destination_only_without_a_name() {
        within(async {
            let f = Fixture::new().await;
            let mut routes = VpnRoutes::default();
            let mut config = profiles(&f, "example.org");
            Arc::get_mut(&mut config).unwrap().rules = serde_json::from_value(serde_json::json!({
                "enabled":true, "profiles":[
                    {"name":"rest","domains":["*"],"upstreams":[]},
                    {"name":"regional","domains":[],"countries":["RU","DE"],"upstreams":[f.entry.name]}
                ]
            }))
            .unwrap();
            routes.resume(f.entry.clone(), config);
            let transport = f.ca.geo_transport();
            for data in [
                b"\x01XX".as_slice(),
                b"GET / HTTP/1.1\r\nHost: 9.9.9.9\r\n\r\n",
            ] {
                let mut client = authorized(&routes, transport.clone(), "77.88.55.55:80");
                assert_eq!(read_frame::<Ack>(&mut client).await.unwrap(), Ack::Tcp);
                client.write_all(data).await.unwrap();
                let mut proxy = f.proxy().await;
                assert!(head(&mut proxy)
                    .await
                    .starts_with("CONNECT 77.88.55.55:80 "));
                proxy.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
                proxy.flush().await.unwrap();
                let mut buf = vec![0; data.len()];
                proxy.read_exact(&mut buf).await.unwrap();
                assert_eq!(buf, data);
            }
            let mut client = authorized(&routes, transport, "77.88.55.55:80");
            assert_eq!(read_frame::<Ack>(&mut client).await.unwrap(), Ack::Tcp);
            client
                .write_all(b"GET / HTTP/1.1\r\nHost: site.test\r\n\r\n")
                .await
                .unwrap();
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        })
        .await;
    }

    #[tokio::test]
    async fn vpn_routes_tls_by_subdomain_and_preserves_the_handshake() {
        within(async {
            let f = Fixture::new().await;
            let mut routes = VpnRoutes::default();
            routes.resume(f.entry.clone(), profiles(&f, "example.org"));
            let transport = f.ca.transport();
            let mut client = authorized(&routes, transport.clone(), "93.184.216.34:443");
            assert_eq!(read_frame::<Ack>(&mut client).await.unwrap(), Ack::Tcp);
            let (client, server) = tokio::join!(transport.tls("api.example.org", client), async {
                let mut proxy = f.proxy().await;
                assert!(head(&mut proxy)
                    .await
                    .starts_with("CONNECT 93.184.216.34:443 "));
                proxy.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
                proxy.flush().await.unwrap();
                f.ca.server("api.example.org").accept(proxy).await
            });
            client.unwrap().write_u8(17).await.unwrap();
            assert_eq!(server.unwrap().read_u8().await.unwrap(), 17);
            let stats = serde_json::to_value(transport.analytics.rows()).unwrap();
            assert_eq!(stats[0]["host"], "api.example.org");
            assert_eq!(stats[0]["source"], "VPN");
            assert_eq!(stats[0]["profile"], "vpn");
            assert_eq!(stats[0]["upstream"], f.entry.name);
            assert_eq!(stats[0]["successes"], 1);
        })
        .await;
    }

    #[tokio::test]
    async fn vpn_client_can_resume_an_interrupted_tls_transfer_without_proxy_replay() {
        within(async {
            let f = Fixture::new().await;
            let mut routes = VpnRoutes::default();
            routes.resume(f.entry.clone(), profiles(&f, "example.org"));
            let transport = f.ca.transport();
            let mut received = Vec::new();
            let replies = [
                ("", "200 OK\r\nContent-Length: 6", "abc"),
                (
                    "Range: bytes=3-\r\n",
                    "206 Partial Content\r\nContent-Range: bytes 3-5/6\r\nContent-Length: 3",
                    "def",
                ),
            ];
            for (range, headers, body) in replies {
                let mut socket = authorized(&routes, transport.clone(), "93.184.216.34:443");
                assert_eq!(read_frame::<Ack>(&mut socket).await.unwrap(), Ack::Tcp);
                let (client, server) =
                    tokio::join!(transport.tls("video.example.org", socket), async {
                        let mut proxy = f.proxy().await;
                        let headers = head(&mut proxy).await;
                        assert!(headers.starts_with("CONNECT 93.184.216.34:443 "));
                        assert!(authenticated(&headers));
                        proxy.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
                        proxy.flush().await.unwrap();
                        f.ca.server("video.example.org").accept(proxy).await
                    });
                let (mut client, mut server) = (client.unwrap(), server.unwrap());
                let request =
                    format!("GET /clip HTTP/1.1\r\nHost: video.example.org\r\n{range}\r\n");
                client.write_all(request.as_bytes()).await.unwrap();
                client.flush().await.unwrap();
                assert_eq!(head(&mut server).await, request);
                let header = format!("HTTP/1.1 {headers}\r\n\r\n");
                server
                    .write_all(format!("{header}{body}").as_bytes())
                    .await
                    .unwrap();
                server.flush().await.unwrap();
                assert_eq!(head(&mut client).await, header);
                let mut bytes = vec![0; body.len()];
                client.read_exact(&mut bytes).await.unwrap();
                received.extend_from_slice(&bytes);
                if range.is_empty() {
                    // Drop both TLS layers mid-body. Only the application can request the rest.
                    drop(server);
                    assert!(client.read_u8().await.is_err());
                    f.no_extra_connections().await;
                }
            }
            assert_eq!(received, b"abcdef");
            f.no_extra_connections().await;
        })
        .await;
    }

    #[tokio::test]
    async fn a_vpn_proxy_exception_replays_the_request_only_through_the_upstream() {
        within(async {
            let f = Fixture::new().await;
            let mut routes = VpnRoutes::default();
            routes.resume(f.entry.clone(), profiles(&f, "example.org"));
            let mut client = authorized(&routes, f.ca.transport(), "93.184.216.34:80");
            assert_eq!(read_frame::<Ack>(&mut client).await.unwrap(), Ack::Tcp);
            let payload = b"GET / HTTP/1.1\r\nHost: api.example.org\r\n\r\n";
            client.write_all(payload).await.unwrap();
            let mut proxy = f.proxy().await;
            let headers = head(&mut proxy).await;
            assert!(headers.starts_with("CONNECT 93.184.216.34:80 HTTP/1.1"));
            assert!(authenticated(&headers));
            proxy.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
            proxy.flush().await.unwrap();
            assert_eq!(head(&mut proxy).await.as_bytes(), payload);
        })
        .await;
    }

    #[tokio::test]
    #[ignore = "Requires 93.184.216.34 on loopback in an isolated network namespace"]
    async fn direct_namespace_vpn_uses_tls_name_or_default_and_preserves_the_connection() {
        within(async {
            let f = Fixture::new().await;
            let listener = tokio::net::TcpListener::bind("93.184.216.34:0")
                .await
                .unwrap();
            let dst = listener.local_addr().unwrap().to_string();
            let mut routes = VpnRoutes::default();
            let transport = f.ca.transport();
            routes.resume(f.entry.clone(), profiles(&f, "other.org"));
            let mut client = authorized(&routes, transport.clone(), &dst);
            assert_eq!(read_frame::<Ack>(&mut client).await.unwrap(), Ack::Tcp);
            let (client, server) = tokio::join!(transport.tls("api.example.org", client), async {
                f.ca.server("api.example.org")
                    .accept(listener.accept().await.unwrap().0)
                    .await
            });
            client.unwrap().write_all(b"abc").await.unwrap();
            let mut buf = [0; 3];
            server.unwrap().read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"abc");
            routes.pause();
            routes.drain().await;
            routes.resume(f.entry.clone(), profiles(&f, "example.org"));
            let mut client = authorized(&routes, transport.clone(), &dst);
            assert_eq!(read_frame::<Ack>(&mut client).await.unwrap(), Ack::Tcp);
            client.write_all(b"\x01XX").await.unwrap();
            listener
                .accept()
                .await
                .unwrap()
                .0
                .read_exact(&mut buf)
                .await
                .unwrap();
            assert_eq!(&buf, b"\x01XX");
            let stats = serde_json::to_value(transport.analytics.rows()).unwrap();
            assert_eq!(stats[0]["host"], "");
            assert_eq!(stats[1]["host"], "api.example.org");
            for row in stats.as_array().unwrap() {
                assert_eq!(row["source"], "VPN");
                assert!(row["profile"].is_null() && row["upstream"].is_null());
                assert_eq!(row["successes"], 1);
            }
            f.no_extra_connections().await;
        })
        .await;
    }

    async fn connect(
        f: &Fixture,
        client: &mut UnixStream,
        target: &str,
    ) -> tokio_rustls::server::TlsStream<TcpStream> {
        let mut upstream = f.proxy().await;
        let headers = head(&mut upstream).await;
        assert!(headers.starts_with(&format!("CONNECT {target} HTTP/1.1\r\n")));
        assert!(authenticated(&headers));
        assert!(client.try_read(&mut [0]).is_err());
        upstream
            .write_all(b"HTTP/1.1 200 OK\r\n\r\nfirst")
            .await
            .unwrap();
        upstream.flush().await.unwrap();
        assert_eq!(read_frame::<Ack>(client).await.unwrap(), Ack::Tcp);
        let mut prefix = [0; 5];
        client.read_exact(&mut prefix).await.unwrap();
        assert_eq!(&prefix, b"first");
        upstream
    }

    #[tokio::test]
    async fn pause_rejects_pending_work_and_drain_joins_retired_streams() {
        within(async {
            let f = Fixture::new().await;
            let next = Fixture::new().await;
            let mut routes = VpnRoutes::default();
            let transport = f.ca.transport();
            let mut off = authorized(&routes, transport.clone(), "1.1.1.1:443");
            assert_eq!(off.read(&mut [0]).await.unwrap(), 0);
            routes.resume(f.entry.clone(), Default::default());
            let mut first = authorized(&routes, transport.clone(), "1.1.1.1:443");
            let mut upstream = connect(&f, &mut first, "1.1.1.1:443").await;
            let stats = serde_json::to_value(transport.analytics.rows()).unwrap();
            assert_eq!(stats[0]["host"], "");
            assert!(stats[0]["profile"].is_null());
            assert_eq!(stats[0]["upstream"], f.entry.name);
            assert_eq!(stats[0]["successes"], 1);
            let mut pending = authorized(&routes, transport.clone(), "1.1.1.2:443");
            let mut waiting = f.upstream.accept().await.unwrap().0;
            assert_eq!(waiting.read_u8().await.unwrap(), 22);
            routes.pause();
            let mut rejected = authorized(&routes, transport.clone(), "8.8.8.8:443");
            assert_eq!(rejected.read(&mut [0]).await.unwrap(), 0);
            assert_eq!(pending.read(&mut [0]).await.unwrap(), 0);
            routes.resume(f.entry.clone(), Default::default());
            first.write_u8(5).await.unwrap();
            assert_eq!(upstream.read_u8().await.unwrap(), 5);
            routes.pause();
            routes.drain().await;
            assert_eq!(first.read(&mut [0]).await.unwrap(), 0);
            assert!(upstream.read_u8().await.is_err());
            let rows = serde_json::to_value(transport.analytics.quality.rows()).unwrap();
            assert_eq!(rows[0]["setup_errors"]["cancelled"], 1);
            assert_eq!(rows[0]["relay"]["cancelled"], 1);
            routes.resume(next.entry.clone(), Default::default());
            let mut second = authorized(&routes, next.ca.transport(), "8.8.8.8:443");
            let mut new = connect(&next, &mut second, "8.8.8.8:443").await;
            second.shutdown().await.unwrap();
            assert_eq!(new.read(&mut [0]).await.unwrap(), 0);
            new.write_u8(4).await.unwrap();
            new.shutdown().await.unwrap();
            assert_eq!(second.read_u8().await.unwrap(), 4);
            routes.pause();
            routes.drain().await;
            f.no_extra_connections().await;
            next.no_extra_connections().await;
        })
        .await;
    }

    #[tokio::test]
    async fn upstream_half_close_preserves_the_final_client_payload() {
        within(async {
            let f = Fixture::new().await;
            let mut routes = VpnRoutes::default();
            routes.resume(f.entry.clone(), Default::default());
            let payload = vec![37u8; 65536];
            // Exercise both wake orders when final data and HUP arrive together.
            for _ in 0..8 {
                let mut client = authorized(&routes, f.ca.transport(), "1.1.1.1:443");
                let mut upstream = connect(&f, &mut client, "1.1.1.1:443").await;
                upstream.shutdown().await.unwrap();
                assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
                client.write_all(&payload).await.unwrap();
                client.shutdown().await.unwrap();
                let mut received = Vec::new();
                upstream.read_to_end(&mut received).await.unwrap();
                assert_eq!(received.len(), payload.len());
                assert_eq!(received, payload);
            }
            routes.pause();
            routes.drain().await;
        })
        .await;
    }

    #[tokio::test]
    async fn full_data_disconnect_releases_the_slot_even_when_upstream_stays_silent() {
        for half_close in [false, true] {
            let f = Fixture::new().await;
            let gate = gateway(f.ca.transport());
            let (mut client, stream) = UnixStream::pair().unwrap();
            let entry = Arc::new(Route {
                entry: f.entry.clone(),
                routing: Default::default(),
                dns: Pool::default(),
            });
            let (_active, paused) = watch::channel(());
            let session_gate = gate.clone();
            let work = tokio::spawn(session(paused, move |ready| async move {
                let request = tcp("1.1.1.1:443");
                let (_, _permit) = session_gate.admit(&request)?;
                session_gate.forward(entry, stream, request, ready).await
            }));
            let mut upstream = within(connect(&f, &mut client, "1.1.1.1:443")).await;
            if half_close {
                client.shutdown().await.unwrap();
                assert_eq!(within(upstream.read(&mut [0])).await.unwrap(), 0);
                upstream.write_u8(42).await.unwrap();
                upstream.flush().await.unwrap();
                assert_eq!(within(client.read_u8()).await.unwrap(), 42);
            }
            assert_eq!(gate.tcp.available_permits(), 255);
            drop(client);
            tokio::time::timeout(Duration::from_secs(1), work)
                .await
                .expect("full disconnect left the upstream and grant active")
                .unwrap();
            assert_eq!(gate.tcp.available_permits(), 256);
            let rows = serde_json::to_value(gate.transport.analytics.quality.rows()).unwrap();
            assert_eq!(rows[0]["relay"]["client_closed"], 1);
            let mut raw = upstream.into_inner().0;
            let _ = within(raw.read_to_end(&mut vec![])).await;
        }
    }

    #[tokio::test]
    async fn setup_deadline_and_idle_expiry_apply_to_different_phases() {
        let f = Fixture::new().await;
        let transport = f.ca.transport();
        let mut routes = VpnRoutes::default();
        routes.resume(f.entry.clone(), Default::default());
        let mut first = authorized(&routes, transport.clone(), "1.1.1.1:443");
        let mut upstream = within(connect(&f, &mut first, "1.1.1.1:443")).await;
        let mut pending = authorized(&routes, transport.clone(), "8.8.8.8:443");
        let mut stalled = within(f.proxy()).await;
        within(head(&mut stalled)).await;
        async fn elapse(seconds: u64) {
            tokio::time::pause();
            advance(Duration::from_secs(seconds)).await;
            tokio::time::resume();
            tokio::task::yield_now().await;
        }
        elapse(16).await;
        assert_eq!(within(pending.read(&mut [0])).await.unwrap(), 0);
        assert!(within(stalled.read_u8()).await.is_err());
        elapse(570).await;
        upstream.write_u8(3).await.unwrap();
        upstream.flush().await.unwrap();
        assert_eq!(within(first.read_u8()).await.unwrap(), 3);
        elapse(590).await;
        first.write_u8(9).await.unwrap();
        assert_eq!(within(upstream.read_u8()).await.unwrap(), 9);
        elapse(590).await;
        assert!(first.try_read(&mut [0]).is_err());
        elapse(11).await;
        assert_eq!(within(first.read(&mut [0])).await.unwrap(), 0);
        routes.pause();
        routes.drain().await;
        let rows = serde_json::to_value(transport.analytics.quality.rows()).unwrap();
        assert_eq!(rows[0]["setup_errors"]["timeout"], 1);
        assert_eq!(rows[0]["relay"]["idle"], 1);
    }

    const QUERY: &[u8] =
        b"\x00\x17\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01a\x00\x00\x01\x00\x01";
    type DnsServer = tokio_rustls::server::TlsStream<tokio_rustls::server::TlsStream<TcpStream>>;

    async fn dns_request(
        routes: &VpnRoutes,
        gate: Arc<Gateway>,
    ) -> (UnixStream, oneshot::Sender<()>) {
        dns_request_for(routes, gate, QUERY).await
    }

    async fn dns_request_for(
        routes: &VpnRoutes,
        gate: Arc<Gateway>,
        query: &[u8],
    ) -> (UnixStream, oneshot::Sender<()>) {
        let (mut client, mut stream) = UnixStream::pair().unwrap();
        write_frame(
            &mut client,
            &Data::Dns {
                peer: PEER,
                wire: query.to_vec(),
            },
        )
        .await
        .unwrap();
        client.shutdown().await.unwrap();
        let (cancel, revoked) = oneshot::channel();
        let mut admission = routes.admission.lock().unwrap();
        if let Some((entry, paused)) = admission.admit() {
            admission
                .tasks
                .spawn(session(paused, move |ready| async move {
                    let request = read_request::<Data>(&mut stream).await?;
                    let (_, _permit) = gate.admit(&request)?;
                    // Simulate cancellation after the gateway authorizes this instance.
                    tokio::select! {
                        biased;
                        Ok(()) = revoked => Err(io::ErrorKind::PermissionDenied.into()),
                        result = gate.forward(entry, stream, request, ready) => result,
                    }
                }));
        }
        (client, cancel)
    }

    async fn dns_server(f: &Fixture) -> DnsServer {
        let mut upstream = f.proxy().await;
        assert!(head(&mut upstream)
            .await
            .starts_with("CONNECT 1.1.1.1:443 HTTP/1.1\r\n"));
        upstream
            .write_all(b"HTTP/1.1 200 OK\r\n\r\n")
            .await
            .unwrap();
        upstream.flush().await.unwrap();
        f.ca.server("cloudflare-dns.com")
            .accept(upstream)
            .await
            .unwrap()
    }

    async fn dns_query(server: &mut (impl AsyncRead + Unpin), query: &[u8]) {
        assert!(head(server)
            .await
            .starts_with("POST /dns-query HTTP/1.1\r\n"));
        let mut payload = vec![0; query.len()];
        server.read_exact(&mut payload).await.unwrap();
        assert_eq!(payload, query);
    }

    async fn dns_reply(server: &mut DnsServer, client: &mut UnixStream) {
        dns_reply_for(server, client, QUERY).await;
    }

    async fn dns_reply_for(
        server: &mut (impl AsyncRead + AsyncWrite + Unpin),
        client: &mut UnixStream,
        query: &[u8],
    ) {
        dns_query(server, query).await;
        let mut answer = query.to_vec();
        answer[2] = 0x81;
        answer[7] = 1;
        answer
            .extend_from_slice(b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x0a\x00\x00\x01");
        server.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 35\r\n\r\n").await.unwrap();
        server.write_all(&answer).await.unwrap();
        server.flush().await.unwrap();
        assert_eq!(
            read_frame::<Ack>(client).await.unwrap(),
            Ack::Dns { wire: answer }
        );
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
    }

    #[test]
    fn dns_routing_compares_complete_labels() {
        let rules: gateway_api::Routing = serde_json::from_value(serde_json::json!({
            "enabled":true, "profiles":[
                {"name":"rest", "domains":["*"], "upstreams":[]},
                {"name":"specific", "domains":["*.ru"], "upstreams":[]}
            ]
        }))
        .unwrap();
        for (qname, target) in [
            (&b"\x04_svc\x02Ru"[..], "specific"),
            (b"\x04a.ru", "rest"),
            (b"\x01\xff\x02ru", "specific"),
            (b"", "rest"),
            (b"\x03oru", "rest"),
        ] {
            let query = [&QUERY[..12], qname, &QUERY[14..]].concat();
            let host = crate::doh::routing_name(&query).unwrap();
            assert_eq!(rules.matching_name(&host).unwrap().name, target);
        }
    }

    fn profile_dns_routes(first: &Fixture, second: &Fixture) -> VpnRoutes {
        let mut routes = VpnRoutes::default();
        let rules = serde_json::from_value(serde_json::json!({
            "enabled":true, "profiles":[
                {"name":"rest", "domains":["*"], "upstreams":[second.entry.name]},
                {"name":"special", "domains":["a"], "upstreams":[first.entry.name]}
            ]
        }))
        .unwrap();
        routes.resume(
            second.entry.clone(),
            Arc::new(crate::runtime::ProfileRoutes {
                rules,
                entries: vec![(*first.entry).clone(), (*second.entry).clone()],
            }),
        );
        routes
    }

    #[tokio::test]
    #[ignore = "Requires 1.1.1.1 on loopback in an isolated network namespace"]
    async fn direct_namespace_vpn_dns_uses_only_verified_doh_on_a_miss() {
        within(async {
            let f = Fixture::new().await;
            let gate = gateway(f.ca.transport());
            let mut routes = VpnRoutes::default();
            let rules = serde_json::from_value(serde_json::json!({
                "enabled":true, "profiles":[
                    {"name":"some", "domains":["elsewhere"], "upstreams":["test"]}
                ]
            }))
            .unwrap();
            routes.resume(
                f.entry.clone(),
                Arc::new(crate::runtime::ProfileRoutes {
                    rules,
                    entries: vec![(*f.entry).clone()],
                }),
            );
            let listener = tokio::net::TcpListener::bind("1.1.1.1:443").await.unwrap();
            let (mut client, _grant) = dns_request(&routes, gate.clone()).await;
            let mut tls =
                f.ca.server("cloudflare-dns.com")
                    .accept(listener.accept().await.unwrap().0)
                    .await
                    .unwrap();
            dns_reply_for(&mut tls, &mut client, QUERY).await;
            f.no_extra_connections().await;
            let denied =
                Policy::deployment("9.9.9.9:51821".parse().unwrap(), "9.9.9.9/32,1.1.1.1/32")
                    .unwrap();
            assert!(Resolver::direct(gate.transport.clone(), &denied).is_err());
            routes.pause();
            routes.drain().await;
        })
        .await;
    }

    #[tokio::test]
    async fn vpn_dns_uses_profile_provider_on_backup_and_accepts_negative_reply() {
        for override_dns in [false, true] {
            within(async {
            let f = Fixture::new().await;
            let gate = gateway(f.ca.transport());
            let mut routes = VpnRoutes::default();
            let mut rules:gateway_api::Routing = serde_json::from_value(serde_json::json!({
                "enabled":true, "profiles":[
                    {"name":"some", "domains":["test"], "upstreams":["test","down"],
                     "dns":{"mode":"split","provider":{"protocol":"dot","addresses":["8.8.8.8"],"tls_name":"resolver.test"},
                            "domains":["a.test"],"block_dot":true}}
                ]
            })).unwrap();
            if override_dns {
                let profile = &mut rules.profiles[0];
                let provider = profile.dns.take().unwrap().provider.unwrap();
                profile.member_dns.insert("test".into(), provider);
            }
            let mut down=(*f.entry).clone();
            down.name="down".into();
            down.uri="https://unavailable:fixture@127.0.0.1:1".into();
            routes.resume(f.entry.clone(), Arc::new(crate::runtime::ProfileRoutes{
                rules,entries:vec![down,(*f.entry).clone()]
            }));
            let query=[&QUERY[..14],b"\x04test",&QUERY[14..]].concat();
            let (mut client,_grant)=dns_request_for(&routes,gate.clone(),&query).await;
            let mut upstream=f.proxy().await;
            assert!(head(&mut upstream).await.starts_with("CONNECT 8.8.8.8:853 HTTP/1.1\r\n"));
            upstream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
            upstream.flush().await.unwrap();
            let mut tls=f.ca.server("resolver.test").accept(upstream).await.unwrap();
            assert_eq!(tls.read_u16().await.unwrap() as usize,query.len());
            let mut answer=vec![0;query.len()];
            tls.read_exact(&mut answer).await.unwrap();
            assert_eq!(answer,query);
            answer[2]=0x81;
            answer[3]=0x83;
            tls.write_u16(answer.len() as u16).await.unwrap();
            tls.write_all(&answer).await.unwrap();
            tls.flush().await.unwrap();
            assert_eq!(read_frame::<Ack>(&mut client).await.unwrap(),Ack::Dns{wire:answer});
            f.no_extra_connections().await;
            routes.pause();
            routes.drain().await;
        }).await;
        }
    }

    #[tokio::test]
    async fn vpn_dns_follows_profiles_and_isolates_idle_connections() {
        within(async {
            let first = Fixture::new().await;
            let mut second = Fixture::new().await;
            Arc::make_mut(&mut second.entry).name = "other".into();
            let gate = gateway(
                Transport::from_pem(format!("{}{}", first.ca.pem, second.ca.pem).as_bytes())
                    .unwrap(),
            );
            let mut routes = profile_dns_routes(&first, &second);
            let mut other = QUERY.to_vec();
            other[13] = b'b';
            let mut sockets = Vec::new();
            for (query, expected, forbidden) in [
                (QUERY, &first, &second),
                (&other, &second, &first),
                (QUERY, &first, &second),
            ] {
                let (mut client, _grant) = dns_request_for(&routes, gate.clone(), query).await;
                let mut server = tokio::select! {
                    _=forbidden.upstream.accept()=>panic!("query crossed the profile boundary"),
                    s=dns_server(expected)=>s,
                };
                dns_reply_for(&mut server, &mut client, query).await;
                tokio::task::yield_now().await;
                // Keep the idle socket alive while the next profile is selected.
                sockets.push(server);
            }
            routes.pause();
            routes.drain().await;
        })
        .await;
    }

    #[tokio::test]
    async fn vpn_dns_respects_member_priority_and_connect_refusals() {
        within(async {
            let first = Fixture::new().await;
            let mut backup = Fixture::new().await;
            Arc::make_mut(&mut backup.entry).name = "backup".into();
            let gate = gateway(
                Transport::from_pem(format!("{}{}", first.ca.pem, backup.ca.pem).as_bytes())
                    .unwrap(),
            );
            let mut routes = VpnRoutes::default();
            let rules = serde_json::from_value(serde_json::json!({
                "enabled":true, "profiles":[
                    {"name":"same", "domains":["*"], "upstreams":["backup","test"]}
                ]
            }))
            .unwrap();
            gate.transport
                .channels
                .sync(&[(*first.entry).clone(), (*backup.entry).clone()]);
            routes.resume(
                backup.entry.clone(),
                Arc::new(crate::runtime::ProfileRoutes {
                    rules,
                    entries: vec![(*first.entry).clone(), (*backup.entry).clone()],
                }),
            );
            for status in [403, 503] {
                let (mut client, _grant) = dns_request(&routes, gate.clone()).await;
                let mut upstream = first.proxy().await;
                assert!(head(&mut upstream).await.starts_with("CONNECT "));
                upstream
                    .write_all(
                        format!("HTTP/1.1 {status} Error\r\nContent-Length: 0\r\n\r\n").as_bytes(),
                    )
                    .await
                    .unwrap();
                upstream.flush().await.unwrap();
                if status == 403 {
                    assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
                    backup.no_extra_connections().await;
                    continue;
                }
                let mut server = dns_server(&backup).await;
                dns_reply(&mut server, &mut client).await;
                let (mut next, _grant) = dns_request(&routes, gate.clone()).await;
                dns_reply(&mut server, &mut next).await;
                first.no_extra_connections().await;
                gate.transport.channels.get(&first.entry).observed(true);
                let (mut recovered, _grant) = dns_request(&routes, gate.clone()).await;
                let mut server = dns_server(&first).await;
                dns_reply(&mut server, &mut recovered).await;
            }
            routes.pause();
            routes.drain().await;
        })
        .await;
    }

    #[tokio::test]
    async fn concurrent_vpn_and_dns_timeouts_report_their_own_phases() {
        let first = Fixture::new().await;
        let mut second = Fixture::new().await;
        Arc::make_mut(&mut second.entry).name = "other".into();
        let gate = gateway(first.ca.transport());
        let mut routes = profile_dns_routes(&first, &second);
        let mut tcp = authorized(&routes, gate.transport.clone(), "93.184.216.34:80");
        assert_eq!(read_frame::<Ack>(&mut tcp).await.unwrap(), Ack::Tcp);
        tcp.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
            .await
            .unwrap();
        let mut peer = within(first.proxy()).await;
        assert!(within(head(&mut peer)).await.starts_with("CONNECT "));

        let (mut dns, _grant) = dns_request(&routes, gate.clone()).await;
        let (mut handshake, _) = within(first.upstream.accept()).await.unwrap();
        assert_eq!(within(handshake.read_u8()).await.unwrap(), 22);
        tokio::time::pause();
        advance(Duration::from_millis(14500)).await;
        tokio::time::resume();
        assert_eq!(within(tcp.read(&mut [0])).await.unwrap(), 0);
        assert_eq!(within(dns.read(&mut [0])).await.unwrap(), 0);
        let errors = gate.transport.routing_errors();
        assert_eq!(errors.len(), 2);
        for (source, reason) in [
            ("VPN", "Timeout during proxy CONNECT"),
            ("VPN DNS", "Timeout during TLS handshake"),
        ] {
            let row = errors.iter().find(|row| row["source"] == source).unwrap();
            assert_eq!(row["profile"], "special");
            assert_eq!(row["reason"], reason);
        }
        let quality = serde_json::to_value(gate.transport.analytics.quality.rows()).unwrap();
        assert_eq!(quality[0]["setup_errors"]["timeout"], 1);
        assert_eq!(quality[0]["relay"], serde_json::json!({}));
        routes.pause();
        routes.drain().await;
    }

    #[tokio::test]
    async fn vpn_reports_remote_504_for_connect_and_dns_responses() {
        within(async {
            let first = Fixture::new().await;
            let mut second = Fixture::new().await;
            Arc::make_mut(&mut second.entry).name = "other".into();
            let gate = gateway(first.ca.transport());
            let mut routes = profile_dns_routes(&first, &second);
            let refusal = b"HTTP/1.1 504 Private text\r\nContent-Length: 0\r\n\r\n";
            let mut tcp = authorized(&routes, gate.transport.clone(), "93.184.216.34:80");
            assert_eq!(read_frame::<Ack>(&mut tcp).await.unwrap(), Ack::Tcp);
            tcp.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
                .await
                .unwrap();
            let mut peer = first.proxy().await;
            assert!(head(&mut peer).await.starts_with("CONNECT "));
            peer.write_all(refusal).await.unwrap();
            peer.flush().await.unwrap();
            assert_eq!(tcp.read(&mut [0]).await.unwrap(), 0);
            let (mut client, _grant) = dns_request(&routes, gate.clone()).await;
            let mut server = dns_server(&first).await;
            dns_query(&mut server, QUERY).await;
            server.write_all(refusal).await.unwrap();
            server.flush().await.unwrap();
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
            let errors = gate.transport.routing_errors();
            assert_eq!(errors.len(), 2);
            for row in errors {
                assert_eq!(row["reason"], "504 Gateway Timeout");
            }
            routes.pause();
            routes.drain().await;
        })
        .await;
    }

    #[tokio::test]
    async fn vpn_dns_cannot_fall_back_to_another_profile() {
        within(async {
            let first = Fixture::new().await;
            let mut second = Fixture::new().await;
            Arc::make_mut(&mut second.entry).name = "other".into();
            let gate = gateway(first.ca.transport());
            let mut routes = profile_dns_routes(&first, &second);
            let (mut client, _grant) = dns_request(&routes, gate.clone()).await;
            let mut upstream = first.proxy().await;
            assert!(head(&mut upstream).await.starts_with("CONNECT "));
            upstream
                .write_all(b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            upstream.shutdown().await.unwrap();
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
            second.no_extra_connections().await;
            let errors = gate.transport.routing_errors();
            assert_eq!(errors[0]["profile"], "special");
            assert_eq!(errors[0]["reason"], "503 Service Unavailable");
            routes.pause();
            routes.drain().await;
        })
        .await;
    }

    #[tokio::test]
    async fn doh_reuse_and_cutover_close_the_idle_tunnel_before_recovery() {
        within(async {
            let f = Fixture::new().await;
            let gate = gateway(f.ca.transport());
            let mut routes = VpnRoutes::default();
            routes.resume(f.entry.clone(), Default::default());
            let (mut first, _grant) = dns_request(&routes, gate.clone()).await;
            let mut server = dns_server(&f).await;
            dns_reply(&mut server, &mut first).await;
            assert!(gate.admit(&tcp("10.0.0.1:443")).is_err());
            let (mut second, _grant) = dns_request(&routes, gate.clone()).await;
            dns_reply(&mut server, &mut second).await;
            routes.pause();
            routes.drain().await;
            assert!(server.read_u8().await.is_err());
            let (mut pending, _) = dns_request(&routes, gate.clone()).await;
            assert!(pending.read_u8().await.is_err());
            let next = Fixture::new().await;
            routes.resume(next.entry.clone(), Default::default());
            let (mut third, _) = dns_request(&routes, gateway(next.ca.transport())).await;
            let mut server = dns_server(&next).await;
            dns_reply(&mut server, &mut third).await;
            routes.pause();
            routes.drain().await;
            assert!(server.read_u8().await.is_err());
            f.no_extra_connections().await;
        })
        .await;
    }

    #[tokio::test]
    async fn doh_revoke_disconnect_timeout_and_pause_drop_unfinished_work() {
        let f = Fixture::new().await;
        let gate = gateway(f.ca.transport());
        let mut routes = VpnRoutes::default();
        for reason in [
            "revoke",
            "disconnect",
            "timeout",
            "pause",
            "idle revoke",
            "idle timeout",
        ] {
            routes.resume(f.entry.clone(), Default::default());
            let (mut client, cancel) = dns_request(&routes, gate.clone()).await;
            let mut server = within(dns_server(&f)).await;
            if reason.starts_with("idle") {
                within(dns_reply(&mut server, &mut client)).await;
            } else {
                within(dns_query(&mut server, QUERY)).await;
            }
            match reason {
                "disconnect" => drop(client),
                "pause" => routes.pause(),
                "revoke" | "idle revoke" => cancel.send(()).unwrap(),
                _ => {
                    tokio::time::pause();
                    advance(Duration::from_secs(if reason == "timeout" {
                        16
                    } else {
                        601
                    }))
                    .await;
                    tokio::time::resume();
                    tokio::task::yield_now().await;
                }
            }
            assert!(within(server.read_u8()).await.is_err(), "{reason}");
            assert_eq!(gate.dns.available_permits(), DNS_LIMIT);
        }
        routes.pause();
        routes.drain().await;
        f.no_extra_connections().await;
    }

    #[tokio::test]
    async fn profile_blocks_external_dot_for_its_domain_and_hidden_names() {
        within(async {
            let f = Fixture::new().await;
            let mut routes = VpnRoutes::default();
            let rules = serde_json::from_value(serde_json::json!({
                "enabled":true, "profiles":[
                    {"name":"protected", "domains":["example.org"], "upstreams":["test"],
                     "dns":{"mode":"default","provider":null,"domains":[],"block_dot":true}},
                    {"name":"rest", "domains":["*"], "upstreams":[]}
                ]
            }))
            .unwrap();
            routes.resume(
                f.entry.clone(),
                Arc::new(crate::runtime::ProfileRoutes {
                    rules,
                    entries: vec![(*f.entry).clone()],
                }),
            );
            for hello in [
                &b"GET / HTTP/1.1\r\nHost: dns.example.org\r\n\r\n"[..],
                b"\x01XX",
            ] {
                let mut client = authorized(&routes, f.ca.transport(), "8.8.8.8:853");
                assert_eq!(read_frame::<Ack>(&mut client).await.unwrap(), Ack::Tcp);
                client.write_all(hello).await.unwrap();
                assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
            }
            f.no_extra_connections().await;
        })
        .await;
    }

    #[tokio::test]
    async fn block_external_dot_before_opening_a_tunnel() {
        let mut f = Fixture::new().await;
        Arc::make_mut(&mut f.entry).dns.block_dot = true;
        let gate = gateway(f.ca.transport());
        let (_client, stream) = UnixStream::pair().unwrap();
        let route = Arc::new(Route {
            entry: f.entry.clone(),
            routing: Default::default(),
            dns: Pool::default(),
        });
        let (ready, _rx) = oneshot::channel();
        let error = within(gate.forward(
            route,
            stream,
            tcp("8.8.8.8:853"),
            Setup {
                ready,
                tcp: Default::default(),
            },
        ))
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        f.no_extra_connections().await;
    }
}
