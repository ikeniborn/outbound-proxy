//! Docker network policy and transactional forwarding listeners.

use crate::{
    activation::Runtime,
    catalog::{Entry, State},
    forward::Frontend,
    store::Effect,
    transport::Transport,
    vpn::{CheckRoute, VpnRoutes},
    Error,
};
use ipnet::Ipv4Net;
use socket2::{Domain, Socket, Type};
use std::{
    collections::HashMap,
    ffi::CStr,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
};
use tokio::{
    net::{TcpListener, TcpStream},
    runtime::Handle,
    task::JoinSet,
};

pub const FORWARD_PORT: u16 = 18888;
const MANAGEMENT_PORT: u16 = 18890;
const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;

#[derive(Clone)]
struct Endpoint {
    ip: Ipv4Addr,
    sources: Vec<Ipv4Net>,
}

#[derive(Clone)]
pub struct Network {
    secure: Vec<(u16, Arc<crate::secure::Identity>)>,
    backend: Option<Endpoint>,
    password_address: String,
    device_address: String,
    management: Endpoint,
    forward: Endpoint,
    client: Option<Endpoint>,
    management_port: u16,
    forward_port: u16,
    pub(crate) host_port: u16,
    pub(crate) lan: Option<Ipv4Addr>,
    pub(crate) image: String,
    pub(crate) inventory_network: String,
    pub(crate) vpn: Option<gateway_api::Policy>,
}

fn concrete(addr: &Ipv4Addr) -> bool {
    !addr.is_unspecified() && !addr.is_multicast() && !addr.is_broadcast()
}

fn address(raw: &str) -> Result<Ipv4Addr, Error> {
    raw.parse().ok().filter(concrete).ok_or(Error::Network)
}

fn public_address(raw: Option<&String>) -> Result<String, Error> {
    let Some(value) = raw else {
        return Ok(String::new());
    };
    let (host, port) = value.rsplit_once(':').ok_or(Error::Network)?;
    let valid_host = match host.parse::<Ipv4Addr>() {
        Ok(ip) => concrete(&ip),
        Err(_) => {
            rustls::pki_types::DnsName::try_from(host).is_ok()
                && !host.contains('_')
                && !host.ends_with('.')
                && host.contains('.')
        }
    };
    if !valid_host
        || port.parse::<std::num::NonZeroU16>().is_err()
        || !port.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(Error::Network);
    }
    Ok(value.clone())
}

fn subnet(raw: &str) -> Result<Ipv4Net, Error> {
    let net: Ipv4Net = if raw.contains('/') {
        raw.parse().map_err(|_| Error::Network)?
    } else {
        address(raw)?.into()
    };
    if net.addr() != net.network()
        || net.prefix_len() == 0
        || (net.prefix_len() == 32 && !concrete(&net.addr()))
    {
        return Err(Error::Network);
    }
    Ok(net)
}

impl Network {
    pub(crate) fn destination_policy(&self) -> gateway_api::Policy {
        let mut policy = self.vpn.clone().unwrap_or_else(|| gateway_api::Policy {
            dns: Ipv4Addr::UNSPECIFIED,
            excluded: Vec::new(),
        });
        for endpoint in [&self.forward, &self.management]
            .into_iter()
            .chain(&self.client)
            .chain(&self.backend)
        {
            policy.excluded.push(endpoint.ip.into());
            policy.excluded.extend(&endpoint.sources);
        }
        policy.excluded.extend(self.lan.map(Ipv4Net::from));
        policy
    }

    /// Load the optional ingress identity after dropping the bootstrap privileges.
    pub fn enable_secure(&mut self, dir: &std::path::Path) -> Result<(), Error> {
        self.set_identity(18443, crate::secure::Identity::devices(dir)?)
    }

    pub fn enable_password(&mut self, dir: &std::path::Path) -> Result<(), Error> {
        self.set_identity(
            18444,
            crate::secure::Identity::password(dir, self.backend.is_some(), None)?,
        )
    }

    pub fn enable_managed_password(
        &mut self,
        dir: &std::path::Path,
        accounts: &std::path::Path,
    ) -> Result<(), Error> {
        self.set_identity(
            18444,
            crate::secure::Identity::password(dir, self.backend.is_some(), Some(accounts))?,
        )
    }

    pub(crate) fn passwords(&self) -> Option<crate::password::Passwords> {
        self.secure
            .iter()
            .find_map(|(_, identity)| identity.passwords().cloned())
    }

    fn set_identity(&mut self, port: u16, identity: crate::secure::Identity) -> Result<(), Error> {
        if self
            .secure
            .iter()
            .any(|(old, other)| *old != port && identity.shares_client_authority(other))
        {
            return Err(Error::InvalidSettings);
        }
        self.secure.retain(|(old, _)| *old != port);
        self.secure.push((port, Arc::new(identity)));
        Ok(())
    }

    pub fn vpn_installed(&self) -> bool {
        self.vpn.is_some()
    }

    pub fn configured(env: &HashMap<String, String>) -> Result<Self, Error> {
        let get = |key: &str| env.get(key).map(String::as_str).unwrap_or_default();
        let endpoint = |ip, sources| -> Result<Endpoint, Error> {
            Ok(Endpoint {
                ip: address(get(ip))?,
                sources: get(sources)
                    .split(',')
                    .map(subnet)
                    .collect::<Result<_, _>>()?,
            })
        };
        let management = endpoint("OP_MANAGEMENT_IP", "OP_MANAGEMENT_SOURCES")?;
        if management.sources.iter().any(|net| net.prefix_len() != 32) {
            return Err(Error::Network);
        }
        let forward = endpoint("OP_FORWARD_IP", "OP_FORWARD_SOURCES")?;
        let client = match (get("OP_CLIENT_IP"), get("OP_CLIENT_SUBNET")) {
            ("", "") => None,
            (ip, net) => {
                let ip = address(ip)?;
                let net = subnet(net)?;
                if !net.contains(&ip)
                    || [LOCAL, forward.ip, management.ip]
                        .iter()
                        .any(|addr| net.contains(addr))
                    || management
                        .sources
                        .iter()
                        .chain(&forward.sources)
                        .any(|source| {
                            source.contains(&net.network()) || net.contains(&source.network())
                        })
                {
                    return Err(Error::Network);
                }
                Some(Endpoint {
                    ip,
                    sources: vec![net],
                })
            }
        };
        let backend = match (env.get("OP_HTTPS_BACKEND_IP"), env.get("OP_HTTPS_PEER_IP")) {
            (None, None) => None,
            (Some(bind), Some(peer)) => {
                let ip = address(bind)?;
                let peer = address(peer)?;
                if ip == peer
                    || [&management, &forward]
                        .into_iter()
                        .chain(&client)
                        .any(|endpoint| [ip, peer].contains(&endpoint.ip))
                {
                    return Err(Error::Network);
                }
                Some(Endpoint {
                    ip,
                    sources: vec![peer.into()],
                })
            }
            _ => return Err(Error::Network),
        };
        let host_port = match env.get("OP_HOST_PORT") {
            Some(raw) => raw.parse().map_err(|_| Error::InvalidPort)?,
            None => FORWARD_PORT,
        };
        State {
            port: host_port,
            ..State::default()
        }
        .validate()?;
        let lan = match get("OP_LAN_IP") {
            "" => None,
            ip => Some(address(ip)?),
        };
        let vpn = match (env.get("OP_WG_ENDPOINT"), env.get("OP_WG_EXCLUDED")) {
            (None, None) => None,
            (Some(endpoint), Some(excluded)) => {
                let endpoint = endpoint.parse().map_err(|_| Error::Network)?;
                Some(gateway_api::Policy::deployment(endpoint, excluded).ok_or(Error::Network)?)
            }
            _ => return Err(Error::Network),
        };
        Ok(Self {
            vpn,
            secure: Vec::new(),
            password_address: public_address(env.get("OP_HTTPS_PASSWORD_ADDRESS"))?,
            device_address: public_address(env.get("OP_HTTPS_DEVICE_ADDRESS"))?,
            backend,
            management,
            forward,
            client,
            management_port: MANAGEMENT_PORT,
            forward_port: FORWARD_PORT,
            host_port,
            lan,
            image: get("OP_IMAGE").to_owned(),
            inventory_network: env
                .get("OP_INVENTORY_NETWORK")
                .cloned()
                .unwrap_or_else(|| "outbound-proxy-clients".into()),
        })
    }

    /// Allow isolated loopback fixtures to coexist without changing any OP_* input.
    pub fn loopback_only(mut self, forward_port: u16, management_port: u16) -> Result<Self, Error> {
        if forward_port == 0
            || !self.management.ip.is_loopback()
            || !self.forward.ip.is_loopback()
            || self.backend.as_ref().is_some_and(|b| !b.ip.is_loopback())
            || self
                .client
                .as_ref()
                .is_some_and(|client| !client.ip.is_loopback())
        {
            return Err(Error::Network);
        }
        self.forward_port = forward_port;
        self.management_port = management_port;
        Ok(self)
    }

    pub(crate) fn active_address(&self) -> SocketAddr {
        (LOCAL, self.forward_port).into()
    }

    pub fn docker_supported(&self) -> bool {
        self.client.is_some()
    }

    pub(crate) fn connections(&self) -> serde_json::Value {
        // Null means absent. An empty address marks a configured listener on a legacy site.
        let enabled = |port| self.secure.iter().any(|(p, _)| *p == port);
        serde_json::json!({
            "password": enabled(18444).then_some(&self.password_address),
            "device": enabled(18443).then_some(&self.device_address),
            "docker": self.docker_listener(),
        })
    }

    pub(crate) fn docker_listener(&self) -> Option<serde_json::Value> {
        let client = self.client.as_ref()?;
        Some(serde_json::json!({
            "ip": client.ip,
            "port": self.forward_port,
            "subnet": client.sources.first()?.to_string(),
        }))
    }

    pub fn bind_management(&self) -> Result<Management, Error> {
        Ok(Management(
            self.management
                .bind(self.management_port)
                .map_err(|_| Error::Network)?,
        ))
    }
}

// Pin each concrete destination to its receiving device. A bind to just the
// local address would also accept packets arriving through another bridge.
fn interface_for(ip: Ipv4Addr) -> io::Result<Vec<u8>> {
    if ip.is_loopback() {
        return Ok(b"lo".to_vec());
    }
    let mut list = std::ptr::null_mut();
    // SAFETY: getifaddrs initializes list on success. Its entries, IPv4
    // addresses and NUL-terminated names stay valid until freeifaddrs.
    unsafe {
        if libc::getifaddrs(&mut list) != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut current = list;
        let mut found = None;
        while let Some(item) = current.as_ref() {
            if !item.ifa_addr.is_null() && (*item.ifa_addr).sa_family as i32 == libc::AF_INET {
                let addr = &*item.ifa_addr.cast::<libc::sockaddr_in>();
                if addr.sin_addr.s_addr.to_ne_bytes() == ip.octets() {
                    let name = CStr::from_ptr(item.ifa_name).to_bytes();
                    if found.as_deref().is_some_and(|old| old != name) {
                        found = None;
                        break;
                    }
                    found = Some(name.to_vec());
                }
            }
            current = item.ifa_next;
        }
        libc::freeifaddrs(list);
        found.ok_or(io::ErrorKind::AddrNotAvailable.into())
    }
}

struct Listener {
    socket: TcpListener,
    address: SocketAddr,
    sources: Vec<Ipv4Net>,
}

impl Endpoint {
    fn bind(&self, port: u16) -> io::Result<Listener> {
        let socket = Socket::new(Domain::IPV4, Type::STREAM, None)?;
        socket.bind_device(Some(&interface_for(self.ip)?))?;
        socket.set_reuse_address(true)?;
        socket.set_nonblocking(true)?;
        socket.bind(&SocketAddr::from((self.ip, port)).into())?;
        socket.listen(100)?;
        let socket = TcpListener::from_std(socket.into())?;
        Ok(Listener {
            address: socket.local_addr()?,
            socket,
            sources: self.sources.clone(),
        })
    }
}

impl Listener {
    // On the private bridge both TLS entrances accept only the selected edge.
    async fn serve_secure(self: Arc<Self>, gateway: Arc<crate::secure::Gateway>, backend: bool) {
        let accept = || async {
            if backend {
                self.accept(false).await
            } else {
                self.socket.accept().await.map(|p| p.0)
            }
        };
        let mut sessions = JoinSet::new();
        let passwords = gateway.identity.passwords();
        let mut refresh = tokio::time::interval(std::time::Duration::from_secs(1));
        refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        if let Some(passwords) = passwords {
            refresh.tick().await;
            passwords.refresh().await;
        }
        loop {
            tokio::select! {
                _ = refresh.tick(), if passwords.is_some() => {
                    if let Some(accounts) = passwords { accounts.refresh().await; }
                }
                _ = sessions.join_next(), if !sessions.is_empty() => {}
                result = accept(), if sessions.len() < 100 => {
                    let Ok(tcp) = result else {
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                        continue;
                    };
                    let gateway = gateway.clone();
                    sessions.spawn(async move { let _ = gateway.session(tcp).await; });
                }
            }
        }
    }

    async fn accept(&self, forwarding: bool) -> io::Result<TcpStream> {
        loop {
            let (mut socket, peer) = self.socket.accept().await?;
            if let IpAddr::V4(ip) = peer.ip() {
                if socket.local_addr()? == self.address
                    && self.sources.iter().any(|net| net.contains(&ip))
                {
                    return Ok(socket);
                }
            }
            if forwarding {
                use tokio::io::AsyncWriteExt;
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
            }
        }
    }
}

pub struct Management(Listener);

impl Management {
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.socket.local_addr()
    }

    pub async fn accept(&self) -> io::Result<TcpStream> {
        self.0.accept(false).await
    }
}

#[derive(Default, PartialEq, Eq)]
pub(crate) struct ProfileRoutes {
    pub rules: gateway_api::Routing,
    pub entries: Vec<Entry>,
}

// Call only after matching the routing rules. Probe domains do not affect live sessions.
pub(crate) fn dns_changed(a: &gateway_api::Routing, b: &gateway_api::Routing) -> bool {
    a.profiles
        .iter()
        .zip(&b.profiles)
        .any(|(a, b)| !a.disabled && (a.dns != b.dns || a.member_dns != b.member_dns))
}

impl ProfileRoutes {
    fn from_state(state: &State) -> Self {
        if !state.routing.enabled {
            return Self::default();
        }
        Self {
            rules: state.routing.clone(),
            entries: state.upstreams.clone(),
        }
    }

    fn matches(&self, state: &State) -> bool {
        // Disabled profiles are drafts. Their membership can change without a cutover.
        if !state.routing.enabled {
            return !self.rules.enabled;
        }
        self.rules.same_routes(&state.routing)
            && !dns_changed(&self.rules, &state.routing)
            && self
                .entries
                .iter()
                .map(|e| (&e.name, &e.uri))
                .eq(state.upstreams.iter().map(|e| (&e.name, &e.uri)))
    }
}

struct Route {
    entry: Arc<Entry>,
    routing: Arc<ProfileRoutes>,
    policy: gateway_api::Policy,
    checks: tokio::sync::watch::Sender<()>,
    docker: bool,
    secure: Vec<(Arc<Listener>, Arc<crate::secure::Identity>)>,
    sockets: Vec<(Arc<Listener>, Frontend)>,
}

impl Route {
    fn matches(&self, state: &State, network: &Network) -> bool {
        state.enabled
            && self.routing.matches(state)
            && self.docker == (state.docker && network.docker_supported())
            && state.upstreams.iter().any(|entry| {
                Some(&entry.name) == state.selected.as_ref()
                    && entry.uri == self.entry.uri
                    && entry.dns == self.entry.dns
            })
    }
}

pub(crate) struct Routes {
    pub(crate) health_generation: Option<String>,
    pub network: Network,
    pub(crate) vpn: Option<VpnRoutes>,
    transport: Transport,
    host: Frontend,
    client: Frontend,
    live: Option<Route>,
    staged: Option<Route>,
    secure_tasks: JoinSet<()>,
    accepting: JoinSet<()>,
    sessions: Arc<Mutex<JoinSet<()>>>,
}

impl Routes {
    pub fn new(network: Network, transport: Transport) -> Self {
        Self {
            vpn: network
                .vpn
                .clone()
                .map(|policy| VpnRoutes::new(transport.clone(), policy)),
            network,
            transport,
            host: Frontend::new(),
            client: Frontend::new(),
            health_generation: None,
            live: None,
            staged: None,
            secure_tasks: JoinSet::new(),
            accepting: JoinSet::new(),
            sessions: Arc::default(),
        }
    }

    pub(crate) fn check_route(&self) -> Option<CheckRoute> {
        self.vpn
            .as_ref()?
            .check_route(&self.transport, self.network.vpn.as_ref()?)
    }

    pub fn running(&self) -> bool {
        self.live.is_some() && !self.accepting.is_empty()
    }

    pub(crate) fn https_running(&self) -> bool {
        self.running() && !self.secure_tasks.is_empty()
    }

    pub(crate) fn active_profiles(&self) -> Option<Arc<ProfileRoutes>> {
        let live = self.live.as_ref()?;
        (self.running() && live.routing.rules.enabled).then(|| live.routing.clone())
    }

    pub(crate) fn profile_check(
        &self,
        state: &State,
        generation: String,
        name: &str,
    ) -> Option<CheckRoute> {
        let active = self.active_profiles()?;
        let live = self
            .live
            .as_ref()
            .filter(|r| r.matches(state, &self.network))?;
        let profile = active
            .rules
            .profiles
            .iter()
            .find(|p| !p.disabled && p.name == name && !p.domains.is_empty())?;
        let (_, first, _) = self
            .transport
            .profile_candidates(&active.entries, &profile.upstreams)
            .into_iter()
            .next()?;
        // Pin both stages to the first live choice, including the profile's resolver.
        let mut entry = first.clone();
        entry.dns = profile.dns_for(&entry.name);
        Some(CheckRoute {
            id: generation,
            entry: Arc::new(entry),
            paused: live.checks.subscribe(),
            transport: self.transport.clone(),
            policy: live.policy.clone(),
        })
    }

    fn bind(&self, state: &State) -> Result<Option<Route>, Error> {
        if !state.enabled {
            return Ok(None);
        }
        let entry = state
            .upstreams
            .iter()
            .find(|e| Some(&e.name) == state.selected.as_ref())
            .ok_or(Error::MissingSelection)?;
        let mut sockets = vec![];
        let mut add = |endpoint: &Endpoint, frontend: &Frontend| -> Result<(), Error> {
            let previous = self.live.as_ref().and_then(|route| {
                route
                    .sockets
                    .iter()
                    .find(|(socket, _)| socket.address.ip() == endpoint.ip)
            });
            let socket = match previous {
                Some((existing, _)) => existing.clone(),
                None => Arc::new(
                    endpoint
                        .bind(self.network.forward_port)
                        .map_err(|_| Error::Network)?,
                ),
            };
            sockets.push((socket, frontend.clone()));
            Ok(())
        };
        let local = Endpoint {
            ip: LOCAL,
            sources: vec![LOCAL.into()],
        };
        // The in-container failover probe must always exercise the upstream.
        add(&local, &self.host)?;
        let policy = self.network.destination_policy();
        let routing = Arc::new(ProfileRoutes::from_state(state));
        if self.network.forward.ip != LOCAL {
            add(
                &self.network.forward,
                &self.host.with_profiles(&routing, &policy, "Published"),
            )?;
        }
        if let Some(client) = self.network.client.as_ref().filter(|_| state.docker) {
            add(
                client,
                &self.client.with_profiles(&routing, &policy, "Docker"),
            )?;
        }
        let mut secure = Vec::new();
        if state.routing.enabled {
            for (port, identity) in &self.network.secure {
                let existing = self.live.as_ref().and_then(|route| {
                    route
                        .secure
                        .iter()
                        .find(|(listener, _)| listener.address.port() == *port)
                });
                let listener = match existing {
                    Some((listener, _)) => listener.clone(),
                    None => Arc::new(
                        self.network
                            .backend
                            .as_ref()
                            .unwrap_or(&self.network.forward)
                            .bind(*port)
                            .map_err(|_| Error::Network)?,
                    ),
                };
                secure.push((listener, identity.clone()));
            }
        }
        Ok(Some(Route {
            secure,
            entry: Arc::new(entry.clone()),
            routing,
            policy,
            checks: tokio::sync::watch::channel(()).0,
            docker: state.docker && self.network.docker_supported(),
            sockets,
        }))
    }

    // Only the blocking operation worker calls these methods. Accept tasks
    // and sessions never acquire the catalog or operation lock.
    fn retire_checks(&self) {
        if let Some(live) = &self.live {
            live.checks.send_replace(());
        }
    }

    pub(crate) fn pause(&mut self) {
        self.retire_checks();
        self.stop_secure();
        if let Some(vpn) = &mut self.vpn {
            vpn.pause();
        }
        Handle::current().block_on(self.accepting.shutdown());
    }

    fn drain(&mut self) {
        if let Some(vpn) = &mut self.vpn {
            Handle::current().block_on(vpn.drain());
        }
        let mut old = std::mem::take(&mut *self.sessions.lock().unwrap());
        Handle::current().block_on(old.shutdown());
    }

    fn stop_secure(&mut self) {
        if !self.secure_tasks.is_empty() {
            Handle::current().block_on(self.secure_tasks.shutdown());
        }
    }

    // Publish only after the operation worker has verified the current state
    // and journal. A failed recovery can leave ordinary tunnels alive.
    pub(crate) fn refresh_dns_routes(&mut self, committed: Option<&State>) {
        let running = self.running();
        if !running
            || !self
                .live
                .as_ref()
                .zip(committed)
                .is_some_and(|(route, state)| route.matches(state, &self.network))
        {
            self.stop_secure();
        }
        if committed.is_none() {
            self.retire_checks();
        }
        if let (Some(route), Some(state)) = (&mut self.live, committed) {
            // HTTP sessions depend only on the endpoint. A name or DNS commit
            // replaces the VPN snapshot without rebinding the HTTP listener.
            if let Some(selected) = state
                .upstreams
                .iter()
                .find(|e| Some(&e.name) == state.selected.as_ref())
            {
                if route.entry.uri == selected.uri && route.entry.as_ref() != selected {
                    route.entry = Arc::new(selected.clone());
                }
            }
            // Profile checks also need the committed DNS policy without a gateway.
            // Domain and membership changes require a forwarding cutover.
            if state.routing.enabled
                && route.routing.rules.same_routes(&state.routing)
                && dns_changed(&route.routing.rules, &state.routing)
            {
                route.routing = Arc::new(ProfileRoutes::from_state(state));
            }
            if running && route.matches(state, &self.network) && self.secure_tasks.is_empty() {
                for (listener, identity) in &route.secure {
                    let gateway = Arc::new(crate::secure::Gateway {
                        identity: identity.clone(),
                        transport: self.transport.clone(),
                        routes: route.routing.clone(),
                        policy: route.policy.clone(),
                    });
                    self.secure_tasks.spawn(
                        listener
                            .clone()
                            .serve_secure(gateway, self.network.backend.is_some()),
                    );
                }
            }
            let Some(vpn) = &mut self.vpn else { return };
            if running && route.matches(state, &self.network) {
                vpn.resume(route.entry.clone(), route.routing.clone());
                return;
            }
        }
        if let Some(vpn) = &mut self.vpn {
            vpn.pause();
            Handle::current().block_on(vpn.drain());
        }
    }

    pub fn shutdown(&mut self) {
        self.pause();
        self.drain();
        self.live = None;
        self.staged = None;
    }

    fn resume(&mut self) {
        let Some(route) = &self.live else { return };
        for (listener, frontend) in &route.sockets {
            let (listener, frontend) = (listener.clone(), frontend.clone());
            let sessions = self.sessions.clone();
            let entry = route.entry.clone();
            let transport = self.transport.clone();
            self.accepting.spawn(async move {
                loop {
                    let stream = match listener.accept(true).await {
                        Ok(stream) => stream,
                        Err(_) => {
                            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                            continue;
                        }
                    };
                    let mut group = sessions.lock().unwrap();
                    while group.try_join_next().is_some() {}
                    if let Ok(session) = frontend.admit(stream, entry.clone(), transport.clone()) {
                        group.spawn(session);
                    }
                }
            });
        }
    }
}

impl Runtime for Routes {
    fn prepare(&mut self, effect: Effect, candidate: &State) -> Result<(), Error> {
        if effect == Effect::Forwarding {
            self.pause();
            self.staged = self.bind(candidate)?;
        }
        Ok(())
    }

    fn reconcile(&mut self, effect: Effect, committed: &State) -> Result<(), Error> {
        if effect == Effect::Schedule {
            return Ok(());
        }
        self.pause();
        let same = |route: &Route| route.matches(committed, &self.network);
        let staged = self.staged.take().filter(&same);
        if !self.live.as_ref().is_some_and(same) {
            let next = match staged {
                Some(route) => Some(route),
                None => self.bind(committed)?,
            };
            self.drain();
            self.live = next;
        }
        self.resume();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine};
    use tokio::{
        io::AsyncWriteExt,
        task::spawn_blocking,
        time::{timeout, Duration},
    };

    #[tokio::test]
    async fn prepared_listener_holds_new_requests_until_reconciliation() {
        let old = TcpListener::bind((LOCAL, 0)).await.unwrap();
        let new = TcpListener::bind((LOCAL, 0)).await.unwrap();
        let state = |listener: &TcpListener| State {
            enabled: true,
            selected: Some("selected".into()),
            upstreams: vec![Entry {
                dns: Default::default(),
                name: "selected".into(),
                uri: format!("https://test:synthetic@{}", listener.local_addr().unwrap()),
            }],
            ..State::default()
        };
        let (original, candidate) = (state(&old), state(&new));
        let input = HashMap::from([
            ("OP_MANAGEMENT_IP".into(), LOCAL.to_string()),
            ("OP_MANAGEMENT_SOURCES".into(), LOCAL.to_string()),
            ("OP_FORWARD_IP".into(), LOCAL.to_string()),
            ("OP_FORWARD_SOURCES".into(), LOCAL.to_string()),
        ]);
        let port = TcpListener::bind((LOCAL, 0))
            .await
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let network = Network::configured(&input)
            .unwrap()
            .loopback_only(port, 0)
            .unwrap();
        let root = rcgen::generate_simple_self_signed(vec!["example.com".into()]).unwrap();
        let der = STANDARD.encode(root.cert.der());
        let pem = format!("-----BEGIN CERTIFICATE-----\n{der}\n-----END CERTIFICATE-----\n");
        let transport = Transport::from_pem(pem.as_bytes()).unwrap();
        let (mut routes, candidate) = spawn_blocking(move || {
            let mut routes = Routes::new(network, transport);
            routes.reconcile(Effect::Forwarding, &original).unwrap();
            routes.prepare(Effect::Forwarding, &candidate).unwrap();
            (routes, candidate)
        })
        .await
        .unwrap();
        let mut client = TcpStream::connect((LOCAL, port)).await.unwrap();
        client
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
            .await
            .unwrap();
        tokio::select! {
            _ = old.accept() => panic!("admitted on old route"),
            _ = new.accept() => panic!("admitted on uncommitted route"),
            _ = tokio::time::sleep(Duration::from_millis(75)) => {}
        }
        let mut routes = spawn_blocking(move || {
            routes.reconcile(Effect::Forwarding, &candidate).unwrap();
            routes
        })
        .await
        .unwrap();
        timeout(Duration::from_secs(3), new.accept())
            .await
            .unwrap()
            .unwrap();
        spawn_blocking(move || routes.shutdown()).await.unwrap();
    }
}
