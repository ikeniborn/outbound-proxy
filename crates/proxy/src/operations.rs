//! One catalog owner for the panel, CLI and failover scheduler.

use crate::{
    activation,
    catalog::{parse_uri, Entry, State},
    failover::{self, Schedule},
    health::Target,
    runtime::{Network, Routes, FORWARD_PORT},
    store::{Effect, Store},
    transport::Transport,
    vpn::CheckRoute,
    Error,
};
use serde::Serialize;
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex},
};
use tokio::{sync::watch, task::spawn_blocking};

pub enum Action {
    Boot,
    Status,
    List,
    Enable,
    Disable,
    Recover,
    Tick,
    Check(String),
    Use(String),
    Add(Entry),
    AddToProfile(Entry, String),
    Update {
        name: String,
        new_name: Option<String>,
        uri: Option<String>,
    },
    Priority {
        name: String,
        position: usize,
    },
    Remove(String),
    RemoveAt {
        name: String,
        generation: String,
    },
    Docker(bool),
    Failover(bool),
    Port,
}

#[derive(Debug, Serialize)]
pub struct Upstream {
    pub name: String,
    pub host: String,
    pub port: u16,
}

#[derive(Debug, Serialize)]
pub struct Deployment {
    pub image: String,
    pub endpoints: Vec<String>,
}

#[derive(Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DnsEdit {
    pub generation: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    pub rules: gateway_api::DnsRules,
}

#[derive(Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RoutingEdit {
    pub generation: String,
    pub routing: gateway_api::Routing,
}

impl std::fmt::Debug for RoutingEdit {
    fn fmt(&self, out: &mut std::fmt::Formatter) -> std::fmt::Result {
        out.write_str("RoutingEdit { .. }")
    }
}

impl std::fmt::Debug for DnsEdit {
    fn fmt(&self, out: &mut std::fmt::Formatter) -> std::fmt::Result {
        out.write_str("DnsEdit { .. }")
    }
}

#[derive(Debug, Serialize)]
pub struct View {
    pub selected: Option<String>,
    pub port: u16,
    pub enabled: bool,
    pub docker: bool,
    pub failover: bool,
    pub interval: u64,
    pub upstreams: Vec<Upstream>,
    pub running: bool,
    #[serde(skip)]
    pub(crate) https_running: bool,
    #[serde(skip)]
    pub(crate) vpn: Option<CheckRoute>,
    #[serde(skip)]
    pub(crate) dns: Vec<DnsEdit>,
    #[serde(skip)]
    pub(crate) routing: Option<Box<RoutingEdit>>,
    pub boot_enabled: bool,
    pub docker_supported: bool,
    pub recovery_pending: bool,
    pub deployment: Deployment,
    pub bridge: serde_json::Value,
}

impl View {
    pub(crate) fn profile_ready(&self) -> bool {
        self.routing.as_ref().is_some_and(|r| r.routing.vpn_ready())
    }

    fn read(store: &Store, routes: &Routes, state: &State) -> Result<Self, Error> {
        let network = &routes.network;
        let recovery_pending = store.pending()?.is_some();
        let mut endpoints = vec![format!("127.0.0.1:{}", network.host_port)];
        if let Some(lan) = network.lan {
            endpoints.push(format!("{lan}:{}", network.host_port));
        }
        let mut upstreams = Vec::new();
        for entry in &state.upstreams {
            let endpoint = parse_uri(&entry.uri)?;
            upstreams.push(Upstream {
                name: entry.name.clone(),
                host: endpoint.host.clone(),
                port: endpoint.port,
            });
        }
        Ok(Self {
            selected: state.selected.clone(),
            port: state.port,
            enabled: state.enabled,
            docker: state.docker && network.docker_supported(),
            failover: state.failover,
            interval: state.interval,
            upstreams,
            running: routes.running(),
            https_running: routes.https_running(),
            vpn: routes.check_route(),
            routing: if !recovery_pending {
                Some(Box::new(RoutingEdit {
                    generation: store.current()?,
                    routing: state.routing.clone(),
                }))
            } else {
                None
            },
            dns: if network.vpn_installed() && !recovery_pending {
                let generation = store.current()?;
                if state.routing.enabled {
                    state
                        .routing
                        .profiles
                        .iter()
                        .filter(|p| !p.disabled)
                        .map(|p| DnsEdit {
                            generation: generation.clone(),
                            upstream: None,
                            profile: Some(p.name.clone()),
                            rules: p.dns.clone().unwrap_or_default(),
                        })
                        .collect()
                } else {
                    state
                        .upstreams
                        .iter()
                        .map(|e| DnsEdit {
                            generation: generation.clone(),
                            upstream: Some(e.name.clone()),
                            profile: None,
                            rules: e.dns.clone(),
                        })
                        .collect()
                }
            } else {
                Vec::new()
            },
            boot_enabled: state.enabled,
            docker_supported: network.docker_supported(),
            recovery_pending,
            deployment: Deployment {
                image: network.image.clone(),
                endpoints,
            },
            bridge: serde_json::json!({"name":network.inventory_network,"status":"unavailable"}),
        })
    }
}

#[derive(Clone)]
pub struct Owner(Arc<Inner>);

struct Inner {
    root: PathBuf,
    passwords: Option<crate::password::Passwords>,
    vpn_installed: bool,
    connections: serde_json::Value,
    inventory_network: String,
    vpn_transition: Arc<tokio::sync::Mutex<()>>,
    routes: Mutex<Option<Routes>>,
    schedule: watch::Sender<Schedule>,
    transport: Transport,
    policy: Arc<gateway_api::Policy>,
    entries: watch::Sender<Vec<Arc<Target>>>,
}

impl Inner {
    // Repeated reads must not postpone an existing restart or failover deadline.
    fn set_schedule(&self, next: Schedule) {
        self.schedule.send_if_modified(|previous| {
            if *previous == next {
                return false;
            }
            *previous = next;
            true
        });
    }
}

struct Probe {
    source: String,
    candidate: State,
    check: Check,
}

enum Check {
    Candidate { item: usize, publish: bool },
    Profiles,
    Active(std::net::SocketAddr),
}

impl Check {
    fn forwarding(state: &State) -> Result<Self, Error> {
        if state.routing.enabled {
            return Ok(Self::Profiles);
        }
        let name = state.selected.as_deref().ok_or(Error::MissingSelection)?;
        Ok(Self::Candidate {
            item: index(state, name)?,
            publish: true,
        })
    }
}

enum Step {
    Done(View),
    Verify(Probe),
}

impl Owner {
    pub fn new(root: impl Into<PathBuf>, network: Network, transport: Transport) -> Self {
        Self(Arc::new(Inner {
            root: root.into(),
            passwords: network.passwords(),
            vpn_installed: network.vpn_installed(),
            connections: network.connections(),
            inventory_network: network.inventory_network.clone(),
            policy: Arc::new(network.destination_policy()),
            vpn_transition: Arc::default(),
            routes: Mutex::new(Some(Routes::new(network, transport.clone()))),
            schedule: watch::channel(Schedule::Off).0,
            transport,
            entries: watch::channel(Vec::new()).0,
        }))
    }

    pub(crate) fn passwords(&self) -> Option<&crate::password::Passwords> {
        self.0.passwords.as_ref()
    }

    // Read the generation and measurements under the same lock as publication.
    // During a catalog change, keep byte counters available without attributing
    // the sample to an unverified profile.
    pub(crate) fn health(&self, monitor: &crate::health::Monitor) -> serde_json::Value {
        let guard = self.0.routes.try_lock().ok();
        let mut data = serde_json::json!({"rows":monitor.snapshot()});
        if let Some(routes) = guard.as_deref().and_then(Option::as_ref) {
            if let Some(generation) = &routes.health_generation {
                data["generation"] = serde_json::json!(generation);
            }
            if let Some(choices) = self.profile_choices(routes) {
                data["choices"] = serde_json::json!(choices);
            }
        }
        data
    }

    fn profile_choices(&self, routes: &Routes) -> Option<Vec<serde_json::Value>> {
        let routes = routes.active_profiles()?;
        Some(
            routes
                .rules
                .profiles
                .iter()
                .filter(|profile| !profile.disabled)
                .map(|profile| {
                    let candidates = self
                        .0
                        .transport
                        .profile_candidates(&routes.entries, &profile.upstreams);
                    let first = candidates.first();
                    serde_json::json!({
                        "name": profile.name,
                        "upstream": first.map(|(_, entry, _)| &entry.name),
                        "retry": first.is_some_and(|(failed, _, _)| *failed),
                    })
                })
                .collect(),
        )
    }

    // Resolve the current member under the same lock order as catalog mutations.
    // The network probe never holds either lock.
    pub(crate) async fn profile_check(
        &self,
        generation: String,
        name: String,
    ) -> Result<CheckRoute, Error> {
        let inner = self.0.clone();
        spawn_blocking(move || {
            let guard = inner.routes.lock().map_err(|_| Error::RecoveryFailed)?;
            let routes = guard.as_ref().ok_or(Error::RecoveryFailed)?;
            let store = Store::open(&inner.root)?;
            current(&store, &generation)?;
            let state = store.read(&generation)?;
            routes
                .profile_check(&state, generation, &name)
                .ok_or(Error::Upstream)
        })
        .await
        .map_err(|_| Error::RecoveryFailed)?
    }

    pub(crate) fn analytics(&self) -> &crate::analytics::Analytics {
        &self.0.transport.analytics
    }

    pub(crate) fn connections(&self) -> &serde_json::Value {
        &self.0.connections
    }

    pub(crate) async fn client_report(
        &self,
        inventory: Option<&crate::network::Inventory>,
    ) -> Vec<crate::analytics::Row> {
        let analytics = self.analytics();
        let mut rows = analytics.clients();
        crate::docker::label_routes(
            analytics,
            &mut rows,
            inventory,
            &self.0.inventory_network,
            &self.0.connections["docker"],
        )
        .await;
        if let Some(users) = self.passwords() {
            users.label_clients(analytics, &mut rows);
        }
        rows
    }

    pub(crate) async fn docker_report(&self) -> serde_json::Value {
        let mut traffic = self.docker_traffic();
        crate::docker::label_clients(&mut traffic, self.0.inventory_network.clone()).await;
        traffic
    }

    pub(crate) fn docker_traffic(&self) -> serde_json::Value {
        serde_json::json!({
            "listener": self.0.connections["docker"],
            "clients": self.0.transport.docker.rows(),
        })
    }

    pub(crate) fn geoip_status(&self) -> crate::geoip::Status {
        self.0.transport.geoip.status()
    }

    pub(crate) fn routing_errors(&self) -> std::collections::VecDeque<serde_json::Value> {
        self.0.transport.routing_errors()
    }

    pub(crate) fn target(&self, state: &State, entry: &Entry) -> Target {
        Target::new(state, entry, &self.0.policy)
    }

    pub(crate) async fn vpn_transition(&self) -> tokio::sync::OwnedMutexGuard<()> {
        self.0.vpn_transition.clone().lock_owned().await
    }

    pub fn vpn_installed(&self) -> bool {
        self.0.vpn_installed
    }

    /// Private input for the in-process measurement worker. Never serialize this feed.
    pub fn entries(&self) -> watch::Receiver<Vec<Arc<Target>>> {
        self.0.entries.subscribe()
    }

    async fn restore_vpn_profile(
        &self,
        status: impl std::future::Future<Output = Result<bool, Error>>,
    ) -> Result<(), Error> {
        let transition = self.vpn_transition().await;
        let view = self.run(Action::Status).await?;
        if view.profile_ready()
            || view.recovery_pending
            || view.upstreams.is_empty()
            || !status.await?
        {
            return Ok(());
        }
        self.locked(move |store, routes| {
            let _transition = transition;
            let id = store.current()?;
            current(store, &id)?;
            let mut state = store.read(&id)?;
            if state.routing.vpn_ready()
                || state.upstreams.is_empty()
                || state.routing.profiles.iter().any(|p| p.disabled)
            {
                return Ok(None);
            }
            if !state.routing.profiles.is_empty() {
                store.preserve_routing(&id, &state.routing)?;
            }
            state.routing = gateway_api::Routing::legacy_vpn(
                state.upstreams.iter().map(|e| e.name.clone()).collect(),
            );
            let effect = state.enabled.then_some(Effect::Forwarding);
            activation::publish(store, routes, &id, &state, effect)?;
            Ok(None)
        })
        .await
        .map(|_| ())
    }

    async fn restore_legacy_gateway(&self) {
        // The gateway can start later than the proxy. The data listener
        // rejects device traffic until the catalog has a usable profile.
        if self.vpn_installed() {
            loop {
                match self
                    .restore_vpn_profile(crate::wireguard::gateway_enabled())
                    .await
                {
                    Ok(()) => break,
                    Err(Error::GatewayUnavailable) => {
                        tokio::time::sleep(std::time::Duration::from_secs(3)).await
                    }
                    Err(_) => {
                        eprintln!(
                            "Could not restore a WireGuard routing profile. Check the catalog."
                        );
                        break;
                    }
                }
            }
        }
        std::future::pending::<()>().await;
    }

    pub async fn supervise(&self) {
        tokio::select! {
            _ = self.restore_legacy_gateway() => {}
            _ = failover::supervise(self, self.0.schedule.subscribe(), |message| eprintln!("{message}")) => {}
            _ = self.analytics().expire_idle() => {}
        }
    }

    /// Drain all forwarding work without changing the saved boot preference.
    pub async fn shutdown(&self) {
        let inner = self.0.clone();
        let _ = spawn_blocking(move || {
            let routes = inner.routes.lock().unwrap().take();
            inner.schedule.send_replace(Schedule::Stopped);
            if let Some(mut routes) = routes {
                routes.shutdown();
            }
        })
        .await;
    }

    // The blocking worker owns both locks for a single transaction. It also
    // rereads current after uncertain writes before refreshing subscribers.
    async fn locked(
        &self,
        operation: impl FnOnce(&Store, &mut Routes) -> Result<Option<Probe>, Error> + Send + 'static,
    ) -> Result<Step, Error> {
        let inner = self.0.clone();
        spawn_blocking(move || {
            let mut guard = inner.routes.lock().map_err(|_| Error::RecoveryFailed)?;
            let routes = guard.as_mut().ok_or(Error::RecoveryFailed)?;
            let was_running = routes.running();
            let suspend = |routes: &mut Routes| {
                routes.health_generation = None;
                // A failed operation may already have paused the listener.
                if was_running || routes.running() {
                    routes.pause();
                    routes.refresh_dns_routes(None);
                    inner.set_schedule(Schedule::Restart);
                }
            };
            let store = Store::open(&inner.root).inspect_err(|_| suspend(routes))?;
            let result = operation(&store, routes);
            let (state, generation) = store.load_versioned().inspect_err(|_| suspend(routes))?;
            // A failed recovery sync can leave current pointing at a stop.
            // Withdraw the old sessions without clearing the recovery journal.
            if result.is_err() && !state.enabled {
                routes.shutdown();
            }
            if inner.vpn_installed || state.routing.enabled {
                routes.refresh_dns_routes(generation.as_ref().map(|_| &state));
            }
            routes.health_generation = generation.filter(|_| state.routing.enabled);
            inner.set_schedule(Schedule::from_state(&state, routes.running()));
            inner.entries.send_if_modified(|entries| {
                // Only active profile settings affect measurements.
                if entries.len() == state.upstreams.len()
                    && entries
                        .iter()
                        .zip(&state.upstreams)
                        .all(|(a, b)| a.matches(&state, b))
                {
                    return false;
                }
                inner.transport.channels.sync(&state.upstreams);
                // A watch receiver may skip intermediate edits. Preserve identity
                // only for unchanged entries that survived every commit.
                let old: HashMap<_, _> = entries
                    .iter()
                    .map(|item| (item.entry.name.as_str(), item))
                    .collect();
                *entries = state
                    .upstreams
                    .iter()
                    .map(|item| match old.get(item.name.as_str()) {
                        Some(previous) if previous.matches(&state, item) => Arc::clone(previous),
                        _ => {
                            inner.transport.channels.get(item).observed(true);
                            Arc::new(Target::new(&state, item, &inner.policy))
                        }
                    })
                    .collect();
                true
            });
            match result? {
                Some(probe) => Ok(Step::Verify(probe)),
                None => Ok(Step::Done(View::read(&store, routes, &state)?)),
            }
        })
        .await
        .map_err(|_| Error::RecoveryFailed)?
    }

    pub(crate) async fn queue_profile(
        &self,
        check: crate::internet::ProfileCheck,
        monitor: crate::health::Monitor,
        expiry: tokio::time::Instant,
    ) -> Result<(), Error> {
        self.locked(move |store, _| {
            current(store, &check.generation)?;
            if tokio::time::Instant::now() >= expiry {
                return Err(Error::InvalidGeneration);
            }
            monitor.request_profile(&check.profile)?;
            Ok(None)
        })
        .await
        .map(|_| ())
    }

    pub(crate) async fn ensure_current(&self, source: &str) -> Result<(), Error> {
        let source = source.to_owned();
        self.locked(move |store, _| {
            current(store, &source)?;
            Ok(None)
        })
        .await
        .map(|_| ())
    }

    pub(crate) async fn compare_dns(
        &self,
        generation: String,
        name: String,
    ) -> Result<Vec<crate::internet::Timing>, Error> {
        let entry = self.saved_member(generation.clone(), name).await?;
        crate::internet::compare_dns(&self.0.transport, &entry, &self.0.policy, || {
            self.ensure_current(&generation)
        })
        .await
    }

    pub(crate) async fn saved_uri(
        &self,
        generation: String,
        name: String,
    ) -> Result<zeroize::Zeroizing<String>, Error> {
        let mut entry = self.saved_member(generation, name).await?;
        Ok(zeroize::Zeroizing::new(std::mem::take(&mut entry.uri)))
    }

    // Read one committed member under the catalog lock. Never attach credentials to View.
    async fn saved_member(&self, generation: String, name: String) -> Result<Entry, Error> {
        let inner = self.0.clone();
        spawn_blocking(move || {
            let store = Store::open(&inner.root)?;
            current(&store, &generation)?;
            let mut state = store.read(&generation)?;
            let i = index(&state, &name)?;
            Ok(state.upstreams.swap_remove(i))
        })
        .await
        .map_err(|_| Error::RecoveryFailed)?
    }

    pub(crate) async fn configure_routing(
        &self,
        edit: RoutingEdit,
        expiry: tokio::time::Instant,
    ) -> Result<(), Error> {
        self.save_profiles(edit, expiry, crate::wireguard::gateway_enabled())
            .await
    }

    async fn save_profiles(
        &self,
        mut edit: RoutingEdit,
        expiry: tokio::time::Instant,
        status: impl std::future::Future<Output = Result<bool, Error>>,
    ) -> Result<(), Error> {
        let geoip_ready = self.geoip_status().epoch.is_some();
        let transition = self.vpn_transition().await;
        let enabled = if self.vpn_installed() && !edit.routing.vpn_ready() {
            status.await
        } else {
            Ok(false)
        };
        self.locked(move |store, routes| {
            let _transition = transition;
            current(store, &edit.generation)?;
            let mut state = store.read(&edit.generation)?;
            if tokio::time::Instant::now() >= expiry {
                return Err(Error::InvalidGeneration);
            }
            for profile in &mut edit.routing.profiles {
                if profile.dns.is_none() {
                    profile.dns = state
                        .routing
                        .profiles
                        .iter()
                        .find(|p| p.name == profile.name)
                        .and_then(|p| p.dns.clone())
                        .or_else(|| {
                            if edit.routing.enabled {
                                state.selected_dns()
                            } else {
                                None
                            }
                        });
                }
                let policy = routes.network.destination_policy();
                if profile
                    .member_dns
                    .keys()
                    .any(|member| !crate::doh::allowed(&profile.dns_for(member), &policy))
                {
                    return Err(Error::InvalidDns);
                }
                if let Some(dns) = &profile.dns {
                    if !dns.is_default() && !crate::doh::allowed(dns, &policy) {
                        return Err(Error::InvalidDns);
                    }
                }
            }
            if state.routing != edit.routing {
                if !edit
                    .routing
                    .valid(state.upstreams.iter().map(|e| e.name.as_str()))
                {
                    return Err(Error::InvalidSettings);
                }
                // A restored catalog can still be repaired one profile at a time.
                if !geoip_ready
                    && edit.routing.enabled
                    && edit.routing.has_countries()
                    && !(state.routing.enabled && state.routing.has_countries())
                {
                    return Err(Error::GeoipUnavailable);
                }
                check_profile_loss(&state.routing, &edit.routing, enabled)?;
                let same_routes = state.routing.same_routes(&edit.routing);
                if same_routes
                    && state.routing.enabled
                    && crate::runtime::dns_changed(&state.routing, &edit.routing)
                {
                    routes.refresh_dns_routes(None);
                }
                let effect = (state.enabled
                    && !same_routes
                    && (state.routing.enabled || edit.routing.enabled))
                    .then_some(Effect::Forwarding);
                state.routing = edit.routing;
                activation::publish(store, routes, &edit.generation, &state, effect)?;
            }
            Ok(None)
        })
        .await
        .map(|_| ())
    }

    pub(crate) async fn configure_dns(
        &self,
        edit: DnsEdit,
        expiry: tokio::time::Instant,
    ) -> Result<(), Error> {
        self.locked(move |store, routes| {
            current(store, &edit.generation)?;
            let mut state = store.read(&edit.generation)?;
            if tokio::time::Instant::now() >= expiry {
                return Err(Error::InvalidGeneration);
            }
            let policy = routes.network.vpn.as_ref().ok_or(Error::Network)?;
            if !edit.rules.is_default() && !crate::doh::allowed(&edit.rules, policy) {
                return Err(Error::InvalidSettings);
            }
            let (rules, active) = match (state.routing.enabled, edit.profile, edit.upstream) {
                (true, Some(name), None) => {
                    let profile = state
                        .routing
                        .profiles
                        .iter_mut()
                        .find(|p| p.name == name)
                        .ok_or(Error::InvalidGeneration)?;
                    (profile.dns.get_or_insert_default(), !profile.disabled)
                }
                (false, None, Some(name)) => {
                    let item = index(&state, &name).map_err(|_| Error::InvalidGeneration)?;
                    (
                        &mut state.upstreams[item].dns,
                        state.selected.as_ref() == Some(&name),
                    )
                }
                _ => return Err(Error::InvalidGeneration),
            };
            if *rules != edit.rules {
                *rules = edit.rules;
                // Retire DNS channels and any established external DoT flows.
                // locked() restores admission from the actual commit point even on error.
                if active {
                    routes.refresh_dns_routes(None);
                }
                activation::publish(store, routes, &edit.generation, &state, None)?;
            }
            Ok(None)
        })
        .await
        .map(|_| ())
    }

    // Probe active members outside the lock, each with its own profile DNS and test domain.
    async fn verify_profiles(&self, state: &State, source: &str) -> Result<String, Error> {
        let transport = &self.0.transport;
        let mut members: Vec<_> = state
            .upstreams
            .iter()
            .filter(|entry| state.routing.active_member(&entry.name))
            .collect();
        members.sort_by_cached_key(|entry| transport.channels.get(entry).unavailable());
        for entry in members {
            self.ensure_current(source).await?;
            if self
                .target(state, entry)
                .probe(transport, None)
                .await
                .is_ok()
            {
                return Ok(entry.name.clone());
            }
        }
        Err(Error::CandidateFailed)
    }

    pub async fn run(&self, action: Action) -> Result<View, Error> {
        let (transition, enabled) = if self.vpn_installed()
            && matches!(action, Action::Remove(_) | Action::RemoveAt { .. })
        {
            let guard = self.vpn_transition().await;
            (Some(guard), crate::wireguard::gateway_enabled().await)
        } else {
            (None, Ok(false))
        };
        let mut step = self
            .locked(move |store, routes| {
                let _transition = transition;
                begin(store, routes, action, enabled)
            })
            .await?;
        loop {
            let mut probe = match step {
                Step::Done(view) => return Ok(view),
                Step::Verify(probe) => probe,
            };
            let verified = match probe.check {
                Check::Candidate { item, publish } => self
                    .target(&probe.candidate, &probe.candidate.upstreams[item])
                    .probe(&self.0.transport, None)
                    .await
                    .map(|()| publish)
                    .map_err(|_| Error::CandidateFailed),
                Check::Profiles => self
                    .verify_profiles(&probe.candidate, &probe.source)
                    .await
                    .map(|name| {
                        // Legacy readers require a stored name whenever forwarding is on.
                        if probe.candidate.selected.is_none() {
                            probe.candidate.routing.inherit_dns(&Default::default());
                            probe.candidate.selected = Some(name);
                        }
                        true
                    }),
                Check::Active(address) => failover::select(
                    &probe.candidate,
                    address,
                    &self.0.transport,
                    self,
                    &probe.source,
                )
                .await
                .map(|selected| {
                    if let Some(name) = selected {
                        probe.candidate.selected = Some(name);
                        true
                    } else {
                        false
                    }
                }),
            };
            step = self
                .locked(move |store, routes| {
                    current(store, &probe.source)?;
                    if verified? {
                        let effect = probe.candidate.enabled.then_some(Effect::Forwarding);
                        activation::publish(
                            store,
                            routes,
                            &probe.source,
                            &probe.candidate,
                            effect,
                        )?;
                    }
                    Ok(None)
                })
                .await?;
        }
    }
}

fn current(store: &Store, source: &str) -> Result<(), Error> {
    if store.current()? != source || store.pending()?.is_some() {
        return Err(Error::InvalidGeneration);
    }
    Ok(())
}

fn index(state: &State, name: &str) -> Result<usize, Error> {
    state
        .upstreams
        .iter()
        .position(|entry| entry.name == name)
        .ok_or(Error::UnknownUpstream)
}

fn check_profile_loss(
    before: &gateway_api::Routing,
    after: &gateway_api::Routing,
    enabled: Result<bool, Error>,
) -> Result<(), Error> {
    if before.vpn_ready() && !after.vpn_ready() && enabled? {
        return Err(Error::VpnMustStop);
    }
    Ok(())
}

fn begin(
    store: &Store,
    routes: &mut Routes,
    action: Action,
    gateway_enabled: Result<bool, Error>,
) -> Result<Option<Probe>, Error> {
    match action {
        Action::Status | Action::List => return Ok(None),
        Action::Port => return Err(Error::DeploymentPort),
        Action::Boot => activation::boot(store, routes)?,
        // An interrupted schedule may have left an existing route paused.
        Action::Recover if !routes.running() && store.load()?.enabled => {
            activation::boot(store, routes)?
        }
        Action::Disable => {
            // Emergency stops bypass prepare so a broken route can be stopped.
            if store.pending()?.is_some() {
                routes.pause();
            }
            activation::disable(store, routes)?;
        }
        _ => {
            activation::recover(store, routes)?;
        }
    }
    // A confirmed VPN shutdown can span an edit in another panel. The
    // original name alone no longer identifies the upstream in that case.
    if let Action::RemoveAt { generation, .. } = &action {
        current(store, generation)?;
    }
    let source = store.current()?;
    // Boot normalization and the installer's Docker repair must not add
    // DNS fields that the previous image cannot read during rollback.
    let mut state = match action {
        Action::Boot | Action::Recover | Action::Docker(_) => store.read_stored(&source)?,
        _ => store.read(&source)?,
    };
    let mut effect = None;
    let mut check = None;
    match action {
        Action::Boot | Action::Disable | Action::Recover => {
            if state.port == FORWARD_PORT && (!state.docker || routes.network.docker_supported()) {
                return Ok(None);
            }
            state.port = FORWARD_PORT;
            state.docker &= routes.network.docker_supported();
        }
        Action::Add(_) if state.routing.enabled => return Err(Error::MissingProfile),
        Action::Add(entry) => state.upstreams.push(entry),
        Action::AddToProfile(entry, name) => {
            let profile = state
                .routing
                .profiles
                .iter_mut()
                .find(|p| p.name == name)
                .ok_or(Error::MissingProfile)?;
            profile.upstreams.push(entry.name.clone());
            state.upstreams.push(entry);
        }
        Action::Priority { name, position } => {
            let item = index(&state, &name)?;
            if !(1..=state.upstreams.len()).contains(&position) {
                return Err(Error::InvalidSettings);
            }
            if item + 1 == position {
                return Ok(None);
            }
            let entry = state.upstreams.remove(item);
            state.upstreams.insert(position - 1, entry);
        }
        Action::Update {
            name,
            new_name,
            uri,
        } => {
            let item = index(&state, &name)?;
            let selected = state.selected.as_ref() == Some(&name);
            let entry = &mut state.upstreams[item];
            let changed = uri.filter(|u| !u.is_empty() && *u != entry.uri);
            let renamed = new_name.filter(|n| *n != name);
            if changed.is_none() && renamed.is_none() {
                return Ok(None);
            }
            if let Some(uri) = changed {
                let active = if state.routing.enabled {
                    state.routing.active_member(&name)
                } else {
                    selected
                };
                if state.enabled && active {
                    check = Some(Check::Candidate {
                        item,
                        publish: true,
                    });
                }
                *entry = Entry {
                    name,
                    uri,
                    dns: entry.dns.clone(),
                };
            }
            if let Some(next) = renamed {
                if selected {
                    state.selected = Some(next.clone());
                }
                for profile in &mut state.routing.profiles {
                    if let Some(member) = profile.upstreams.iter_mut().find(|n| **n == entry.name) {
                        *member = next.clone();
                        if let Some(provider) = profile.member_dns.remove(&entry.name) {
                            profile.member_dns.insert(next.clone(), provider);
                        }
                    }
                }
                entry.name = next;
            }
        }
        Action::Remove(name) | Action::RemoveAt { name, .. } => {
            let item = index(&state, &name)?;
            let selected = state.selected.as_ref() == Some(&name);
            if selected && !state.routing.enabled {
                return Err(Error::SelectedUpstream);
            }
            state.upstreams.remove(item);
            let before = state.routing.clone();
            for profile in &mut state.routing.profiles {
                profile.upstreams.retain(|n| n != &name);
                profile.member_dns.remove(&name);
            }
            check_profile_loss(&before, &state.routing, gateway_enabled)?;
            if selected {
                // Preserve the old catalog format. Prefer a peer of the removed
                // member, then another active profile, in catalog priority order.
                let peers = before
                    .profiles
                    .iter()
                    .find(|p| !p.disabled && p.has_rules() && p.upstreams.contains(&name));
                state.selected = state
                    .upstreams
                    .iter()
                    .min_by_key(|entry| {
                        if peers.is_some_and(|p| p.upstreams.contains(&entry.name)) {
                            0
                        } else if state.routing.active_member(&entry.name) {
                            1
                        } else {
                            2
                        }
                    })
                    .map(|e| e.name.clone());
                if state.selected.is_none() && state.enabled {
                    state.enabled = false;
                    effect = Some(Effect::Forwarding);
                }
            }
        }
        Action::Check(name) => {
            check = Some(Check::Candidate {
                item: index(&state, &name)?,
                publish: false,
            });
        }
        Action::Use(name) => {
            check = Some(Check::Candidate {
                item: index(&state, &name)?,
                publish: state.enabled || state.selected.as_ref() != Some(&name),
            });
            state.selected = Some(name);
        }
        Action::Enable => {
            state.enabled = true;
            check = Some(Check::forwarding(&state)?);
        }
        Action::Docker(on) => {
            if !routes.network.docker_supported() {
                return Err(Error::DockerUnavailable);
            }
            if state.docker == on {
                return Ok(None);
            }
            if state.enabled {
                check = Some(Check::forwarding(&state)?);
            }
            state.docker = on;
        }
        // Preserve the serialized preference for older readers and rollback only.
        Action::Failover(on) => {
            if state.failover == on {
                return Ok(None);
            }
            effect = state.enabled.then_some(Effect::Schedule);
            state.failover = on;
        }
        Action::Tick => {
            if !state.enabled || state.routing.enabled {
                return Ok(None);
            }
            if !routes.running() {
                return Err(Error::RecoveryFailed);
            }
            check = Some(Check::Active(routes.network.active_address()));
        }
        Action::Status | Action::List | Action::Port => unreachable!(),
    }
    if let Some(check) = check {
        // Validate replacement URIs before probing. Initial profile activation
        // fills the legacy name after the first success, before staging.
        if matches!(check, Check::Candidate { .. }) {
            state.validate()?;
        }
        return Ok(Some(Probe {
            source,
            candidate: state,
            check,
        }));
    }
    state.validate()?;
    if state.enabled && state.routing.enabled && effect.is_none() {
        effect = Some(Effect::Forwarding);
    }
    activation::publish(store, routes, &source, &state, effect)?;
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::activation_faults::{fail_next, Step as Fault};
    use std::{collections::HashMap, net::SocketAddr, time::Duration};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        time::timeout,
    };
    use tokio_rustls::server::TlsStream;

    #[allow(dead_code)]
    mod support {
        use crate as proxy;
        include!("../tests/support/mod.rs");
    }

    use support::{head, listener, within, Ca};

    struct Fixture {
        _root: tempfile::TempDir,
        owner: Owner,
        address: SocketAddr,
        ca: Ca,
        upstream: TcpListener,
    }

    impl Fixture {
        async fn new() -> Self {
            Self::with_listeners("127.0.0.1", false).await
        }

        async fn with_listeners(ip: &str, docker: bool) -> Self {
            let root = tempfile::tempdir().unwrap();
            let upstream = listener().await;
            let mut address = listener().await.local_addr().unwrap();
            address.set_ip(ip.parse().unwrap());
            let store = Store::open(root.path().join("catalog")).unwrap();
            let active = State {
                docker,
                enabled: true,
                selected: Some("selected".into()),
                upstreams: vec![Entry {
                    dns: Default::default(),
                    name: "selected".into(),
                    uri: format!("https://test:synthetic@{}", upstream.local_addr().unwrap()),
                }],
                ..State::default()
            };
            store.commit(&store.stage(&active).unwrap()).unwrap();
            let mut env = HashMap::from([
                ("OP_MANAGEMENT_IP".into(), "127.0.0.1".into()),
                ("OP_MANAGEMENT_SOURCES".into(), "127.0.0.1".into()),
                ("OP_FORWARD_IP".into(), ip.into()),
                ("OP_FORWARD_SOURCES".into(), "127.0.0.1".into()),
            ]);
            if docker {
                env.insert("OP_CLIENT_IP".into(), "127.0.1.2".into());
                env.insert("OP_CLIENT_SUBNET".into(), "127.0.1.0/28".into());
            }
            let network = Network::configured(&env)
                .unwrap()
                .loopback_only(address.port(), 0)
                .unwrap();
            let ca = Ca::new();
            let owner = Owner::new(root.path().join("catalog"), network, ca.transport());
            Self {
                _root: root,
                owner,
                address,
                ca,
                upstream,
            }
        }

        async fn docker_client(&self) -> TcpStream {
            self.docker_client_from("127.0.1.3:0").await
        }

        async fn docker_client_from(&self, source: &str) -> TcpStream {
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            socket.bind(source.parse().unwrap()).unwrap();
            let bridge = SocketAddr::new("127.0.1.2".parse().unwrap(), self.address.port());
            socket.connect(bridge).await.unwrap()
        }

        async fn tunnel(&self) -> (TcpStream, TlsStream<TcpStream>) {
            self.owner.run(Action::Boot).await.unwrap();
            let mut client = TcpStream::connect(self.address).await.unwrap();
            client
                .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
                .await
                .unwrap();
            let mut peer = self
                .ca
                .server("127.0.0.1")
                .accept(self.upstream.accept().await.unwrap().0)
                .await
                .unwrap();
            head(&mut peer).await;
            peer.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
            peer.flush().await.unwrap();
            head(&mut client).await;
            client.write_u8(17).await.unwrap();
            assert_eq!(peer.read_u8().await.unwrap(), 17);
            (client, peer)
        }

        async fn fail(&self, action: Action, fault: Fault) -> Error {
            self.owner
                .locked(move |store, routes| {
                    fail_next(
                        if fault == Fault::Cleanup {
                            c"pending"
                        } else {
                            c"current"
                        },
                        fault,
                    );
                    begin(store, routes, action, Ok(false))
                })
                .await
                .err()
                .unwrap()
        }
    }

    impl Fixture {
        fn profile_choices(&self) -> Option<Vec<serde_json::Value>> {
            let guard = self.owner.0.routes.lock().unwrap();
            self.owner.profile_choices(guard.as_ref()?)
        }

        async fn with_vpn() -> Self {
            let mut fixture = Self::new().await;
            // Keep the host's fixed IPC paths untouched. Supply the verified local peer below.
            let inner = Arc::get_mut(&mut fixture.owner.0).unwrap();
            inner.vpn_installed = true;
            let routes = inner.routes.get_mut().unwrap().as_mut().unwrap();
            routes.network.vpn =
                gateway_api::Policy::deployment("192.0.2.1:51821".parse().unwrap(), "192.0.2.1/32");
            routes.vpn = Some(crate::vpn::VpnRoutes::default());
            fixture.owner.run(Action::Boot).await.unwrap();
            fixture
        }

        fn vpn_request(&self) -> tokio::net::UnixStream {
            let guard = self.owner.0.routes.lock().unwrap();
            crate::vpn::tests::authorized(
                guard.as_ref().unwrap().vpn.as_ref().unwrap(),
                self.ca.transport(),
                "8.8.8.8:443",
            )
        }

        async fn upstream_connect(
            &self,
            listener: &TcpListener,
            target: &str,
        ) -> TlsStream<TcpStream> {
            let mut peer = self
                .ca
                .server("127.0.0.1")
                .accept(listener.accept().await.unwrap().0)
                .await
                .unwrap();
            assert!(head(&mut peer)
                .await
                .starts_with(&format!("CONNECT {target} HTTP/1.1\r\n")));
            peer.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
            peer.flush().await.unwrap();
            peer
        }

        async fn vpn_tunnel(
            &self,
            listener: &TcpListener,
        ) -> (tokio::net::UnixStream, TlsStream<TcpStream>) {
            let mut stream = self.vpn_request();
            let peer = within(self.upstream_connect(listener, "8.8.8.8:443")).await;
            assert_eq!(
                gateway_api::read_frame::<gateway_api::Ack>(&mut stream)
                    .await
                    .unwrap(),
                gateway_api::Ack::Tcp
            );
            (stream, peer)
        }
    }

    #[tokio::test]
    async fn disabled_profiles_keep_vpn_available_across_member_edits() {
        within(async {
            let f = Fixture::with_vpn().await;
            let mut edit = *f.owner.run(Action::Status).await.unwrap().routing.unwrap();
            edit.routing.profiles.push(gateway_api::Profile {
                disabled: false,
                member_dns: Default::default(),
                check_domain: "example.com".into(),
                dns: None,
                name: "draft".into(),
                countries: vec![],
                subnets: vec![],
                domains: vec!["example.org".into()],
                upstreams: vec!["selected".into()],
            });
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            let (mut vpn, mut remote) = f.vpn_tunnel(&f.upstream).await;
            let (mut client, mut peer) = f.tunnel().await;
            f.owner.configure_routing(edit, deadline).await.unwrap();
            client.write_u8(11).await.unwrap();
            assert_eq!(peer.read_u8().await.unwrap(), 11);
            let view = f
                .owner
                .run(Action::Update {
                    name: "selected".into(),
                    new_name: Some("renamed".into()),
                    uri: None,
                })
                .await
                .unwrap();
            assert!(view.running);
            assert_eq!(
                view.routing.unwrap().routing.profiles[0].upstreams,
                ["renamed"]
            );
            vpn.write_u8(21).await.unwrap();
            assert_eq!(remote.read_u8().await.unwrap(), 21);
            f.owner
                .run(Action::AddToProfile(
                    Entry {
                        name: "reserve".into(),
                        uri: "https://test:synthetic@proxy.invalid".into(),
                        dns: Default::default(),
                    },
                    "draft".into(),
                ))
                .await
                .unwrap();
            vpn.write_u8(22).await.unwrap();
            assert_eq!(remote.read_u8().await.unwrap(), 22);
            f.owner.run(Action::Remove("reserve".into())).await.unwrap();
            vpn.write_u8(23).await.unwrap();
            assert_eq!(remote.read_u8().await.unwrap(), 23);
            let (_new, _proxy) = f.vpn_tunnel(&f.upstream).await;
            f.owner.shutdown().await;
        })
        .await;
    }

    #[tokio::test]
    async fn analytics_uses_renamed_global_selection_without_retiring_sessions() {
        within(async {
            let f = Fixture::with_listeners("127.0.0.2", false).await;
            let (mut client, mut peer) = f.tunnel().await;
            f.owner
                .run(Action::Update {
                    name: "selected".into(),
                    new_name: Some("renamed".into()),
                    uri: None,
                })
                .await
                .unwrap();
            client.write_u8(22).await.unwrap();
            assert_eq!(peer.read_u8().await.unwrap(), 22);
            let mut next = TcpStream::connect(f.address).await.unwrap();
            next.write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\n\r\n")
                .await
                .unwrap();
            let _remote = f.upstream_connect(&f.upstream, "example.com:443").await;
            assert!(head(&mut next).await.starts_with("HTTP/1.1 200"));
            let stats = serde_json::to_value(f.owner.analytics().rows()).unwrap();
            assert_eq!(stats[0]["upstream"], "renamed");
            assert_eq!(stats[1]["upstream"], "selected");
            f.owner.shutdown().await;
        })
        .await;
    }

    #[tokio::test]
    async fn quality_distinguishes_truncated_http_and_abrupt_tunnel_from_setup() {
        within(async {
            let f = Fixture::with_listeners("127.0.0.2", false).await;
            let (mut client, peer) = f.tunnel().await;
            assert!(f.owner.analytics().quality.rows().is_empty());
            // Close TLS without close_notify after the successful CONNECT.
            drop(peer);
            let _ = client.read_to_end(&mut vec![]).await;
            let mut http = TcpStream::connect(f.address).await.unwrap();
            http.write_all(b"GET http://example.org/private HTTP/1.1\r\nHost: example.org\r\n\r\n")
                .await
                .unwrap();
            let mut peer =
                f.ca.server("127.0.0.1")
                    .accept(f.upstream.accept().await.unwrap().0)
                    .await
                    .unwrap();
            head(&mut peer).await;
            peer.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 42\r\n\r\nx")
                .await
                .unwrap();
            peer.flush().await.unwrap();
            assert!(head(&mut http).await.starts_with("HTTP/1.1 200"));
            drop(peer);
            let _ = http.read_to_end(&mut vec![]).await;
            let attempts = serde_json::to_value(f.owner.analytics().rows()).unwrap();
            assert_eq!(attempts[0]["successes"], 1);
            assert_eq!(attempts[1]["successes"], 1);
            let rows = serde_json::to_value(f.owner.analytics().quality.detailed_rows()).unwrap();
            assert_eq!(rows.as_array().unwrap().len(), 1);
            assert_eq!(rows[0]["source"], "Published");
            assert_eq!(rows[0]["upstream"], "selected");
            assert_eq!(
                rows[0]["relay"],
                serde_json::json!({"exit_io":1,"interrupted":1})
            );
            assert_eq!(
                rows[0]["exit_io_details"],
                serde_json::json!({"tls_eof": 1})
            );
            assert_eq!(rows[0]["setup_errors"], serde_json::json!({}));
            assert!(!rows.to_string().contains("example"));
            f.owner.shutdown().await;
        })
        .await;
    }

    #[tokio::test]
    #[ignore = "Requires 93.184.216.34 on loopback in an isolated network namespace"]
    async fn direct_namespace_docker_reports_the_origin_only_after_connecting() {
        within(async {
            let f = office_profile_with_listeners(true).await;
            let origin = TcpListener::bind("93.184.216.34:0").await.unwrap();
            let addr = origin.local_addr().unwrap();
            let mut client = f.docker_client().await;
            client
                .write_all(
                    format!("GET http://{addr}/ HTTP/1.1\r\nHost: {addr}\r\n\r\n").as_bytes(),
                )
                .await
                .unwrap();
            let mut target = origin.accept().await.unwrap().0;
            assert!(head(&mut target).await.starts_with("GET / HTTP/1.1"));
            assert!(f.owner.docker_traffic()["clients"][0]["route"].is_null());
            target
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            assert!(head(&mut client).await.starts_with("HTTP/1.1 200"));
            let seen = f.owner.docker_traffic();
            assert_eq!(seen["clients"][0]["method"], "HTTP");
            assert_eq!(
                seen["clients"][0]["route"],
                serde_json::json!({"profile":null,"upstream":null})
            );
            assert!(!seen.to_string().contains("93.184.216.34"));
            f.owner.shutdown().await;
        })
        .await;
    }

    #[tokio::test]
    async fn proxy_traffic_counts_the_admitted_stream_before_header_validation() {
        within(async {
            let f = Fixture::with_listeners("127.0.0.2", false).await;
            f.owner.run(Action::Boot).await.unwrap();
            let mut client = TcpStream::connect(f.address).await.unwrap();
            let partial = b"GET http://example.org/ HTTP/1.1\r\n";
            client.write_all(partial).await.unwrap();
            client.shutdown().await.unwrap();
            let reply = head(&mut client).await;
            assert!(reply.starts_with("HTTP/1.1 400"));
            assert_eq!(
                serde_json::json!(f.owner.analytics().proxy_traffic),
                serde_json::json!({"rx_bytes":partial.len(),"tx_bytes":reply.len()})
            );
            assert_eq!(f.owner.docker_traffic()["clients"], serde_json::json!([]));
            f.owner.shutdown().await;
        })
        .await;
    }

    #[tokio::test]
    async fn analytics_tracks_the_actual_http_backup_and_direct_without_paths_or_probes() {
        within(async {
            let f = Fixture::with_listeners("127.0.0.2", true).await;
            let (client, peer) = f.tunnel().await;
            drop((client, peer));
            let traffic = || serde_json::json!(f.owner.analytics().proxy_traffic);
            let published = traffic();
            assert!(published["rx_bytes"].as_u64().unwrap() > 0);
            assert!(published["tx_bytes"].as_u64().unwrap() > 0);
            let original = serde_json::to_value(f.owner.analytics().rows()).unwrap();
            assert_eq!(original[0]["upstream"], "selected");
            assert!(original[0]["profile"].is_null());
            assert!(f.profile_choices().is_none());
            f.owner.analytics().clear();

            let backup = listener().await;
            f.owner
                .run(Action::Add(Entry {
                    name: "backup".into(),
                    uri: format!("https://test:synthetic@{}", backup.local_addr().unwrap()),
                    dns: Default::default(),
                }))
                .await
                .unwrap();
            let mut edit = *f.owner.run(Action::Status).await.unwrap().routing.unwrap();
            edit.routing = gateway_api::Routing {
                enabled: true,
                profiles: vec![
                    gateway_api::Profile {
                disabled: false,
                member_dns: Default::default(),
check_domain: "example.com".into(),
                        dns: None,
                        name: "office".into(),
                        upstreams: vec!["backup".into(), "selected".into()],
                        countries: vec![],
                        subnets: vec![],
                        domains: vec!["example.org".into()],
                    },
                    gateway_api::Profile {
                disabled: false,
                member_dns: Default::default(),
check_domain: "example.com".into(),
                        dns: None,
                        name: "empty".into(),
                        upstreams: vec![],
                        countries: vec![],
                        subnets: vec![],
                        domains: vec!["empty.test".into()],
                    },
                ],
            };
            f.owner
                .configure_routing(edit, tokio::time::Instant::now() + Duration::from_secs(5))
                .await
                .unwrap();
            let choices = || f.profile_choices().unwrap();
            assert_eq!(choices()[0]["upstream"], "selected");
            assert_eq!(choices()[1]["name"], "empty");
            assert!(choices()[1]["upstream"].is_null());
            // The private listener always uses the global selection and is excluded.
            let mut probe = TcpStream::connect(("127.0.0.1", f.address.port()))
                .await
                .unwrap();
            probe
                .write_all(b"CONNECT probe.test:443 HTTP/1.1\r\nHost: probe.test\r\n\r\n")
                .await
                .unwrap();
            let _peer = f.upstream_connect(&f.upstream, "probe.test:443").await;
            assert!(head(&mut probe).await.starts_with("HTTP/1.1 200"));
            assert_eq!(traffic(), published);
            assert!(f.owner.analytics().rows().is_empty());
            assert!(f.owner.analytics().clients().is_empty());

            let mut client = TcpStream::connect(f.address).await.unwrap();
            client.write_all(b"GET http://api.example.org/private?token HTTP/1.1\r\nHost: unused.org\r\nX-Forwarded-For: 192.0.2.11\r\n\r\n").await.unwrap();
            // Drop the first TLS handshake. Only the reserve receives the HTTP request.
            drop(f.upstream.accept().await.unwrap());
            let mut peer =
                f.ca.server("127.0.0.1")
                    .accept(backup.accept().await.unwrap().0)
                    .await
                    .unwrap();
            assert!(head(&mut peer)
                .await
                .starts_with("GET http://api.example.org/private?token "));
            peer.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            peer.flush().await.unwrap();
            assert!(head(&mut client).await.starts_with("HTTP/1.1 200"));
            let mut direct = TcpStream::connect(f.address).await.unwrap();
            direct
                .write_all(b"CONNECT 127.0.0.1:80 HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .unwrap();
            assert!(head(&mut direct).await.starts_with("HTTP/1.1 502"));
            let rows = serde_json::to_value(f.owner.analytics().rows()).unwrap();
            assert_eq!(rows.as_array().unwrap().len(), 3);
            assert!(rows[0]["upstream"].is_null() && rows[0]["profile"].is_null());
            assert_eq!(rows[0]["failures"], 1);
            assert_eq!(rows[1]["host"], "api.example.org");
            assert_eq!(rows[1]["upstream"], "backup");
            assert_eq!(rows[1]["successes"], 1);
            assert_eq!(rows[2]["upstream"], "selected");
            assert_eq!(rows[2]["failures"], 1);
            let clients = serde_json::to_value(f.owner.analytics().clients()).unwrap();
            assert_eq!(clients.as_array().unwrap().len(), 3);
            assert!(clients[0]["client"]["published"].is_string());
            assert_eq!(clients[0]["client"], clients[1]["client"]);
            assert_eq!(clients[1]["client"], clients[2]["client"]);
            assert!(!clients.to_string().contains("192.0.2.11"));
            assert!(!clients.to_string().contains("private"));
            let quality = serde_json::to_value(f.owner.analytics().quality.rows()).unwrap();
            let outcomes = quality.as_array().unwrap();
            let backup_row = outcomes.iter().find(|r| r["upstream"] == "backup").unwrap();
            assert_eq!(backup_row["relay"]["complete"], 1);
            assert_eq!(backup_row["recovered"], 1);
            let first = outcomes.iter().find(|r| r["upstream"] == "selected").unwrap();
            assert_eq!(first["retry_failures"], 1);
            assert_eq!(first["setup_errors"], serde_json::json!({}));
            for excluded in ["token", "private", "synthetic", "unused.org", "probe.test"] {
                assert!(!rows.to_string().contains(excluded));
            }
            assert_eq!(choices()[0]["upstream"], "backup");
            assert_eq!(choices()[0]["retry"], false);
            // The same domain on the bridge has its own counter and uses the healthy member.
            let before_docker = traffic();
            let bridge_clients = || f.owner.docker_traffic();
            assert_eq!(bridge_clients()["clients"], serde_json::json!([]));
            assert_eq!(
                bridge_clients()["listener"],
                serde_json::json!({"ip":"127.0.1.2","port":f.address.port(),"subnet":"127.0.1.0/28"})
            );
            let mut docker = f.docker_client().await;
            let request = b"CONNECT api.example.org:443 HTTP/1.1\r\nHost: api.example.org\r\nX-Forwarded-For: 192.0.2.11\r\n\r\n";
            docker.write_all(request).await.unwrap();
            let _docker_peer = f.upstream_connect(&backup, "api.example.org:443").await;
            let response = head(&mut docker).await;
            assert!(response.starts_with("HTTP/1.1 200"));
            let seen = bridge_clients();
            assert_eq!(
                seen["clients"],
                serde_json::json!([{"ip":"127.0.1.3","active":1,"method":"CONNECT",
                    "route":{"profile":"office","upstream":"backup"},
                    "rx_bytes":request.len(),"tx_bytes":response.len()}])
            );
            for key in ["rx_bytes", "tx_bytes"] {
                assert_eq!(
                    traffic()[key].as_u64().unwrap() - before_docker[key].as_u64().unwrap(),
                    seen["clients"][0][key]
                );
            }
            let rows = serde_json::to_value(f.owner.analytics().rows()).unwrap();
            assert_eq!(rows.as_array().unwrap().len(), 4);
            assert_eq!(rows[0]["source"], "Docker");
            assert!(rows[0].get("client").is_none());
            let details = || serde_json::to_value(f.owner.analytics().clients()).unwrap();
            let clients = details();
            assert_eq!(clients.as_array().unwrap().len(), 4);
            let alias = &clients[0]["client"]["docker"];
            assert_eq!(alias.as_str().unwrap().len(), 16);
            assert!(!clients.to_string().contains("127.0.1.3"));
            assert!(!clients.to_string().contains("192.0.2.11"));
            assert_eq!(rows[0]["profile"], "office");
            assert_eq!(rows[0]["upstream"], "backup");
            assert_eq!(rows[0]["successes"], 1);
            let mut denied = TcpStream::connect(f.address).await.unwrap();
            denied
                .write_all(b"CONNECT empty.test:443 HTTP/1.1\r\nHost: empty.test\r\n\r\n")
                .await
                .unwrap();
            assert!(head(&mut denied).await.starts_with("HTTP/1.1 502"));
            let rows = serde_json::to_value(f.owner.analytics().rows()).unwrap();
            assert_eq!(rows[0]["profile"], "empty");
            assert!(rows[0]["upstream"].is_null());
            assert_eq!(rows[0]["failures"], 1);

            let mut denied = f.docker_client().await;
            let local = b"GET http://127.0.0.1/ HTTP/1.1\r\nHost: localhost\r\n\r\n";
            denied.write_all(local).await.unwrap();
            assert!(head(&mut denied).await.starts_with("HTTP/1.1 502"));
            let latest = bridge_clients();
            assert_eq!(latest["clients"][0]["method"], "HTTP");
            assert!(latest["clients"][0]["route"].is_null());
            assert_eq!(&details()[0]["client"]["docker"], alias);

            let entries = f.owner.entries();
            {
                let entries = entries.borrow();
                f.owner
                    .0
                    .transport
                    .channels
                    .get(&entries[1].entry)
                    .observed(false);
                assert_eq!(choices()[0]["upstream"], "selected");
                assert_eq!(choices()[0]["retry"], true);
                f.owner.0.transport.channels.get(&entries[0].entry).observed(true);
                assert_eq!(choices()[0]["retry"], false);
            }
            let before_removal = traffic();
            f.owner.run(Action::Remove("selected".into())).await.unwrap();
            assert_eq!(traffic(), before_removal);
            while bridge_clients()["clients"][0]["active"] != 0 {
                tokio::task::yield_now().await;
            }
            assert_eq!(
                bridge_clients()["clients"][0]["rx_bytes"],
                request.len() + local.len()
            );
            let mut other = f.docker_client_from("127.0.1.4:0").await;
            other.write_all(local).await.unwrap();
            assert!(head(&mut other).await.starts_with("HTTP/1.1 502"));
            let other_alias = &details()[0]["client"]["docker"];
            assert!(other_alias.is_string() && other_alias != alias);
            let totals = serde_json::to_value(f.owner.analytics().rows()).unwrap();
            assert_eq!(totals[0]["failures"], 2);
            f.owner.shutdown().await;
        })
        .await;
    }

    async fn office_profile() -> Fixture {
        office_profile_with_listeners(false).await
    }

    async fn office_profile_with_listeners(docker: bool) -> Fixture {
        // The internal 127.0.0.1 listener is reserved for selected-upstream probes.
        let f = Fixture::with_listeners("127.0.0.2", docker).await;
        let view = f.owner.run(Action::Boot).await.unwrap();
        let mut edit = *view.routing.unwrap();
        edit.routing = serde_json::from_value(serde_json::json!({
            "enabled":true,"profiles":[{"name":"office","upstreams":["selected"],"domains":["example.org"]}]
        }))
        .unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        f.owner.configure_routing(edit, deadline).await.unwrap();
        f
    }

    #[tokio::test]
    async fn profiles_report_a_stalled_tls_handshake_without_a_remote_504() {
        let f = office_profile().await;
        let mut client = TcpStream::connect(f.address).await.unwrap();
        client
            .write_all(b"CONNECT api.example.org:443 HTTP/1.1\r\nHost: api.example.org\r\n\r\n")
            .await
            .unwrap();
        let (mut peer, _) = within(f.upstream.accept()).await.unwrap();
        // Wait for the actual TLS handshake before expiring the setup budget.
        assert_eq!(within(peer.read_u8()).await.unwrap(), 22);
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(16)).await;
        tokio::time::resume();
        assert!(within(head(&mut client)).await.starts_with("HTTP/1.1 504"));
        let errors = f.owner.routing_errors();
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0]["reason"], "Timeout during TLS handshake");
        assert_eq!(f.profile_choices().unwrap()[0]["retry"], true);
        f.owner.shutdown().await;
    }

    #[tokio::test]
    async fn profiles_distinguish_http_header_timeout_from_a_received_504() {
        let f = office_profile().await;
        for local in [true, false] {
            let mut client = TcpStream::connect(f.address).await.unwrap();
            client
                .write_all(b"GET http://api.example.org/ HTTP/1.1\r\nHost: api.example.org\r\n\r\n")
                .await
                .unwrap();
            let socket = within(f.upstream.accept()).await.unwrap().0;
            let mut peer = within(f.ca.server("127.0.0.1").accept(socket))
                .await
                .unwrap();
            within(head(&mut peer)).await;
            if local {
                tokio::time::pause();
                tokio::time::advance(Duration::from_secs(16)).await;
                tokio::time::resume();
            } else {
                peer.write_all(b"HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 0\r\n\r\n")
                    .await
                    .unwrap();
                peer.flush().await.unwrap();
            }
            assert!(within(head(&mut client)).await.starts_with("HTTP/1.1 504"));
            let expected = if local {
                "Timeout waiting for HTTP response headers"
            } else {
                "504 Gateway Timeout"
            };
            assert_eq!(f.owner.routing_errors()[0]["reason"], expected);
        }
        f.owner.shutdown().await;
    }

    #[tokio::test]
    async fn profiles_log_remote_connect_504_without_changing_the_client_response() {
        within(async {
            let f = office_profile().await;
            let mut client = TcpStream::connect(f.address).await.unwrap();
            client
                .write_all(b"CONNECT api.example.org:443 HTTP/1.1\r\nHost: api.example.org\r\n\r\n")
                .await
                .unwrap();
            let mut peer =
                f.ca.server("127.0.0.1")
                    .accept(f.upstream.accept().await.unwrap().0)
                    .await
                    .unwrap();
            assert!(head(&mut peer).await.starts_with("CONNECT "));
            peer.write_all(b"HTTP/1.1 504 Private text\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            peer.flush().await.unwrap();
            assert!(head(&mut client).await.starts_with("HTTP/1.1 502"));
            assert_eq!(f.owner.routing_errors()[0]["reason"], "504 Gateway Timeout");
            assert_eq!(f.profile_choices().unwrap()[0]["retry"], true);
            f.owner.shutdown().await;
        })
        .await;
    }

    #[tokio::test]
    async fn profiles_log_connect_refusals_with_the_requested_domain() {
        within(async {
            let f = office_profile().await;
            let mut client = TcpStream::connect(f.address).await.unwrap();
            client
                .write_all(b"CONNECT api.example.org:443 HTTP/1.1\r\nHost: api.example.org\r\n\r\n")
                .await
                .unwrap();
            let mut peer =
                f.ca.server("127.0.0.1")
                    .accept(f.upstream.accept().await.unwrap().0)
                    .await
                    .unwrap();
            assert!(head(&mut peer)
                .await
                .starts_with("CONNECT api.example.org:443 "));
            peer.write_all(b"HTTP/1.1 429 Slow down\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            peer.flush().await.unwrap();
            assert!(head(&mut client).await.starts_with("HTTP/1.1 429"));
            let errors = f.owner.routing_errors();
            assert_eq!(errors.len(), 1);
            assert_eq!(errors[0]["host"], "api.example.org");
            assert_eq!(errors[0]["profile"], "office");
            assert_eq!(errors[0]["source"], "Published");
            assert!(errors[0]["reason"].as_str().unwrap().starts_with("429"));
            let stats = serde_json::to_value(f.owner.analytics().rows()).unwrap();
            assert_eq!(stats[0]["host"], "api.example.org");
            assert_eq!(stats[0]["source"], "Published");
            assert_eq!(stats[0]["upstream"], "selected");
            assert_eq!(stats[0]["profile"], "office");
            assert_eq!(stats[0]["failures"], 1);
            assert_eq!(stats[0]["successes"], 0);
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
            let quality = serde_json::to_value(f.owner.analytics().quality.rows()).unwrap();
            assert_eq!(quality[0]["setup_errors"]["refused"], 1);
            assert_eq!(quality[0]["relay"], serde_json::json!({}));
            f.owner.analytics().clear();
            assert!(f.owner.analytics().quality.rows().is_empty());
            assert!(f.owner.analytics().rows().is_empty());
            assert_eq!(f.owner.routing_errors().len(), 1);
            f.owner.shutdown().await;
        })
        .await;
    }

    #[tokio::test]
    async fn routing_cutover_retires_http_and_vpn_only_after_a_valid_edit() {
        within(async {
            let f = Fixture::with_vpn().await;
            let (mut client, mut peer) = f.tunnel().await;
            let (mut vpn, mut remote) = f.vpn_tunnel(&f.upstream).await;
            let edit = || async { *f.owner.run(Action::Status).await.unwrap().routing.unwrap() };
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            let mut invalid = edit().await;
            invalid.routing.enabled = true;
            assert_eq!(
                f.owner.configure_routing(invalid, deadline).await,
                Err(Error::InvalidSettings)
            );
            client.write_u8(11).await.unwrap();
            assert_eq!(peer.read_u8().await.unwrap(), 11);
            vpn.write_u8(12).await.unwrap();
            assert_eq!(remote.read_u8().await.unwrap(), 12);
            let mut valid = edit().await;
            valid.routing = serde_json::from_value(serde_json::json!({
                "enabled":true,"profiles":[{"name":"work","upstreams":["selected"],"domains":["example.org"]}]
            }))
            .unwrap();
            f.owner.configure_routing(valid, deadline).await.unwrap();
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
            assert_eq!(vpn.read(&mut [0]).await.unwrap(), 0);
            assert!(edit().await.routing.enabled);
            let mut client = f.vpn_request();
            assert_eq!(gateway_api::read_frame::<gateway_api::Ack>(&mut client).await.unwrap(), gateway_api::Ack::Tcp);
            client.write_all(b"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n").await.unwrap();
            let _peer = f.upstream_connect(&f.upstream, "8.8.8.8:443").await;
            let mut disabled = edit().await;
            disabled.routing.enabled = false;
            let running = f.owner.save_profiles(disabled, deadline, async { Ok(true) }).await;
            assert_eq!(running, Err(Error::VpnMustStop));
            assert!(edit().await.routing.enabled);
            let mut disabled = edit().await;
            disabled.routing.enabled = false;
            f.owner.save_profiles(disabled, deadline, async { Ok(false) }).await.unwrap();
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
            let (_legacy, _peer) = f.vpn_tunnel(&f.upstream).await;
            f.owner.shutdown().await;
        })
        .await;
    }

    #[tokio::test]
    async fn profile_switch_protects_vpn_and_never_reactivates_disabled_rules_on_restart() {
        let f = Fixture::with_vpn().await;
        let mut edit = *f.owner.run(Action::Boot).await.unwrap().routing.unwrap();
        edit.routing = gateway_api::Routing::legacy_vpn(vec!["selected".into()]);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        f.owner.configure_routing(edit, deadline).await.unwrap();
        let read = || async { *f.owner.run(Action::Status).await.unwrap().routing.unwrap() };
        let mut disable = read().await;
        disable.routing.profiles[0].disabled = true;
        assert_eq!(
            f.owner
                .save_profiles(disable, deadline, async { Ok(true) })
                .await,
            Err(Error::VpnMustStop)
        );
        let mut disable = read().await;
        assert!(disable.routing.vpn_ready());
        disable.routing.profiles[0].disabled = true;
        f.owner
            .save_profiles(disable, deadline, async { Ok(false) })
            .await
            .unwrap();
        f.owner
            .restore_vpn_profile(async { Ok(true) })
            .await
            .unwrap();
        let mut saved = read().await;
        assert!(saved.routing.enabled && saved.routing.profiles[0].disabled);
        assert!(f.profile_choices().unwrap().is_empty());
        assert!(f
            .owner
            .profile_check(saved.generation.clone(), "Default".into())
            .await
            .is_err());
        saved.routing.profiles[0].disabled = false;
        f.owner.configure_routing(saved, deadline).await.unwrap();
        assert_eq!(f.profile_choices().unwrap()[0]["upstream"], "selected");
        f.owner.shutdown().await;
    }

    #[tokio::test]
    async fn individual_resolver_follows_a_rename_and_is_removed_with_its_member() {
        let f = Fixture::new().await;
        f.owner
            .run(Action::Add(Entry {
                name: "spare".into(),
                uri: "https://test:fixture@spare.example:443".into(),
                dns: Default::default(),
            }))
            .await
            .unwrap();
        let mut edit = *f.owner.run(Action::Status).await.unwrap().routing.unwrap();
        edit.routing = serde_json::from_value(serde_json::json!({
            "enabled":true, "profiles":[
                {"name":"devices","domains":["*"],"upstreams":["selected","spare"],
                 "member_dns":{"spare":{"protocol":"dot","addresses":["8.8.8.8"],"tls_name":"resolver.test"}}}
            ]
        })).unwrap();
        f.owner
            .configure_routing(edit, tokio::time::Instant::now() + Duration::from_secs(5))
            .await
            .unwrap();
        let view = f
            .owner
            .run(Action::Update {
                name: "spare".into(),
                new_name: Some("reserve".into()),
                uri: None,
            })
            .await
            .unwrap();
        let profile = &view.routing.unwrap().routing.profiles[0];
        assert_eq!(profile.member_dns["reserve"].tls_name, "resolver.test");
        assert!(!profile.member_dns.contains_key("spare"));
        let view = f.owner.run(Action::Remove("reserve".into())).await.unwrap();
        assert!(view.routing.unwrap().routing.profiles[0]
            .member_dns
            .is_empty());
        f.owner.shutdown().await;
    }

    #[tokio::test]
    async fn removing_selected_profile_member_keeps_vpn_and_clears_only_its_dns() {
        let f = Fixture::with_vpn().await;
        let standby = listener().await;
        f.owner
            .run(Action::Add(Entry {
                name: "standby".into(),
                uri: format!("https://test:synthetic@{}", standby.local_addr().unwrap()),
                dns: Default::default(),
            }))
            .await
            .unwrap();
        let mut edit = *f.owner.run(Action::Status).await.unwrap().routing.unwrap();
        edit.routing = serde_json::from_value(serde_json::json!({
            "enabled":true, "profiles":[
                {"name":"devices","domains":["*"],"upstreams":["selected","standby"],
                 "member_dns":{
                     "selected":{"protocol":"dot","addresses":["8.8.8.8"],"tls_name":"old.test"},
                     "standby":{"protocol":"dot","addresses":["8.8.4.4"],"tls_name":"new.test"}
                 }}
            ]
        }))
        .unwrap();
        f.owner
            .configure_routing(edit, tokio::time::Instant::now() + Duration::from_secs(5))
            .await
            .unwrap();
        let remove = |name: &'static str, enabled| {
            f.owner.locked(move |store, routes| {
                begin(store, routes, Action::Remove(name.into()), Ok(enabled))
            })
        };
        remove("selected", true).await.unwrap();
        let view = f.owner.run(Action::Status).await.unwrap();
        assert!(view.running && view.profile_ready());
        let saved = view.routing.unwrap();
        let profile = &saved.routing.profiles[0];
        assert_eq!(profile.upstreams, ["standby"]);
        assert_eq!(profile.member_dns.len(), 1);
        assert_eq!(profile.member_dns["standby"].tls_name, "new.test");
        assert_eq!(f.profile_choices().unwrap()[0]["upstream"], "standby");
        let mut client = f.vpn_request();
        assert_eq!(
            gateway_api::read_frame::<gateway_api::Ack>(&mut client)
                .await
                .unwrap(),
            gateway_api::Ack::Tcp
        );
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n")
            .await
            .unwrap();
        let _peer = within(f.upstream_connect(&standby, "8.8.8.8:443")).await;
        assert!(matches!(
            remove("standby", true).await,
            Err(Error::VpnMustStop)
        ));
        assert_eq!(
            f.owner
                .run(Action::Status)
                .await
                .unwrap()
                .routing
                .unwrap()
                .generation,
            saved.generation
        );
        remove("standby", false).await.unwrap();
        let empty = f.owner.run(Action::Boot).await.unwrap();
        assert!(empty.upstreams.is_empty() && empty.selected.is_none());
        assert!(!empty.running && !empty.enabled && !empty.profile_ready());
        f.owner.shutdown().await;
    }

    #[tokio::test]
    async fn removing_the_only_member_with_domains_requires_a_stopped_gateway() {
        let f = Fixture::with_vpn().await;
        f.owner
            .run(Action::Add(Entry {
                name: "only".into(),
                uri: "https://test:fixture@only.example:443".into(),
                dns: Default::default(),
            }))
            .await
            .unwrap();
        let mut edit = *f.owner.run(Action::Status).await.unwrap().routing.unwrap();
        edit.routing = serde_json::from_value(serde_json::json!({
            "enabled":true, "profiles":[
                {"name":"devices","domains":["*"],"upstreams":["only"]},
                {"name":"other","domains":[],"upstreams":["selected"]}
            ]
        }))
        .unwrap();
        f.owner
            .configure_routing(edit, tokio::time::Instant::now() + Duration::from_secs(5))
            .await
            .unwrap();
        let remove = |enabled| {
            f.owner.locked(move |store, routes| {
                begin(store, routes, Action::Remove("only".into()), enabled)
            })
        };
        assert!(matches!(remove(Ok(true)).await, Err(Error::VpnMustStop)));
        assert!(matches!(
            remove(Err(Error::GatewayUnavailable)).await,
            Err(Error::GatewayUnavailable)
        ));
        assert!(f.owner.run(Action::Status).await.unwrap().profile_ready());
        remove(Ok(false)).await.unwrap();
        assert!(!f.owner.run(Action::Status).await.unwrap().profile_ready());
        f.owner.shutdown().await;
    }

    #[tokio::test]
    async fn normalizing_docker_at_boot_keeps_legacy_profiles_readable_on_rollback() {
        let f = Fixture::new().await;
        let catalog = f._root.path().join("catalog");
        {
            let store = Store::open(&catalog).unwrap();
            let mut state = store.load().unwrap();
            state.docker = true;
            state.upstreams[0].dns.block_dot = true;
            state.routing = gateway_api::Routing::legacy_vpn(vec!["selected".into()]);
            store.commit(&store.stage(&state).unwrap()).unwrap();
        }
        let view = f.owner.run(Action::Boot).await.unwrap();
        assert!(!view.docker && view.running);
        let routing = view.routing.unwrap();
        assert!(routing.routing.profiles[0].dns.as_ref().unwrap().block_dot);
        let raw = std::fs::read(catalog.join(routing.generation).join("state.json")).unwrap();
        let saved: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(saved["docker"], false);
        assert!(saved["routing"]["profiles"][0].get("dns").is_none());
        f.owner.shutdown().await;
    }

    #[tokio::test]
    async fn upgrade_restores_only_an_enabled_legacy_gateway_and_preserves_drafts() {
        within(async {
            let f = Fixture::with_vpn().await;
            let spare = listener().await;
            f.owner.run(Action::Add(Entry {
                name: "reserve".into(),
                uri: format!("https://test:fixture@{}", spare.local_addr().unwrap()),
                dns: Default::default(),
            })).await.unwrap();
            let mut draft = *f.owner.run(Action::Status).await.unwrap().routing.unwrap();
            draft.routing = serde_json::from_value(serde_json::json!({
                "enabled": false,
                "profiles": [{"name": "old", "domains": ["internal.test"], "upstreams": ["reserve"]}]
            })).unwrap();
            let original = draft.routing.clone();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            f.owner.save_profiles(draft, deadline, async { Ok(false) }).await.unwrap();
            let catalog = f._root.path().join("catalog");
            let previous = Store::open(&catalog).unwrap().current().unwrap();
            f.owner.restore_vpn_profile(async { Ok(false) }).await.unwrap();
            assert_eq!(Store::open(&catalog).unwrap().current().unwrap(), previous);
            f.owner.restore_vpn_profile(async { Ok(true) }).await.unwrap();
            let view = f.owner.run(Action::Status).await.unwrap();
            assert!(view.profile_ready() && view.running);
            let restored = view.routing.unwrap();
            assert_eq!(restored.routing.profiles.len(), 1);
            let profile = restored.routing.matching_name("anything.example").unwrap();
            assert_eq!(profile.domains, ["*"]);
            assert_eq!(profile.upstreams, ["selected", "reserve"]);
            assert!(profile.dns.is_some());
            let raw = std::fs::read(catalog.join(&restored.generation).join("state.json")).unwrap();
            let saved: serde_json::Value = serde_json::from_slice(&raw).unwrap();
            assert!(saved["routing"]["profiles"][0].get("dns").is_none());
            let path = catalog.join(format!("routing-before-{previous}.json"));
            let backup = std::fs::read(path).unwrap();
            assert!(serde_json::from_slice::<gateway_api::Routing>(&backup).unwrap() == original);
            let unexpected = async { panic!("active routes should skip gateway migration") };
            f.owner.restore_vpn_profile(unexpected).await.unwrap();
            assert_eq!(Store::open(&catalog).unwrap().current().unwrap(), restored.generation);
            f.owner.shutdown().await;
        }).await;
    }

    impl Fixture {
        async fn profile_site(&self) {
            let mut edit = *self.owner.run(Action::Boot).await.unwrap().routing.unwrap();
            edit.routing = serde_json::from_value(serde_json::json!({
                "enabled":true, "profiles":[{
                    "name":"work","domains":["*"],"upstreams":["selected"],"check_domain":"probe.test",
                    "dns":{"mode":"custom","domains":[],"block_dot":false,
                           "provider":{"protocol":"dot","tls_name":"resolver.test","addresses":["8.8.8.8"]}}
                }]
            })).unwrap();
            self.owner
                .configure_routing(edit, tokio::time::Instant::now() + Duration::from_secs(5))
                .await
                .unwrap();
        }

        async fn resolve_site(&self, listener: &TcpListener, address: [u8; 4]) {
            let peer = self.upstream_connect(listener, "8.8.8.8:853").await;
            let mut dns = self.ca.server("resolver.test").accept(peer).await.unwrap();
            let mut wire = vec![0; dns.read_u16().await.unwrap() as usize];
            dns.read_exact(&mut wire).await.unwrap();
            assert_eq!(&wire[12..], b"\x05probe\x04test\0\0\x01\0\x01");
            wire[2..4].copy_from_slice(&[0x81, 0x80]);
            wire[7] = 1;
            wire.extend_from_slice(b"\xc0\x0c\0\x01\0\x01\0\0\0\x01\0\x04");
            wire.extend_from_slice(&address);
            dns.write_u16(wire.len() as u16).await.unwrap();
            dns.write_all(&wire).await.unwrap();
            dns.flush().await.unwrap();
        }

        async fn site_reply(&self, listener: &TcpListener, status: u16) {
            self.resolve_site(listener, [11, 22, 33, 44]).await;
            let peer = self.upstream_connect(listener, "11.22.33.44:443").await;
            let mut site = self.ca.server("probe.test").accept(peer).await.unwrap();
            assert_eq!(site.get_ref().1.server_name(), Some("probe.test"));
            let request = head(&mut site).await.to_ascii_lowercase();
            assert!(request.starts_with("get / http/1.1\r\n"));
            assert!(request.contains("\r\nhost: probe.test\r\n"));
            assert!(!request.contains("authorization:"));
            let response = format!("HTTP/1.1 {status} Response\r\nLocation: https://other.test/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            site.write_all(response.as_bytes()).await.unwrap();
            site.flush().await.unwrap();
        }
    }

    #[tokio::test]
    async fn profile_enable_verifies_members_without_a_saved_selection() {
        within(async {
            let f = Fixture::new().await;
            {
                let store = Store::open(f._root.path().join("catalog")).unwrap();
                let mut state = store.load().unwrap();
                state.selected = None;
                state.enabled = false;
                store.commit(&store.stage(&state).unwrap()).unwrap();
            }
            f.profile_site().await;
            let before = f.owner.run(Action::Status).await.unwrap();
            assert!(before.profile_ready() && !before.running && before.selected.is_none());
            tokio::join!(
                async {
                    assert_eq!(
                        f.owner.run(Action::Enable).await.unwrap_err(),
                        Error::CandidateFailed
                    );
                },
                f.site_reply(&f.upstream, 403)
            );
            let failed = f.owner.run(Action::Status).await.unwrap();
            assert!(!failed.enabled && !failed.running && failed.selected.is_none());
            let (started, ()) =
                tokio::join!(f.owner.run(Action::Enable), f.site_reply(&f.upstream, 204));
            assert!(started.unwrap().running);
            assert!(f.owner.run(Action::Boot).await.unwrap().running);
            assert_eq!(f.profile_choices().unwrap()[0]["upstream"], "selected");
            f.owner.shutdown().await;
        })
        .await;
    }

    #[tokio::test]
    async fn failing_saved_route_does_not_block_a_healthy_profile_member_on_enable() {
        within(async {
            let (f, standby) = profile_with_standby().await;
            f.owner.run(Action::Disable).await.unwrap();
            tokio::join!(
                async {
                    assert!(f.owner.run(Action::Enable).await.unwrap().running);
                },
                async {
                    f.site_reply(&f.upstream, 503).await;
                    f.site_reply(&standby, 200).await;
                }
            );
            f.owner.shutdown().await;
        })
        .await;
    }

    #[tokio::test]
    async fn profile_removal_recovers_the_members_and_legacy_name_together() {
        let (f, _standby) = profile_with_standby().await;
        let remove = || Action::Remove("selected".into());
        assert_eq!(f.fail(remove(), Fault::Rename).await, Error::ChangeFailed);
        let before = f.owner.run(Action::Status).await.unwrap();
        assert!(before.running && !before.recovery_pending);
        assert_eq!(before.selected.as_deref(), Some("selected"));
        assert_eq!(
            before.routing.unwrap().routing.profiles[0].upstreams,
            ["selected", "standby"]
        );
        assert_eq!(
            f.fail(remove(), Fault::Cleanup).await,
            Error::RecoveryFailed
        );
        assert!(f.owner.run(Action::Status).await.unwrap().recovery_pending);
        let after = f.owner.run(Action::Recover).await.unwrap();
        assert!(after.running && !after.recovery_pending);
        assert_eq!(after.selected.as_deref(), Some("standby"));
        assert_eq!(
            after.routing.unwrap().routing.profiles[0].upstreams,
            ["standby"]
        );
        f.owner.shutdown().await;
    }

    #[tokio::test]
    async fn profile_enable_cannot_restore_an_entry_removed_during_a_probe() {
        within(async {
            let (f, _standby) = profile_with_standby().await;
            f.owner.run(Action::Disable).await.unwrap();
            let (start, removed) = tokio::join!(f.owner.run(Action::Enable), async {
                let (probe, _) = f.upstream.accept().await.unwrap();
                let view = f
                    .owner
                    .run(Action::Remove("selected".into()))
                    .await
                    .unwrap();
                drop(probe);
                view
            });
            assert_eq!(start.unwrap_err(), Error::InvalidGeneration);
            let latest = f.owner.run(Action::Status).await.unwrap();
            assert!(!latest.enabled && !latest.running);
            assert_eq!(latest.selected.as_deref(), Some("standby"));
            assert_eq!(
                latest.routing.unwrap().generation,
                removed.routing.unwrap().generation
            );
            f.owner.shutdown().await;
        })
        .await;
    }

    #[tokio::test]
    async fn uri_checks_follow_active_members_instead_of_the_saved_name() {
        within(async {
            let (f, _standby) = profile_with_standby().await;
            let mut edit = *f.owner.run(Action::Status).await.unwrap().routing.unwrap();
            edit.routing.profiles[0].upstreams = vec!["standby".into()];
            edit.routing.profiles.push(
                serde_json::from_value(serde_json::json!({
                    "name":"draft","domains":[],"upstreams":["selected"]
                }))
                .unwrap(),
            );
            f.owner
                .configure_routing(edit, tokio::time::Instant::now() + Duration::from_secs(5))
                .await
                .unwrap();
            let replacement = listener().await;
            let update = |name: &str| Action::Update {
                name: name.into(),
                new_name: None,
                uri: Some(format!(
                    "https://test:synthetic@{}",
                    replacement.local_addr().unwrap()
                )),
            };
            let generation = f
                .owner
                .run(Action::Status)
                .await
                .unwrap()
                .routing
                .unwrap()
                .generation;
            let (result, ()) = tokio::join!(
                f.owner.run(update("standby")),
                f.site_reply(&replacement, 503)
            );
            assert_eq!(result.unwrap_err(), Error::CandidateFailed);
            assert_eq!(
                f.owner
                    .run(Action::Status)
                    .await
                    .unwrap()
                    .routing
                    .unwrap()
                    .generation,
                generation
            );
            assert!(f.owner.run(update("selected")).await.unwrap().running);
            f.owner.shutdown().await;
        })
        .await;
    }

    #[tokio::test]
    async fn profile_availability_checks_dns_tls_and_status_on_the_requested_member() {
        within(async {
            let f = Fixture::new().await;
            f.profile_site().await;
            f.owner.run(Action::Failover(true)).await.unwrap();
            for (action, status) in [
                (Action::Check("selected".into()), 302),
                (Action::Enable, 204),
                (Action::Use("selected".into()), 403),
            ] {
                let (result, ()) =
                    tokio::join!(f.owner.run(action), f.site_reply(&f.upstream, status));
                if status == 403 {
                    assert!(matches!(result, Err(Error::CandidateFailed)));
                } else {
                    result.unwrap();
                }
            }
            let check = || f.owner.run(Action::Check("selected".into()));
            let (bad_ip, ()) = tokio::join!(check(), f.resolve_site(&f.upstream, [127, 0, 0, 1]));
            assert!(matches!(bad_ip, Err(Error::CandidateFailed)));
            let (bad_tls, ()) = tokio::join!(check(), async {
                f.resolve_site(&f.upstream, [11, 22, 33, 44]).await;
                let peer = f.upstream_connect(&f.upstream, "11.22.33.44:443").await;
                assert!(f.ca.server("other.test").accept(peer).await.is_err());
            });
            assert!(matches!(bad_tls, Err(Error::CandidateFailed)));
            f.owner.shutdown().await;
        })
        .await;
    }

    async fn profile_with_standby() -> (Fixture, TcpListener) {
        let f = Fixture::new().await;
        let standby = listener().await;
        f.profile_site().await;
        f.owner
            .run(Action::AddToProfile(
                Entry {
                    name: "standby".into(),
                    uri: format!("https://test:synthetic@{}", standby.local_addr().unwrap()),
                    dns: Default::default(),
                },
                "work".into(),
            ))
            .await
            .unwrap();
        (f, standby)
    }

    #[tokio::test]
    async fn dns_comparison_stops_before_reusing_a_removed_upstream() {
        within(async {
            let (f, standby) = profile_with_standby().await;
            let edit = f.owner.run(Action::Status).await.unwrap().routing.unwrap();
            let compare = f.owner.compare_dns(edit.generation, "standby".into());
            let remove = async {
                let mut first_batch = Vec::new();
                for _ in 0..3 {
                    first_batch.push(standby.accept().await.unwrap().0);
                }
                f.owner.run(Action::Remove("standby".into())).await.unwrap();
                drop(first_batch);
                standby.accept().await.unwrap();
            };
            tokio::select! {
                result = compare => assert!(matches!(result, Err(Error::InvalidGeneration))),
                () = remove => panic!("opened a new DNS connection after removal"),
            }
            f.owner.shutdown().await;
        })
        .await;
    }

    #[tokio::test]
    async fn profile_activation_uses_each_profiles_site_and_dns_and_suspends_global_failover() {
        let (f, standby) = profile_with_standby().await;
        let mut edit = *f.owner.run(Action::Status).await.unwrap().routing.unwrap();
        edit.routing.profiles[0].upstreams = vec!["standby".into()];
        edit.routing.profiles.push(serde_json::from_value(serde_json::json!({
            "name":"primary","domains":["org"],"upstreams":["selected"],"check_domain":"primary.test"
        })).unwrap());
        f.owner
            .configure_routing(edit, tokio::time::Instant::now() + Duration::from_secs(5))
            .await
            .unwrap();
        f.owner.run(Action::Failover(true)).await.unwrap();
        assert!(matches!(*f.owner.0.schedule.borrow(), Schedule::Off));
        let tick = within(f.owner.run(Action::Tick)).await.unwrap();
        assert!(tick.failover && tick.running);
        f.owner.run(Action::Disable).await.unwrap();
        within(async {
            let (started, ()) = tokio::join!(f.owner.run(Action::Enable), async {
                drop(f.upstream_connect(&f.upstream, "1.1.1.1:443").await);
                f.site_reply(&standby, 307).await;
            });
            let view = started.unwrap();
            assert!(view.running && view.failover);
            assert!(matches!(*f.owner.0.schedule.borrow(), Schedule::Off));
            assert_eq!(f.profile_choices().unwrap()[0]["upstream"], "standby");
            let mut off = *view.routing.unwrap();
            off.routing.enabled = false;
            f.owner
                .configure_routing(off, tokio::time::Instant::now() + Duration::from_secs(5))
                .await
                .unwrap();
            assert!(matches!(*f.owner.0.schedule.borrow(), Schedule::Active(_)));
            f.owner.shutdown().await;
        })
        .await;
    }

    #[tokio::test]
    async fn profile_health_delay_allows_other_checks_and_cancels_on_removal() {
        let (f, standby) = profile_with_standby().await;
        let monitor = crate::health::Monitor::new(f.owner.entries(), f.owner.0.transport.clone());
        let worker = tokio::spawn(monitor.clone().run());
        let rows = || serde_json::json!(monitor.snapshot());
        within(async {
            drop(f.upstream.accept().await.unwrap());
            f.site_reply(&f.upstream, 200).await;
            drop(standby.accept().await.unwrap());
            f.site_reply(&standby, 503).await;
            while rows()[1]["checking"] != true {
                tokio::task::yield_now().await;
            }
        })
        .await;
        monitor.request(Some("selected")).unwrap();
        drop(
            timeout(Duration::from_secs(2), f.upstream.accept())
                .await
                .unwrap()
                .unwrap(),
        );
        within(f.site_reply(&f.upstream, 204)).await;
        assert_eq!(rows()[1]["checking"], true);
        f.owner.run(Action::Remove("standby".into())).await.unwrap();
        assert_eq!(monitor.snapshot().len(), 1);
        advance(4).await;
        assert!(timeout(Duration::from_millis(100), standby.accept())
            .await
            .is_err());
        worker.abort();
        f.owner.shutdown().await;
    }

    #[tokio::test]
    async fn profile_health_reaches_the_second_resolver_before_the_probe_deadline() {
        let f = Fixture::new().await;
        f.profile_site().await;
        let mut edit = *f.owner.run(Action::Status).await.unwrap().routing.unwrap();
        let dns = edit.routing.profiles[0].dns.as_mut().unwrap();
        let provider = dns.provider.as_mut().unwrap();
        provider.addresses.insert(0, [8, 8, 4, 4].into());
        f.owner
            .configure_routing(edit, tokio::time::Instant::now() + Duration::from_secs(5))
            .await
            .unwrap();
        let monitor = crate::health::Monitor::new(f.owner.entries(), f.owner.0.transport.clone());
        let worker = tokio::spawn(monitor.clone().run());
        drop(within(f.upstream.accept()).await.unwrap());
        let _stalled = within(f.upstream_connect(&f.upstream, "8.8.4.4:853")).await;
        // The first of two addresses may spend at most half the five-second budget.
        advance(3).await;
        timeout(Duration::from_secs(1), f.site_reply(&f.upstream, 302))
            .await
            .expect("second resolver did not receive a query within the first probe");
        within(async {
            while serde_json::json!(monitor.snapshot())[0]["health"].is_null() {
                tokio::task::yield_now().await;
            }
        })
        .await;
        assert!(serde_json::json!(monitor.snapshot())[0]["health"]["connect"].is_number());
        worker.abort();
        f.owner.shutdown().await;
    }

    #[tokio::test]
    async fn profile_health_retries_a_stalled_probe_without_lowering_priority() {
        let f = Fixture::new().await;
        f.profile_site().await;
        let monitor = crate::health::Monitor::new(f.owner.entries(), f.owner.0.transport.clone());
        let worker = tokio::spawn(monitor.clone().run());
        let row = || serde_json::json!(monitor.snapshot())[0].clone();
        drop(within(f.upstream.accept()).await.unwrap());
        let _stalled = within(f.upstream.accept()).await.unwrap();
        advance(5).await;
        timeout(Duration::from_secs(1), async {
            while row()["checking"] != true {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(row()["health"].is_null());
        assert_eq!(f.profile_choices().unwrap()[0]["retry"], false);
        monitor.request_profile("work").unwrap();
        advance(2).await;
        assert!(timeout(Duration::from_millis(100), f.upstream.accept())
            .await
            .is_err());
        advance(1).await;
        within(async {
            drop(f.upstream.accept().await.unwrap());
            f.site_reply(&f.upstream, 302).await;
            while row()["checking"] == true {
                tokio::task::yield_now().await;
            }
        })
        .await;
        assert!(row()["health"]["connect"].is_number());
        assert_eq!(f.profile_choices().unwrap()[0]["retry"], false);
        worker.abort();
        f.owner.shutdown().await;
    }

    #[tokio::test]
    async fn profile_availability_edits_reset_health_without_interrupting_vpn() {
        within(async {
            let f = Fixture::with_vpn().await;
            f.profile_site().await;
            let mut vpn = f.vpn_request();
            assert_eq!(
                gateway_api::read_frame::<gateway_api::Ack>(&mut vpn)
                    .await
                    .unwrap(),
                gateway_api::Ack::Tcp
            );
            vpn.write_all(b"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n")
                .await
                .unwrap();
            let mut peer = f.upstream_connect(&f.upstream, "8.8.8.8:443").await;
            head(&mut peer).await;
            let monitor =
                crate::health::Monitor::new(f.owner.entries(), f.owner.0.transport.clone());
            let worker = tokio::spawn(monitor.clone().run());
            drop(f.upstream.accept().await.unwrap());
            f.site_reply(&f.upstream, 503).await;
            let row = || serde_json::json!(monitor.snapshot())[0].clone();
            while row()["checking"] != true && row()["health"].is_null() {
                tokio::task::yield_now().await;
            }
            assert_eq!(row()["checking"], true);
            assert_eq!(f.profile_choices().unwrap()[0]["retry"], false);
            vpn.write_u8(41).await.unwrap();
            assert_eq!(peer.read_u8().await.unwrap(), 41);
            advance(3).await;
            drop(f.upstream.accept().await.unwrap());
            f.site_reply(&f.upstream, 503).await;
            while row()["health"].is_null() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(row()["health"]["connect"], "failed");
            assert_eq!(f.profile_choices().unwrap()[0]["retry"], true);
            let mut edit = *f.owner.run(Action::Status).await.unwrap().routing.unwrap();
            edit.routing.profiles[0].check_domain = "new.test".into();
            f.owner
                .configure_routing(edit, tokio::time::Instant::now() + Duration::from_secs(5))
                .await
                .unwrap();
            assert_eq!(row()["check_domain"], "new.test");
            assert!(row()["health"].is_null());
            assert_eq!(f.profile_choices().unwrap()[0]["retry"], false);
            vpn.write_u8(42).await.unwrap();
            assert_eq!(peer.read_u8().await.unwrap(), 42);
            worker.abort();
            f.owner.shutdown().await;
        })
        .await;
    }

    #[tokio::test]
    async fn profile_check_uses_dns_edits_without_a_gateway() {
        let f = Fixture::new().await;
        let mut edit = *f.owner.run(Action::Boot).await.unwrap().routing.unwrap();
        edit.routing = gateway_api::Routing::legacy_vpn(vec!["selected".into()]);
        let expiry = tokio::time::Instant::now() + Duration::from_secs(5);
        f.owner.configure_routing(edit, expiry).await.unwrap();

        let (mut client, mut peer) = within(f.tunnel()).await;
        let mut edit = *f.owner.run(Action::Status).await.unwrap().routing.unwrap();
        let name = edit.routing.profiles[0].name.clone();
        let old = f
            .owner
            .profile_check(edit.generation.clone(), name.clone())
            .await
            .unwrap();
        let dns: gateway_api::DnsRules = serde_json::from_value(serde_json::json!({
            "mode":"custom", "domains":[], "block_dot":false,
            "provider":{"protocol":"dot","tls_name":"resolver.test","addresses":["8.8.8.8"]}
        }))
        .unwrap();
        edit.routing.profiles[0].dns = Some(dns.clone());
        f.owner.configure_routing(edit, expiry).await.unwrap();
        assert!(old.paused.has_changed().unwrap());
        let generation = f
            .owner
            .run(Action::Status)
            .await
            .unwrap()
            .routing
            .unwrap()
            .generation;
        let current = f.owner.profile_check(generation, name).await.unwrap();
        assert!(current.entry.dns == dns);
        client.write_u8(42).await.unwrap();
        assert_eq!(within(peer.read_u8()).await.unwrap(), 42);
        f.owner.shutdown().await;
    }

    #[tokio::test]
    async fn profile_check_pins_the_preferred_member_and_resolver_and_retires_on_edit() {
        within(async {
            let f = Fixture::with_vpn().await;
            let backup = listener().await;
            let primary = listener().await;
            for (name, socket) in [("primary", &primary), ("backup", &backup)] {
                f.owner.run(Action::Add(Entry {
                    name: name.into(),
                    uri: format!("https://test:synthetic@{}",socket.local_addr().unwrap()),
                    dns:Default::default(),
                })).await.unwrap();
            }
            let mut edit = *f.owner.run(Action::Status).await.unwrap().routing.unwrap();
            edit.routing = serde_json::from_value(serde_json::json!({
                "enabled":true, "profiles":[
                    {"name":"global","upstreams":["selected"],"domains":["*"]},
                    {"name":"ru","upstreams":["backup","primary"],"domains":["ru"],
                     "member_dns":{"primary":{"protocol":"dot","tls_name":"member.test","addresses":["8.8.4.4"]}},
                     "dns":{"mode":"custom","provider":{"protocol":"doh","tls_name":"resolver.test","addresses":["8.8.8.8"]},"domains":[],"block_dot":false}}
                ]
            })).unwrap();
            let expiry = tokio::time::Instant::now() + Duration::from_secs(30);
            f.owner.configure_routing(edit,expiry).await.unwrap();
            let view = f.owner.run(Action::Status).await.unwrap();
            let generation = view.routing.unwrap().generation;
            let route = f.owner.profile_check(generation.clone(),"ru".into()).await.unwrap();
            assert_eq!(route.entry.name,"primary");
            assert_eq!(route.entry.dns.provider.as_ref().unwrap().tls_name, "member.test");
            let probes = f.owner.entries();
            let probe = probes.borrow().iter().find(|t| t.entry.name == "primary").unwrap().clone();
            assert!(probe.entry.dns == route.entry.dns);
            f.owner.0.transport.channels.get(&route.entry).observed(false);
            let check = || crate::internet::check_profile(&f.owner,crate::internet::ProfileCheck {
                generation:generation.clone(),profile:"ru".into(),
            },expiry);
            let server = async { drop(f.upstream_connect(&backup,"8.8.8.8:443").await); };
            let ((code, reply),()) = tokio::join!(check(),server);
            assert_eq!(code,200);
            assert_eq!(reply["result"],"dns");
            assert_eq!(reply["upstream"],"backup");
            assert_eq!(reply["profile"],"ru");
            assert!(reply.get("exit_ip").is_none());
            let channel = f.owner.0.transport.channels.get(&route.entry);
            let reselect = async {
                let peer = f.upstream_connect(&backup,"8.8.8.8:443").await;
                channel.observed(true);
                drop(peer);
            };
            let ((code, _), ()) = tokio::join!(check(), reselect);
            assert_eq!(code, 409);
            channel.observed(false);
            let change = async {
                let mut peer = f.upstream_connect(&backup,"8.8.8.8:443").await;
                let mut dns = view.dns.into_iter().find(|e| e.profile.as_deref()==Some("ru")).unwrap();
                dns.rules.block_dot = true;
                f.owner.configure_dns(dns,expiry).await.unwrap();
                // The old probe must release the pending TLS connection without a reply.
                let _ = peer.read_to_end(&mut Vec::new()).await;
            };
            let ((code,stale),()) = tokio::join!(check(),change);
            assert_eq!(code,409);
            assert!(stale.get("exit_ip").is_none());
            assert_eq!(check().await.0,409);
            assert_eq!(f.owner.run(Action::Status).await.unwrap().selected.as_deref(),Some("selected"));
            assert!(f.owner.analytics().rows().is_empty());
            f.owner.shutdown().await;
        }).await;
    }

    #[tokio::test]
    async fn profile_dns_edits_retire_vpn_and_resume_the_committed_route() {
        within(async {
            let f = Fixture::with_vpn().await;
            let mut routing = *f.owner.run(Action::Status).await.unwrap().routing.unwrap();
            routing.routing = serde_json::from_value(serde_json::json!({
                "enabled":true,"profiles":[{"name":"work","upstreams":["selected"],"domains":["*"]}]
            }))
            .unwrap();
            let expiry = tokio::time::Instant::now() + Duration::from_secs(5);
            f.owner.configure_routing(routing, expiry).await.unwrap();
            let mut vpn = f.vpn_request();
            assert_eq!(
                gateway_api::read_frame::<gateway_api::Ack>(&mut vpn)
                    .await
                    .unwrap(),
                gateway_api::Ack::Tcp
            );
            let mut edit = f.owner.run(Action::Status).await.unwrap().dns.remove(0);
            edit.rules.block_dot = true;
            f.owner.configure_dns(edit, expiry).await.unwrap();
            assert_eq!(vpn.read(&mut [0]).await.unwrap(), 0);
            let mut vpn = f.vpn_request();
            assert_eq!(
                gateway_api::read_frame::<gateway_api::Ack>(&mut vpn)
                    .await
                    .unwrap(),
                gateway_api::Ack::Tcp
            );
            vpn.write_all(b"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n")
                .await
                .unwrap();
            let _peer = f.upstream_connect(&f.upstream, "8.8.8.8:443").await;
            let guard = f.owner.0.routes.lock().unwrap();
            let active = guard.as_ref().unwrap().active_profiles().unwrap();
            assert!(active.rules.profiles[0].dns.as_ref().unwrap().block_dot);
        })
        .await;
    }

    #[tokio::test]
    async fn dns_edits_reconnect_only_the_active_vpn_and_do_not_trigger_health_probes() {
        within(async {
            let f = Fixture::with_vpn().await;
            let (mut client, mut peer) = f.tunnel().await;
            let (mut vpn, mut remote) = f.vpn_tunnel(&f.upstream).await;
            let mut view = f
                .owner
                .run(Action::Add(Entry {
                    name: "reserve".into(),
                    uri: "https://test:synthetic@proxy.invalid".into(),
                    dns: Default::default(),
                }))
                .await
                .unwrap();
            let measurements = f.owner.entries();
            let mut reserve = view.dns.pop().unwrap();
            reserve.rules.block_dot = true;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            f.owner.configure_dns(reserve, deadline).await.unwrap();
            vpn.write_u8(11).await.unwrap();
            assert_eq!(remote.read_u8().await.unwrap(), 11);
            let mut view = f.owner.run(Action::Status).await.unwrap();
            assert!(view.dns[1].rules.block_dot);
            let mut current = view.dns.remove(0);
            current.rules.block_dot = true;
            f.owner.configure_dns(current, deadline).await.unwrap();
            assert_eq!(vpn.read(&mut [0]).await.unwrap(), 0);
            assert!(!measurements.has_changed().unwrap());
            client.write_u8(12).await.unwrap();
            assert_eq!(peer.read_u8().await.unwrap(), 12);
            let (_new, _peer) = f.vpn_tunnel(&f.upstream).await;
            f.owner.shutdown().await;
        })
        .await;
    }

    #[tokio::test]
    async fn vpn_pending_journal_drains_and_rejects_until_recovery() {
        within(async {
            let fixture = Fixture::with_vpn().await;
            let (mut client, _peer) = fixture.vpn_tunnel(&fixture.upstream).await;
            assert_eq!(
                fixture.fail(Action::Failover(true), Fault::Cleanup).await,
                Error::RecoveryFailed
            );
            let view = fixture.owner.run(Action::Status).await.unwrap();
            assert!(view.running && view.recovery_pending);
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
            assert_eq!(fixture.vpn_request().read(&mut [0]).await.unwrap(), 0);
            assert!(
                !fixture
                    .owner
                    .run(Action::Recover)
                    .await
                    .unwrap()
                    .recovery_pending
            );
            let (_stream, _peer) = fixture.vpn_tunnel(&fixture.upstream).await;
            fixture.owner.shutdown().await;
        })
        .await;
    }

    #[tokio::test]
    async fn vpn_automatic_selection_drains_the_old_tunnel_before_serving_the_alternate() {
        let fixture = Fixture::with_vpn().await;
        let alternate = listener().await;
        fixture
            .owner
            .run(Action::Add(Entry {
                dns: Default::default(),
                name: "standby".into(),
                uri: format!("https://test:secret@{}", alternate.local_addr().unwrap()),
            }))
            .await
            .unwrap();
        fixture.owner.run(Action::Failover(true)).await.unwrap();
        let (mut first, _peer) = fixture.vpn_tunnel(&fixture.upstream).await;
        let owner = fixture.owner.clone();
        let check = tokio::spawn(async move { owner.run(Action::Tick).await });
        drop(within(fixture.upstream.accept()).await.unwrap());
        assert!(
            timeout(Duration::from_millis(100), fixture.upstream.accept())
                .await
                .is_err()
        );
        advance(3).await;
        drop(within(fixture.upstream.accept()).await.unwrap());
        within(async {
            let outer = fixture
                .upstream_connect(&alternate, "example.com:443")
                .await;
            let mut origin = fixture
                .ca
                .server("example.com")
                .accept(outer)
                .await
                .unwrap();
            assert!(head(&mut origin).await.starts_with("GET / HTTP/1.1"));
            origin
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            origin.flush().await.unwrap();
            let view = check.await.unwrap().unwrap();
            assert_eq!(view.selected.as_deref(), Some("standby"));
            assert_eq!(first.read(&mut [0]).await.unwrap(), 0);
            let (mut second, mut second_peer) = fixture.vpn_tunnel(&alternate).await;
            second.write_u8(4).await.unwrap();
            assert_eq!(second_peer.read_u8().await.unwrap(), 4);
            fixture.owner.shutdown().await;
            assert_eq!(second.read(&mut [0]).await.unwrap(), 0);
        })
        .await;
    }

    async fn stop_with_failed_sync(pending: bool) {
        let fixture = Fixture::new().await;
        let (mut client, mut peer) = fixture.tunnel().await;
        if pending {
            assert_eq!(
                fixture.fail(Action::Failover(true), Fault::Cleanup).await,
                Error::RecoveryFailed
            );
            let before = fixture.owner.run(Action::Status).await.unwrap();
            assert!(before.enabled && before.running && before.recovery_pending);
        }
        assert_eq!(
            fixture.fail(Action::Disable, Fault::RecoverySync).await,
            Error::RecoveryFailed
        );
        let stopped = fixture.owner.run(Action::Status).await.unwrap();
        assert!(!stopped.enabled && stopped.recovery_pending);
        assert!(!stopped.running);
        let closed = timeout(Duration::from_millis(300), client.read(&mut [0])).await;
        assert!(matches!(closed, Ok(Ok(0))), "old tunnel remains open");
        assert!(peer.read_u8().await.is_err());
        assert!(TcpStream::connect(fixture.address).await.is_err());
        let recovered = fixture.owner.run(Action::Recover).await.unwrap();
        assert!(!recovered.enabled && !recovered.running && !recovered.recovery_pending);
    }

    #[tokio::test]
    async fn emergency_stop_with_failed_sync_closes_a_live_tunnel() {
        within(stop_with_failed_sync(true)).await;
    }

    #[tokio::test]
    async fn ordinary_stop_with_failed_sync_closes_a_live_tunnel() {
        within(stop_with_failed_sync(false)).await;
    }

    #[tokio::test]
    async fn precommit_stop_failure_holds_admission_and_preserves_a_live_tunnel() {
        within(async {
            let fixture = Fixture::new().await;
            let (mut client, mut peer) = fixture.tunnel().await;
            assert_eq!(
                fixture.fail(Action::Failover(true), Fault::Cleanup).await,
                Error::RecoveryFailed
            );
            assert_eq!(
                fixture.fail(Action::Disable, Fault::Rename).await,
                Error::ChangeFailed
            );
            let current = fixture.owner.run(Action::Status).await.unwrap();
            assert!(current.enabled && current.recovery_pending);
            assert!(!current.running);
            client.write_u8(18).await.unwrap();
            assert_eq!(peer.read_u8().await.unwrap(), 18);
            let recovered = fixture.owner.run(Action::Recover).await.unwrap();
            assert!(recovered.enabled && recovered.running && !recovered.recovery_pending);
            client.write_u8(19).await.unwrap();
            assert_eq!(peer.read_u8().await.unwrap(), 19);
        })
        .await;
    }

    #[tokio::test]
    async fn damaged_stop_journal_holds_admission_until_recovery() {
        within(async {
            let fixture = Fixture::new().await;
            let (mut client, mut peer) = fixture.tunnel().await;
            assert_eq!(
                fixture.fail(Action::Failover(true), Fault::Cleanup).await,
                Error::RecoveryFailed
            );
            let path = fixture.owner.0.root.join("pending");
            let journal = std::fs::read(&path).unwrap();
            std::fs::write(&path, b"{}").unwrap();
            assert_eq!(
                fixture.owner.run(Action::Disable).await.unwrap_err(),
                Error::InvalidPending
            );
            assert_eq!(std::fs::read(&path).unwrap(), b"{}");
            let mut next = TcpStream::connect(fixture.address).await.unwrap();
            next.write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
                .await
                .unwrap();
            assert!(
                timeout(Duration::from_millis(100), fixture.upstream.accept())
                    .await
                    .is_err()
            );
            client.write_u8(20).await.unwrap();
            assert_eq!(peer.read_u8().await.unwrap(), 20);
            std::fs::write(&path, journal).unwrap();
            assert!(fixture.owner.run(Action::Recover).await.unwrap().running);
            fixture.upstream.accept().await.unwrap();
        })
        .await;
    }

    async fn advance(seconds: u64) {
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(seconds)).await;
        tokio::time::resume();
    }

    fn supervisor(
        owner: &Owner,
    ) -> (
        tokio::sync::mpsc::UnboundedReceiver<&'static str>,
        tokio::task::JoinHandle<()>,
    ) {
        let (sender, receiver) = tokio::sync::mpsc::unbounded_channel();
        let owner = owner.clone();
        let task = tokio::spawn(async move {
            failover::supervise(&owner, owner.0.schedule.subscribe(), |message| {
                sender.send(message).unwrap();
            })
            .await;
        });
        (receiver, task)
    }

    async fn retry_paused_listener(open_failure: bool) {
        let fixture = Fixture::new().await;
        let boot = fixture.owner.run(Action::Boot).await.unwrap();
        assert!(boot.running && !boot.failover);
        let (mut warnings, task) = supervisor(&fixture.owner);
        tokio::task::yield_now().await;

        let path = fixture.owner.0.root.join("current");
        let saved = path.with_extension("saved");
        let pointer = std::fs::read(&path).unwrap();
        if open_failure {
            std::fs::rename(&path, &saved).unwrap();
        } else {
            std::fs::write(&path, b"{}").unwrap();
        }
        assert_eq!(
            fixture.owner.run(Action::Status).await.unwrap_err(),
            Error::InvalidGeneration
        );
        tokio::task::yield_now().await;
        let mut queued = TcpStream::connect(fixture.address).await.unwrap();
        queued
            .write_all(b"CONNECT queued.invalid:443 HTTP/1.1\r\nHost: queued.invalid:443\r\n\r\n")
            .await
            .unwrap();
        advance(4).await;
        assert!(
            timeout(Duration::from_millis(100), fixture.upstream.accept())
                .await
                .is_err()
        );

        if open_failure {
            std::fs::rename(saved, &path).unwrap();
            advance(1).await;
        } else {
            // A second failed read must not defer the original five-second retry.
            assert_eq!(
                fixture.owner.run(Action::Status).await.unwrap_err(),
                Error::InvalidGeneration
            );
            advance(1).await;
            let warning = timeout(Duration::from_secs(1), warnings.recv()).await;
            assert_eq!(
                warning.ok().flatten(),
                Some("Could not restart forwarding.")
            );
            assert!(
                timeout(Duration::from_millis(100), fixture.upstream.accept())
                    .await
                    .is_err()
            );
            std::fs::write(&path, pointer).unwrap();
            advance(5).await;
        }

        // Prove resumption through the forwarding socket without another owner action.
        let (socket, _) = timeout(Duration::from_secs(1), fixture.upstream.accept())
            .await
            .expect("supervisor left the forwarding listener paused")
            .unwrap();
        let mut peer = fixture.ca.server("127.0.0.1").accept(socket).await.unwrap();
        assert!(head(&mut peer)
            .await
            .starts_with("CONNECT queued.invalid:443 HTTP/1.1"));
        fixture.owner.shutdown().await;
        within(task).await.unwrap();
        assert!(warnings.recv().await.is_none());
    }

    #[tokio::test]
    async fn automatic_retry_after_catalog_open_failure_with_legacy_opt_out() {
        timeout(Duration::from_secs(20), retry_paused_listener(true))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn automatic_retry_after_catalog_reload_failure_keeps_the_first_deadline() {
        timeout(Duration::from_secs(20), retry_paused_listener(false))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn failed_restarts_emit_a_fixed_warning_and_keep_retrying() {
        let fixture = Fixture::new().await;
        let occupied = TcpListener::bind(fixture.address).await.unwrap();
        assert_eq!(
            fixture.owner.run(Action::Boot).await.unwrap_err(),
            Error::RecoveryFailed
        );
        let (mut warnings, task) = supervisor(&fixture.owner);
        tokio::task::yield_now().await;
        for _ in 0..2 {
            advance(5).await;
            let warning = timeout(Duration::from_secs(1), warnings.recv()).await;
            assert_eq!(
                warning.ok().flatten(),
                Some("Could not restart forwarding.")
            );
        }
        drop(occupied);
        advance(5).await;
        within(async {
            while !fixture.owner.run(Action::Status).await.unwrap().running {
                tokio::task::yield_now().await;
            }
        })
        .await;
        fixture.owner.shutdown().await;
        within(task).await.unwrap();
        assert!(warnings.recv().await.is_none());
    }

    #[tokio::test]
    async fn two_active_failures_and_a_rejected_candidate_emit_a_fixed_warning() {
        let fixture = Fixture::new().await;
        let alternate = listener().await;
        fixture.owner.run(Action::Boot).await.unwrap();
        fixture
            .owner
            .run(Action::Add(Entry {
                dns: Default::default(),
                name: "standby".into(),
                uri: format!("https://test:secret@{}", alternate.local_addr().unwrap()),
            }))
            .await
            .unwrap();
        fixture.owner.run(Action::Failover(true)).await.unwrap();
        let (mut warnings, task) = supervisor(&fixture.owner);
        tokio::task::yield_now().await;
        advance(60).await;
        drop(within(fixture.upstream.accept()).await.unwrap());
        assert!(timeout(Duration::from_millis(100), warnings.recv())
            .await
            .is_err());
        advance(3).await;
        drop(within(fixture.upstream.accept()).await.unwrap());
        drop(within(alternate.accept()).await.unwrap());
        let warning = timeout(Duration::from_secs(1), warnings.recv()).await;
        assert_eq!(
            warning.ok().flatten(),
            Some("Automatic failover check failed.")
        );
        fixture.owner.shutdown().await;
        within(task).await.unwrap();
        assert!(warnings.recv().await.is_none());
    }
}
