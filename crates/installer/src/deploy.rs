//! Keep pending settings until the service, live catalog, local access and LAN all agree.
use crate::{
    backup::{self, Catalog, Evidence, Upstream},
    compose::{CATALOG, CLIENTS},
    gateway::{Volume, STATE},
    gateway_backup::{self, Evidence as GatewayEvidence},
    journal::{ClientRestore, Journal},
    linux,
    options::{Action, Options},
    Config, DeployError, Deployment, Host, Platform, Result, Runner, System,
};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub(crate) const ROUTE: DeployError =
    DeployError("The published host port failed the fresh HTTPS forwarding probe.");
const STATUS: DeployError = DeployError("Invalid or inconsistent local service status.");
const MIGRATING: DeployError = DeployError("WireGuard is waiting for a usable routing profile.");
const CHANGED: DeployError = DeployError("The replacement changed the committed catalog or route.");
const MISSING: DeployError = DeployError("The deployment catalog volume is missing.");
const ACTIVE_ROUTE: DeployError = DeployError(
    "Update stopped before replacement. Fix the active upstream or disable forwarding, then retry.",
);
const RESTORED_ROUTE: DeployError = DeployError(
    "Previous local panel restored. LAN stays closed. Fix the upstream or disable forwarding, then retry.",
);

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Status {
    selected: Option<String>,
    port: u16,
    enabled: bool,
    docker: bool,
    failover: bool,
    interval: u64,
    upstreams: Vec<Upstream>,
    running: bool,
    boot_enabled: bool,
    recovery_pending: bool,
    docker_supported: bool,
    deployment: Published,
    bridge: Bridge,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Published {
    image: String,
    endpoints: Vec<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Bridge {
    name: String,
    status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    interface: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    link: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    subnet: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    gateway: Option<std::net::Ipv4Addr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    members: Option<Vec<Member>>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Member {
    name: String,
    ip: std::net::Ipv4Addr,
}

impl Host<'_> {
    fn cli(&self, config: &Config, id: &str) -> Result<Catalog<Upstream>> {
        let text = self
            .run(&["docker", "exec", id, "outbound-proxy", "status"])
            .map_err(|_| STATUS)?;
        let view: Status = serde_json::from_str(&text).map_err(|_| STATUS)?;
        let mut endpoints = vec![format!("127.0.0.1:{}", config.port)];
        if let Some(ip) = &config.lan {
            endpoints.push(format!("{ip}:{}", config.port));
        }
        if serde_json::to_value(&view)? != serde_json::from_str::<Value>(&text)?
            || text.contains("://")
            || view.recovery_pending
            || view.running != view.enabled
            || view.boot_enabled != view.enabled
            || view.docker_supported != config.clients
            || (view.docker && !config.clients)
            || view.port != 18888
            || view.deployment.image != config.image
            || view.deployment.endpoints != endpoints
            || view.bridge.name != CLIENTS
            || !matches!(
                view.bridge.status.as_str(),
                "missing" | "unavailable" | "present" | "conflict"
            )
        {
            return Err(STATUS);
        }
        let state = Catalog {
            routing: Default::default(),
            selected: view.selected,
            port: view.port,
            enabled: view.enabled,
            docker: view.docker,
            failover: view.failover,
            interval: view.interval,
            upstreams: view.upstreams,
        };
        if !state.valid() {
            return Err(STATUS);
        }
        Ok(state)
    }

    fn curl(&self) -> &'static str {
        if self.platform == Platform::Windows {
            "curl.exe"
        } else {
            "curl"
        }
    }

    pub(crate) fn session(&self) -> Result<Zeroizing<String>> {
        let reply = Zeroizing::new(self.run(&[
            self.curl(),
            "-q",
            "--silent",
            "--fail",
            "--include",
            "--max-time",
            "5",
            "--noproxy",
            "*",
            "--header",
            "Origin: http://127.0.0.1:18890",
            "--header",
            "Content-Type: application/json",
            "--data",
            "{}",
            "http://127.0.0.1:18890/api/session",
        ])?);
        let (headers, body) = reply.split_once("\r\n\r\n").ok_or(STATUS)?;
        let valid = |s: &str| {
            s.len() == 43
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
        };
        let cookies = headers
            .lines()
            .filter_map(|s| s.strip_prefix("Set-Cookie: "))
            .collect::<Vec<_>>();
        let [cookie] = cookies.as_slice() else {
            return Err(STATUS);
        };
        let body: Value = serde_json::from_str(body)?;
        if headers.split_whitespace().nth(1) != Some("200")
            || !cookie
                .strip_prefix("outbound_proxy_18890=")
                .and_then(|s| s.split_once(';'))
                .is_some_and(|(id, _)| valid(id))
            || !body["csrf"].as_str().is_some_and(valid)
            || body.as_object().is_none_or(|o| o.len() != 1)
        {
            return Err(STATUS);
        }
        let (cookie, _) = cookie.split_once(';').ok_or(STATUS)?;
        let csrf = body["csrf"].as_str().ok_or(STATUS)?;
        Ok(Zeroizing::new(format!(
            "cookie = \"{cookie}\"\nheader = \"X-CSRF-Token: {csrf}\"\n"
        )))
    }

    fn gateway_status(
        &self,
        config: &Config,
        cookie: &str,
        expected: Option<&GatewayEvidence>,
    ) -> Result<Option<bool>> {
        let wg = config.gateway.as_ref().ok_or(STATUS)?;
        let id = self.compose(config, &["ps", "-q", "gateway"])?;
        let state = gateway_backup::live(self, &id)?;
        // Pass the session through stdin. Keep it out of process arguments and files.
        let result = self.runner.run(
            &[
                self.curl(),
                "-q",
                "--silent",
                "--fail",
                "--max-time",
                "5",
                "--noproxy",
                "*",
                "--config",
                "-",
                "http://127.0.0.1:18890/api/wireguard",
            ],
            cookie,
            &[],
        )?;
        let mut reply: Value = serde_json::from_str(&result)?;
        let status: gateway_api::Status = serde_json::from_value(reply["status"].take())?;
        if reply["installed"] != true || reply["available"] != true || !state.matches(&status, wg) {
            return Err(STATUS);
        }
        if expected.is_some_and(|saved| saved != &state) {
            return Err(DeployError(
                "The replacement changed the committed WireGuard state.",
            ));
        }
        // Old images omit this field. Do not block withdrawal of a broken gateway.
        if expected.is_some() && status.enabled && reply["profile_ready"] == false {
            return Err(MIGRATING);
        }
        Ok(reply["forwarding"].as_bool())
    }

    fn route(&self, port: u16, id: &str, live: &Evidence) -> Result<()> {
        self.runner.listener(port)?;
        if let Some(members) = &live.profile_members {
            // The published probe can go DIRECT. Also require a verified active member.
            if !members.iter().any(|name| {
                self.run(&["docker", "exec", id, "outbound-proxy", "check", name])
                    .is_ok()
            }) {
                return Err(ROUTE);
            }
        }
        let result = self.run(&[
            self.curl(),
            "-q",
            "--silent",
            "--max-time",
            "15",
            "--noproxy",
            "unused.invalid",
            "--proxy",
            &format!("http://127.0.0.1:{port}"),
            "--output",
            if self.platform == Platform::Windows {
                "NUL"
            } else {
                "/dev/null"
            },
            "--write-out",
            "%{http_connect} %{http_code}",
            "https://example.com/",
        ]);
        if !result.is_ok_and(|s| s == "200 200") {
            return Err(ROUTE);
        }
        Ok(())
    }

    fn compare(
        &self,
        id: &str,
        config: &Config,
        prior: &Evidence,
        attempted_image: &str,
        live: &Evidence,
        migrate_vpn: bool,
    ) -> Result<()> {
        let before = &prior.view;
        let after = &live.view;
        if !prior.matches_credentials(live, migrate_vpn)
            || before.upstreams != after.upstreams
            || before.enabled != after.enabled
            || before.failover != after.failover
            || before.interval != after.interval
            || (before.docker && config.clients) != after.docker
        {
            return Err(CHANGED);
        }
        if before.selected != after.selected {
            if !before.enabled
                || prior.profile_members.is_some()
                || live.profile_members.is_some()
                || prior.generation == live.generation
            {
                return Err(CHANGED);
            }
            // Recovery may start a legacy image after the replacement committed a switch.
            if !before.failover {
                let automatic = self.image(&config.image, false)?.automatic_failover
                    || (attempted_image != config.image
                        && self.image(attempted_image, false)?.automatic_failover);
                if !automatic {
                    return Err(CHANGED);
                }
            }
            let check =
                |name: &str| self.run(&["docker", "exec", id, "outbound-proxy", "check", name]);
            if check(before.selected.as_deref().ok_or(CHANGED)?).is_ok()
                || check(after.selected.as_deref().ok_or(CHANGED)?).is_err()
            {
                return Err(CHANGED);
            }
        }
        Ok(())
    }

    fn read_catalog(&self, config: &Config, id: &str) -> Result<Evidence> {
        let view = self.cli(config, id)?;
        let live = backup::live(self, id)?;
        if view != live.view {
            return Err(STATUS);
        }
        Ok(live)
    }

    pub(crate) fn verify_gateway_ready(
        &self,
        config: &Config,
        cookie: &str,
        expected: Option<&GatewayEvidence>,
        enabled: bool,
    ) -> Result<()> {
        let mut forwarding = match self.gateway_status(config, cookie, expected) {
            // The proxy retries its startup migration after three seconds.
            Err(MIGRATING) => {
                std::thread::sleep(std::time::Duration::from_secs(4));
                self.gateway_status(config, cookie, expected)?
            }
            result => result?,
        };
        // The proxy retries binding the private data socket once per second.
        if enabled && forwarding == Some(false) {
            std::thread::sleep(std::time::Duration::from_millis(1100));
            forwarding = self.gateway_status(config, cookie, expected)?;
        }
        if forwarding != Some(enabled) {
            return Err(DeployError(
                "WireGuard forwarding disagrees with the verified proxy route.",
            ));
        }
        Ok(())
    }

    fn existing_endpoints(&self, config: &Config, receipt: Option<&Volume>) -> Result<String> {
        let (proxy, gateway) = self.proxy_endpoints(config)?;
        if config.gateway.is_some() {
            let volume = receipt.ok_or(STATUS)?;
            gateway_backup::check_volume(self, volume)?;
            if self.gateway_running(config, gateway.as_deref())? {
                // Withdrawal must remain possible if the data socket is unavailable.
                self.gateway_status(config, &self.session()?, None)?;
            } else {
                self.session()?;
                gateway_backup::take(self, STATE, None, &config.image, Some(volume))?;
            }
        } else {
            self.session()?;
        }
        Ok(proxy)
    }

    fn verify_catalog(
        &self,
        config: &Config,
        id: &str,
        expected: Option<(&Evidence, &str, bool)>,
        restore: Option<&ClientRestore>,
    ) -> Result<Evidence> {
        let mut live = self.read_catalog(config, id)?;
        if let Some(marker) = restore {
            if marker.matches(&live)? {
                if live.view.enabled {
                    self.route(config.port, id, &live)?;
                    // The probe can take 15 seconds. Discard its result on a newer generation.
                    if self.read_catalog(config, id)? != live {
                        return Err(CHANGED);
                    }
                }
                if !backup::still_current(self, id, &live.generation)? {
                    return Err(CHANGED);
                }
                self.run(&["docker", "exec", id, "outbound-proxy", "docker", "on"])?;
                live = self.read_catalog(config, id)?;
                if !marker.repaired(&live)? {
                    return Err(CHANGED);
                }
            }
        }
        if let Some((before, attempted_image, migrate_vpn)) = expected {
            self.compare(id, config, before, attempted_image, &live, migrate_vpn)?;
        }
        if live.view.enabled {
            self.route(config.port, id, &live)?;
            if self.cli(config, id)? != live.view
                || !backup::still_current(self, id, &live.generation)?
            {
                return Err(CHANGED);
            }
        }
        Ok(live)
    }

    fn start(
        &self,
        config: &Config,
        expected: Option<(&Evidence, &str)>,
        restore: Option<&ClientRestore>,
        gateway: Option<&GatewayEvidence>,
    ) -> Result<()> {
        self.ownership()?;
        if !self.project_containers()?.is_empty() || gateway.is_some() != config.gateway.is_some() {
            return Err(STATUS);
        }
        if expected.is_some() && self.resource("volume", CATALOG)?.is_none() {
            return Err(MISSING);
        }
        self.stage(config)?;
        self.compose(config, &["up", "-d", "--pull", "never"])?;
        let proxy = self.verify_endpoints(config)?;
        let cookie = self.session()?;
        // Let the proxy finish restoring a legacy gateway before probing a
        // generation that the migration would retire during the HTTPS check.
        let legacy = expected.filter(|(prior, _)| {
            prior.default_profile.is_some() && gateway.is_some_and(|g| g.enabled)
        });
        if let Some((prior, _)) = legacy {
            self.verify_gateway_ready(config, &cookie, gateway, prior.view.enabled)?;
        }
        let catalog = self.verify_catalog(
            config,
            &proxy,
            expected.map(|(e, image)| (e, image, legacy.is_some())),
            restore,
        )?;
        if config.gateway.is_some() {
            if legacy.is_none() || restore.is_some() {
                self.verify_gateway_ready(config, &cookie, gateway, catalog.view.enabled)?;
            }
            let id = self.compose(config, &["ps", "-q", "gateway"])?;
            let item = self.owned_container(&id)?;
            if item["Config"]["Labels"]["com.docker.compose.service"] != "gateway" {
                return Err(STATUS);
            }
            self.run(&["docker", "update", "--restart", "unless-stopped", &id])?;
            if self.owned_container(&id)?["HostConfig"]["RestartPolicy"]["Name"] != "unless-stopped"
            {
                return Err(STATUS);
            }
        }
        self.publish(config)?;
        if catalog.view.enabled && catalog.profile_members.is_some() {
            self.verify_https(config)?;
        }
        Ok(())
    }

    // Only the first pending transaction may inspect a newly created, unpinned volume.
    fn reconcile_provision(&self, journal: &Journal, record: &mut Deployment) -> Result<()> {
        let Some(receipt) = record.gateway_volume.as_mut() else {
            return Ok(());
        };
        if receipt.public_key.is_some() {
            return gateway_backup::check_volume(self, receipt);
        }
        let pending = record.pending.as_ref().ok_or(STATUS)?;
        let initialize = receipt.creating;
        if initialize && self.resource("volume", STATE)?.is_none() {
            record.gateway_volume = None;
        } else {
            if initialize {
                gateway_backup::check_volume(self, receipt)?;
                // Recovery must check for an existing identity before retrying this launch.
                receipt.creating = false;
                journal.write(record)?;
            }
            let receipt = record.gateway_volume.as_mut().ok_or(STATUS)?;
            let key = gateway_backup::provision(self, &pending.image, receipt, initialize)?;
            receipt.public_key = Some(key);
        }
        record.pending = None;
        journal.write(record)
    }

    fn recover(
        &self,
        journal: &Journal,
        record: &mut Deployment,
        expected: Option<&Evidence>,
    ) -> Result<()> {
        let mut restored = record.clone();
        let pending = restored.pending.take().ok_or(STATUS)?;
        let known = record.active.iter().collect::<Vec<_>>();
        if let Err(error) = self.stop(&pending, &known) {
            // Policy failure must not keep an unverified publisher running.
            self.stop_publisher()?;
            return Err(error);
        }
        if let Some(mut active) = record.active.clone() {
            if self.resource("volume", CATALOG)?.is_none() {
                return Err(MISSING);
            }
            self.preflight(&mut active, None, false)?;
            let restore = journal.client_restore(record, || backup::stopped_catalog(self))?;
            let gateway = if active.gateway.is_some() {
                let current = gateway_backup::take(
                    self,
                    STATE,
                    None,
                    &active.image,
                    record.gateway_volume.as_ref(),
                )?;
                restored.active = Some(active.clone());
                Some(current)
            } else {
                None
            };
            let result = self
                .start(
                    &active,
                    expected.map(|e| (e, pending.image.as_str())),
                    restore.as_ref(),
                    gateway.as_ref(),
                )
                .and_then(|_| journal.write(&restored));
            journal.finish(result, |error| {
                if error == ROUTE {
                    if active.gateway.is_some() {
                        self.stop_gateway()?;
                    }
                    return Err(RESTORED_ROUTE);
                }
                if self.stop(&active, &[&pending]).is_err() {
                    self.stop_publisher()?;
                }
                Ok(())
            })?;
        } else {
            if pending.gateway.is_some() {
                self.linux_boot(None)?;
            }
            journal.finish(journal.write(&restored), |_| Ok(()))?;
        }
        *record = restored;
        Ok(())
    }

    fn report(&self, record: &Deployment, exists: bool) -> Result<String> {
        let mut report = json!({
            "settings":record.active,
            "recovery_required":record.pending.is_some(),
            "container":null
        });
        if let Some(active) = &record.active {
            if let Some(routes) = crate::https::manual_routes(active) {
                report["manual_routes"] = routes;
            }
            if self.platform == Platform::Windows
                && active.lan.is_some()
                && record.pending.is_none()
            {
                let mut mapped = active.clone();
                self.mapping(&mut mapped, Some(active))?;
                self.publisher(&mapped)?;
                self.windows_verify(&mapped, false)?;
            }
            if active.gateway.is_some() && record.pending.is_none() {
                self.existing_endpoints(active, record.gateway_volume.as_ref())?;
            }
            report["container"] = self.compose(active, &["ps"])?.into();
        }
        if self.platform == Platform::Macos && exists {
            report["pf_anchor"] = self.anchor().into();
        }
        Ok(serde_json::to_string_pretty(&report)?)
    }

    fn remove(
        &self,
        journal: &Journal,
        record: &mut Deployment,
        directory: &Path,
    ) -> Result<String> {
        journal.clear_preference()?;
        if let Some(target) = record.pending.clone().or_else(|| record.active.clone()) {
            if record.pending.is_none() {
                crate::https::check_removal(&target, self.owner)?;
            }
            if record.pending.is_none() && target.gateway.is_some() {
                self.existing_endpoints(&target, record.gateway_volume.as_ref())?;
            }
            record.pending = Some(target.clone());
            record.removing = true;
            journal.write(record)?;
            self.stop(&target, &record.active.iter().collect::<Vec<_>>())?;
            if let Some(gateway) = record
                .active
                .iter()
                .chain(record.pending.iter())
                .find(|c| c.gateway.is_some())
            {
                if self.resource("volume", CATALOG)?.is_some() {
                    backup::take(self, CATALOG, directory, Some(self.owner))?;
                }
                gateway_backup::take(
                    self,
                    STATE,
                    Some(directory),
                    &gateway.image,
                    record.gateway_volume.as_ref(),
                )?;
                self.linux_boot(None)?;
            }
            record.active = None;
            record.previous = None;
            record.pending = None;
            record.removing = false;
            journal.write(record)?;
        }
        Ok(if record.gateway_volume.is_some() {
            "Removed. The catalog and WireGuard volumes are retained."
        } else {
            "Removed. The catalog volume is retained."
        }
        .into())
    }
}

/// Execute under a private per-platform lock. The runner owns every host side effect.
pub fn execute(
    options: &Options,
    runner: &dyn Runner,
    platform: Platform,
    directory: &Path,
) -> Result<String> {
    let journal = Journal::open(directory)?;
    let mut record = journal.read()?;
    let owner = record.owner.clone();
    if options.action == Action::RestoreLan {
        if platform != Platform::Linux || !journal.exists()? {
            return Err(STATUS);
        }
        let withdrawn = linux::withdraw_boot(runner, &owner);
        let images = options.images(runner)?;
        let mut host = Host::engine(runner, platform, &owner, &images.utility)?;
        if host.platform != Platform::Linux {
            return Err(STATUS);
        }
        if let Err(error) = withdrawn.and_then(|_| host.check_tools()) {
            host.stop_publisher()?;
            return Err(error);
        }
        host.restoring = true;
        if let Err(error) = journal.require_certain().and_then(|_| {
            if record.pending.is_some() {
                host.reconcile_provision(&journal, &mut record)?;
            }
            Ok(())
        }) {
            host.stop_gateway()?;
            return Err(error);
        }
        if record.removing {
            host.remove(&journal, &mut record, directory)?;
            return Ok(String::new());
        }
        if record.gateway_volume.is_some() && record.pending.is_some() {
            host.recover(&journal, &mut record, None)?;
            return Ok(String::new());
        }
        host.restore_boot(&record, |config, proxy| {
            match host
                .session()
                .and_then(|_| host.verify_catalog(config, proxy, None, None))
            {
                Ok(live) => Ok(live.view.enabled),
                Err(ROUTE) => Err(ROUTE),
                Err(error) => {
                    host.stop_publisher()?;
                    Err(error)
                }
            }
        })?;
        return Ok(String::new());
    }
    if options.action != Action::Status {
        journal.require_certain()?;
    }
    let images = options.images(runner)?;
    let host = Host::connect(runner, platform, &owner, &images.utility)?;
    // Pending recovery checks ownership after authorization, with an independent emergency stop.
    if record.pending.is_none() || matches!(options.action, Action::Status | Action::Remove) {
        host.ownership()?;
    }
    // Both removal and pending recovery can stop a publisher before candidate preflight.
    let has_lan = |config: &Config| config.lan.is_some();
    if host.platform == Platform::Windows
        && options.action != Action::Status
        && (options.lan.is_some()
            || record.active.as_ref().is_some_and(has_lan)
            || record.pending.as_ref().is_some_and(has_lan)
            || (options.action == Action::Rollback
                && record.previous.as_ref().is_some_and(has_lan)))
    {
        host.administrator()?;
    }
    if options.action != Action::Status {
        host.reconcile_provision(&journal, &mut record)?;
    }
    match options.action {
        Action::Status => return host.report(&record, journal.exists()?),
        Action::Remove => return host.remove(&journal, &mut record, directory),
        _ => {}
    }
    if record.removing {
        host.remove(&journal, &mut record, directory)?;
    }
    if record.pending.is_some() {
        host.recover(&journal, &mut record, None)?;
    }
    let saved = record.active.clone();
    let active = saved.as_ref();
    let mut candidate = if options.action == Action::Rollback {
        record
            .previous
            .clone()
            .ok_or(DeployError("No previous deployment settings are recorded."))?
    } else {
        options.candidate(active, images.selected.as_deref())?
    };
    let has_catalog = host.resource("volume", CATALOG)?.is_some();
    if active.is_some() && !has_catalog {
        return Err(MISSING);
    }
    for cached in active.into_iter().chain(record.previous.as_ref()) {
        host.image(&cached.image, false)?;
    }
    if let Some(wg) = candidate.gateway.as_mut() {
        wg.public_key = record
            .gateway_volume
            .as_ref()
            .and_then(|v| v.public_key.clone());
    }
    let provisions = candidate
        .gateway
        .as_ref()
        .is_some_and(|g| g.public_key.is_none());
    if provisions {
        if host.resource("volume", STATE)?.is_some() {
            return Err(DeployError("Unexpected existing WireGuard volume."));
        }
        host.gateway_preflight(&mut candidate, active)?;
        host.image(&candidate.image, images.from_tag)?;
        host.https_preflight(&candidate, active)?;
        gateway_backup::check_executable(&host, &candidate.image)?;
        let mut proxy = candidate.clone();
        proxy.gateway = None;
        host.mapping(&mut proxy, active)?;
        candidate.interface.clone_from(&proxy.interface);
        host.routes(candidate.clients)?;
        host.linux_preflight(Some(&proxy))?;
    } else {
        host.preflight(&mut candidate, active, images.from_tag)?;
    }
    let mut expected = None;
    if let Some(old) = active {
        let mut mapped = old.clone();
        host.mapping(&mut mapped, active)?;
        if !host.compose(old, &["ps", "-q", "proxy"])?.is_empty() {
            if host.platform == Platform::Windows && old.lan.is_some() {
                host.windows_verify(&mapped, false)?;
                host.publisher(&mapped)?;
            }
            let id = host.existing_endpoints(old, record.gateway_volume.as_ref())?;
            let verified = host.verify_catalog(old, &id, None, None).map_err(|e| {
                if e == ROUTE {
                    ACTIVE_ROUTE
                } else {
                    e
                }
            })?;
            expected = Some(verified);
        }
    }
    journal.clear_preference()?;
    if provisions {
        record.gateway_volume = Some(Volume {
            id: crate::uuid()?,
            creating: true,
            public_key: None,
        });
        record.pending = Some(candidate.clone());
        journal.write(&record)?;
        gateway_backup::create_volume(&host, record.gateway_volume.as_ref().ok_or(STATUS)?)?;
        host.reconcile_provision(&journal, &mut record)?;
        candidate.gateway.as_mut().ok_or(STATUS)?.public_key = record
            .gateway_volume
            .as_ref()
            .ok_or(STATUS)?
            .public_key
            .clone();
        host.preflight(&mut candidate, active, images.from_tag)?;
    }
    let omit_previous = options.action == Action::Rollback
        && active
            .is_some_and(|current| !crate::https::rollback_history_compatible(current, &candidate));
    record.pending = Some(candidate.clone());
    journal.write(&record)?;
    let result = (|| -> Result<()> {
        if let Some(old) = active {
            host.stop(old, &[&candidate])?;
        }
        if has_catalog {
            let saved = backup::take(&host, CATALOG, directory, Some(&owner))?;
            let changed = expected.as_ref().is_some_and(|before| before != &saved);
            // If an edit raced shutdown, recover against the newer committed state.
            expected = Some(saved);
            if changed {
                return Err(CHANGED);
            }
        }
        let mut gateway = None;
        if let Some(model) = std::iter::once(&candidate)
            .chain(active)
            .find(|c| c.gateway.is_some())
        {
            let current = gateway_backup::take(
                &host,
                STATE,
                Some(directory),
                &model.image,
                record.gateway_volume.as_ref(),
            )?;
            if candidate.gateway.is_some() {
                gateway = Some(current);
            }
        }
        if let Some(prior) = expected.as_ref() {
            journal.remember_preference(
                &record,
                prior,
                gateway.as_ref().is_some_and(|g| g.enabled),
            )?;
        }
        host.start(
            &candidate,
            expected.as_ref().map(|e| (e, candidate.image.as_str())),
            None,
            gateway.as_ref(),
        )?;
        let mut committed = record.clone();
        committed.pending = None;
        let mut next = candidate.clone();
        if host.platform == Platform::Windows {
            next.interface = None;
        }
        if committed.active.as_ref() != Some(&next) {
            // Never keep a partial deployment that could restore the wrong grant source.
            committed.previous = if omit_previous {
                None
            } else {
                committed.active.take()
            };
        }
        committed.active = Some(next);
        journal.write(&committed)
    })();
    journal.finish(result, |_| {
        host.recover(&journal, &mut record, expected.as_ref())
    })?;
    let prefix = if platform == Platform::Windows {
        "Installed "
    } else {
        ""
    };
    let mut message = format!(
        "{prefix}{}\nPanel http://127.0.0.1:18890/\nProxy http://127.0.0.1:{}",
        candidate.image, candidate.port
    );
    if omit_previous {
        message.push_str("\nIncompatible HTTPS settings were omitted from rollback history. Reinstall the newer image with its saved settings to switch back.");
    }
    Ok(message)
}

impl From<Action> for Options {
    fn from(action: Action) -> Self {
        Self::parse(&[action.to_possible_value().unwrap().get_name()]).expect("installer action")
    }
}

fn directory(options: &Options, platform: Platform) -> Result<PathBuf> {
    let home = |var| {
        std::env::var_os(var)
            .map(PathBuf::from)
            .ok_or(DeployError("Missing operator home directory."))
    };
    match platform {
        Platform::Linux | Platform::LinuxDesktop => Ok(linux::STATE.into()),
        Platform::Macos => Ok(home("HOME")?.join("Library/Application Support/outbound-proxy")),
        Platform::Windows => match options.state_dir.as_ref() {
            Some(path) => Ok(std::path::absolute(path)?),
            None => Ok(home("LOCALAPPDATA")?.join("outbound-proxy")),
        },
    }
}

pub fn run(action: impl Into<Options>) -> Result<()> {
    let options = action.into();
    let platform = Platform::native()?;
    let message = execute(&options, &System, platform, &directory(&options, platform)?)?;
    if !message.is_empty() {
        println!("{message}");
    }
    Ok(())
}
