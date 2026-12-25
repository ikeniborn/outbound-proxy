//! Validate saved and proposed settings before using them on the host.
use crate::{options, Config, DeployError, Result};
use ipnet::Ipv4Net;
use std::net::Ipv4Addr;

pub fn check(candidate: &Config) -> Result<()> {
    if let Some(settings) = &candidate.gateway {
        settings.check()?;
    }
    proxy_settings(candidate)
}

pub(crate) fn proxy_settings(candidate: &Config) -> Result<()> {
    if !options::immutable(&candidate.image) || !options::valid_port(candidate.port) {
        return Err(DeployError("Invalid immutable image or host port."));
    }
    if candidate.inventory && !candidate.clients {
        return Err(DeployError("Enable Docker clients before inventory."));
    }
    if let Some(https) = &candidate.https {
        https.check(candidate.port)?;
    }
    if candidate.lan.is_none() && candidate.subnet.is_none() && candidate.interface.is_none() {
        return Ok(());
    }
    lan_scope(candidate)?;
    Ok(())
}

pub(crate) fn overlaps(a: Ipv4Net, b: Ipv4Net) -> bool {
    a.contains(&b.network()) || b.contains(&a.network())
}

pub(crate) fn lan_scope(config: &Config) -> Result<(Ipv4Addr, Ipv4Net)> {
    let invalid = DeployError("Select an attached unicast LAN address and network CIDR.");
    let addr: Ipv4Addr = config
        .lan
        .as_deref()
        .ok_or(invalid)?
        .parse()
        .map_err(|_| invalid)?;
    let subnet: Ipv4Net = config
        .subnet
        .as_deref()
        .ok_or(invalid)?
        .parse()
        .map_err(|_| invalid)?;
    if subnet.addr() != subnet.network() || Some(subnet.to_string()) != config.subnet {
        return Err(invalid);
    }
    for reserved in [
        "0.0.0.0/8",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "224.0.0.0/3",
        "172.29.240.0/28",
        "172.29.241.0/28",
    ] {
        let reserved: Ipv4Net = reserved.parse().unwrap();
        if reserved.contains(&addr) || overlaps(reserved, subnet) {
            return Err(invalid);
        }
    }
    Ok((addr, subnet))
}

use crate::{
    array,
    compose::{CLIENTS, INGRESS},
    string, valid_owner, Host, Platform, Runner,
};
use serde_json::Value;

fn compose_version(version: &str) -> Result<()> {
    let invalid = DeployError("Install Docker Compose 2.33.1 or newer.");
    let version = version
        .split_once("-desktop.")
        .map_or(version, |(core, _)| core);
    let mut parts = version.trim_start_matches('v').split('.');
    let mut next = || {
        parts
            .next()
            .ok_or(invalid)?
            .parse::<u32>()
            .map_err(|_| invalid)
    };
    let version = (next()?, next()?, next()?);
    if version < (2, 33, 1) {
        return Err(invalid);
    }
    Ok(())
}

impl<'a> Host<'a> {
    pub fn connect(
        runner: &'a dyn Runner,
        platform: Platform,
        owner: &'a str,
        utility: &'a str,
    ) -> Result<Self> {
        let mut host = Self::engine(runner, platform, owner, utility)?;
        host.check_tools()?;
        Ok(host)
    }

    pub(crate) fn engine(
        runner: &'a dyn Runner,
        platform: Platform,
        owner: &'a str,
        utility: &'a str,
    ) -> Result<Self> {
        if !valid_owner(owner) || !options::immutable(utility) {
            return Err(DeployError(
                "Invalid deployment owner or trusted utility image.",
            ));
        }
        let mut host = Self {
            runner,
            platform,
            owner,
            utility,
            standalone: false,
            restoring: false,
            endpoint: String::new(),
        };
        if platform == Platform::Macos && host.run(&["/usr/bin/id", "-u"])? == "0" {
            return Err(DeployError("Run as the signed-in Docker Desktop user."));
        }
        let context = host.run(&["docker", "context", "show"])?;
        if context.starts_with('-') || context.lines().count() != 1 {
            return Err(DeployError("Invalid Docker context."));
        }
        let info = host.inspect(&["docker", "context", "inspect", &context])?;
        let override_host = runner
            .var("DOCKER_HOST")
            .filter(|_| runner.var("DOCKER_CONTEXT").is_none());
        let endpoint = override_host
            .as_deref()
            .unwrap_or(string(&info["Endpoints"]["docker"]["Host"])?);
        let local = if platform == Platform::Windows {
            endpoint.strip_prefix("npipe:////./pipe/").is_some_and(|s| {
                !s.is_empty()
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
            })
        } else {
            endpoint
                .strip_prefix("unix:///")
                .is_some_and(|s| !s.is_empty())
        };
        if !local {
            return Err(DeployError(
                "Select a local Docker socket or Windows named pipe.",
            ));
        }
        host.endpoint = endpoint.into();
        let info: Value =
            serde_json::from_str(&host.run(&["docker", "info", "--format", "{{json .}}"])?)?;
        let desktop = string(&info["OperatingSystem"])?
            .to_ascii_lowercase()
            .contains("docker desktop");
        let major = string(&info["ServerVersion"])?
            .split('.')
            .next()
            .and_then(|v| v.parse::<u32>().ok());
        if info["OSType"] != "linux"
            || major.is_none_or(|v| v < 28)
            || (platform != Platform::Linux && !desktop)
            || info["SecurityOptions"].to_string().contains("rootless")
        {
            return Err(DeployError(
                "Select a supported Docker Engine 28 or newer with Linux containers.",
            ));
        }
        if platform == Platform::Linux && desktop {
            host.platform = Platform::LinuxDesktop;
        }
        Ok(host)
    }

    pub(crate) fn check_tools(&mut self) -> Result<()> {
        let version = match self.run(&["docker", "compose", "version", "--short"]) {
            Ok(v) => v,
            Err(_) if self.platform != Platform::Windows => {
                self.standalone = true;
                self.run(&["docker-compose", "version", "--short"])?
            }
            Err(e) => return Err(e),
        };
        compose_version(&version)?;
        self.image(self.utility, false)?;
        Ok(())
    }
}

impl Host<'_> {
    pub fn mapping(&self, config: &mut Config, current: Option<&Config>) -> Result<()> {
        if self.platform == Platform::Linux
            && config.inventory
            && !matches!(
                self.endpoint.as_str(),
                "unix:///var/run/docker.sock" | "unix:///run/docker.sock"
            )
        {
            return Err(DeployError(
                "Linux inventory requires the host Docker socket at /var/run/docker.sock.",
            ));
        }
        check(config)?;
        if config.lan.is_some() {
            let (ip, _) = lan_scope(config)?;
            let interface = match self.platform {
                Platform::Linux => self.linux_interface(config)?,
                Platform::Macos => self.mac_interface(config)?,
                Platform::Windows => self.windows_interface(config)?,
                Platform::LinuxDesktop => {
                    return Err(DeployError(
                        "LAN publication is unavailable on Linux Desktop.",
                    ))
                }
            };
            if config
                .interface
                .as_ref()
                .is_some_and(|name| name != &interface)
            {
                return Err(DeployError(
                    "The saved LAN address moved to a different interface.",
                ));
            }
            config.interface = Some(interface);
            if self.platform != Platform::Windows
                || !current.is_some_and(|c| c.lan == config.lan && c.port == config.port)
            {
                self.runner.available(ip, config.port)?;
            }
        }
        if current.is_none() {
            self.runner.available(Ipv4Addr::LOCALHOST, 18890)?;
        }
        if current.is_none_or(|c| c.port != config.port) {
            self.runner.available(Ipv4Addr::LOCALHOST, config.port)?;
        }
        Ok(())
    }

    pub fn routes(&self, clients: bool) -> Result<()> {
        let routes: Value = match self.platform {
            Platform::Linux | Platform::LinuxDesktop => serde_json::from_str(
                &self.run(&["ip", "-j", "-4", "route", "show", "table", "all"])?,
            )?,
            Platform::Macos => self.mac_routes()?,
            Platform::Windows => self.windows_routes()?,
        };
        let routes = array(&routes)?;
        for (name, net) in [(INGRESS, "172.29.240.0/28"), (CLIENTS, "172.29.241.0/28")] {
            if !clients && name == CLIENTS {
                continue;
            }
            let intended: Ipv4Net = net.parse().unwrap();
            let mut device = None;
            if let Some(network) = self.resource("network", name)? {
                self.check_network(name, &network)?;
                if self.platform == Platform::Linux {
                    device = Some(
                        match network["Options"]["com.docker.network.bridge.name"].as_str() {
                            Some(s) => s.to_string(),
                            None => format!(
                                "br-{}",
                                &crate::compose::object_id(string(&network["Id"])?)?[..12]
                            ),
                        },
                    );
                }
            }
            for route in routes {
                let dst = string(&route["dst"])?;
                if matches!(dst, "default" | "0.0.0.0/0") {
                    continue;
                }
                let target: Ipv4Net = dst
                    .parse()
                    .or_else(|_| dst.parse::<Ipv4Addr>().map(Ipv4Net::from))
                    .map_err(|_| DeployError("Unrecognized IPv4 route."))?;
                if overlaps(intended, target)
                    && !(device.is_some()
                        && route["dev"].as_str() == device.as_deref()
                        && intended.contains(&target))
                {
                    return Err(DeployError(
                        "Docker bridge overlaps an existing host route.",
                    ));
                }
            }
        }
        Ok(())
    }
}

use crate::{
    compose::{object_id, CLIENT_IP, INGRESS_IP},
    gateway::{CONTROL, DATA, GATEWAY_IP, NETWORK, STATE},
};
use serde_json::json;
const PROBE: &str = "/usr/local/bin/access-probe";
pub(crate) const RESTRICTED: [&str; 8] = [
    "--pull=never",
    "--read-only",
    "--cap-drop",
    "ALL",
    "--user",
    "10001:10001",
    "--security-opt",
    "no-new-privileges",
];

impl Host<'_> {
    fn networks(&self, config: &Config) -> impl Iterator<Item = &'static str> {
        std::iter::once("bridge").chain(config.clients.then_some(CLIENTS))
    }

    fn gateways(&self) -> Vec<&'static str> {
        let mut targets = vec!["engine-gateway"];
        if self.platform != Platform::Linux {
            targets.push("host.docker.internal");
        }
        targets
    }

    fn peer(&self, network: &str, mode: &str, port: u16, targets: &[&str]) -> Result<()> {
        let port = port.to_string();
        let mut cmd = vec!["docker", "run", "--rm", "--network", network];
        cmd.extend(RESTRICTED);
        cmd.extend([
            "--add-host",
            "engine-gateway:host-gateway",
            "--entrypoint",
            PROBE,
            self.utility,
            mode,
            &port,
        ]);
        cmd.extend_from_slice(targets);
        self.run(&cmd)
            .map(drop)
            .map_err(|_| DeployError("A peer denial check failed."))
    }

    fn canary(
        &self,
        network: &str,
        mapping: &str,
        target: &str,
        verify: impl FnOnce(&str) -> Result<()>,
    ) -> Result<()> {
        let mut cmd = vec!["docker", "run", "--rm", "-d", "--network", network];
        cmd.extend(RESTRICTED);
        cmd.extend([
            "-p",
            mapping,
            "--entrypoint",
            PROBE,
            self.utility,
            "listen",
            target,
        ]);
        let id = self.run(&cmd)?;
        object_id(&id)?;
        let result = verify(&id);
        self.run(&["docker", "rm", "-f", &id])?;
        result
    }

    pub fn isolation(&self, config: &Config) -> Result<()> {
        let name = format!("outbound-proxy-probe-{}", crate::uuid()?);
        let net = self.run(&[
            "docker",
            "network",
            "create",
            "--driver",
            "bridge",
            "--label",
            &format!("{}={}", crate::compose::OWNER, self.owner),
            &name,
        ])?;
        object_id(&net)?;
        let result = self.canary(&net, "127.0.0.1::18890", "18890", |id| {
            let endpoint = self.run(&["docker", "port", id, "18890/tcp"])?;
            let port = endpoint
                .strip_prefix("127.0.0.1:")
                .and_then(|s| s.parse::<u16>().ok())
                .filter(|port| *port != 0)
                .ok_or(DeployError("Unexpected loopback probe mapping."))?;
            self.runner
                .http(Ipv4Addr::LOCALHOST, port, "loopback probe")?;
            let inspect = self.inspect(&["docker", "inspect", id])?;
            let network = inspect["NetworkSettings"]["Networks"]
                .as_object()
                .filter(|n| n.len() == 1)
                .and_then(|n| n.values().next())
                .ok_or(DeployError("Missing listener bridge."))?;
            let direct = string(&network["IPAddress"])?;
            direct
                .parse::<Ipv4Addr>()
                .map_err(|_| DeployError("Invalid probe IP."))?;
            for network in self.networks(config) {
                self.peer(network, "closed", port, &self.gateways())?;
                self.peer(network, "closed", 18890, &[direct])?;
                self.peer(network, "closed", 18888, &[direct])?;
            }
            Ok(())
        });
        self.run(&["docker", "network", "rm", &net])?;
        result
    }

    pub fn live_denial(&self, config: &Config) -> Result<()> {
        for network in self.networks(config) {
            let mut targets = self.gateways();
            targets.push(INGRESS_IP);
            if let Some(ip) = &config.lan {
                targets.push(ip);
            }
            if network == CLIENTS {
                targets.push(CLIENT_IP);
            }
            self.peer(network, "deny", 18890, &targets)?;
            self.peer(network, "closed", 18888, &[INGRESS_IP])?;
        }
        Ok(())
    }

    pub(crate) fn lan_canary(&self, config: &Config) -> Result<()> {
        let (ip, _) = lan_scope(config)?;
        let address = format!("{ip}:{}", config.port);
        self.canary("bridge", &format!("{address}:18888"), "18888", |id| {
            if self.run(&["docker", "port", id, "18888/tcp"])? != address {
                return Err(DeployError("Unexpected Windows LAN listener mapping."));
            }
            self.runner.http(ip, config.port, "loopback probe")?;
            self.publisher(config)?;
            self.lan_denial(config)
        })
    }

    pub(crate) fn lan_denial(&self, config: &Config) -> Result<()> {
        let mut targets = self.gateways();
        targets.push(
            config
                .lan
                .as_deref()
                .ok_or(DeployError("Missing LAN address."))?,
        );
        for network in self.networks(config) {
            self.peer(network, "closed", config.port, &targets)?;
        }
        Ok(())
    }
}

impl Host<'_> {
    /// Withdraw Desktop bindings before removing protective rules. Keep the volume and external bridge.
    pub fn stop(&self, target: &Config, known: &[&Config]) -> Result<()> {
        let services = self.services()?;
        let mut previous = known.to_vec();
        previous.push(target);
        // A crash can leave either layout. Only a recorded service may be removed.
        let model = if services.gateway.is_some() {
            previous
                .iter()
                .copied()
                .find(|c| c.gateway.is_some())
                .ok_or(DeployError("Unexpected gateway publisher."))?
        } else {
            target
        };
        let windows =
            self.platform == Platform::Windows && previous.iter().any(|c| c.lan.is_some());
        if windows {
            self.administrator()?;
            self.owned_rules()?;
        } else if self.platform == Platform::Linux {
            self.linux_preflight(None)?;
            self.linux_policy(None)?;
            self.linux_boot(previous.iter().copied().find(|c| c.gateway.is_some()))?;
        } else if self.platform == Platform::Macos {
            self.mac_withdraw(&previous)?;
        }
        self.compose(model, &["down"])?;
        self.withdraw_https(&previous)?;
        if !self.project_containers()?.is_empty() {
            return Err(DeployError("The previous service has not stopped."));
        }
        if previous.iter().any(|c| c.gateway.is_some()) {
            self.gateway_hold(None)?;
        }
        if windows {
            for config in previous.into_iter().filter(|c| c.lan.is_some()) {
                if self.publishers(config)? != serde_json::json!([]) {
                    return Err(DeployError("The Windows LAN endpoint is still published. Keep Defender rules in place."));
                }
            }
            self.remove_rules()?;
        }
        Ok(())
    }
}
impl Host<'_> {
    /// Run under the deployment lock, before journaling or withdrawing the active service.
    pub fn preflight(
        &self,
        config: &mut Config,
        active: Option<&Config>,
        from_tag: bool,
    ) -> Result<()> {
        self.ownership()?;
        self.gateway_preflight(config, active)?;
        self.mapping(config, active)?;
        self.routes(config.clients)?;
        self.image(&config.image, from_tag)?;
        self.https_preflight(config, active)?;
        let lan = config.lan.is_some().then_some(&*config);
        match self.platform {
            Platform::Linux => {
                self.linux_preflight(lan.or_else(|| config.gateway.as_ref().map(|_| &*config)))?
            }
            Platform::Macos => self.mac_preflight(lan, &active.into_iter().collect::<Vec<_>>())?,
            Platform::Windows if lan.is_some() || active.is_some_and(|c| c.lan.is_some()) => {
                self.administrator()?;
                self.owned_rules()?;
            }
            _ => {}
        }
        if config.clients {
            self.prepare_clients()?;
        }
        self.compose(config, &["config", "--quiet"])?;
        self.isolation(config)
    }

    /// Call after the previous publisher stops and before starting Compose.
    pub fn stage(&self, config: &Config) -> Result<()> {
        self.publish_https(config, true)?;
        if config.gateway.is_some() {
            self.linux_boot(Some(config))?;
            self.gateway_hold(Some(config))?;
        }
        if self.platform == Platform::Windows && config.lan.is_some() {
            self.windows_stage(config)?;
        }
        Ok(())
    }

    /// Call only after checking local endpoints, the CLI and any enabled route.
    pub fn publish(&self, config: &Config) -> Result<()> {
        self.mapping(&mut config.clone(), Some(config))?;
        let lan = config.lan.is_some().then_some(config);
        match self.platform {
            Platform::Linux => {
                self.linux_boot(Some(config))?;
                self.linux_policy(lan)?;
                if config.gateway.is_some() {
                    self.gateway_hold(None)?;
                }
            }
            Platform::Macos => {
                self.mac_policy(lan, &[])?;
                if let Err(error) = self.mac_boot(lan, &[]) {
                    self.mac_withdraw(&[config])?;
                    return Err(error);
                }
            }
            Platform::Windows if lan.is_some() => self.windows_release(config)?,
            _ => {}
        }
        self.publish_https(config, false)
    }

    /// Match the running service to the immutable selection and return its full container ID.
    pub fn verify_endpoints(&self, config: &Config) -> Result<String> {
        let (proxy, gateway) = self.proxy_endpoints(config)?;
        if config.gateway.is_some() && !self.gateway_running(config, gateway.as_deref())? {
            return Err(DeployError("The WireGuard service is stopped."));
        }
        Ok(proxy)
    }

    pub(crate) fn proxy_endpoints(&self, config: &Config) -> Result<(String, Option<String>)> {
        let services = self.services()?;
        let id = self.compose(config, &["ps", "-q", "proxy"])?;
        if services.proxy.as_ref() != Some(&id)
            || services.gateway.is_some() && config.gateway.is_none()
        {
            return Err(DeployError("Unexpected service layout."));
        }
        let container = self.owned_container(&id)?;
        let identity = self.image(&config.image, false)?;
        if !identity.matches(string(&container["Image"])?) || container["State"]["Running"] != true
        {
            return Err(DeployError("Unexpected running container identity."));
        }
        let ingress = self.inspect(&["docker", "network", "inspect", INGRESS])?;
        self.check_network(INGRESS, &ingress)?;
        let members = ingress["Containers"].as_object();
        if members.is_none_or(|m| m.len() != 1 || !m.contains_key(&id)) {
            return Err(DeployError(
                "Only the proxy may use the host ingress network.",
            ));
        }
        if config.clients {
            self.check_network(
                CLIENTS,
                &self.inspect(&["docker", "network", "inspect", CLIENTS])?,
            )?;
        }
        service_settings(config, self.platform, &container)?;
        self.runner
            .http(Ipv4Addr::LOCALHOST, 18890, "outbound proxy")?;
        self.live_denial(config)?;
        Ok((id, services.gateway))
    }

    /// A stopped container keeps its requested network and bindings but has no live endpoint.
    pub(crate) fn gateway_running(&self, config: &Config, id: Option<&str>) -> Result<bool> {
        let invalid = DeployError("Unexpected WireGuard service.");
        let id = id.ok_or(invalid)?;
        let item = self.owned_container(id)?;
        let bridge = self.inspect(&["docker", "network", "inspect", NETWORK])?;
        self.check_network(NETWORK, &bridge)?;
        if item["Config"]["Labels"]["com.docker.compose.service"] != "gateway"
            || !self
                .image(&config.image, false)?
                .matches(string(&item["Image"])?)
        {
            return Err(invalid);
        }
        let running = item["State"]["Running"].as_bool().ok_or(invalid)?;
        let members = &bridge["Containers"];
        if running {
            if self.compose(config, &["ps", "-q", "gateway"])? != id
                || members
                    .as_object()
                    .is_none_or(|m| m.len() != 1 || !m.contains_key(id))
            {
                return Err(invalid);
            }
        } else if item["State"]["Status"] != "exited"
            || !(members.is_null() || members.as_object().is_some_and(|m| m.is_empty()))
            || item["HostConfig"]["NetworkMode"] != NETWORK
            || item["NetworkSettings"]["Ports"] != json!({})
            || item["NetworkSettings"]["Networks"][NETWORK]["IPAddress"] != ""
        {
            return Err(invalid);
        }
        gateway_settings(config, &item, running)?;
        Ok(running)
    }
}

fn service_settings(config: &Config, platform: Platform, container: &Value) -> Result<()> {
    let invalid = DeployError("The live service settings differ from the selected deployment.");
    let settings = &container["NetworkSettings"];
    let networks = &settings["Networks"];
    let (extra_networks, extra_ports) = crate::https::check_live(config, container)?;
    if networks
        .as_object()
        .is_none_or(|n| n.len() != 1 + usize::from(config.clients) + extra_networks)
        || networks[INGRESS]["IPAddress"] != INGRESS_IP
        || (config.clients && networks[CLIENTS]["IPAddress"] != CLIENT_IP)
    {
        return Err(invalid);
    }
    let ports = &settings["Ports"];
    let mut expected = vec![("127.0.0.1", config.port.to_string())];
    if let (Platform::Windows, Some(ip)) = (platform, config.lan.as_deref()) {
        expected.push((ip, config.port.to_string()));
    }
    let bindings = array(&ports["18888/tcp"])?;
    if ports["18890/tcp"] != serde_json::json!([{"HostIp":"127.0.0.1","HostPort":"18890"}])
        || ports
            .as_object()
            .is_none_or(|ps| ps.values().filter(|v| !v.is_null()).count() != 2 + extra_ports)
        || expected.len() != bindings.len()
        || !expected.iter().all(|(ip, port)| {
            bindings
                .iter()
                .any(|b| b["HostIp"] == *ip && b["HostPort"] == *port)
        })
    {
        return Err(invalid);
    }
    let env = execution(config, container, false)?;
    crate::https::check_env(config, &env)?;
    let port = config.port.to_string();
    let mut sources = String::from("172.29.240.1/32,127.0.0.1/32");
    if let Some(subnet) = &config.subnet {
        sources.push(',');
        sources.push_str(subnet);
    }
    for (key, value) in [
        ("OP_IMAGE", Some(config.image.as_str())),
        ("OP_HOST_PORT", Some(port.as_str())),
        ("OP_LAN_IP", Some(config.lan.as_deref().unwrap_or_default())),
        ("OP_MANAGEMENT_IP", Some(INGRESS_IP)),
        ("OP_FORWARD_IP", Some(INGRESS_IP)),
        (
            "OP_MANAGEMENT_SOURCES",
            Some("172.29.240.1/32,127.0.0.1/32"),
        ),
        ("OP_FORWARD_SOURCES", Some(sources.as_str())),
        ("OP_CLIENT_IP", config.clients.then_some(CLIENT_IP)),
        (
            "OP_CLIENT_SUBNET",
            config.clients.then_some("172.29.241.0/28"),
        ),
        ("OP_INVENTORY", config.inventory.then_some("1")),
    ] {
        if env.get(key).copied() != value {
            return Err(invalid);
        }
    }
    if env
        .get("OP_INVENTORY_NETWORK")
        .is_some_and(|s| *s != CLIENTS)
    {
        return Err(invalid);
    }
    Ok(())
}

fn gateway_settings(config: &Config, container: &Value, running: bool) -> Result<()> {
    let invalid = DeployError("Unexpected WireGuard network or publication.");
    let wg = config.gateway.as_ref().ok_or(invalid)?;
    let settings = &container["NetworkSettings"];
    let networks = &settings["Networks"];
    let (address, ports) = if running {
        (&networks[NETWORK]["IPAddress"], &settings["Ports"])
    } else {
        (
            &networks[NETWORK]["IPAMConfig"]["IPv4Address"],
            &container["HostConfig"]["PortBindings"],
        )
    };
    if networks.as_object().is_none_or(|n| n.len() != 1)
        || address != GATEWAY_IP
        || ports
            .as_object()
            .is_none_or(|p| p.values().filter(|v| !v.is_null()).count() != 1)
        || ports[format!("{}/udp", wg.port)]
            != json!([{"HostIp":wg.bind,"HostPort":wg.port.to_string()}])
    {
        return Err(invalid);
    }
    execution(config, container, true)?;
    Ok(())
}

fn execution<'a>(
    config: &Config,
    container: &'a Value,
    gateway: bool,
) -> Result<std::collections::HashMap<&'a str, &'a str>> {
    let invalid = DeployError("Unexpected service identity, privileges, mounts or environment.");
    let inventory = !gateway && config.inventory;
    let host = &container["HostConfig"];
    let settings = &container["Config"];
    let (binary, user) = if gateway {
        ("/usr/local/bin/gateway", "10003:10003")
    } else {
        (
            "/usr/local/bin/proxy",
            if inventory { "0:0" } else { "10001:10001" },
        )
    };
    let empty = |v: &Value| v.is_null() || v.as_array().is_some_and(Vec::is_empty);
    if settings["User"] != user
        || settings["Entrypoint"] != json!([binary])
        || !empty(&settings["Cmd"])
        || host["Privileged"] != false
        || host["ReadonlyRootfs"] != true
        || host["CapDrop"] != json!(["ALL"])
        || !empty(&host["Devices"])
        || !empty(&host["DeviceRequests"])
        || !empty(&host["DeviceCgroupRules"])
        || ![
            json!(["no-new-privileges"]),
            json!(["no-new-privileges:true"]),
        ]
        .contains(&host["SecurityOpt"])
        || if inventory {
            host["CapAdd"] != json!(["SETUID", "SETGID"])
        } else {
            !empty(&host["CapAdd"])
        }
    {
        return Err(invalid);
    }
    let mut expected = if gateway {
        vec![(STATE, "/var/lib/outbound-gateway", true)]
    } else {
        vec![(crate::compose::CATALOG, "/var/lib/outbound-proxy", true)]
    };
    if config.gateway.is_some() {
        expected.extend([
            (DATA, "/run/op-data", !gateway),
            (CONTROL, "/run/op-control", gateway),
        ]);
    }
    let mut socket = false;
    let mut tls_mounts = crate::https::mounts(config, gateway);
    for mount in array(&container["Mounts"])? {
        match (mount["Type"].as_str(), mount["Destination"].as_str()) {
            (Some("volume"), Some(dest)) => {
                let index = expected
                    .iter()
                    .position(|(name, path, rw)| {
                        mount["Name"] == *name && dest == *path && mount["RW"] == *rw
                    })
                    .ok_or(invalid)?;
                expected.remove(index);
            }
            (Some("bind"), Some("/var/run/docker.sock"))
                if !socket && mount["Source"] == "/var/run/docker.sock" && mount["RW"] == false =>
            {
                socket = true
            }
            (Some("tmpfs"), Some("/tmp")) => {}
            (Some("bind"), Some(dest)) => {
                let i = tls_mounts
                    .iter()
                    .position(|(source, target, rw)| {
                        mount["Source"] == *source && dest == *target && mount["RW"] == *rw
                    })
                    .ok_or(invalid)?;
                tls_mounts.remove(i);
            }
            _ => return Err(invalid),
        }
    }
    if !expected.is_empty() || inventory != socket || !tls_mounts.is_empty() {
        return Err(invalid);
    }
    let mut env = std::collections::HashMap::new();
    for var in array(&settings["Env"])? {
        let (key, value) = string(var)?.split_once('=').ok_or(invalid)?;
        if key.starts_with("OP_") && env.insert(key, value).is_some() {
            return Err(invalid);
        }
    }
    let wg = config.gateway.as_ref();
    for (key, value) in [
        ("OP_WG_ENDPOINT", wg.map(|g| g.address().to_string())),
        ("OP_WG_EXCLUDED", wg.map(|g| g.excluded.join(","))),
        (
            "OP_WG_PUBLIC_KEY",
            wg.filter(|_| gateway).and_then(|g| g.public_key.clone()),
        ),
    ] {
        if env.remove(key) != value.as_deref() {
            return Err(invalid);
        }
    }
    if gateway && !env.is_empty() || env.keys().any(|k| k.starts_with("OP_WG_")) {
        return Err(invalid);
    }
    Ok(env)
}
