//! Linux WireGuard selection, deployment policy and private service settings.
use crate::{
    array,
    compose::{self, object_id, OWNER},
    preflight::overlaps,
    string, Config, DeployError, Host, Platform, Result,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use gateway_api::Policy;
use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::net::{Ipv4Addr, SocketAddrV4};

const TUNNEL: &str = "10.83.0.0/24";
pub(crate) const TRANSPORT: &str = "172.29.242.0/28";
const INVALID: DeployError = DeployError("Invalid WireGuard deployment settings.");

#[derive(Debug, clap::Args)]
pub(crate) struct GatewayRequest {
    #[arg(long, conflicts_with = "no_wireguard")]
    wireguard: bool,
    #[arg(long, conflicts_with_all = ["wg_bind", "wg_endpoint", "wg_port"])]
    no_wireguard: bool,
    #[arg(long, requires = "wireguard")]
    wg_bind: Option<Ipv4Addr>,
    #[arg(long, requires = "wireguard")]
    wg_endpoint: Option<Ipv4Addr>,
    #[arg(long, requires = "wireguard")]
    wg_port: Option<u16>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayConfig {
    pub bind: Ipv4Addr,
    pub endpoint: Ipv4Addr,
    pub port: u16,
    pub tunnel: String,
    pub transport: String,
    pub excluded: Vec<String>,
    /// Only the initial request may lack a public identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
}

fn valid_bind(ip: Ipv4Addr) -> bool {
    !matches!(ip.octets()[0], 0 | 127 | 224..=255) && !ip.is_link_local()
}

fn public(ip: Ipv4Addr) -> bool {
    // Apply the same special-purpose address registry that both services use.
    Policy {
        dns: Ipv4Addr::UNSPECIFIED,
        excluded: Vec::new(),
    }
    .allows_tcp(SocketAddrV4::new(ip, 443))
}

impl GatewayRequest {
    pub(crate) fn requested(&self) -> bool {
        self.wireguard || self.no_wireguard
    }

    pub(crate) fn validate(&self) -> Result<()> {
        if self.wg_port == Some(0)
            || self.wg_bind.is_some_and(|ip| !valid_bind(ip))
            || self.wg_endpoint.is_some_and(|ip| !public(ip))
        {
            return Err(INVALID);
        }
        Ok(())
    }

    pub(crate) fn select(&self, active: Option<&GatewayConfig>) -> Result<Option<GatewayConfig>> {
        if let Some(old) = active {
            old.check()?;
        }
        if self.no_wireguard {
            return Ok(None);
        }
        if !self.wireguard {
            return Ok(active.cloned());
        }
        let missing =
            DeployError("First WireGuard installation requires --wg-bind and --wg-endpoint.");
        let bind = self.wg_bind.or(active.map(|g| g.bind)).ok_or(missing)?;
        let endpoint = self
            .wg_endpoint
            .or(active.map(|g| g.endpoint))
            .ok_or(missing)?;
        let port = self.wg_port.or(active.map(|g| g.port)).unwrap_or(51821);
        if active.is_some_and(|g| (g.endpoint, g.port) != (endpoint, port)) {
            eprintln!("The WireGuard endpoint changed. Update existing client profiles.");
        }
        let mut config = GatewayConfig {
            bind,
            endpoint,
            port,
            tunnel: TUNNEL.into(),
            transport: TRANSPORT.into(),
            excluded: Vec::new(),
            public_key: active.and_then(|g| g.public_key.clone()),
        };
        if let Some(g) = active.filter(|g| g.bind == bind && g.endpoint == endpoint) {
            config.excluded.clone_from(&g.excluded);
        }
        Ok(Some(config))
    }
}

impl GatewayConfig {
    pub(crate) fn address(&self) -> SocketAddrV4 {
        SocketAddrV4::new(self.endpoint, self.port)
    }

    pub(crate) fn validate_request(&self) -> Result<()> {
        if !valid_bind(self.bind)
            || !public(self.endpoint)
            || self.port == 0
            || self.tunnel != TUNNEL
            || self.transport != TRANSPORT
        {
            return Err(INVALID);
        }
        if let Some(key) = &self.public_key {
            check_key(key)?;
        }
        Ok(())
    }

    pub(crate) fn check(&self) -> Result<()> {
        self.public_key.as_ref().ok_or(INVALID)?;
        self.check_policy()
    }

    pub(crate) fn check_policy(&self) -> Result<()> {
        self.validate_request()?;
        let policy = Policy::deployment(self.address(), &self.excluded.join(",")).ok_or(INVALID)?;
        if !policy.excluded.contains(&self.bind.into())
            || !self.excluded.contains(&self.tunnel)
            || !self.excluded.contains(&self.transport)
            || policy
                .excluded
                .iter()
                .map(ToString::to_string)
                .ne(self.excluded.iter().cloned())
        {
            return Err(INVALID);
        }
        Ok(())
    }
}

pub(crate) fn check_key(key: &str) -> Result<()> {
    let mut bytes = [0; 32];
    if key.len() != 44
        || STANDARD.decode_slice(key, &mut bytes) != Ok(32)
        || bytes == [0; 32]
        || bytes[31] >= 128
    {
        return Err(INVALID);
    }
    Ok(())
}

/// Keep the volume receipt after rollback to an older application or service removal.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Volume {
    pub id: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub creating: bool,
    pub public_key: Option<String>,
}

pub const RECEIPT: &str = "io.github.ikeniborn.outbound-proxy.provision";
pub const NETWORK: &str = "outbound-proxy-transport";
pub const STATE: &str = "outbound-proxy-gateway";
pub const DATA: &str = "outbound-proxy-data";
pub const CONTROL: &str = "outbound-proxy-control";
pub const GATEWAY_IP: &str = "172.29.242.2";
pub(crate) const ROUTER: &str = "172.29.242.1";
const CONFLICT: DeployError =
    DeployError("The WireGuard tunnel or bridge overlaps an existing network.");
const EVIDENCE: DeployError = DeployError("Incomplete Linux or Docker IPv4 network information.");
const BINDING: DeployError =
    DeployError("The WireGuard UDP publication conflicts with another service.");
const PLATFORM: DeployError = DeployError("WireGuard requires native Linux Docker Engine.");

/// Render only pinned settings. The base file still owns the proxy catalog and ingress.
pub fn overlay(config: &Config, owner: &str) -> Result<Value> {
    if !crate::valid_owner(owner) {
        return Err(INVALID);
    }
    let mut model = compose::proxy_overlay(config, owner)?;
    let Some(wg) = &config.gateway else {
        return Ok(model);
    };
    let labels = json!({(OWNER):owner});
    let mut env =
        json!({"OP_WG_ENDPOINT":wg.address().to_string(), "OP_WG_EXCLUDED":wg.excluded.join(",")});
    let proxy = &mut model["services"]["proxy"];
    proxy["environment"]
        .as_object_mut()
        .unwrap()
        .extend(env.as_object().unwrap().clone());
    let mount = |source: &str, target: &str, read_only: bool| {
        json!({
            "type":"volume", "source":source, "target":target, "read_only":read_only
        })
    };
    let mut mounts = vec![
        mount("data", "/run/op-data", false),
        mount("control", "/run/op-control", true),
    ];
    if let Some(existing) = proxy["volumes"].as_array_mut() {
        existing.append(&mut mounts);
    } else {
        proxy["volumes"] = Value::Array(mounts);
    }
    env["OP_WG_PUBLIC_KEY"] = json!(wg.public_key);
    model["services"]["gateway"] = json!({
        "image":config.image, "entrypoint":["/usr/local/bin/gateway"],
        "labels":labels, "user":"10003:10003", "restart":"unless-stopped",
        "read_only":true, "cap_drop":["ALL"], "security_opt":["no-new-privileges:true"],
        "tmpfs":["/tmp:rw,nosuid,nodev,noexec,uid=10003,gid=10003,mode=0700"],
        "environment":env, "networks":{"transport":{"ipv4_address":GATEWAY_IP}},
        "ports":[{"host_ip":wg.bind,"target":wg.port,"published":wg.port.to_string(),"protocol":"udp"}],
        "volumes":[mount("gateway","/var/lib/outbound-gateway",false), mount("data","/run/op-data",true),
                   mount("control","/run/op-control",false)]
    });
    model["networks"]["transport"] = json!({"name":NETWORK,"labels":labels,"driver":"bridge",
        "ipam":{"config":[{"subnet":wg.transport,"gateway":ROUTER}]}});
    for (role, name) in [("gateway", STATE), ("data", DATA), ("control", CONTROL)] {
        model["volumes"][role] = json!({"name":name, "labels":labels});
    }
    Ok(model)
}

struct Networks {
    tunnel: Ipv4Net,
    bridge: Ipv4Net,
    device: Option<String>,
    excluded: BTreeSet<Ipv4Net>,
}

// An owned Docker bridge can also carry manually added host addresses and routes.
fn bridge_route(route: &Value, dst: &str) -> bool {
    let table = match (dst, route["type"].as_str(), route["scope"].as_str()) {
        (TRANSPORT, None | Some("unicast"), Some("link")) => "main",
        (ROUTER, Some("local"), Some("host"))
        | ("172.29.242.15", Some("broadcast"), Some("link")) => "local",
        _ => return false,
    };
    route["protocol"] == "kernel"
        && route.get("table").is_none_or(|v| v == table)
        && route.get("gateway").is_none()
        && route.get("prefsrc").is_none_or(|ip| ip == ROUTER)
}

impl Networks {
    fn add(&mut self, net: Ipv4Net) -> Result<()> {
        if net.prefix_len() == 0 || net.addr() != net.network() {
            return Err(EVIDENCE);
        }
        if overlaps(self.tunnel, net) || overlaps(self.bridge, net) {
            return Err(CONFLICT);
        }
        self.excluded.insert(net);
        Ok(())
    }

    fn linux(&mut self, host: &Host<'_>, bind: Ipv4Addr) -> Result<()> {
        let addresses: Value =
            serde_json::from_str(&host.run(&["ip", "-j", "-4", "address", "show"])?)?;
        let mut matches = 0;
        for link in array(&addresses)? {
            let name = string(&link["ifname"])?;
            let up = array(&link["flags"])?.iter().any(|f| f == "UP");
            for address in array(&link["addr_info"])? {
                let ip: Ipv4Addr = string(&address["local"])?.parse().map_err(|_| EVIDENCE)?;
                let prefix = address["prefixlen"]
                    .as_u64()
                    .filter(|n| *n <= 32)
                    .ok_or(EVIDENCE)?;
                let attached = Ipv4Net::new(ip, prefix as u8)
                    .map_err(|_| EVIDENCE)?
                    .trunc();
                if address["family"] != "inet" {
                    return Err(EVIDENCE);
                }
                if self.device.as_deref() == Some(name) {
                    if address["local"] != ROUTER || attached != self.bridge {
                        return Err(CONFLICT);
                    }
                    self.excluded.insert(ip.into());
                } else {
                    self.add(ip.into())?;
                    self.add(attached)?;
                }
                if bind == ip {
                    if !up
                        || address["tentative"] == true
                        || address["dadfailed"] == true
                        || (prefix < 31 && (ip == attached.network() || ip == attached.broadcast()))
                        || self.bridge.contains(&ip)
                    {
                        return Err(INVALID);
                    }
                    matches += 1;
                }
            }
        }
        if matches != 1 {
            return Err(DeployError(
                "Select one active local WireGuard IPv4 address.",
            ));
        }
        let routes: Value =
            serde_json::from_str(&host.run(&["ip", "-j", "-4", "route", "show", "table", "all"])?)?;
        if array(&routes)?.is_empty() {
            return Err(EVIDENCE);
        }
        for route in array(&routes)? {
            let dst = string(&route["dst"])?;
            let owned = self
                .device
                .as_deref()
                .is_some_and(|name| route["dev"] == name);
            if owned && !bridge_route(route, dst) {
                return Err(CONFLICT);
            }
            if matches!(dst, "default" | "0.0.0.0/0") {
                continue;
            }
            let network = dst
                .parse::<Ipv4Net>()
                .or_else(|_| dst.parse::<Ipv4Addr>().map(Ipv4Net::from))
                .map_err(|_| EVIDENCE)?;
            if owned {
                self.excluded.insert(network);
            } else {
                self.add(network)?;
            }
        }
        Ok(())
    }
}

impl Host<'_> {
    pub(crate) fn gateway_platform(&self) -> Result<()> {
        if self.platform != Platform::Linux {
            return Err(PLATFORM);
        }
        let socket = self.endpoint.strip_prefix("unix://").ok_or(PLATFORM)?;
        if !matches!(
            self.runner.socket_path(socket)?.as_str(),
            "/run/docker.sock" | "/var/run/docker.sock"
        ) {
            return Err(PLATFORM);
        }
        Ok(())
    }

    /// Read host and daemon evidence before changing a deployment or provisioning state.
    pub fn gateway_preflight(&self, config: &mut Config, active: Option<&Config>) -> Result<()> {
        let previous = active.and_then(|a| a.gateway.as_ref());
        if previous.is_some() || config.gateway.is_some() {
            self.gateway_platform()?;
        }
        let Some(wg) = &mut config.gateway else {
            return Ok(());
        };
        wg.validate_request()?;
        if let Some(previous) = previous {
            previous.check()?;
            if previous.public_key != wg.public_key {
                return Err(INVALID);
            }
        }
        let tunnel: Ipv4Net = TUNNEL.parse().unwrap();
        let bridge: Ipv4Net = TRANSPORT.parse().unwrap();
        if overlaps(tunnel, bridge) {
            return Err(CONFLICT);
        }
        let mut networks = Networks {
            tunnel,
            bridge,
            device: None,
            excluded: BTreeSet::from([
                tunnel,
                bridge,
                wg.endpoint.into(),
                "172.29.240.0/28".parse().unwrap(),
            ]),
        };
        if config.clients {
            networks.excluded.insert("172.29.241.0/28".parse().unwrap());
        }
        self.docker_networks(&mut networks)?;
        networks.linux(self, wg.bind)?;
        self.udp_publication(wg, active)?;
        wg.excluded = networks.excluded.iter().map(ToString::to_string).collect();
        Ok(())
    }

    /// Boot cannot update the exclusions embedded in either running service.
    pub(crate) fn gateway_coverage(&self, config: &Config) -> Result<()> {
        let Some(saved) = &config.gateway else {
            return Ok(());
        };
        let mut current = config.clone();
        self.gateway_preflight(&mut current, Some(config))?;
        let policy =
            Policy::deployment(saved.address(), &saved.excluded.join(",")).ok_or(INVALID)?;
        for entry in current.gateway.ok_or(INVALID)?.excluded {
            let subnet: Ipv4Net = entry.parse().map_err(|_| INVALID)?;
            if !policy.excluded.iter().any(|net| net.contains(&subnet)) {
                return Err(DeployError(
                    "Host networks changed. Reconfigure WireGuard before restarting it.",
                ));
            }
        }
        Ok(())
    }

    fn docker_networks(&self, networks: &mut Networks) -> Result<()> {
        let ids = self.run(&[
            "docker",
            "network",
            "ls",
            "--no-trunc",
            "--format",
            "{{.ID}}",
        ])?;
        if ids.is_empty() {
            return Err(EVIDENCE);
        }
        for id in ids.lines() {
            let item = self.inspect(&["docker", "network", "inspect", object_id(id)?])?;
            if item["Id"] != id {
                return Err(EVIDENCE);
            }
            let driver = string(&item["Driver"])?;
            if matches!(driver, "host" | "null") {
                continue;
            }
            let pools = array(&item["IPAM"]["Config"])?;
            if pools.is_empty() {
                return Err(EVIDENCE);
            }
            if string(&item["Name"])? == NETWORK {
                let labels = &item["Labels"];
                if networks.device.is_some()
                    || labels[OWNER] != self.owner
                    || labels["com.docker.compose.project"] != "outbound-proxy"
                    || labels["com.docker.compose.network"] != "transport"
                    || driver != "bridge"
                    || item["Internal"] != false
                    || item["EnableIPv6"] != false
                    || pools.len() != 1
                    || pools[0]["Subnet"] != TRANSPORT
                    || pools[0]["Gateway"] != ROUTER
                {
                    return Err(CONFLICT);
                }
                networks.device = Some(format!("br-{}", &id[..12]));
                continue;
            }
            for pool in pools {
                let subnet = string(&pool["Subnet"])?
                    .parse::<ipnet::IpNet>()
                    .map_err(|_| EVIDENCE)?;
                if let ipnet::IpNet::V4(net) = subnet {
                    networks.add(net)?;
                }
            }
        }
        Ok(())
    }

    fn udp_publication(&self, wg: &GatewayConfig, active: Option<&Config>) -> Result<()> {
        let mut verified = false;
        let target = format!("{}/udp", wg.port);
        for id in self.run(&["docker", "ps", "-q", "--no-trunc"])?.lines() {
            let ports: Value = serde_json::from_str(&self.run(&[
                "docker",
                "inspect",
                "--format",
                "{{json .NetworkSettings.Ports}}",
                object_id(id)?,
            ])?)?;
            if ports.is_null() {
                continue;
            }
            for (key, bindings) in ports.as_object().ok_or(EVIDENCE)? {
                if !key.ends_with("/udp") || bindings.is_null() {
                    continue;
                }
                for binding in array(bindings)? {
                    let ip = string(&binding["HostIp"])?
                        .parse::<std::net::IpAddr>()
                        .map_err(|_| EVIDENCE)?;
                    let port = string(&binding["HostPort"])?
                        .parse::<u16>()
                        .map_err(|_| EVIDENCE)?;
                    if port != wg.port || (!ip.is_unspecified() && ip != wg.bind) {
                        continue;
                    }
                    let current = active.ok_or(BINDING)?;
                    let old = current.gateway.as_ref().ok_or(BINDING)?;
                    let container = self.inspect(&["docker", "inspect", id])?;
                    let labels = &container["Config"]["Labels"];
                    let networks = &container["NetworkSettings"]["Networks"];
                    if verified
                        || old.bind != wg.bind
                        || old.port != wg.port
                        || container["Id"] != id
                        || labels[OWNER] != self.owner
                        || labels["com.docker.compose.project"] != "outbound-proxy"
                        || labels["com.docker.compose.service"] != "gateway"
                        || container["State"]["Running"] != true
                        || !self
                            .image(&current.image, false)?
                            .matches(string(&container["Image"])?)
                        || networks.as_object().is_none_or(|n| n.len() != 1)
                        || networks[NETWORK]["IPAddress"] != GATEWAY_IP
                        || container["NetworkSettings"]["Ports"] != ports
                        || ports[&target]
                            != json!([{"HostIp":wg.bind,"HostPort":wg.port.to_string()}])
                        || ports
                            .as_object()
                            .unwrap()
                            .values()
                            .filter(|value| !value.is_null())
                            .count()
                            != 1
                    {
                        return Err(BINDING);
                    }
                    verified = true;
                }
            }
        }
        if !verified {
            self.runner.udp_available(wg.bind, wg.port)?;
        }
        Ok(())
    }
}
