//! Check Docker object ownership before composing a deployment.
use crate::{
    array,
    gateway::{self, CONTROL, DATA, NETWORK, STATE},
    options, preflight, string, Config, DeployError, Host, Platform, Result,
};
use serde_json::{json, Value};
use std::io::Write;

pub const OWNER: &str = "io.github.ikeniborn.outbound-proxy.owner";
pub const CLIENTS: &str = "outbound-proxy-clients";
pub const INGRESS: &str = "outbound-proxy-ingress";
pub const CATALOG: &str = "outbound-proxy-catalog";
pub const INGRESS_IP: &str = "172.29.240.2";
pub const CLIENT_IP: &str = "172.29.241.2";
const BASE: &str = include_str!("../../../compose.yaml");
const FOREIGN: DeployError = DeployError("Docker resource is owned by another installation.");
const IMAGE_ERROR: DeployError = DeployError("Cannot verify the selected immutable image.");

#[derive(Default)]
pub(crate) struct Services {
    pub proxy: Option<String>,
    pub gateway: Option<String>,
}

pub(crate) fn local_volume(volume: &Value, name: &str, owner: Option<&str>) -> Result<()> {
    if volume["Name"] != name
        || volume["Driver"] != "local"
        || !(volume["Options"].is_null() || volume["Options"] == json!({}))
        || owner.is_some_and(|expected| volume["Labels"][OWNER] != expected)
    {
        return Err(FOREIGN);
    }
    Ok(())
}

pub struct Identity {
    pub id: String,
    pub descriptor: Option<String>,
    pub(crate) automatic_failover: bool,
}
impl Identity {
    pub fn matches(&self, id: &str) -> bool {
        self.id == id || self.descriptor.as_deref() == Some(id)
    }
}

pub fn object_id(id: &str) -> Result<&str> {
    if id.len() == 64
        && id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        Ok(id)
    } else {
        Err(DeployError("Expected one full Docker object ID."))
    }
}

impl Host<'_> {
    /// Never inspect the mutable tag after the wrapper pins its unique repository digest.
    pub fn image(&self, id: &str, from_tag: bool) -> Result<Identity> {
        if !options::immutable(id) || (from_tag && !options::digest(id)) {
            return Err(IMAGE_ERROR);
        }
        let image = self.inspect(&["docker", "image", "inspect", id])?;
        let identity = Identity {
            id: string(&image["Id"])?.into(),
            automatic_failover: image["Config"]["Labels"]
                ["io.github.ikeniborn.outbound-proxy.standalone-failover"]
                == "automatic",
            descriptor: image["Descriptor"]["digest"]
                .as_str()
                .filter(|s| options::local_id(s))
                .map(String::from),
        };
        if !options::local_id(&identity.id) {
            return Err(IMAGE_ERROR);
        }
        if options::local_id(id) {
            if !identity.matches(id) {
                return Err(IMAGE_ERROR);
            }
        } else {
            let digests: Vec<_> = array(&image["RepoDigests"])?
                .iter()
                .filter_map(Value::as_str)
                .filter(|s| options::digest(s))
                .collect();
            if !digests.contains(&id) || (from_tag && digests.len() != 1) {
                return Err(IMAGE_ERROR);
            }
        }
        Ok(identity)
    }

    pub(crate) fn resource(&self, kind: &str, name: &str) -> Result<Option<Value>> {
        let names = self.run(&["docker", kind, "ls", "--format", "{{.Name}}"])?;
        if names.lines().any(|entry| entry == name) {
            Ok(Some(self.inspect(&["docker", kind, "inspect", name])?))
        } else {
            Ok(None)
        }
    }

    pub(crate) fn project_containers(&self) -> Result<String> {
        self.run(&[
            "docker",
            "ps",
            "-aq",
            "--no-trunc",
            "--filter",
            "label=com.docker.compose.project=outbound-proxy",
        ])
    }

    pub(crate) fn owned_container(&self, id: &str) -> Result<Value> {
        let item = self.inspect(&["docker", "inspect", object_id(id)?])?;
        let labels = &item["Config"]["Labels"];
        if item["Id"] != id
            || labels[OWNER] != self.owner
            || labels["com.docker.compose.project"] != "outbound-proxy"
            || !matches!(
                labels["com.docker.compose.service"].as_str(),
                Some("proxy" | "gateway")
            )
        {
            return Err(FOREIGN);
        }
        Ok(item)
    }

    /// A broken bridge or Compose cannot prevent an emergency stop. Leave all objects intact.
    pub(crate) fn stop_publisher(&self) -> Result<()> {
        self.stop_owned(false)
    }

    pub(crate) fn stop_gateway(&self) -> Result<()> {
        self.stop_owned(true)
    }

    fn stop_owned(&self, gateway_only: bool) -> Result<()> {
        let stop = |id: &str| -> Result<()> {
            let item = self.owned_container(id)?;
            if gateway_only && item["Config"]["Labels"]["com.docker.compose.service"] != "gateway" {
                return Ok(());
            }
            if item["State"]["Running"] != false {
                self.run(&["docker", "stop", id])?;
                if self.owned_container(id)?["State"]["Running"] != false {
                    return Err(DeployError("Cannot verify that the publisher stopped."));
                }
            }
            Ok(())
        };
        let mut result = Ok(());
        for id in self.project_containers()?.lines() {
            // A foreign project member must not prevent stopping our own publisher.
            result = stop(id).and(result);
        }
        result
    }

    pub fn ownership(&self) -> Result<()> {
        self.services().map(drop)
    }

    pub(crate) fn services(&self) -> Result<Services> {
        let mut services = Services::default();
        for id in self.project_containers()?.lines() {
            let item = self.owned_container(id)?;
            let slot = if item["Config"]["Labels"]["com.docker.compose.service"] == "proxy" {
                &mut services.proxy
            } else {
                &mut services.gateway
            };
            if slot.replace(id.to_owned()).is_some() {
                return Err(FOREIGN);
            }
        }
        let volumes = self.run(&["docker", "volume", "ls", "--format", "{{.Name}}"])?;
        for name in volumes
            .lines()
            .filter(|s| matches!(*s, CATALOG | STATE | DATA | CONTROL))
        {
            let volume = self.inspect(&["docker", "volume", "inspect", name])?;
            local_volume(&volume, name, Some(self.owner))?;
            for id in self.volume_users(name)?.lines() {
                if !(name != STATE && services.proxy.as_deref() == Some(id)
                    || name != CATALOG && services.gateway.as_deref() == Some(id))
                {
                    return Err(DeployError("Unexpected user of a private Docker volume."));
                }
            }
        }
        let networks = self.run(&["docker", "network", "ls", "--format", "{{.Name}}"])?;
        for name in networks.lines().filter(|s| matches!(*s, INGRESS | NETWORK)) {
            let network = self.inspect(&["docker", "network", "inspect", name])?;
            self.check_network(name, &network)?;
            let member = if name == INGRESS {
                &services.proxy
            } else {
                &services.gateway
            };
            if let Some(members) = network["Containers"].as_object() {
                if members.keys().any(|id| member.as_ref() != Some(id)) {
                    return Err(DeployError("Unexpected peer on a private Docker network."));
                }
            } else if !network["Containers"].is_null() {
                return Err(FOREIGN);
            }
        }
        Ok(services)
    }

    pub(crate) fn volume_users(&self, name: &str) -> Result<String> {
        self.run(&[
            "docker",
            "ps",
            "-q",
            "--no-trunc",
            "--filter",
            &format!("volume={name}"),
        ])
    }

    pub(crate) fn check_network(&self, name: &str, net: &Value) -> Result<()> {
        let clients = name == CLIENTS;
        let labels = &net["Labels"];
        let (subnet, gateway) = if clients {
            if labels[OWNER] != "clients-v1" {
                return Err(FOREIGN);
            }
            ("172.29.241.0/28", "172.29.241.1")
        } else {
            if labels[OWNER] != self.owner
                || labels["com.docker.compose.project"] != "outbound-proxy"
                || labels["com.docker.compose.network"]
                    != if name == NETWORK {
                        "transport"
                    } else {
                        "ingress"
                    }
            {
                return Err(FOREIGN);
            }
            if name == NETWORK {
                (gateway::TRANSPORT, gateway::ROUTER)
            } else {
                ("172.29.240.0/28", "172.29.240.1")
            }
        };
        let pools = array(&net["IPAM"]["Config"])?;
        if net["Driver"] != "bridge"
            || net["Internal"] != clients
            || net["EnableIPv6"] != false
            || pools.len() != 1
            || pools[0]["Subnet"] != subnet
            || pools[0]["Gateway"] != gateway
            || (clients && pools[0]["IPRange"] != "172.29.241.8/29")
        {
            return Err(DeployError(
                "Docker bridge configuration conflicts with this deployment.",
            ));
        }
        Ok(())
    }

    pub fn prepare_clients(&self) -> Result<()> {
        if let Some(network) = self.resource("network", CLIENTS)? {
            return self.check_network(CLIENTS, &network);
        }
        self.run(&[
            "docker",
            "network",
            "create",
            "--driver",
            "bridge",
            "--internal",
            "--subnet",
            "172.29.241.0/28",
            "--ip-range",
            "172.29.241.8/29",
            "--gateway",
            "172.29.241.1",
            "--label",
            &format!("{OWNER}=clients-v1"),
            CLIENTS,
        ])?;
        self.check_network(
            CLIENTS,
            &self.inspect(&["docker", "network", "inspect", CLIENTS])?,
        )
    }

    pub fn compose(&self, config: &Config, args: &[&str]) -> Result<String> {
        if config.gateway.is_some() {
            self.gateway_platform()?;
        }
        let mut overlay = crate::gateway::overlay(config, self.owner)?;
        // An interrupted trial must not republish UDP before boot recovery.
        if config.gateway.is_some() && args.first() == Some(&"up") {
            overlay["services"]["gateway"]["restart"] = json!("no");
        }
        let port = config.port.to_string();
        let mut sources = String::from("172.29.240.1/32,127.0.0.1/32");
        if let (Some(ip), Some(subnet)) = (&config.lan, &config.subnet) {
            sources.push(',');
            sources.push_str(subnet);
            if self.platform == Platform::Windows {
                overlay["services"]["proxy"]["ports"] =
                    json!([{"host_ip":ip,"target":18888,"published":port,"protocol":"tcp"}]);
            }
        }
        // Boot restoration must use exactly the same base as the verified installer.
        let mut base = tempfile::NamedTempFile::new()?;
        base.write_all(BASE.as_bytes())?;
        let path = base
            .path()
            .to_str()
            .ok_or(DeployError("Invalid Compose staging path."))?;
        let mut cmd = if self.standalone {
            vec!["docker-compose"]
        } else {
            vec!["docker", "compose"]
        };
        cmd.extend(["--project-name", "outbound-proxy", "-f", path, "-f", "-"]);
        cmd.extend_from_slice(args);
        let mut env = self.docker_env().to_vec();
        env.extend([
            ("OP_IMAGE", config.image.as_str()),
            ("OP_HOST_PORT", &port),
            ("OP_FORWARD_SOURCES", &sources),
            ("OP_LAN_IP", config.lan.as_deref().unwrap_or_default()),
            ("COMPOSE_DISABLE_ENV_FILE", "1"),
        ]);
        self.runner.run(&cmd, &overlay.to_string(), &env)
    }
}

pub(crate) fn proxy_overlay(config: &Config, owner: &str) -> Result<Value> {
    preflight::check(config)?;
    let labels = json!({(OWNER):owner});
    let mut service = json!({"labels":labels,"environment":{}});
    let mut networks = json!({"ingress":{"labels":labels}});
    if config.clients {
        service["networks"] = json!({"clients":{"ipv4_address":CLIENT_IP}});
        service["environment"] =
            json!({"OP_CLIENT_IP":CLIENT_IP,"OP_CLIENT_SUBNET":"172.29.241.0/28"});
        networks["clients"] = json!({"external":true,"name":CLIENTS});
    }
    if config.inventory {
        service["user"] = json!("0:0");
        service["cap_add"] = json!(["SETUID", "SETGID"]);
        service["volumes"] = json!([{"type":"bind","source":"/var/run/docker.sock",
            "target":"/var/run/docker.sock","read_only":true,"bind":{"create_host_path":false}}]);
        service["environment"]["OP_INVENTORY"] = json!("1");
    }
    if let Some(https) = &config.https {
        https.overlay(&mut service, &mut networks);
    }
    Ok(
        json!({"services":{"proxy":service},"networks":networks,"volumes":{"catalog":{"labels":labels}}}),
    )
}
