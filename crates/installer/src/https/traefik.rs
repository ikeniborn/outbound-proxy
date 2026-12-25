//! Exact TCP SNI routes. The edge owns its resolver and its service certificate.
use super::{protected_dir, protected_input, HttpsConfig, BACKEND, EDGE, INVALID, NETWORK};
use crate::{array, compose::object_id, string, DeployError, Host, Result, Runner, System};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{fs, io::Write, path::Path};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Traefik {
    container: String,
    password_host: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_host: Option<String>,
    resolver: String,
    #[serde(default)]
    provider: Provider,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) dynamic_dir: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
enum Provider {
    #[default]
    File,
    Docker,
    Manual,
}

fn token(s: &str) -> bool {
    s.len() <= 63
        && s.starts_with(|c: char| c.is_ascii_alphanumeric())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !s.ends_with('-')
}

fn dns(name: &str) -> bool {
    name.len() <= 253
        && name.split('.').all(token)
        && name
            .rsplit_once('.')
            .is_some_and(|(_, last)| last.bytes().any(|b| b.is_ascii_lowercase()))
}

impl Traefik {
    pub(super) fn managed_name(&self) -> Option<&str> {
        self.dynamic_dir
            .as_ref()
            .map(|_| self.password_host.as_str())
    }

    pub(super) fn hostname(&self, target: &str) -> Result<&str> {
        match target {
            super::PASSWORD => Ok(&self.password_host),
            super::DEVICE => self.device_host.as_deref().ok_or(INVALID),
            _ => Err(INVALID),
        }
    }

    pub(super) fn check(&self, devices: bool) -> Result<()> {
        if !token(&self.container)
            || !token(&self.resolver)
            || !dns(&self.password_host)
            || self.device_host.is_some() != devices
            || self
                .device_host
                .as_ref()
                .is_some_and(|name| !dns(name) || name == &self.password_host)
            || self.dynamic_dir.is_some() == (self.provider == Provider::Manual)
        {
            return Err(INVALID);
        }
        Ok(())
    }

    fn routes(&self) -> impl Iterator<Item = (&'static str, &str, u16)> {
        std::iter::once(("op-password", self.password_host.as_str(), 18444)).chain(
            self.device_host
                .as_deref()
                .map(|host| ("op-devices", host, 18443)),
        )
    }

    pub(super) fn labels(&self, labels: &mut Value) {
        if self.provider != Provider::Docker {
            return;
        }
        labels["traefik.enable"] = json!("true");
        labels["traefik.docker.network"] = json!(NETWORK);
        for (name, host, port) in self.routes() {
            let router = format!("traefik.tcp.routers.{name}");
            let service = format!("traefik.tcp.services.{name}.loadbalancer");
            labels[format!("{router}.rule")] = json!(format!("HostSNI(`{host}`)"));
            labels[format!("{router}.entrypoints")] = json!("websecure");
            labels[format!("{router}.service")] = json!(name);
            labels[format!("{router}.tls")] = json!("true");
            labels[format!("{service}.server.port")] = json!(port.to_string());
            if name == "op-password" {
                labels[format!("{router}.tls.certresolver")] = json!(self.resolver);
                labels[format!("{router}.tls.options")] = json!("op-http1@file");
                labels[format!("{service}.server.tls")] = json!("true");
                labels[format!("{service}.serverstransport")] = json!("op-mtls@file");
            } else {
                labels[format!("{router}.tls.passthrough")] = json!("true");
            }
        }
    }

    fn dynamic(&self) -> Value {
        let mut doc = json!({
            "tls":{"options":{"op-http1":{"minVersion":"VersionTLS12","alpnProtocols":["http/1.1"]}}},
            "tcp":{"serversTransports":{"op-mtls":{"tls":{
                "serverName":self.password_host,"rootCAs":["/etc/outbound-proxy/edge/backend-ca.pem"],
                "certificates":[{"certFile":"/etc/outbound-proxy/edge/client.pem","keyFile":"/etc/outbound-proxy/edge/client.key"}]
            }}}}
        });
        if self.provider != Provider::Docker {
            for (name, host, port) in self.routes() {
                let mut server = json!({"address":format!("{BACKEND}:{port}")});
                let mut balance = json!({});
                let tls = if name == "op-password" {
                    server["tls"] = json!(true);
                    balance["serversTransport"] = json!("op-mtls@file");
                    json!({"certResolver":self.resolver,"options":"op-http1@file"})
                } else {
                    json!({"passthrough":true})
                };
                balance["servers"] = json!([server]);
                doc["tcp"]["services"][name] = json!({"loadBalancer":balance});
                doc["tcp"]["routers"][name] = json!({"entryPoints":["websecure"],"rule":format!("HostSNI(`{host}`)"),"service":name,"tls":tls});
            }
        }
        doc
    }
}

const CONFLICT: DeployError = DeployError(
    "Conflicting or unsupported Traefik configuration. Check the complete route inventory or use manual mode.",
);
const BRIDGE: DeployError =
    DeployError("Use the dedicated internal HTTPS bridge with only Traefik and the owned proxy.");
const CHANGED: DeployError = DeployError(
    "The managed Traefik file is foreign or modified. Preserve it and resolve the conflict.",
);
const FILE: &str = "outbound-proxy.yml";
const EDGE_KEYS: &str = "/etc/outbound-proxy/edge";

impl Traefik {
    pub(super) fn manual_routes(&self) -> Option<Value> {
        (self.provider == Provider::Manual).then(|| self.dynamic())
    }

    fn content(&self, owner: &str) -> String {
        format!("# Managed by outbound-proxy {owner}\n{}\n", self.dynamic())
    }

    fn owned(&self, owner: &str, known: &[&Self]) -> Result<bool> {
        let Some(dir) = &self.dynamic_dir else {
            return Ok(false);
        };
        protected_dir(Path::new(dir), 0)?;
        let Some(text) = System.system_file(&format!("{dir}/{FILE}"))? else {
            return Ok(false);
        };
        self.match_owner(owner, known, &text)?;
        Ok(true)
    }

    fn match_owner(&self, owner: &str, known: &[&Self], text: &str) -> Result<()> {
        if !known
            .iter()
            .any(|entry| entry.dynamic_dir == self.dynamic_dir && text == entry.content(owner))
        {
            return Err(CHANGED);
        }
        Ok(())
    }

    pub(super) fn check_owned(&self, owner: &str) -> Result<()> {
        self.owned(owner, &[self]).map(drop)
    }

    pub(super) fn withdraw(&self, owner: &str, known: &[&Self]) -> Result<()> {
        if let Some(dir) = &self.dynamic_dir {
            if self.owned(owner, known)? {
                fs::remove_file(Path::new(dir).join(FILE))?;
                fs::File::open(dir)?.sync_all()?;
            }
        }
        Ok(())
    }

    pub(super) fn publish(&self, host: &Host<'_>, before_start: bool) -> Result<()> {
        // The Docker routers need their File Provider transport before Compose attaches labels.
        let labels = self.provider == Provider::Docker;
        if before_start && !labels {
            return Ok(());
        }
        let (edge, proxy) = self.topology(host)?;
        if !before_start && labels {
            return if self.owned(host.owner, &[self])? {
                Ok(())
            } else {
                Err(CHANGED)
            };
        }
        if let Some(dir) = &self.dynamic_dir {
            self.inventory(host, &edge, proxy.as_deref(), None)?;
            let mut file = tempfile::NamedTempFile::new_in(dir)?;
            file.write_all(self.content(host.owner).as_bytes())?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                file.as_file()
                    .set_permissions(fs::Permissions::from_mode(0o644))?;
            }
            file.as_file().sync_all()?;
            file.persist_noclobber(Path::new(dir).join(FILE))
                .map_err(|_| CHANGED)?;
            fs::File::open(dir)?.sync_all()?;
            if !self.owned(host.owner, &[self])? {
                return Err(CHANGED);
            }
        }
        Ok(())
    }

    pub(super) fn preflight(
        &self,
        host: &Host<'_>,
        old: Option<&Self>,
        https: &HttpsConfig,
    ) -> Result<()> {
        let (edge, proxy) = self.topology(host)?;
        if self.provider == Provider::Docker {
            let version =
                host.run(&["docker", "exec", string(&edge["Id"])?, "traefik", "version"])?;
            if !negotiates_docker_api(&version) {
                return Err(DeployError(
                    "Select the File Provider or Traefik v3.6.1+ with Docker API negotiation.",
                ));
            }
        }
        if self.dynamic_dir.is_some() {
            self.inventory(host, &edge, proxy.as_deref(), old)?;
            self.transport(host, &edge, https)?;
        }
        Ok(())
    }

    fn topology(&self, host: &Host<'_>) -> Result<(Value, Option<String>)> {
        let edge = host.inspect(&["docker", "container", "inspect", &self.container])?;
        let id = object_id(string(&edge["Id"])?)?;
        let net = host.inspect(&["docker", "network", "inspect", NETWORK])?;
        let proxy = host.services()?.proxy;
        if edge["Name"] != format!("/{}", self.container)
            || edge["State"]["Running"] != true
            || !array(&edge["NetworkSettings"]["Ports"]["443/tcp"])?
                .iter()
                .any(|p| p["HostPort"] == "443")
            || net["Name"] != NETWORK
            || !net["Options"].is_null() && net["Options"] != json!({})
            || net["Driver"] != "bridge"
            || net["Internal"] != true
            || net["EnableIPv6"] != false
            || net["IPAM"]["Config"]
                != json!([{
                    "Subnet":"172.29.243.0/28","Gateway":"172.29.243.1","IPRange":"172.29.243.8/29"
                }])
            || net["Containers"][id]["IPv4Address"] != format!("{EDGE}/28")
            || net["Containers"].as_object().is_none_or(|members| {
                members.iter().any(|(key, value)| {
                    key != id
                        && (Some(key) != proxy.as_ref()
                            || value["IPv4Address"] != format!("{BACKEND}/28"))
                })
            })
        {
            return Err(BRIDGE);
        }
        Ok((edge, proxy))
    }

    // Only literal, inspectable provider inputs can be managed automatically.
    fn conflicts(&self, text: &str) -> bool {
        let text = text.to_ascii_lowercase();
        [
            "op-password",
            "op-devices",
            "op-http1",
            "op-mtls",
            "hostregexp",
            "hostsniregexp",
            "{{",
            "\\",
            "*",
        ]
        .iter()
        .any(|s| text.contains(s))
            || self.routes().any(|(_, name, _)| text.contains(name))
    }

    fn inventory(
        &self,
        host: &Host<'_>,
        edge: &Value,
        proxy: Option<&str>,
        old: Option<&Self>,
    ) -> Result<()> {
        let dir = self.dynamic_dir.as_deref().ok_or(CONFLICT)?;
        let owned = self.owned(host.owner, &old.into_iter().collect::<Vec<_>>())?;
        let docker = self.providers(edge, dir)?;
        for entry in fs::read_dir(dir)? {
            let path = entry?.path();
            if path.file_name().is_some_and(|s| s == FILE) && owned {
                continue;
            }
            if !path.symlink_metadata()?.is_file() {
                return Err(CONFLICT);
            }
            if path
                .extension()
                .and_then(|s| s.to_str())
                .is_some_and(|s| matches!(s.to_ascii_lowercase().as_str(), "toml" | "yml" | "yaml"))
            {
                let text = host
                    .runner
                    .system_file(path.to_str().ok_or(CONFLICT)?)?
                    .ok_or(CONFLICT)?;
                if self.conflicts(&text) {
                    return Err(CONFLICT);
                }
            }
        }
        if docker {
            for id in host.run(&["docker", "ps", "-aq", "--no-trunc"])?.lines() {
                if Some(id) == proxy {
                    continue;
                }
                let raw = host.run(&[
                    "docker",
                    "inspect",
                    "--format",
                    "{{json .Config.Labels}}",
                    object_id(id)?,
                ])?;
                let labels: Value = serde_json::from_str(&raw)?;
                if labels.as_object().is_some_and(|labels| {
                    labels.iter().any(|(k, v)| {
                        k.to_ascii_lowercase().starts_with("traefik.")
                            && (self.conflicts(k) || self.conflicts(v.as_str().unwrap_or_default()))
                    })
                }) {
                    return Err(CONFLICT);
                }
            }
        }
        Ok(())
    }

    fn providers(&self, edge: &Value, dir: &str) -> Result<bool> {
        let mut flags = std::collections::BTreeMap::new();
        for arg in array(&edge["Args"])? {
            let arg = string(arg)?.trim_start_matches("--");
            let (key, value) = arg.split_once('=').unwrap_or((arg, "true"));
            let key = key.to_ascii_lowercase();
            if key.starts_with("providers.")
                && !key.starts_with("providers.file.")
                && !key.starts_with("providers.docker.")
                && !matches!(
                    key.as_str(),
                    "providers.docker" | "providers.providersthrottleduration"
                )
            {
                return Err(CONFLICT);
            }
            if flags.insert(key, value).is_some() {
                return Err(CONFLICT);
            }
        }
        let flag = |name: &str| flags.get(name).copied();
        let docker = flag("providers.docker") == Some("true")
            || flags.keys().any(|k| k.starts_with("providers.docker."));
        let acme = format!("certificatesresolvers.{}.acme.", self.resolver);
        if !matches!(
            flag("entrypoints.websecure.address"),
            Some(":443" | ":443/tcp")
        ) || !flags.keys().any(|k| k.starts_with(&acme))
            || flag("providers.file.watch").is_some_and(|v| v != "true")
            || flag("providers.file.filename").is_some()
            || docker && flag("providers.docker.exposedbydefault") != Some("false")
            || !array(&edge["Mounts"])?.iter().any(|m| {
                m["Type"] == "bind"
                    && m["Source"] == dir
                    && m["RW"] == false
                    && flag("providers.file.directory").is_some_and(|path| m["Destination"] == path)
            })
            || self.provider == Provider::Docker
                && (!docker
                    || flag("providers.docker") == Some("false")
                    || flag("providers.docker.constraints").is_some()
                    || flag("providers.docker.usebindportip") == Some("true"))
        {
            return Err(CONFLICT);
        }
        Ok(docker)
    }

    fn transport(&self, host: &Host<'_>, edge: &Value, https: &HttpsConfig) -> Result<()> {
        let mount = array(&edge["Mounts"])?
            .iter()
            .find(|m| m["Type"] == "bind" && m["Destination"] == EDGE_KEYS && m["RW"] == false)
            .ok_or(CONFLICT)?;
        let keys = string(&mount["Source"])?;
        protected_dir(Path::new(keys), 0)?;
        for file in ["client.key", "client.pem", "backend-ca.pem"] {
            protected_input(keys, file, 0)?;
        }
        let server = &https.password_dir;
        let err =
            DeployError("Verify the private Traefik transport identity and backend certificate.");
        let verify = |args: &[&str]| host.run(args).map_err(|_| err);
        verify(&[
            "openssl",
            "verify",
            "-no-CApath",
            "-no-CAstore",
            "-CAfile",
            &format!("{keys}/backend-ca.pem"),
            "-purpose",
            "sslserver",
            "-verify_hostname",
            &self.password_host,
            "-untrusted",
            &format!("{server}/server.pem"),
            &format!("{server}/server.pem"),
        ])?;
        let cert = format!("{keys}/client.pem");
        verify(&[
            "openssl",
            "verify",
            "-no-CApath",
            "-no-CAstore",
            "-CAfile",
            &format!("{server}/client-ca.pem"),
            "-purpose",
            "sslclient",
            "-untrusted",
            &cert,
            &cert,
        ])?;
        if verify(&["openssl", "x509", "-in", &cert, "-pubkey", "-noout"])?
            != verify(&[
                "openssl",
                "pkey",
                "-in",
                &format!("{keys}/client.key"),
                "-passin",
                "pass:",
                "-pubout",
            ])?
        {
            return Err(err);
        }
        Ok(())
    }
}

// v3.6.1 removed the hardcoded API 1.24 request. Do not lower the daemon minimum.
fn negotiates_docker_api(version: &str) -> bool {
    let Some(value) = version.lines().find_map(|s| s.strip_prefix("Version:")) else {
        return false;
    };
    let mut parts = value.trim().trim_start_matches('v').split('.');
    let mut number = || parts.next().and_then(|s| s.parse::<u32>().ok());
    matches!((number(),number(),number()), (Some(3),Some(minor),Some(patch)) if (minor,patch)>=(6,1))
        && parts.next().is_none()
}

#[cfg(test)]
mod tests;
