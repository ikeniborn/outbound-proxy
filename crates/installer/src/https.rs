//! Opt-in native Linux HTTPS ingress. Only public settings and mount paths enter the journal.
mod traefik;

use crate::{
    array, compose::object_id, preflight::RESTRICTED, string, Config, DeployError, Host, Platform,
    Result, Runner, System,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{net::Ipv4Addr, path::Path};
use traefik::Traefik;

const INVALID: DeployError = DeployError(
    "Invalid HTTPS configuration. Check the addresses, ports, names and private directories.",
);
const MISMATCH: DeployError = DeployError("The live HTTPS ingress differs from the deployment.");
const NETWORK: &str = "outbound-proxy-https";
const BACKEND: &str = "172.29.243.2";
const EDGE: &str = "172.29.243.3";
const PASSWORD: &str = "/run/op-password";
const DEVICE: &str = "/run/op-device";
const ACCOUNTS: &str = "/run/op-accounts";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HttpsConfig {
    password_dir: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    accounts_dir: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_dir: Option<String>,
    ingress: Ingress,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "mode", rename_all = "lowercase", deny_unknown_fields)]
enum Ingress {
    Standalone {
        bind: Ipv4Addr,
        password_port: u16,
        #[serde(skip_serializing_if = "Option::is_none")]
        device_port: Option<u16>,
    },
    Traefik(Traefik),
}

pub(crate) fn read_config(path: &str) -> Result<HttpsConfig> {
    if !cfg!(target_os = "linux") || !Path::new(path).is_absolute() {
        return Err(INVALID);
    }
    let text = System.system_file(path)?.ok_or(INVALID)?;
    serde_json::from_str(&text).map_err(|_| INVALID)
}

// Keep user paths literal through Compose interpolation and Docker mount parsing.
fn path_ok(path: &str) -> bool {
    path.starts_with('/')
        && path[1..].split('/').all(|part| {
            !matches!(part, "" | "." | "..")
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        })
}

impl HttpsConfig {
    pub(crate) fn check(&self, port: u16) -> Result<()> {
        let mut paths = vec![&self.password_dir];
        paths.extend(&self.accounts_dir);
        paths.extend(&self.device_dir);
        let devices = self.device_dir.is_some();
        match &self.ingress {
            Ingress::Standalone {
                bind,
                password_port,
                device_port,
            } => {
                if matches!(bind.octets()[0], 0 | 224..=255)
                    || bind.is_link_local()
                    || device_port.is_some() != devices
                    || *device_port == Some(*password_port)
                    || self
                        .ports()
                        .iter()
                        .any(|(_, _, p)| [0, 18889, 18890, port].contains(p))
                {
                    return Err(INVALID);
                }
            }
            Ingress::Traefik(edge) => {
                edge.check(devices)?;
                paths.extend(&edge.dynamic_dir);
            }
        }
        for (i, p) in paths.iter().enumerate() {
            if !path_ok(p)
                || paths
                    .iter()
                    .enumerate()
                    .any(|(j, q)| i != j && Path::new(p).starts_with(q))
            {
                return Err(INVALID);
            }
        }
        Ok(())
    }

    fn ports(&self) -> Vec<(Ipv4Addr, u16, u16)> {
        let Ingress::Standalone {
            bind,
            password_port,
            device_port,
        } = self.ingress
        else {
            return Vec::new();
        };
        let mut ports = vec![(bind, 18444, password_port)];
        ports.extend(device_port.map(|port| (bind, 18443, port)));
        ports
    }

    fn edge(&self) -> Option<&Traefik> {
        match &self.ingress {
            Ingress::Traefik(edge) => Some(edge),
            _ => None,
        }
    }

    fn mounts(&self) -> Vec<(&str, &str, bool)> {
        let mut mounts = vec![(self.password_dir.as_str(), PASSWORD, false)];
        mounts.extend(self.device_dir.as_deref().map(|dir| (dir, DEVICE, false)));
        mounts.extend(
            self.accounts_dir
                .as_deref()
                .map(|dir| (dir, ACCOUNTS, true)),
        );
        mounts
    }

    fn environment(&self) -> Vec<(&'static str, &'static str)> {
        let mut env = vec![("OP_PASSWORD_DIR", PASSWORD)];
        if self.accounts_dir.is_some() {
            env.push(("OP_PASSWORD_ACCOUNTS_DIR", ACCOUNTS));
        }
        if self.device_dir.is_some() {
            env.push(("OP_SECURE_DIR", DEVICE));
        }
        if self.edge().is_some() {
            env.extend([("OP_HTTPS_BACKEND_IP", BACKEND), ("OP_HTTPS_PEER_IP", EDGE)]);
        }
        env
    }

    fn public_addresses(&self) -> Vec<(&'static str, String)> {
        let address = |target, port| match self.edge() {
            Some(edge) => edge.hostname(target).ok().map(|name| format!("{name}:443")),
            None => self
                .ports()
                .into_iter()
                .find(|p| p.1 == port)
                .map(|(ip, _, published)| format!("{ip}:{published}")),
        };
        [
            ("OP_HTTPS_PASSWORD_ADDRESS", address(PASSWORD, 18444)),
            ("OP_HTTPS_DEVICE_ADDRESS", address(DEVICE, 18443)),
        ]
        .into_iter()
        .filter_map(|(key, value)| Some((key, value?)))
        .collect()
    }

    pub(crate) fn overlay(&self, service: &mut Value, networks: &mut Value) {
        for (key, address) in self.public_addresses() {
            service["environment"][key] = json!(address);
        }
        for (key, value) in self.environment() {
            service["environment"][key] = json!(value);
        }
        let mounts = self.mounts().into_iter().map(|(src, dst, writable)| {
            json!({"type":"bind", "source":src, "target":dst,
                   "read_only":!writable, "bind":{"create_host_path":false}})
        });
        if let Some(volumes) = service["volumes"].as_array_mut() {
            volumes.extend(mounts);
        } else {
            service["volumes"] = Value::Array(mounts.collect());
        }
        service["labels"]["traefik.enable"] = json!("false");
        if let Some(edge) = self.edge() {
            networks["https"] = json!({"external":true,"name":NETWORK});
            service["networks"]["https"] = json!({"ipv4_address":BACKEND});
            edge.labels(&mut service["labels"]);
        } else {
            service["ports"] = Value::Array(self.ports().into_iter().map(|(ip, target, port)| {
                json!({"host_ip":ip,"target":target,"published":port.to_string(),"protocol":"tcp"})
            }).collect());
        }
    }

    // Exercise the selected binary and the real identities without a network or catalog volume.
    fn check_material(&self, host: &Host<'_>, image: &str) -> Result<()> {
        let mut args = vec!["docker", "run", "--rm", "--network", "none"];
        args.extend(RESTRICTED);
        args.extend([
            "--env",
            "OP_MANAGEMENT_IP=172.29.240.2",
            "--env",
            "OP_FORWARD_IP=172.29.240.2",
            "--env",
            "OP_FORWARD_SOURCES=127.0.0.1/32",
            "--env",
            "OP_MANAGEMENT_SOURCES=127.0.0.1/32",
        ]);
        let env = self
            .environment()
            .into_iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect::<Vec<_>>();
        let mut mounts = Vec::new();
        for (source, target, _) in self.mounts() {
            protected_dir(Path::new(source), 10001)?;
            // Even the managed store is read-only during candidate validation.
            mounts.push(format!("type=bind,src={source},dst={target},readonly"));
            if target == ACCOUNTS {
                protected_input(source, "accounts.json", 10001)?;
                continue;
            }
            for file in ["server.pem", "server.key"] {
                protected_input(source, file, 10001)?;
            }
            let cert = format!("{source}/server.pem");
            let mut verify = vec![
                "openssl",
                "verify",
                "-partial_chain",
                "-trusted",
                &cert,
                "-purpose",
                "sslserver",
            ];
            if let Some(edge) = self.edge() {
                verify.extend(["-verify_hostname", edge.hostname(target)?]);
            }
            verify.push(&cert);
            host.run(&verify).map_err(|_| {
                DeployError("Check the HTTPS server certificate, validity dates and names.")
            })?;
            if target == DEVICE || self.edge().is_some() {
                protected_input(source, "client-ca.pem", 10001)?;
            }
            protected_input(
                source,
                if target == PASSWORD {
                    "accounts.jsonl"
                } else {
                    "devices.pem"
                },
                10001,
            )?;
        }
        for v in &env {
            args.extend(["--env", v.as_str()]);
        }
        for v in &mounts {
            args.extend(["--mount", v.as_str()]);
        }
        args.extend(["--entrypoint", "/usr/local/bin/proxy", image, "check-https"]);
        // An older image ignores the extra environment variable and checks only
        // the legacy file. It cannot safely claim account management support.
        let expected = if self.accounts_dir.is_some() {
            "https-accounts-v1"
        } else {
            "https-v1"
        };
        if !host.run(&args).is_ok_and(|s| s == expected) {
            return Err(DeployError(
                "HTTPS preflight failed. Check image support, private inputs and TLS identities.",
            ));
        }
        Ok(())
    }
}

#[cfg(unix)]
fn protected_dir(path: &Path, uid: u32) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    for dir in path.ancestors() {
        let m = std::fs::symlink_metadata(dir)?;
        if !m.is_dir()
            || m.uid() != if dir == path { uid } else { 0 }
            || m.mode() & 0o022 != 0
            || dir == path && uid == 10001 && m.mode() & 0o7777 != 0o700
        {
            return Err(DeployError(
                "Use a protected HTTPS directory without symlinks or writable ancestors.",
            ));
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn protected_dir(_: &Path, _: u32) -> Result<()> {
    Err(INVALID)
}

pub(crate) fn mounts(config: &Config, gateway: bool) -> Vec<(&str, &str, bool)> {
    config
        .https
        .as_ref()
        .filter(|_| !gateway)
        .map(HttpsConfig::mounts)
        .unwrap_or_default()
}

pub(crate) fn check_env(
    config: &Config,
    env: &std::collections::HashMap<&str, &str>,
) -> Result<()> {
    // Older installations omit both display addresses. Validate the pair when present.
    let keys = ["OP_HTTPS_PASSWORD_ADDRESS", "OP_HTTPS_DEVICE_ADDRESS"];
    if keys.iter().any(|key| env.contains_key(key)) {
        let addresses = config
            .https
            .as_ref()
            .map(HttpsConfig::public_addresses)
            .unwrap_or_default();
        for key in keys {
            if env.get(key).copied() != addresses.iter().find(|p| p.0 == key).map(|p| p.1.as_str())
            {
                return Err(MISMATCH);
            }
        }
    }
    let expected = config
        .https
        .as_ref()
        .map(HttpsConfig::environment)
        .unwrap_or_default();
    for key in [
        "OP_PASSWORD_DIR",
        "OP_PASSWORD_ACCOUNTS_DIR",
        "OP_SECURE_DIR",
        "OP_HTTPS_BACKEND_IP",
        "OP_HTTPS_PEER_IP",
    ] {
        if env.get(key).copied() != expected.iter().find(|p| p.0 == key).map(|p| p.1) {
            return Err(MISMATCH);
        }
    }
    Ok(())
}

pub(crate) fn check_live(config: &Config, container: &Value) -> Result<(usize, usize)> {
    let Some(https) = &config.https else {
        return Ok((0, 0));
    };
    let mut labels = json!({"traefik.enable":"false"});
    let live = &container["NetworkSettings"];
    if let Some(edge) = https.edge() {
        if live["Networks"][NETWORK]["IPAddress"] != BACKEND {
            return Err(MISMATCH);
        }
        edge.labels(&mut labels);
    }
    let actual = container["Config"]["Labels"].as_object().ok_or(MISMATCH)?;
    if labels
        .as_object()
        .unwrap()
        .iter()
        .any(|(key, value)| actual.get(key) != Some(value))
        || actual.keys().any(|key| {
            key.to_ascii_lowercase().starts_with("traefik.") && labels.get(key).is_none()
        })
    {
        return Err(MISMATCH);
    }
    let ports = https.ports();
    for (ip, target, port) in &ports {
        if live["Ports"][format!("{target}/tcp")]
            != json!([{"HostIp":ip,"HostPort":port.to_string()}])
        {
            return Err(MISMATCH);
        }
    }
    Ok((usize::from(https.edge().is_some()), ports.len()))
}

fn edge(config: &Config) -> Option<&Traefik> {
    config.https.as_ref()?.edge()
}

pub(crate) fn check_removal(config: &Config, owner: &str) -> Result<()> {
    if let Some(edge) = edge(config) {
        edge.check_owned(owner)?;
    }
    Ok(())
}

pub(crate) fn manual_routes(config: &Config) -> Option<Value> {
    edge(config)?.manual_routes()
}

// Older installers parse every entry, including the inactive settings.
// Across images, only assume support for the fields used by the target.
pub(crate) fn rollback_history_compatible(current: &Config, target: &Config) -> bool {
    if current.image == target.image {
        return true;
    }
    match (&current.https, &target.https) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(from), Some(to)) => from.accounts_dir.is_none() || to.accounts_dir.is_some(),
    }
}

impl Host<'_> {
    pub(crate) fn https_preflight(&self, config: &Config, active: Option<&Config>) -> Result<()> {
        let old = active.and_then(edge);
        if let Some(old) = old {
            old.check_owned(self.owner)?;
        }
        let Some(https) = &config.https else {
            return Ok(());
        };
        if self.platform != Platform::Linux {
            return Err(DeployError("HTTPS requires native Linux Docker Engine."));
        }
        self.https_ports(https, active)?;
        https.check_material(self, &config.image)?;
        if let Some(edge) = https.edge() {
            edge.preflight(self, old, https)?;
        }
        Ok(())
    }

    // Docker can reserve ports through NAT without opening a listening socket.
    fn https_ports(&self, https: &HttpsConfig, active: Option<&Config>) -> Result<()> {
        let ports = https.ports();
        if ports.is_empty() {
            return Ok(());
        }
        let current = active
            .and_then(|c| c.https.as_ref())
            .map(HttpsConfig::ports)
            .unwrap_or_default();
        for &(ip, _, port) in &ports {
            if !current.iter().any(|(addr, _, p)| *addr == ip && *p == port) {
                self.runner.available(ip, port)?;
            }
        }
        let proxy = self.services()?.proxy;
        for id in self.run(&["docker", "ps", "-q", "--no-trunc"])?.lines() {
            if Some(id) == proxy.as_deref() {
                continue;
            }
            let published: Value = serde_json::from_str(&self.run(&[
                "docker",
                "inspect",
                "--format",
                "{{json .NetworkSettings.Ports}}",
                object_id(id)?,
            ])?)?;
            if published.is_null() {
                continue;
            }
            for (key, bindings) in published.as_object().ok_or(MISMATCH)? {
                if !key.ends_with("/tcp") || bindings.is_null() {
                    continue;
                }
                for entry in array(bindings)? {
                    let ip = string(&entry["HostIp"])?
                        .parse::<std::net::IpAddr>()
                        .map_err(|_| MISMATCH)?;
                    let port = string(&entry["HostPort"])?
                        .parse::<u16>()
                        .map_err(|_| MISMATCH)?;
                    if ports
                        .iter()
                        .any(|(bind, _, p)| *p == port && (ip.is_unspecified() || ip == *bind))
                    {
                        return Err(DeployError(
                            "Docker already publishes the requested HTTPS port.",
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    pub(crate) fn publish_https(&self, config: &Config, before_start: bool) -> Result<()> {
        if let Some(edge) = edge(config) {
            edge.publish(self, before_start)?;
        }
        Ok(())
    }

    // A provider can still serve the old router after the file rename succeeds.
    // Probe only local addresses. Never send a credential or resolve a destination.
    pub(crate) fn verify_https(&self, config: &Config) -> Result<()> {
        let Some(https) = &config.https else {
            return Ok(());
        };
        let mut args = vec![
            "timeout",
            "3",
            "openssl",
            "s_client",
            "-quiet",
            "-verify_return_error",
            "-ignore_unexpected_eof",
            "-alpn",
            "h2,http/1.1",
            "-connect",
        ];
        let address;
        let chain;
        match &https.ingress {
            Ingress::Standalone {
                bind,
                password_port,
                ..
            } => {
                address = format!("{bind}:{password_port}");
                chain = format!("{}/server.pem", https.password_dir);
                args.extend([address.as_str(), "-partial_chain", "-verifyCAfile", &chain]);
            }
            Ingress::Traefik(edge) => {
                let Some(host) = edge.managed_name() else {
                    return Ok(());
                };
                address = format!("{EDGE}:443");
                args.extend([
                    address.as_str(),
                    "-servername",
                    host,
                    "-verify_hostname",
                    host,
                ]);
            }
        }
        let request = "CONNECT probe.invalid:443 HTTP/1.1\r\nHost: probe.invalid:443\r\n\r\n";
        for attempt in 0..10 {
            if attempt != 0 {
                std::thread::sleep(std::time::Duration::from_millis(500));
            }
            if self.runner.run(&args, request, &[]).is_ok_and(|text| {
                text.starts_with("HTTP/1.1 407 ")
                    && text
                        .lines()
                        .any(|line| line.starts_with("Proxy-Authenticate: Basic "))
            }) {
                return Ok(());
            }
        }
        Err(DeployError(
            "The HTTPS password entrance did not return its verified TLS challenge.",
        ))
    }

    pub(crate) fn withdraw_https(&self, configs: &[&Config]) -> Result<()> {
        let known = configs.iter().filter_map(|c| edge(c)).collect::<Vec<_>>();
        for entry in &known {
            entry.withdraw(self.owner, &known)?;
        }
        Ok(())
    }
}

fn protected_input(dir: &str, name: &str, uid: u32) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::symlink_metadata(Path::new(dir).join(name))?;
        let private = name.ends_with(".key") || matches!(name, "accounts.jsonl" | "accounts.json");
        if !m.is_file()
            || m.uid() != uid
            || m.nlink() != 1
            || m.mode() & 0o022 != 0
            || private && m.mode() & 0o077 != 0
        {
            return Err(DeployError(
                "Use protected regular HTTPS inputs without links.",
            ));
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (dir, name, uid);
        Err(INVALID)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_address_check_accepts_legacy_and_rejects_drift() {
        let config: Config = serde_json::from_value(json!({
            "image":format!("sha256:{}", "a".repeat(64)),
            "port":18888, "inventory":false, "clients":false,
            "https":{"password_dir":"/srv/password",
                "ingress":{"mode":"standalone","bind":"192.0.2.10","password_port":443}}
        }))
        .unwrap();
        let mut env = std::collections::HashMap::from([("OP_PASSWORD_DIR", PASSWORD)]);
        assert!(check_env(&config, &env).is_ok());
        env.insert("OP_HTTPS_PASSWORD_ADDRESS", "other.test:443");
        assert!(check_env(&config, &env).is_err());
        env.insert("OP_HTTPS_PASSWORD_ADDRESS", "192.0.2.10:443");
        assert!(check_env(&config, &env).is_ok());
    }

    #[test]
    fn rollback_history_respects_the_https_fields_on_the_target_image() {
        let mut managed: Config = serde_json::from_value(json!({
            "image":format!("sha256:{}", "a".repeat(64)),
            "port":18888, "inventory":false, "clients":false,
            "https":{"password_dir":"/srv/password","accounts_dir":"/srv/accounts",
                "ingress":{"mode":"standalone","bind":"192.0.2.10","password_port":443}}
        }))
        .unwrap();
        let mut legacy = managed.clone();
        legacy.image = format!("sha256:{}", "b".repeat(64));
        legacy.https.as_mut().unwrap().accounts_dir = None;
        let mut plain = legacy.clone();
        plain.image = format!("sha256:{}", "c".repeat(64));
        plain.https = None;

        assert!(!rollback_history_compatible(&managed, &legacy));
        assert!(!rollback_history_compatible(&managed, &plain));
        assert!(!rollback_history_compatible(&legacy, &plain));
        assert!(rollback_history_compatible(&plain, &legacy));
        assert!(rollback_history_compatible(&legacy, &managed));
        managed.image.clone_from(&legacy.image);
        assert!(rollback_history_compatible(&managed, &legacy));
    }
}
