//! Docker Desktop uses the signed-in operator. Elevate only PF operations.
use crate::{
    preflight::{check, lan_scope},
    Config, DeployError, Host, Result,
};
use ipnet::Ipv4Net;
use serde_json::{json, Value};
use std::net::Ipv4Addr;

const PF: &[&str] = &["/usr/bin/sudo", "--", "/sbin/pfctl"];
const FOREIGN: DeployError = DeployError("Unrecognized PF translation or boot fragment.");
const HOOK: DeployError =
    DeployError("PF needs the active outbound-proxy redirect hook on the LAN interface.");

fn valid_interface(name: &str) -> bool {
    (1..=15).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

fn rule(config: &Config) -> Result<String> {
    check(config)?;
    let (ip, sources) = lan_scope(config)?;
    let port = config.port;
    let interface = config
        .interface
        .as_deref()
        .filter(|s| valid_interface(s))
        .ok_or(HOOK)?;
    Ok(format!("rdr on {interface} inet proto tcp from {sources} to {ip} port {port} -> 127.0.0.1 port {port}"))
}

fn canonical(text: &str) -> String {
    text.replace("port = ", "port ")
        .replace("/32 ", " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn allowed(text: &str, config: Option<&Config>, known: &[&Config]) -> Result<()> {
    if text.trim().is_empty() {
        return Ok(());
    }
    for candidate in config
        .into_iter()
        .chain(known.iter().copied())
        .filter(|c| c.lan.is_some())
    {
        if canonical(&rule(candidate)?) == canonical(text) {
            return Ok(());
        }
    }
    Err(FOREIGN)
}

impl Host<'_> {
    pub fn anchor(&self) -> String {
        format!("outbound-proxy/{}", self.owner)
    }

    pub(crate) fn mac_routes(&self) -> Result<Value> {
        let raw = self.run(&["/usr/sbin/netstat", "-nr", "-f", "inet"])?;
        let mut routes = Vec::new();
        let mut header = false;
        for line in raw.lines() {
            let Some(dest) = line.split_whitespace().next() else {
                continue;
            };
            if dest == "Destination" {
                header = true;
                continue;
            }
            if !header || dest == "default" {
                continue;
            }
            let dest = dest.split('%').next().unwrap();
            let (addr, prefix) = dest
                .split_once('/')
                .map_or((dest, None), |(a, b)| (a, Some(b)));
            let mut fields: Vec<_> = addr.split('.').collect();
            let default = (fields.len() * 8).to_string();
            if fields.len() > 4 {
                return Err(DeployError("Invalid macOS IPv4 route."));
            }
            fields.resize(4, "0");
            routes
                .push(json!({"dst":format!("{}/{}",fields.join("."),prefix.unwrap_or(&default))}));
        }
        if !header {
            return Err(DeployError("Missing macOS routing table."));
        }
        Ok(Value::Array(routes))
    }

    pub(crate) fn mac_interface(&self, config: &Config) -> Result<String> {
        let (ip, sources) = lan_scope(config)?;
        let invalid =
            DeployError("Select an active macOS interface containing the LAN address and CIDR.");
        let raw = self.run(&["/sbin/ifconfig", "-a"])?;
        let mut found = None;
        let mut lines = raw.lines().peekable();
        while let Some(header) = lines.next() {
            let Some((name, flags)) = header.split_once(": flags=") else {
                continue;
            };
            let mut active = false;
            let mut attached = false;
            while let Some(line) = lines.next_if(|line| line.starts_with(char::is_whitespace)) {
                active |= line.trim() == "status: active";
                let fields: Vec<_> = line.split_whitespace().collect();
                if let ["inet", addr, "netmask", mask, ..] = fields.as_slice() {
                    if *addr != ip.to_string() {
                        continue;
                    }
                    let mask = u32::from_str_radix(mask.strip_prefix("0x").ok_or(invalid)?, 16)
                        .map_err(|_| invalid)?;
                    attached = Ipv4Net::with_netmask(ip, Ipv4Addr::from(mask))
                        .map_err(|_| invalid)?
                        .contains(&sources);
                }
            }
            if active
                && attached
                && valid_interface(name)
                && flags.split(['<', '>', ',']).any(|s| s == "UP")
            {
                if found.is_some() {
                    return Err(invalid);
                }
                found = Some(name.to_string());
            }
        }
        let name = found.ok_or(invalid)?;
        self.hook(&name)?;
        Ok(name)
    }

    fn pf(&self, args: &[&str], input: &str) -> Result<String> {
        self.runner.run(&[PF, args].concat(), input, &[])
    }

    fn hook(&self, interface: &str) -> Result<()> {
        if !valid_interface(interface)
            || !self
                .pf(&["-s", "info"], "")?
                .lines()
                .any(|l| l.split_whitespace().take(2).eq(["Status:", "Enabled"]))
        {
            return Err(HOOK);
        }
        let status = self.pf(&["-i", interface, "-v", "-s", "Interfaces"], "")?;
        if !status
            .lines()
            .any(|l| l.split_whitespace().next() == Some(interface))
            || status
                .to_ascii_lowercase()
                .split(|c: char| !c.is_ascii_alphanumeric())
                .any(|s| s == "skip")
        {
            return Err(HOOK);
        }
        if !self.pf(&["-s", "nat"], "")?.lines().any(|l| {
            matches!(
                l.trim(),
                "rdr-anchor \"outbound-proxy/*\"" | "rdr-anchor \"outbound-proxy/*\" all"
            )
        }) {
            return Err(HOOK);
        }
        Ok(())
    }

    fn live(&self) -> Result<String> {
        let name = self.anchor();
        if self
            .pf(&["-v", "-s", "Anchors"], "")?
            .lines()
            .any(|l| l.trim() == name)
        {
            self.pf(&["-a", &name, "-s", "nat"], "")
        } else {
            Ok(String::new())
        }
    }

    fn fragment(
        &self,
        config: Option<&Config>,
        known: &[&Config],
    ) -> Result<Option<(String, String)>> {
        let path = format!("/etc/pf.anchors/outbound-proxy-{}", self.owner);
        let Some(old) = self.runner.system_file(&path)? else {
            return Ok(None);
        };
        let name = self.anchor();
        let marker = format!("# {name}");
        let mut lines = old.lines();
        if lines.next() != Some(&marker) {
            return Err(FOREIGN);
        }
        allowed(&lines.collect::<Vec<_>>().join(" "), config, known)?;
        let mut text = format!("{marker}\n");
        if let Some(config) = config {
            let load = format!("load anchor \"{name}\" from \"{path}\"");
            if !self
                .runner
                .system_file("/etc/pf.conf")?
                .is_some_and(|s| s.lines().any(|l| l.trim() == load))
            {
                return Err(DeployError("Missing private PF fragment load declaration."));
            }
            text.push_str(&rule(config)?);
            text.push('\n');
        }
        Ok((old != text).then_some((path, text)))
    }

    pub(crate) fn mac_preflight(&self, config: Option<&Config>, known: &[&Config]) -> Result<()> {
        if config.is_none() && !known.iter().any(|c| c.lan.is_some()) {
            return Ok(());
        }
        self.fragment(config, known)?;
        allowed(&self.live()?, config, known)?;
        if let Some(config) = config {
            self.pf(
                &["-a", &self.anchor(), "-N", "-n", "-f", "-"],
                &format!("{}\n", rule(config)?),
            )?;
        }
        Ok(())
    }

    fn replace_translation(&self, config: Option<&Config>, known: &[&Config]) -> Result<()> {
        if config.is_none() && !known.iter().any(|c| c.lan.is_some()) {
            return Ok(());
        }
        let desired = config.map(rule).transpose()?.unwrap_or_default();
        if let Some(config) = config {
            self.hook(config.interface.as_deref().ok_or(HOOK)?)?;
        }
        let live = self.live()?;
        allowed(&live, config, known)?;
        if canonical(&live) == canonical(&desired) {
            return Ok(());
        }
        let name = self.anchor();
        let data = format!("{desired}\n");
        self.pf(&["-a", &name, "-N", "-n", "-f", "-"], &data)?;
        self.pf(&["-a", &name, "-N", "-f", "-"], &data)?;
        let observed = self.live()?;
        if canonical(&observed) != canonical(&desired) {
            return Err(DeployError("Cannot verify the active PF translation."));
        }
        Ok(())
    }

    pub fn mac_policy(&self, config: Option<&Config>, known: &[&Config]) -> Result<()> {
        let result = self.replace_translation(config, known);
        if let (Err(_), Some(target)) = (&result, config) {
            let mut candidates = known.to_vec();
            candidates.push(target);
            self.mac_withdraw(&candidates)?;
        }
        result
    }

    pub(crate) fn mac_withdraw(&self, known: &[&Config]) -> Result<()> {
        // A failed load or readback does not establish ownership. Read the anchor
        // again before clearing it. Preserve unknown translations and stop our listener.
        let withdrawn = self
            .mac_preflight(None, known)
            .and_then(|_| self.mac_boot(None, known))
            .and_then(|_| self.replace_translation(None, known));
        if withdrawn.is_err() {
            self.stop_publisher()?;
        }
        withdrawn
    }

    pub fn mac_boot(&self, config: Option<&Config>, known: &[&Config]) -> Result<()> {
        let Some((path, text)) = self.fragment(config, known)? else {
            return Ok(());
        };
        let stage = format!("{path}.{}", crate::uuid()?);
        let install = || -> Result<()> {
            self.runner
                .run(&["/usr/bin/sudo", "--", "/usr/bin/tee", &stage], &text, &[])?;
            self.run(&["/usr/bin/sudo", "--", "/bin/chmod", "0644", &stage])?;
            self.run(&["/usr/bin/sudo", "--", "/bin/mv", "-f", &stage, &path])?;
            if self.runner.system_file(&path)?.as_ref() != Some(&text) {
                return Err(FOREIGN);
            }
            Ok(())
        };
        let result = install();
        if result.is_err() {
            self.run(&["/usr/bin/sudo", "--", "/bin/rm", "-f", &stage])?;
        }
        result
    }
}
