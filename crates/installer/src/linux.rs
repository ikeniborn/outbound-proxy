//! Linux Engine ingress and the marked, pin-checked systemd boot helper.
use crate::{
    array,
    preflight::{check, lan_scope},
    string, Config, DeployError, Deployment, Host, Platform, Result,
};
use ipnet::Ipv4Net;
use serde_json::Value;

pub const STATE: &str = "/var/lib/outbound-proxy-deployment";
const UNIT_PATH: &str = "/etc/systemd/system/outbound-proxy-lan.service";
const UNIT: &str = "outbound-proxy-lan.service";
const TABLE: &str = "outbound_proxy_deploy";
const HOLD: &str = "outbound_proxy_gateway";
const FOREIGN: DeployError = DeployError("Refusing to replace independently owned LAN boot files.");

#[cfg(unix)]
pub(crate) fn write_unit(content: Option<&str>) -> Result<()> {
    use std::{fs, io::Write, os::unix::fs::PermissionsExt, path::Path};
    let parent = Path::new(UNIT_PATH).parent().unwrap();
    if let Some(data) = content {
        let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o644))?;
        tmp.write_all(data.as_bytes())?;
        tmp.as_file().sync_all()?;
        tmp.persist(UNIT_PATH).map_err(|e| e.error)?;
    } else {
        fs::remove_file(UNIT_PATH)?;
    }
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}
#[cfg(not(unix))]
pub(crate) fn write_unit(_: Option<&str>) -> Result<()> {
    Err(FOREIGN)
}

fn nft(config: &Config, owner: &str) -> Result<String> {
    check(config)?;
    let (address, subnet) = lan_scope(config)?;
    let subnet = if subnet.prefix_len() == 32 {
        subnet.addr().to_string()
    } else {
        subnet.to_string()
    };
    let interface = config
        .interface
        .as_deref()
        .filter(|s| valid_interface(s))
        .ok_or(DeployError("Invalid Linux LAN interface."))?;
    let port = config.port;
    Ok(format!(
        r#"table ip {TABLE} {{
 comment "{owner}"
 chain ingress_guard {{
  type filter hook prerouting priority -300; policy accept;
  ip daddr 172.29.240.2 tcp dport {{ 18888, 18890 }} drop
  ip daddr {address} tcp dport {port} iifname != "{interface}" drop
  ip daddr {address} tcp dport {port} ip saddr != {subnet} drop
 }}
 chain publish {{
  type nat hook prerouting priority -101; policy accept;
  iifname "{interface}" ip saddr {subnet} ip daddr {address} tcp dport {port} dnat to 172.29.240.2:18888
 }}
}}
"#
    ))
}

// Keep the trial hold separate from the LAN rules withdrawn at boot.
// Filter before Docker DNAT for remote, container and locally generated traffic.
fn hold(config: &Config, owner: &str) -> Result<String> {
    use crate::gateway::GATEWAY_IP;
    check(config)?;
    let wg = config
        .gateway
        .as_ref()
        .ok_or(DeployError("Missing gateway settings."))?;
    let bind = wg.bind;
    let port = wg.port;
    Ok(format!(
        r#"table ip {HOLD} {{
 comment "{owner}"
 chain ingress_guard {{
  type filter hook prerouting priority -300; policy accept;
  ip daddr {bind} udp dport {port} drop
  ip daddr {GATEWAY_IP} udp dport {port} drop
 }}
 chain local_guard {{
  type filter hook output priority -300; policy accept;
  ip daddr {bind} udp dport {port} drop
  ip daddr {GATEWAY_IP} udp dport {port} drop
 }}
}}
"#
    ))
}

fn valid_interface(name: &str) -> bool {
    (1..=15).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
}
impl Host<'_> {
    pub(crate) fn linux_interface(&self, config: &Config) -> Result<String> {
        self.boot_socket()?;
        let (ip, sources) = lan_scope(config)?;
        let links: Value =
            serde_json::from_str(&self.run(&["ip", "-j", "-4", "address", "show", "up"])?)?;
        let invalid =
            DeployError("The LAN address and CIDR must belong to one active Linux interface.");
        let mut found = None;
        for link in array(&links)? {
            for addr in array(&link["addr_info"])? {
                if addr["local"] != ip.to_string() {
                    continue;
                }
                let name = string(&link["ifname"])?;
                let prefix = addr["prefixlen"]
                    .as_u64()
                    .filter(|p| *p <= 32)
                    .ok_or(invalid)?;
                let attached = Ipv4Net::new(ip, prefix as u8).map_err(|_| invalid)?;
                if !valid_interface(name) || !attached.contains(&sources) || found.is_some() {
                    return Err(invalid);
                }
                found = Some(name.to_string());
            }
        }
        if self
            .runner
            .system_file("/proc/sys/net/ipv4/ip_forward")?
            .as_deref()
            .map(str::trim)
            != Some("1")
        {
            return Err(DeployError("IPv4 forwarding is disabled."));
        }
        found.ok_or(invalid)
    }

    fn table_exists(&self, table: &str) -> Result<bool> {
        let tables: Value = serde_json::from_str(&self.run(&["nft", "-j", "list", "tables"])?)?;
        let selected = |t: &Value| t["table"]["family"] == "ip" && t["table"]["name"] == table;
        if !array(&tables["nftables"])?.iter().any(selected) {
            return Ok(false);
        }
        let live: Value =
            serde_json::from_str(&self.run(&["nft", "-j", "list", "table", "ip", table])?)?;
        if !array(&live["nftables"])?
            .iter()
            .any(|t| selected(t) && t["table"]["comment"] == self.owner)
        {
            return Err(DeployError(
                "The nftables table belongs to another installation.",
            ));
        }
        Ok(true)
    }

    fn nft_batch(&self, table: &str, desired: &str) -> Result<String> {
        let mut batch = String::new();
        if self.table_exists(table)? {
            batch.push_str(&format!("delete table ip {table}\n"));
        }
        batch.push_str(desired);
        if !batch.is_empty() {
            self.runner.run(&["nft", "-c", "-f", "-"], &batch, &[])?;
        }
        Ok(batch)
    }

    fn set_rules(&self, table: &str, desired: &str) -> Result<()> {
        let batch = self.nft_batch(table, desired)?;
        if batch.is_empty() {
            return Ok(());
        }
        self.runner.run(&["nft", "-f", "-"], &batch, &[])?;
        if desired.is_empty() {
            if self.table_exists(table)? {
                return Err(DeployError("The deployment rules are still active."));
            }
        } else {
            let live = self.run(&["nft", "-n", "-y", "list", "table", "ip", table]);
            if !live.is_ok_and(|s| s.split_whitespace().eq(desired.split_whitespace())) {
                if table == TABLE {
                    self.linux_policy(None)?;
                }
                return Err(DeployError(
                    "Installed nftables rules differ from the requested policy.",
                ));
            }
        }
        Ok(())
    }

    pub fn linux_policy(&self, config: Option<&Config>) -> Result<()> {
        self.set_rules(
            TABLE,
            &config
                .map(|c| nft(c, self.owner))
                .transpose()?
                .unwrap_or_default(),
        )
    }

    pub(crate) fn gateway_hold(&self, config: Option<&Config>) -> Result<()> {
        self.set_rules(
            HOLD,
            &config
                .map(|c| hold(c, self.owner))
                .transpose()?
                .unwrap_or_default(),
        )
    }

    fn boot_files(&self, enabled: bool) -> Result<(bool, bool, Option<String>)> {
        if enabled {
            self.boot_socket()?;
        }
        let marker = format!("# outbound-proxy deployment {}", self.owner);
        let owned = |path: &str| match self.runner.system_file(path)? {
            None => Ok(false),
            Some(text) if text.lines().next() == Some(&marker) => Ok(true),
            _ => Err(FOREIGN),
        };
        let installed = owned(UNIT_PATH)?;
        let legacy = owned(&format!("{STATE}/restore-lan.py"))?;
        if enabled
            && !installed
            && self.run(&["systemctl", "show", "--property=LoadState", "--value", UNIT])?
                != "not-found"
        {
            return Err(FOREIGN);
        }
        if installed
            && !self
                .run(&[
                    "systemctl",
                    "show",
                    "--property=DropInPaths",
                    "--value",
                    UNIT,
                ])?
                .is_empty()
        {
            return Err(FOREIGN);
        }
        let cache = if enabled {
            let pin = self.runner.var("OP_INSTALLER_SHA256").ok_or(FOREIGN)?;
            crate::compose::object_id(&pin)?;
            let cache = format!("{STATE}/installer-{pin}");
            let hash = format!("{cache}/installer.sha256");
            let manifest = self.runner.system_file(&hash)?.ok_or(FOREIGN)?;
            if manifest != format!("{pin}  {cache}/installer\n") {
                return Err(FOREIGN);
            }
            self.run(&[
                "/usr/bin/sha256sum",
                "--strict",
                "--check",
                "--status",
                &hash,
            ])?;
            Some(cache)
        } else {
            None
        };
        Ok((installed, legacy, cache))
    }

    pub(crate) fn linux_preflight(&self, config: Option<&Config>) -> Result<()> {
        let lan = config
            .filter(|c| c.lan.is_some())
            .map(|c| nft(c, self.owner))
            .transpose()?
            .unwrap_or_default();
        self.nft_batch(TABLE, &lan)?;
        if let Some(model) = config.filter(|c| c.gateway.is_some()) {
            self.nft_batch(HOLD, &hold(model, self.owner)?)?;
        }
        self.boot_files(config.is_some())?;
        Ok(())
    }

    pub fn linux_boot(&self, config: Option<&Config>) -> Result<()> {
        let enabled = config.is_some_and(|c| c.lan.is_some() || c.gateway.is_some());
        let (installed, legacy, cache) = self.boot_files(enabled)?;
        // The hardened boot helper cannot rewrite system units. Keep its verified
        // unit until the next regular deployment or removal.
        if self.restoring {
            return Ok(());
        }
        if let Some(cache) = cache {
            let text = format!(
                "# outbound-proxy deployment {}
[Unit]
Description=Restore Outbound Proxy LAN access
Wants=network-online.target docker.service
After=network-online.target nftables.service docker.service
[Service]
Type=oneshot
Environment=HOME={STATE}
Environment=DOCKER_CONFIG={STATE}/.docker
Environment=DOCKER_CONTEXT=\nEnvironment=DOCKER_HOST={}
Environment=OP_UTILITY_IMAGE={}
Environment=OP_INSTALLER_SHA256={}
ExecStartPre=/usr/bin/sha256sum --strict --check --status {cache}/installer.sha256
ExecStart={cache}/installer restore-lan
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_NET_ADMIN
ProtectSystem=strict
ReadWritePaths={STATE}
PrivateTmp=yes
ProtectHome=yes
[Install]
WantedBy=multi-user.target
",
                self.owner,
                self.endpoint,
                self.utility,
                cache
                    .strip_prefix(&format!("{STATE}/installer-"))
                    .ok_or(FOREIGN)?
            );
            self.runner.write_unit(Some(&text))?;
            self.run(&["systemctl", "daemon-reload"])?;
            if self.run(&[
                "systemctl",
                "show",
                "--property=FragmentPath",
                "--value",
                UNIT,
            ])? != UNIT_PATH
                || !self
                    .run(&[
                        "systemctl",
                        "show",
                        "--property=DropInPaths",
                        "--value",
                        UNIT,
                    ])?
                    .is_empty()
                || self.runner.system_file(UNIT_PATH)?.as_ref() != Some(&text)
            {
                return Err(FOREIGN);
            }
            self.run(&["systemctl", "enable", UNIT])?;
            self.run(&["systemctl", "is-enabled", "--quiet", UNIT])?;
        } else if installed {
            self.run(&["systemctl", "disable", UNIT])?;
            self.runner.write_unit(None)?;
            self.run(&["systemctl", "daemon-reload"])?;
        }
        if legacy {
            self.run(&["/bin/rm", "--", &format!("{STATE}/restore-lan.py")])?;
        }
        Ok(())
    }

    /// The caller holds the deployment lock. Verify the running service and any enabled
    /// HTTPS route against the saved configuration before restoring LAN.
    /// The verifier returns the committed forwarding preference.
    pub fn restore_boot(
        &self,
        record: &Deployment,
        verify: impl FnOnce(&Config, &str) -> Result<bool>,
    ) -> Result<()> {
        if self.platform != Platform::Linux || record.owner != self.owner {
            return Err(DeployError("Invalid boot recovery owner or backend."));
        }
        if let Err(error) = self.linux_policy(None).and_then(|_| self.ownership()) {
            self.stop_publisher()?;
            return Err(error);
        }
        if record.pending.is_some() {
            return Err(DeployError("Deployment recovery is pending."));
        }
        let Some(config) = record
            .active
            .as_ref()
            .filter(|c| c.lan.is_some() || c.gateway.is_some())
        else {
            return Ok(());
        };
        if config.lan.is_some() && config.interface.is_none() {
            return Err(DeployError("Missing saved Linux interface."));
        }
        let coverage = self.gateway_coverage(config).and_then(|_| {
            if config.gateway.is_some() {
                let receipt = record
                    .gateway_volume
                    .as_ref()
                    .ok_or(DeployError("Missing gateway identity."))?;
                crate::gateway_backup::check_volume(self, receipt)?;
            }
            Ok(())
        });
        if coverage.is_err() {
            self.stop_gateway()?;
        }
        self.mapping(&mut config.clone(), Some(config))?;
        let (proxy, gateway) = match self
            .routes(config.clients)
            .and_then(|_| self.proxy_endpoints(config))
        {
            Ok(services) => services,
            Err(error) => {
                self.stop_publisher()?;
                return Err(error);
            }
        };
        let enabled = verify(config, &proxy);
        let gateway_result = coverage.and_then(|_| {
            if config.gateway.is_some() {
                // Only a verified, enabled catalog reaches the external HTTPS probe.
                // Its failure still blocks LAN restoration below.
                let enabled = match enabled {
                    Err(crate::deploy::ROUTE) => true,
                    other => other?,
                };
                if !self.gateway_running(config, gateway.as_deref())? {
                    return Err(DeployError("The WireGuard service is stopped."));
                }
                self.verify_gateway_ready(config, &self.session()?, None, enabled)?;
            }
            Ok(())
        });
        if coverage.is_ok() && gateway_result.is_err() {
            self.stop_gateway()?;
        }
        enabled?;
        if let Err(error) = self.linux_policy(config.lan.as_ref().map(|_| config)) {
            self.stop_publisher()?;
            return Err(error);
        }
        gateway_result
    }
}

/// Call under the deployment lock before connecting to Docker on boot.
/// Withdrawal must work with a missing engine, cached utility image or Compose plugin.
pub fn withdraw_boot(runner: &dyn crate::Runner, owner: &str) -> Result<()> {
    if !crate::valid_owner(owner) {
        return Err(FOREIGN);
    }
    let offline = Host {
        runner,
        platform: Platform::Linux,
        owner,
        utility: "",
        standalone: false,
        restoring: true,
        endpoint: String::new(),
    };
    offline.linux_policy(None)
}

impl Host<'_> {
    fn boot_socket(&self) -> Result<()> {
        let invalid = DeployError(
            "Linux LAN needs a local Docker socket accessible to the hardened boot service.",
        );
        let path = self.endpoint.strip_prefix("unix://").ok_or(invalid)?;
        let safe = |path: &str| {
            path.starts_with('/')
                && path.split('/').skip(1).all(|part| {
                    !matches!(part, "" | "." | "..")
                        && part
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
                })
                && ![
                    "/root/",
                    "/home/",
                    "/run/user/",
                    "/var/run/user/",
                    "/tmp/",
                    "/var/tmp/",
                ]
                .iter()
                .any(|d| path.starts_with(d))
        };
        if !safe(path) || !safe(&self.runner.socket_path(path)?) {
            return Err(invalid);
        }
        Ok(())
    }
}
