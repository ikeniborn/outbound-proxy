//! Defender rules are local and persistent. Query ActiveStore before releasing the guard.
use crate::{
    array,
    preflight::{check, lan_scope},
    string, Config, DeployError, Host, Result,
};
use ipnet::Ipv4Net;
use serde_json::{json, Value};
use std::net::Ipv4Addr;

const PROFILE: DeployError =
    DeployError("Windows Defender cannot enforce the requested LAN restrictions.");
const CONFLICT: DeployError = DeployError("Deployment firewall rule ownership conflict.");
const ADMIN: &str = r#"
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
"#;
const ADAPTERS: &str = r#"
$rows = @(Get-NetIPAddress -AddressFamily IPv4 -IPAddress $env:OP_ADDR | Where-Object AddressState -eq Preferred | ForEach-Object {
    $adapter = Get-NetAdapter -InterfaceIndex $_.InterfaceIndex
    [pscustomobject]@{name=$adapter.Name; physical=$adapter.HardwareInterface; up=($adapter.Status -eq 'Up');
        preferred=($_.AddressState -eq 'Preferred'); prefix=$_.PrefixLength}
})
ConvertTo-Json -InputObject $rows -Compress
"#;
const ROUTES: &str = r#"
$rows = @(Get-NetRoute -AddressFamily IPv4 | ForEach-Object { [pscustomobject]@{dst=$_.DestinationPrefix} })
ConvertTo-Json -InputObject $rows -Compress
"#;
const PROFILES: &str = r#"
$services = @(Get-CimInstance -ClassName Win32_Service -Filter "Name='BFE' OR Name='MpsSvc'" |
    Where-Object { $_.State -eq 'Running' -and $_.StartMode -eq 'Auto' } | ForEach-Object { $_.Name })
$profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object {
    $skip = @($_.DisabledInterfaceAliases | Where-Object { $_ -eq 'All' -or $env:OP_ALIAS -like $_ })
    if ([string]$_.Enabled -eq 'True' -and [string]$_.AllowLocalFirewallRules -ne 'False' -and
        [string]$_.AllowInboundRules -ne 'False' -and !$skip.Count) { $_.Name }
})
$bypass = @(Get-NetFirewallSecurityFilter -PolicyStore ActiveStore |
    Where-Object { [string]$_.OverrideBlockRules -eq 'True' } | ForEach-Object {
        $_ | Get-NetFirewallRule | Where-Object { [string]$_.Enabled -eq 'True' -and $_.Direction -eq 'Inbound' } |
        ForEach-Object {
            $port = $_ | Get-NetFirewallPortFilter
            $address = $_ | Get-NetFirewallAddressFilter
            [pscustomobject]@{protocol=[string]$port.Protocol; localPort=@($port.LocalPort); local=@($address.LocalAddress)}
        }
    })
ConvertTo-Json -InputObject @{services=$services;profiles=$profiles;bypass=$bypass} -Depth 6 -Compress
"#;
const PUBLISHER: &str = r#"
$rows = @(Get-NetTCPConnection -State Listen |
    Where-Object { $_.LocalPort -eq [int]$env:OP_PORT -and $_.LocalAddress -in @($env:OP_ADDR,'0.0.0.0','::') } |
    ForEach-Object {
        [pscustomobject]@{name=(Get-Process -Id $_.OwningProcess).ProcessName; address=$_.LocalAddress}
    })
ConvertTo-Json -InputObject $rows -Compress
"#;
const OWNED: &str = r#"
$rows = @(Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object Name -in $names |
    ForEach-Object { [pscustomobject]@{name=$_.Name;group=$_.Group} })
ConvertTo-Json -InputObject $rows -Compress
"#;
const EFFECTIVE: &str = r#"
$rows = @(Get-NetFirewallRule -PolicyStore ActiveStore -TracePolicyStore | Where-Object Name -in $names | ForEach-Object {
    $address = $_ | Get-NetFirewallAddressFilter
    $port = $_ | Get-NetFirewallPortFilter
    $adapter = $_ | Get-NetFirewallInterfaceFilter
    $app = $_ | Get-NetFirewallApplicationFilter
    $service = $_ | Get-NetFirewallServiceFilter
    [pscustomobject]@{
        name=$_.Name; group=$_.Group; action=[string]$_.Action; enabled=([string]$_.Enabled -eq 'True')
        primary=[string]$_.PrimaryStatus; enforcement=[string]$_.EnforcementStatus; source=[string]$_.PolicyStoreSourceType
        direction=[string]$_.Direction; profile=[string]$_.Profile
        local=@($address.LocalAddress); remote=@($address.RemoteAddress)
        protocol=[string]$port.Protocol; localPort=@($port.LocalPort); remotePort=@($port.RemotePort)
        alias=@($adapter.InterfaceAlias); program=$app.Program; service=$service.Service
    }
})
ConvertTo-Json -InputObject $rows -Depth 6 -Compress
"#;
const CREATE: &str = r#"
$rule = @{PolicyStore='PersistentStore'; Name=$env:OP_RULE; DisplayName=$env:OP_RULE; Group=$env:OP_GROUP
          Direction='Inbound'; Enabled='True'; Protocol='TCP'; Profile='Any'; Action=$env:OP_ACTION
          LocalAddress=$env:OP_ADDR; LocalPort=$env:OP_PORT; RemoteAddress=$env:OP_REMOTE.Split(',')}
if ($env:OP_ACTION -eq 'Allow') { $rule.InterfaceAlias = $env:OP_ALIAS }
$null = New-NetFirewallRule @rule
"#;
const DELETE: &str = r#"
$rule = @(Get-NetFirewallRule -PolicyStore PersistentStore -Name $env:OP_RULE)
if ($rule.Count -ne 1 -or $rule[0].Group -cne $env:OP_GROUP -or $rule[0].Name -cne $env:OP_RULE) { throw 'Conflict' }
$rule[0] | Remove-NetFirewallRule
"#;

fn interval(text: &str) -> Option<(u32, u32)> {
    let parse = |s: &str| s.parse::<Ipv4Addr>().ok();
    if let Some((a, b)) = text.split_once('-') {
        let a = u32::from(parse(a)?);
        let b = u32::from(parse(b)?);
        return (a <= b).then_some((a, b));
    }
    let net = if let Some((addr, mask)) = text.split_once('/') {
        if mask.contains('.') {
            Ipv4Net::with_netmask(parse(addr)?, parse(mask)?).ok()?
        } else {
            text.parse().ok()?
        }
    } else {
        Ipv4Net::from(parse(text)?)
    };
    Some((net.network().into(), net.broadcast().into()))
}

fn ranges(raw: &Value) -> Result<Vec<(u32, u32)>> {
    let mut keys: Vec<_> = array(raw)?
        .iter()
        .map(|s| interval(string(s)?).ok_or(PROFILE))
        .collect::<Result<_>>()?;
    keys.sort_unstable();
    Ok(keys)
}

fn bypass(rule: &Value, ip: Ipv4Addr, port: u16) -> Result<bool> {
    if !matches!(string(&rule["protocol"])?, "Any" | "TCP" | "6") {
        return Ok(false);
    }
    let ports = array(&rule["localPort"])?;
    let addresses = array(&rule["local"])?;
    if ports.is_empty() || addresses.is_empty() {
        return Err(PROFILE);
    }
    let applies = ports.iter().any(|v| {
        let v = v.as_str().unwrap_or("");
        let (a, b) = v.split_once('-').unwrap_or((v, v));
        match (a.parse::<u16>(), b.parse::<u16>()) {
            (Ok(lo), Ok(hi)) if lo <= hi => (lo..=hi).contains(&port),
            _ => true,
        }
    });
    let ip = u32::from(ip);
    Ok(applies
        && addresses.iter().any(|text| {
            let addr = text.as_str().unwrap_or("");
            !addr.contains(':') && interval(addr).is_none_or(|(a, b)| (a..=b).contains(&ip))
        }))
}

impl Host<'_> {
    // No operator-provided text enters the PowerShell program.
    fn ps(&self, script: &str, env: &[(&str, &str)]) -> Result<String> {
        let program = format!(
            r#"$ErrorActionPreference='Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$names = @("$env:OP_GROUP-guard","$env:OP_GROUP-block","$env:OP_GROUP-allow")
{script}"#
        );
        let group = format!("outbound-proxy-{}", self.owner);
        let mut vars = vec![("OP_GROUP", group.as_str())];
        vars.extend_from_slice(env);
        self.runner.run(
            &[
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                &program,
            ],
            "",
            &vars,
        )
    }
    fn ps_json(&self, script: &str, env: &[(&str, &str)]) -> Result<Value> {
        Ok(serde_json::from_str(&self.ps(script, env)?)?)
    }
    pub(crate) fn windows_routes(&self) -> Result<Value> {
        self.ps_json(ROUTES, &[])
    }
    pub fn administrator(&self) -> Result<()> {
        if !self.ps(ADMIN, &[])?.eq_ignore_ascii_case("true") {
            return Err(DeployError(
                "Use elevated PowerShell to manage Windows LAN rules.",
            ));
        }
        Ok(())
    }
    pub(crate) fn windows_interface(&self, config: &Config) -> Result<String> {
        let (ip, sources) = lan_scope(config)?;
        let rows = self.ps_json(ADAPTERS, &[("OP_ADDR", &ip.to_string())])?;
        let [adapter] = array(&rows)? else {
            return Err(PROFILE);
        };
        let name = string(&adapter["name"])?;
        let prefix = adapter["prefix"]
            .as_u64()
            .filter(|n| *n <= 32)
            .ok_or(PROFILE)?;
        if name.is_empty()
            || name.eq_ignore_ascii_case("any")
            || name.contains(['*', '?', '[', ']', '\r', '\n'])
            || adapter["preferred"] != true
            || adapter["physical"] != true
            || adapter["up"] != true
            || !Ipv4Net::new(ip, prefix as u8)
                .map_err(|_| PROFILE)?
                .contains(&sources)
        {
            return Err(DeployError(
                "Select an active physical adapter and attached source subnet.",
            ));
        }
        let status = self.ps_json(PROFILES, &[("OP_ALIAS", name)])?;
        for (field, required) in [
            ("services", &["BFE", "MpsSvc"][..]),
            ("profiles", &["Domain", "Private", "Public"][..]),
        ] {
            let present = array(&status[field])?;
            if present.len() != required.len()
                || !required.iter().all(|n| present.iter().any(|v| v == *n))
            {
                return Err(PROFILE);
            }
        }
        for rule in array(&status["bypass"])? {
            if bypass(rule, ip, config.port)? {
                return Err(PROFILE);
            }
        }
        Ok(name.to_string())
    }
    pub(crate) fn publishers(&self, config: &Config) -> Result<Value> {
        let (ip, _) = lan_scope(config)?;
        self.ps_json(
            PUBLISHER,
            &[
                ("OP_ADDR", &ip.to_string()),
                ("OP_PORT", &config.port.to_string()),
            ],
        )
    }

    pub fn publisher(&self, config: &Config) -> Result<()> {
        if self.publishers(config)? != json!([{"name":"com.docker.backend","address":config.lan}]) {
            return Err(DeployError("Unverified Windows Desktop LAN publisher."));
        }
        Ok(())
    }

    fn rule_name(&self, suffix: &str) -> String {
        format!("outbound-proxy-{}-{suffix}", self.owner)
    }
    pub(crate) fn owned_rules(&self) -> Result<Vec<&'static str>> {
        let rows = self.ps_json(OWNED, &[])?;
        let mut names = Vec::new();
        for row in array(&rows)? {
            let suffix = ["guard", "block", "allow"]
                .into_iter()
                .find(|s| row["name"] == self.rule_name(s))
                .ok_or(CONFLICT)?;
            if row["group"] != format!("outbound-proxy-{}", self.owner) || names.contains(&suffix) {
                return Err(CONFLICT);
            }
            names.push(suffix);
        }
        Ok(names)
    }
    fn create_rule(&self, config: &Config, suffix: &str) -> Result<()> {
        let (ip, net) = lan_scope(config)?;
        let remote = match suffix {
            "allow" => net.to_string(),
            "block" => format!(
                "0.0.0.0-{},{}-255.255.255.255",
                Ipv4Addr::from(u32::from(net.network()) - 1),
                Ipv4Addr::from(u32::from(net.broadcast()) + 1)
            ),
            _ => "Any".into(),
        };
        self.ps(
            CREATE,
            &[
                ("OP_RULE", &self.rule_name(suffix)),
                (
                    "OP_ACTION",
                    if suffix == "allow" { "Allow" } else { "Block" },
                ),
                ("OP_ADDR", &ip.to_string()),
                ("OP_PORT", &config.port.to_string()),
                ("OP_REMOTE", &remote),
                ("OP_ALIAS", config.interface.as_deref().ok_or(PROFILE)?),
            ],
        )?;
        Ok(())
    }
    fn delete_rule(&self, suffix: &str) -> Result<()> {
        self.ps(DELETE, &[("OP_RULE", &self.rule_name(suffix))])?;
        Ok(())
    }
    pub(crate) fn remove_rules(&self) -> Result<()> {
        let owned = self.owned_rules()?;
        for suffix in ["allow", "block", "guard"] {
            if owned.contains(&suffix) {
                self.delete_rule(suffix)?;
            }
        }
        Ok(())
    }
    pub fn windows_verify(&self, config: &Config, guard: bool) -> Result<()> {
        check(config)?;
        let (ip, net) = lan_scope(config)?;
        let alias = self.windows_interface(config)?;
        if config.interface.as_deref().is_some_and(|s| s != alias) {
            return Err(PROFILE);
        }
        let rows = self.ps_json(EFFECTIVE, &[])?;
        let rules = array(&rows)?;
        if rules.len() != 2 + usize::from(guard) {
            return Err(PROFILE);
        }
        for suffix in ["block", "allow"]
            .into_iter()
            .chain(guard.then_some("guard"))
        {
            let rule = rules
                .iter()
                .find(|r| r["name"] == self.rule_name(suffix))
                .ok_or(PROFILE)?;
            let allow = suffix == "allow";
            let action = if allow { "Allow" } else { "Block" };
            let expected_alias = if allow { alias.as_str() } else { "Any" };
            if rule["group"] != format!("outbound-proxy-{}", self.owner)
                || rule["action"] != action
                || rule["enabled"] != true
                || rule["primary"] != "OK"
                || rule["enforcement"] != "Full"
                || rule["source"] != "Local"
                || rule["direction"] != "Inbound"
                || rule["profile"] != "Any"
                || ranges(&rule["local"])? != [(ip.into(), ip.into())]
                || rule["localPort"] != json!([config.port.to_string()])
                || rule["remotePort"] != json!(["Any"])
                || !matches!(rule["protocol"].as_str(), Some("TCP" | "6"))
                || rule["alias"] != json!([expected_alias])
                || rule["program"] != "Any"
                || rule["service"] != "Any"
            {
                return Err(PROFILE);
            }
            let start = u32::from(net.network());
            let end = u32::from(net.broadcast());
            let correct = match suffix {
                "guard" => rule["remote"] == json!(["Any"]),
                "block" => ranges(&rule["remote"])? == [(0, start - 1), (end + 1, u32::MAX)],
                _ => ranges(&rule["remote"])? == [(start, end)],
            };
            if !correct {
                return Err(PROFILE);
            }
        }
        Ok(())
    }

    pub fn windows_stage(&self, config: &Config) -> Result<()> {
        check(config)?;
        self.administrator()?;
        if !self.owned_rules()?.is_empty() {
            return Err(CONFLICT);
        }
        if Some(self.windows_interface(config)?) != config.interface {
            return Err(PROFILE);
        }
        for role in ["guard", "block", "allow"] {
            self.create_rule(config, role)?;
        }
        self.windows_verify(config, true)?;
        self.lan_canary(config)
    }

    pub fn windows_release(&self, config: &Config) -> Result<()> {
        self.publisher(config)?;
        self.windows_verify(config, true)?;
        if self.owned_rules()?.len() != 3 {
            return Err(CONFLICT);
        }
        let released = self.delete_rule("guard");
        let result = released
            .and_then(|_| self.windows_verify(config, false))
            .and_then(|_| self.lan_denial(config));
        if let Err(error) = result {
            // A failed delete can leave the original guard in place.
            if released.is_err() && self.windows_verify(config, true).is_ok() {
                return Err(error);
            }
            if self
                .create_rule(config, "guard")
                .and_then(|_| self.windows_verify(config, true))
                .is_err()
            {
                self.stop_publisher()?;
                return Err(DeployError(
                    "Cannot verify the restored Windows LAN block. Stopped the service.",
                ));
            }
            return Err(error);
        }
        Ok(())
    }
}
