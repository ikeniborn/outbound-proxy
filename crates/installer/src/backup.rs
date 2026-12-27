//! Validate compressed catalog streams without extracting any member.
use crate::{
    compose::{local_volume, object_id, CATALOG},
    journal, options, uuid, DeployError, Host, Platform, Result, Runner, System,
};
use flate2::bufread::GzDecoder;
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashSet},
    io::{BufRead, BufReader, Read, Write},
    path::Path,
};
use tar::EntryType;
use zeroize::Zeroizing;

const INVALID: DeployError = DeployError("Invalid or incomplete private catalog archive.");
const VOLUME: DeployError = DeployError("Select an existing, stopped catalog volume.");
const MAX_BYTES: u64 = 64 * 1024 * 1024;
const MAX_MEMBERS: usize = 4096;
const ROOT: &str = "/var/lib/outbound-proxy";

pub fn member_allowed(path: &Path) -> bool {
    let Some(raw) = path.to_str() else {
        return false;
    };
    let raw = raw.strip_prefix("./").unwrap_or(raw);
    let name = raw.strip_suffix('/').unwrap_or(raw);
    name.split('/').all(|part| {
        !matches!(part, "" | "." | "..")
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    })
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Catalog<T> {
    pub selected: Option<String>,
    pub port: u16,
    pub enabled: bool,
    pub docker: bool,
    pub failover: bool,
    pub interval: u64,
    #[serde(default, skip_serializing_if = "gateway_api::Routing::is_empty")]
    pub routing: gateway_api::Routing,
    pub upstreams: Vec<T>,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Upstream {
    pub name: String,
    host: String,
    port: u16,
}

impl Catalog<Upstream> {
    pub fn valid(&self) -> bool {
        let mut names = HashSet::new();
        self.interval != 0
            && options::valid_port(self.port)
            && self.upstreams.iter().all(|entry| {
                entry.name.len() <= 64
                    && entry.name.starts_with(|c: char| c.is_ascii_alphanumeric())
                    && entry
                        .name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
                    && names.insert(entry.name.as_str())
                    && entry.port != 0
                    && entry.host.starts_with(|c: char| c.is_ascii_alphanumeric())
                    && entry
                        .host
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
            })
            && self
                .selected
                .as_deref()
                .map_or(!self.enabled, |s| names.contains(s))
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    name: String,
    uri: String,
    #[serde(default, skip_serializing_if = "gateway_api::DnsRules::is_default")]
    dns: gateway_api::DnsRules,
}
impl Drop for Entry {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.uri.zeroize();
    }
}

#[derive(PartialEq, Eq)]
pub(crate) struct Evidence {
    pub view: Catalog<Upstream>,
    pub profile_members: Option<Vec<String>>,
    pub credentials: [u8; 32],
    inherited_dns: Option<[u8; 32]>,
    pub(crate) default_profile: Option<[u8; 32]>,
    pub generation: String,
}

impl Evidence {
    pub(crate) fn matches_credentials(&self, live: &Self, migrate_vpn: bool) -> bool {
        self.credentials == live.credentials
            || (self.generation != live.generation
                && (self.inherited_dns == Some(live.credentials)
                    || (migrate_vpn && self.default_profile == Some(live.credentials))))
    }

    /// Bind the whole catalog except the one preference normalized on boot.
    pub(crate) fn without_docker(&self) -> Result<[u8; 32]> {
        self.preference_fingerprint(self.credentials)
    }

    pub(crate) fn preference_fingerprint(&self, credentials: [u8; 32]) -> Result<[u8; 32]> {
        let mut view = serde_json::to_value(&self.view)?;
        view["docker"] = false.into();
        let mut hash = Sha256::new();
        hash.update(credentials);
        hash.update(serde_json::to_vec(&view)?);
        Ok(hash.finalize().into())
    }
}

// Match the runtime's endpoint rules without shipping its Linux and TLS dependencies.
fn endpoint(entry: &Entry) -> Result<(Upstream, [u8; 32])> {
    if entry.uri.starts_with("vless://") {
        let endpoint = gateway_api::Vless::parse(&entry.uri).ok_or(INVALID)?;
        let mut hash = Sha256::new();
        hash.update(b"vless\0");
        hash.update(serde_json::to_vec(&(
            &endpoint.id,
            endpoint.sni,
            endpoint.fingerprint,
            endpoint.reality,
            endpoint.vision,
            endpoint.alpn,
        ))?);
        return Ok((
            Upstream {
                name: entry.name.clone(),
                host: endpoint.host,
                port: endpoint.port,
            },
            hash.finalize().into(),
        ));
    }
    let (scheme, authority) = entry.uri.split_once("://").ok_or(INVALID)?;
    if !scheme.eq_ignore_ascii_case("https")
        || !entry.uri.bytes().all(|b| b.is_ascii_graphic())
        || authority.contains('/')
    {
        return Err(INVALID);
    }
    let (user, server) = authority.split_once('@').ok_or(INVALID)?;
    let server = gateway_api::HttpsServer::parse(server).ok_or(INVALID)?;
    let (username, password) = user.split_once(':').ok_or(INVALID)?;
    let mut digest = Sha256::new();
    for field in [username, password] {
        let decoded = Zeroizing::new(percent_decode_str(field).collect::<Vec<_>>());
        if decoded.is_empty()
            || !decoded
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || b"._~!$&'()*+,;=/-".contains(b))
        {
            return Err(INVALID);
        }
        digest.update(decoded.as_slice());
        digest.update([0]);
    }
    if let Some(name) = server.sni {
        digest.update(name.as_bytes());
    }
    Ok((
        Upstream {
            name: entry.name.clone(),
            host: server.host,
            port: server.port,
        },
        digest.finalize().into(),
    ))
}

fn fingerprint(routing: &gateway_api::Routing, entries: &[Entry]) -> Result<[u8; 32]> {
    let mut credentials = Sha256::new();
    if !routing.is_empty() {
        credentials.update(serde_json::to_vec(routing)?);
        credentials.update([0]);
    }
    for entry in entries {
        if !entry.dns.is_default() {
            credentials.update(serde_json::to_vec(&entry.dns)?);
            credentials.update([0]);
        }
        credentials.update(entry.uri.as_bytes());
        credentials.update([0]);
    }
    Ok(credentials.finalize().into())
}

fn decode(data: &[u8], generation: &str) -> Result<Evidence> {
    let state: Catalog<Entry> = serde_json::from_slice(data)?;
    if serde_json::to_value(&state)? != serde_json::from_slice::<serde_json::Value>(data)? {
        return Err(INVALID);
    }
    let mut endpoints = HashSet::new();
    if !state
        .routing
        .valid(state.upstreams.iter().map(|e| e.name.as_str()))
    {
        return Err(INVALID);
    }
    // Keep the original fingerprint for offline backups. Predict only the
    // exact private fields the new proxy can write on an upgrade.
    let credentials = fingerprint(&state.routing, &state.upstreams)?;
    let mut inherited = state.routing.clone();
    if let Some(selected) = state
        .upstreams
        .iter()
        .find(|e| Some(&e.name) == state.selected.as_ref())
    {
        inherited.inherit_dns(&selected.dns);
    }
    let inherited_dns = (inherited != state.routing)
        .then(|| fingerprint(&inherited, &state.upstreams))
        .transpose()?;
    let default_profile = if !state.routing.vpn_ready()
        && !state.routing.profiles.iter().any(|p| p.disabled)
        && !state.upstreams.is_empty()
    {
        let rules = gateway_api::Routing::legacy_vpn(
            state.upstreams.iter().map(|e| e.name.clone()).collect(),
        );
        Some(fingerprint(&rules, &state.upstreams)?)
    } else {
        None
    };
    let mut upstreams = Vec::new();
    for entry in state.upstreams {
        let (upstream, hash) = endpoint(&entry)?;
        if !endpoints.insert((upstream.host.clone(), upstream.port, hash)) {
            return Err(INVALID);
        }
        if !entry.dns.valid() {
            return Err(INVALID);
        }
        upstreams.push(upstream);
    }
    let view = Catalog {
        routing: Default::default(),
        selected: state.selected,
        port: state.port,
        enabled: state.enabled,
        docker: state.docker,
        failover: state.failover,
        interval: state.interval,
        upstreams,
    };
    if !view.valid() {
        return Err(INVALID);
    }
    let profile_members = state.routing.enabled.then(|| {
        view.upstreams
            .iter()
            .filter(|entry| state.routing.active_member(&entry.name))
            .map(|entry| entry.name.clone())
            .collect()
    });
    Ok(Evidence {
        profile_members,
        view,
        credentials,
        inherited_dns,
        default_profile,
        generation: generation.into(),
    })
}

#[derive(PartialEq, Eq)]
struct Manifest {
    members: BTreeMap<String, Option<[u8; 32]>>,
    committed: Evidence,
}

fn inspect(reader: impl BufRead) -> Result<Manifest> {
    let mut decoder = GzDecoder::new(reader);
    let mut tar = tar::Archive::new((&mut decoder).take(MAX_BYTES + 1));
    let mut members = BTreeMap::new();
    let mut pointer = None;
    let mut committed = None;
    // The verified utility uses --sort=name. The pointer precedes the selected state.
    for entry in tar.entries()?.raw(true) {
        let mut entry = entry?;
        let header = entry.header();
        let kind = header.entry_type();
        let dir = kind == EntryType::Directory;
        if members.len() >= MAX_MEMBERS
            || (!dir && kind != EntryType::Regular)
            || header.uid()? != 10001
            || header.gid()? != 10001
            || header.mode()? != if dir { 0o700 } else { 0o600 }
            || (dir && entry.size() != 0)
            || entry.size() > MAX_BYTES
            || header.link_name_bytes().is_some()
        {
            return Err(INVALID);
        }
        let bytes = entry.path_bytes();
        let raw = std::str::from_utf8(&bytes).map_err(|_| INVALID)?;
        let name = if matches!(raw, "." | "./") && dir {
            "."
        } else {
            if !member_allowed(Path::new(raw)) || (!dir && raw.ends_with('/')) {
                return Err(INVALID);
            }
            raw.strip_prefix("./").unwrap_or(raw).trim_end_matches('/')
        }
        .to_owned();
        if matches!(name.as_str(), "pending" | "removal") || members.contains_key(&name) {
            return Err(INVALID);
        }
        if name != "." {
            let parent = name.rsplit_once('/').map_or(".", |(s, _)| s);
            if members.get(parent) != Some(&None) {
                return Err(INVALID);
            }
        }
        let digest = if dir {
            None
        } else {
            let mut data = Zeroizing::new(Vec::new());
            if entry.read_to_end(&mut data)? as u64 != entry.size() {
                return Err(INVALID);
            }
            if name == "current" {
                let id: String = serde_json::from_slice(&data)?;
                let hex = id.strip_prefix("generation-").ok_or(INVALID)?;
                if hex.len() != 32
                    || !hex
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                {
                    return Err(INVALID);
                }
                pointer = Some(id);
            } else if let Some(id) = name.strip_suffix("/state.json") {
                if pointer.as_deref() == Some(id) {
                    committed = Some(decode(&data, id)?);
                }
            } else if name == "operation.lock" && !data.is_empty() {
                return Err(INVALID);
            }
            Some(Sha256::digest(data.as_slice()).into())
        };
        members.insert(name, digest);
    }
    // tar stops at the first zero header. Check the second block, padding, gzip CRC and EOF.
    let mut rest = tar.into_inner();
    let mut tail = Vec::new();
    (&mut rest).take(65537).read_to_end(&mut tail)?;
    if rest.limit() == 0
        || tail.len() < 512
        || tail.len() > 65536
        || tail.len() % 512 != 0
        || tail.iter().any(|b| *b != 0)
        || !decoder.into_inner().fill_buf()?.is_empty()
        || !matches!(members.get("operation.lock"), Some(Some(_)))
    {
        return Err(INVALID);
    }
    Ok(Manifest {
        members,
        committed: committed.ok_or(INVALID)?,
    })
}

pub(crate) fn stopped(host: &Host<'_>, volume: &str, owner: Option<&str>) -> Result<()> {
    let info = host.inspect(&["docker", "volume", "inspect", volume])?;
    local_volume(&info, volume, owner)?;
    if !host.volume_users(volume)?.is_empty() {
        return Err(VOLUME);
    }
    Ok(())
}

fn capture(host: &Host<'_>, args: &[&str], out: &mut dyn Write) -> Result<()> {
    host.runner
        .capture(args, &host.docker_env(), out, MAX_BYTES)
}

fn memory(host: &Host<'_>, args: &[&str]) -> Result<Manifest> {
    let mut data = Zeroizing::new(Vec::new());
    capture(host, args, &mut *data)?;
    inspect(data.as_slice())
}

pub(crate) fn live(host: &Host<'_>, id: &str) -> Result<Evidence> {
    Ok(memory(
        host,
        &[
            "docker",
            "exec",
            "-u",
            "10001:10001",
            object_id(id)?,
            "/usr/bin/tar",
            "-C",
            ROOT,
            "--check-links",
            "--numeric-owner",
            "--sort=name",
            "-czf",
            "-",
            ".",
        ],
    )?
    .committed)
}

/// A full archive reads current before the generation files. Recheck only that pointer
/// immediately before the legacy CLI writes. The operator must still exclude concurrent edits.
pub(crate) fn still_current(host: &Host<'_>, id: &str, generation: &str) -> Result<bool> {
    let mut data = Zeroizing::new(Vec::new());
    host.runner.capture(
        &[
            "docker",
            "exec",
            "-u",
            "10001:10001",
            object_id(id)?,
            "/usr/bin/tar",
            "-C",
            ROOT,
            "--check-links",
            "--numeric-owner",
            "-cf",
            "-",
            "current",
        ],
        &host.docker_env(),
        &mut *data,
        64 * 1024,
    )?;
    let mut archive = tar::Archive::new(data.as_slice());
    let mut entries = archive.entries()?.raw(true);
    let entry = entries.next().ok_or(INVALID)??;
    let header = entry.header();
    if entry.path_bytes().as_ref() != b"current"
        || header.entry_type() != EntryType::Regular
        || header.uid()? != 10001
        || header.gid()? != 10001
        || header.mode()? != 0o600
        || header.link_name_bytes().is_some()
    {
        return Err(INVALID);
    }
    let current: String = serde_json::from_reader(entry)?;
    Ok(current == generation && entries.next().is_none())
}

pub(crate) fn mount(volume: &str) -> String {
    format!("type=volume,src={volume},dst=/catalog,readonly,volume-nocopy")
}

pub(crate) fn archive_args<'a>(utility: &'a str, mount: &'a str, uid: &'a str) -> Vec<&'a str> {
    vec![
        "docker",
        "run",
        "--rm",
        "--log-driver",
        "none",
        "--pull=never",
        "--network",
        "none",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--user",
        uid,
        "--security-opt",
        "no-new-privileges",
        "--mount",
        mount,
        "--entrypoint",
        "/usr/bin/tar",
        utility,
        "-C",
        "/catalog",
        "--check-links",
        "--numeric-owner",
        "--sort=name",
        "-czf",
        "-",
        ".",
    ]
}

/// Read the stopped live generation without replacing the verified backup.
pub(crate) fn stopped_catalog(host: &Host<'_>) -> Result<Evidence> {
    stopped(host, CATALOG, Some(host.owner))?;
    let evidence = memory(
        host,
        &archive_args(host.utility, &mount(CATALOG), "10001:10001"),
    )?
    .committed;
    stopped(host, CATALOG, Some(host.owner))?;
    Ok(evidence)
}

pub(crate) fn validate_snapshot(volume: &str, destination: &Path) -> Result<()> {
    if !volume.starts_with(|c: char| c.is_ascii_alphanumeric())
        || !volume
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
    {
        return Err(VOLUME);
    }
    if destination.ancestors().any(|p| p.join(".git").exists()) {
        return Err(DeployError("Keep the backup outside the checkout."));
    }
    journal::private_directory(destination)
}

pub(crate) fn take(
    host: &Host<'_>,
    volume: &str,
    destination: &Path,
    owner: Option<&str>,
) -> Result<Evidence> {
    validate_snapshot(volume, destination)?;
    let path = destination.join("catalog.tar.gz");
    journal::existing_file(&path)?;
    let mount = mount(volume);
    let args = archive_args(host.utility, &mount, "10001:10001");
    let mut file = journal::stage(destination, owner.is_some())?;
    stopped(host, volume, owner)?;
    capture(host, &args, &mut file)?;
    file.as_file().sync_all()?;
    let saved = inspect(BufReader::new(file.reopen()?))?;
    stopped(host, volume, owner)?;
    if saved != memory(host, &args)? {
        return Err(DeployError("The offline catalog changed during backup."));
    }
    stopped(host, volume, owner)?;
    journal::publish(file, &path)?;
    Ok(saved.committed)
}

/// Use an existing pinned host when the caller already verified its project.
pub fn snapshot_with(host: &Host<'_>, volume: &str, destination: &Path) -> Result<()> {
    take(host, volume, destination, None).map(drop)
}

/// Snapshot a stopped site volume to an absolute, private directory.
/// The caller selects the trusted utility and independently verifies site ownership.
pub fn snapshot(volume: &str, destination: &Path) -> Result<()> {
    let utility = System
        .var("OP_UTILITY_IMAGE")
        .ok_or(DeployError("Missing trusted utility image."))?;
    let owner = uuid()?;
    let host = Host::connect(&System, Platform::native()?, &owner, &utility)?;
    snapshot_with(&host, volume, destination)
}

#[cfg(test)]
mod routing_tests {
    use super::*;

    #[test]
    fn fixed_https_names_are_checked_and_part_of_the_backup_identity() {
        let mut data = serde_json::json!({"selected":null,"enabled":false,"docker":false,"failover":false,
            "port":18888,"interval":60,"upstreams":[
                {"name":"one","uri":"https://u:p@192.0.2.1?sni=Proxy.Example"},
                {"name":"two","uri":"https://u:p@192.0.2.1:443?sni=other.example"}]});
        let read = |state: &serde_json::Value| decode(&serde_json::to_vec(state).unwrap(), "gen");
        let before = read(&data).unwrap();
        assert_eq!(before.view.upstreams[0].host, "192.0.2.1");
        for server in [
            "192.0.2.1?sni=proxy.example",
            "example.org?sni=proxy.example",
            "192.0.2.1?sni=",
        ] {
            data["upstreams"][1]["uri"] = format!("https://u:p@{server}").into();
            assert!(read(&data).is_err());
        }
    }

    #[test]
    fn only_a_copy_of_the_selected_resolver_can_fill_a_legacy_profile() {
        let policy =
            serde_json::json!({"mode":"default","provider":null,"domains":[],"block_dot":true});
        let mut data = serde_json::json!({
            "selected":"one","enabled":true,"docker":false,"failover":false,"port":18888,"interval":60,
            "upstreams":[{"name":"one","uri":"https://test:fixture@proxy.invalid","dns":policy}],
            "routing":{"enabled":true,"profiles":[{"name":"work","domains":["example.org"],"upstreams":["one"]}]}
        });
        let read = |state: &serde_json::Value, id| {
            decode(&serde_json::to_vec(state).unwrap(), id).unwrap()
        };
        let prior = read(&data, "old");
        assert!(prior.default_profile.is_none());
        data["routing"]["profiles"][0]["dns"] = policy;
        assert!(prior.matches_credentials(&read(&data, "new"), false));
        assert!(!prior.matches_credentials(&read(&data, "old"), true));
        data["routing"]["profiles"][0]["dns"]["block_dot"] = false.into();
        assert!(!prior.matches_credentials(&read(&data, "new"), true));
    }

    #[test]
    fn country_only_profiles_survive_backup_without_a_default_route_migration() {
        let mut data = serde_json::json!({
            "selected":"one","enabled":true,"docker":false,"failover":false,"port":18888,"interval":60,
            "upstreams":[{"name":"one","uri":"https://test:fixture@proxy.invalid"}],
            "routing":{"enabled":true,"profiles":[{"name":"regional","domains":[],"upstreams":["one"],"countries":["RU","DE"]}]}
        });
        let read = |state: &serde_json::Value| decode(&serde_json::to_vec(state).unwrap(), "gen");
        let before = read(&data).unwrap();
        assert!(before.default_profile.is_none());
        assert_eq!(before.profile_members.unwrap(), ["one"]);
        data["routing"]["profiles"][0]["subnets"] = serde_json::json!(["8.8.8.0/24"]);
        let after = read(&data).unwrap();
        assert!(before.view == after.view);
        assert_ne!(before.credentials, after.credentials);
        data["routing"]["profiles"][0]["subnets"] = serde_json::json!(["8.8.8.1/24"]);
        assert!(read(&data).is_err());
    }

    #[test]
    fn routing_affects_restore_evidence_but_stays_out_of_the_public_view() {
        let mut data = serde_json::json!({"selected":null,"enabled":false,"docker":false,"failover":false,
            "port":18888,"interval":60,"upstreams":[]});
        let decode_state =
            |data: &serde_json::Value| decode(&serde_json::to_vec(data).unwrap(), "gen");
        let before = decode_state(&data).unwrap();
        data["routing"] = serde_json::json!({
            "enabled":true, "profiles":[{"name":"private","upstreams":[],"domains":["private.example","*"]}]});
        let after = decode_state(&data).unwrap();
        assert!(before.view == after.view);
        assert!(before.credentials != after.credentials);
        data["routing"]["profiles"][0]["dns"] =
            serde_json::json!({"mode":"default","provider":null,"domains":[],"block_dot":true});
        let policy = decode_state(&data).unwrap();
        assert!(policy.view == after.view);
        assert!(policy.credentials != after.credentials);
        data["routing"]["profiles"][0]["dns"]["domains"] = serde_json::json!(["invalid"]);
        assert!(decode_state(&data).is_err());
        data["routing"]["profiles"][0]
            .as_object_mut()
            .unwrap()
            .remove("dns");
        data["routing"]["profiles"][0]["upstreams"] = serde_json::json!(["missing"]);
        assert!(decode_state(&data).is_err());
    }
}
