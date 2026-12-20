//! Check the stopped gateway independently of the catalog. Never extract an archive.
use crate::{
    backup,
    compose::{local_volume, object_id, OWNER},
    gateway::{check_key, Volume, RECEIPT, STATE},
    journal, uuid, DeployError, GatewayConfig, Host, Platform, Result, Runner, System,
};
use flate2::bufread::GzDecoder;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    io::{BufRead, BufReader, Read},
    path::Path,
};
use zeroize::Zeroizing;

const INVALID: DeployError = DeployError("Invalid or incompatible private WireGuard state.");
const ROOT: &str = "/var/lib/outbound-gateway";
const UID: &str = "10003:10003";
const LIMIT: u64 = 512 * 1024;

#[derive(Deserialize, PartialEq, Eq)]
struct Device {
    id: u64,
    enabled: bool,
    #[serde(default)]
    limits: gateway_api::Limits,
}

#[derive(Deserialize, PartialEq, Eq)]
pub(crate) struct Evidence {
    revision: u64,
    pub(crate) enabled: bool,
    devices: Vec<Device>,
    #[serde(skip)]
    digest: [u8; 32],
}

impl Evidence {
    pub(crate) fn matches(&self, status: &gateway_api::Status, wg: &GatewayConfig) -> bool {
        wg.public_key.as_ref() == Some(&status.server_public)
            && status.endpoint == wg.address()
            && self.revision == status.revision
            && self.enabled == status.enabled
            && self
                .devices
                .iter()
                .map(|d| (d.id, d.enabled, d.limits))
                .eq(status.devices.iter().map(|d| (d.id, d.enabled, d.limits)))
    }
}

// Read only the non-secret projection. The selected gateway binary validates the full schema.
fn inspect(reader: impl BufRead) -> Result<Option<Evidence>> {
    let mut decoder = GzDecoder::new(reader);
    let mut tar = tar::Archive::new((&mut decoder).take(LIMIT + 1));
    let mut data = Zeroizing::new(Vec::new());
    let mut entries = tar.entries()?.raw(true);
    let root = entries.next().ok_or(INVALID)??;
    let h = root.header();
    let metadata = (h.uid()?, h.gid()?, h.mode()?);
    if root.path_bytes().as_ref() != b"./"
        || h.entry_type() != tar::EntryType::Directory
        || h.link_name_bytes().is_some()
        || root.size() != 0
    {
        return Err(INVALID);
    }
    if let Some(entry) = entries.next() {
        let mut entry = entry?;
        let h = entry.header();
        if metadata != (10003, 10003, 0o700)
            || entry.path_bytes().as_ref() != b"./state.json"
            || (h.uid()?, h.gid()?, h.mode()?) != (10003, 10003, 0o600)
            || h.link_name_bytes().is_some()
            || h.entry_type() != tar::EntryType::Regular
            || !(1..=256 * 1024).contains(&entry.size())
            || entry.read_to_end(&mut data)? as u64 != entry.size()
            || entries.next().is_some()
        {
            return Err(INVALID);
        }
    } else if !matches!(metadata, (10003, 10003, 0o700) | (0, 0, 0o755)) {
        // A new volume can retain Docker's initial root before the first image copy.
        return Err(INVALID);
    }
    let mut rest = tar.into_inner();
    let mut tail = Vec::new();
    (&mut rest).take(65537).read_to_end(&mut tail)?;
    if rest.limit() == 0
        || !(512..=65536).contains(&tail.len())
        || !tail.len().is_multiple_of(512)
        || tail.iter().any(|b| *b != 0)
        || !decoder.into_inner().fill_buf()?.is_empty()
    {
        return Err(INVALID);
    }
    if data.is_empty() {
        return Ok(None);
    }
    let mut evidence: Evidence = serde_json::from_slice(&data)?;
    evidence.digest = Sha256::digest(data.as_slice()).into();
    Ok(Some(evidence))
}

fn read_archive(host: &Host<'_>, args: &[&str]) -> Result<Option<Evidence>> {
    let mut data = Zeroizing::new(Vec::new());
    host.runner
        .capture(args, &host.docker_env(), &mut *data, LIMIT)?;
    inspect(data.as_slice())
}

fn memory(host: &Host<'_>, args: &[&str]) -> Result<Evidence> {
    read_archive(host, args)?.ok_or(INVALID)
}

pub(crate) fn live(host: &Host<'_>, id: &str) -> Result<Evidence> {
    memory(
        host,
        &[
            "docker",
            "exec",
            "-u",
            UID,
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
    )
}

const SANDBOX: &[&str] = &[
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
    UID,
    "--security-opt",
    "no-new-privileges",
];

pub(crate) fn check_executable(host: &Host<'_>, image: &str) -> Result<()> {
    let mut args = SANDBOX.to_vec();
    args.extend([
        "--entrypoint",
        "/bin/sh",
        image,
        "-c",
        "test -x /usr/local/bin/gateway",
    ]);
    host.run(&args).map(drop).map_err(|_| {
        DeployError(
            "Cannot run the WireGuard gateway in the selected image. Select a compatible image.",
        )
    })
}

fn offline(host: &Host<'_>, volume: &str, image: &str, provision: bool) -> Result<String> {
    host.gateway_platform()?;
    host.image(image, false)?;
    let flags = if provision {
        ""
    } else {
        ",readonly,volume-nocopy"
    };
    let mount = format!("type=volume,src={volume},dst={ROOT}{flags}");
    let mut args = SANDBOX.to_vec();
    args.extend([
        "--mount",
        &mount,
        "--entrypoint",
        "/usr/local/bin/gateway",
        image,
        if provision { "provision" } else { "verify" },
    ]);
    let key = host.run(&args).map_err(|_| INVALID)?;
    check_key(&key)?;
    Ok(key)
}

pub(crate) fn check_volume(host: &Host<'_>, receipt: &Volume) -> Result<()> {
    let info = host.inspect(&["docker", "volume", "inspect", STATE])?;
    local_volume(&info, STATE, Some(host.owner))?;
    if info["Labels"][RECEIPT] != receipt.id {
        return Err(INVALID);
    }
    Ok(())
}

pub(crate) fn create_volume(host: &Host<'_>, receipt: &Volume) -> Result<()> {
    if host.resource("volume", STATE)?.is_some() {
        return Err(INVALID);
    }
    host.run(&[
        "docker",
        "volume",
        "create",
        "--driver",
        "local",
        "--label",
        &format!("{OWNER}={}", host.owner),
        "--label",
        &format!("{RECEIPT}={}", receipt.id),
        "--label",
        "com.docker.compose.project=outbound-proxy",
        "--label",
        "com.docker.compose.volume=gateway",
        STATE,
    ])?;

    check_volume(host, receipt)
}

pub(crate) fn provision(
    host: &Host<'_>,
    image: &str,
    receipt: &Volume,
    first_attempt: bool,
) -> Result<String> {
    if receipt.public_key.is_some() {
        return Err(INVALID);
    }
    let stopped = || {
        check_volume(host, receipt)?;
        backup::stopped(host, STATE, Some(host.owner))
    };
    stopped()?;
    let mount = backup::mount(STATE);
    let args = backup::archive_args(host.utility, &mount, UID);
    // The launch marker may precede the first write. Only an empty volume can resume creation.
    let existing = if first_attempt {
        None
    } else {
        let saved = read_archive(host, &args)?;
        stopped()?;
        saved
    };
    let key = offline(host, STATE, image, existing.is_none())?;
    let evidence = memory(host, &args)?;
    if evidence.enabled
        || evidence.revision != 0
        || !evidence.devices.is_empty()
        || existing.is_some_and(|saved| saved != evidence)
    {
        return Err(INVALID);
    }
    stopped()?;
    Ok(key)
}

pub(crate) fn take(
    host: &Host<'_>,
    volume: &str,
    destination: Option<&Path>,
    image: &str,
    receipt: Option<&Volume>,
) -> Result<Evidence> {
    let stopped = || {
        if let Some(record) = receipt {
            check_volume(host, record)?;
        }
        backup::stopped(host, volume, receipt.map(|_| host.owner))
    };
    let mount = backup::mount(volume);
    let args = backup::archive_args(host.utility, &mount, UID);
    let mut archive = if let Some(directory) = destination {
        backup::validate_snapshot(volume, directory)?;
        let path = directory.join("gateway.tar.gz");
        journal::existing_file(&path)?;
        Some((journal::stage(directory, receipt.is_some())?, path))
    } else {
        None
    };
    stopped()?;
    let saved = if let Some((file, _)) = &mut archive {
        host.runner
            .capture(&args, &host.docker_env(), file, LIMIT)?;
        file.as_file().sync_all()?;
        inspect(BufReader::new(file.reopen()?))?.ok_or(INVALID)?
    } else {
        memory(host, &args)?
    };
    stopped()?;
    let key = offline(host, volume, image, false)?;
    if receipt.is_some_and(|v| v.public_key.as_ref() != Some(&key)) {
        return Err(INVALID);
    }
    stopped()?;
    if saved != memory(host, &args)? {
        return Err(INVALID);
    }
    stopped()?;
    if let Some((file, path)) = archive {
        journal::publish(file, &path)?;
    }
    Ok(saved)
}

/// The site operator verifies the site volume owner and provides the trusted utility image.
pub fn snapshot_with(host: &Host<'_>, volume: &str, destination: &Path) -> Result<()> {
    host.gateway_platform()?;
    take(host, volume, Some(destination), host.utility, None).map(drop)
}

pub fn snapshot(volume: &str, destination: &Path) -> Result<()> {
    let utility = System
        .var("OP_UTILITY_IMAGE")
        .ok_or(DeployError("Missing trusted utility image."))?;
    let owner = uuid()?;
    let host = Host::connect(&System, Platform::native()?, &owner, &utility)?;
    snapshot_with(&host, volume, destination)
}
