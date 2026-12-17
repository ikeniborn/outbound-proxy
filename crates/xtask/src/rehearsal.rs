//! Migration and recovery drills. Every entry is gated by the disposable VM check.
use crate::{load, oci, smoke::*};
use serde_json::{json, Value};
use std::{
    fs,
    io::{Read, Write},
    net::TcpListener,
    os::unix::{
        fs::{DirBuilderExt, MetadataExt},
        process::ExitStatusExt,
    },
    path::Path,
    process::Stdio,
    thread,
    time::{Duration, Instant},
};

const PENDING: &str = "/opt/qa-outbound-proxy/pending.json";
const LAN: &str = "192.0.2.10";
const PERMITTED: &str = "192.0.2.20";
const EXCLUDED: &str = "192.0.2.99";
const INITIAL: [&str; 2] = ["first", "second"];
const EDITED: [&str; 3] = ["first", "second", "after-upgrade"];

pub fn client_present(status: &Value) -> bool {
    status["bridge"]["status"] == "present"
        && status["bridge"]["members"]
            .as_array()
            .is_some_and(|members| {
                members
                    .iter()
                    .any(|member| member["name"] == "qa-client" && member["ip"] == "192.168.170.3")
            })
}

pub fn process_layout(table: &str, group: Option<u32>) -> bool {
    let mut processes = Vec::new();
    for row in table.lines().skip(1) {
        let mut fields = row.split_whitespace();
        if !fields
            .next()
            .is_some_and(|pid| pid.parse::<u32>().is_ok_and(|n| n > 0))
        {
            return false;
        }
        processes.push(fields.collect::<Vec<_>>().join(" "));
    }
    processes.sort();
    let mut expected = vec!["10001 10001 proxy".to_owned()];
    if let Some(gid) = group {
        expected.push(format!("10002 {gid} inventory"));
    }
    processes == expected
}

pub(crate) fn identities(id: &str) -> Result {
    let group = fs::metadata("/var/run/docker.sock")?.gid();
    let live = call(&["docker", "top", id, "-eo", "pid,uid,gid,comm"])?;
    require(
        process_layout(&live, Some(group)),
        "Unexpected service UID, GID or forwarding process",
    )?;
    let pid = inspect("container", id)?["State"]["Pid"]
        .as_u64()
        .ok_or("Missing service PID")?;
    require(
        service_privileges(&fs::read_to_string(format!("/proc/{pid}/status"))?),
        "Unexpected service credentials",
    )?;
    let inventory_pid = live
        .lines()
        .skip(1)
        .find_map(|row| {
            let mut fields = row.split_whitespace();
            let pid = fields.next()?.parse::<u32>().ok()?;
            (fields.next_back() == Some("inventory")).then_some(pid)
        })
        .ok_or("Missing inventory PID")?;
    require(
        inventory_privileges(
            &fs::read_to_string(format!("/proc/{inventory_pid}/status"))?,
            group,
        ),
        "Unexpected inventory credentials",
    )?;
    let denied = command(&[
        "setpriv",
        "--reuid=10001",
        "--regid=10001",
        "--clear-groups",
        "nc",
        "-v",
        "-z",
        "-U",
        "-w",
        "1",
        "/var/run/docker.sock",
    ])
    .output()?;
    require(
        denied.status.code() == Some(1)
            && String::from_utf8_lossy(&denied.stderr).contains("Permission denied"),
        "Service can access the Docker socket or probe failed",
    )?;
    let denied = command(&[
        "docker",
        "exec",
        "--user",
        &format!("10002:{group}"),
        id,
        "/usr/bin/tar",
        "-cf",
        "-",
        "/var/lib/outbound-proxy/current",
    ])
    .output()?;
    require(
        denied.status.code() == Some(2)
            && String::from_utf8_lossy(&denied.stderr).contains("Permission denied"),
        "Inventory can access the catalog or probe failed",
    )
}

#[derive(Debug)]
pub struct Reboot(pub(crate) &'static str);
impl std::fmt::Display for Reboot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(phase) = self.0.strip_prefix("gateway-") {
            return write!(f,"Checkpoint saved at {PENDING}. Reboot the disposable guest. Resume gateway with phase {phase}.");
        }
        write!(f,"Checkpoint saved at {PENDING}. Reboot the disposable guest. Repeat rehearse with OP_REHEARSAL_PHASE={}.",self.0)
    }
}
impl std::error::Error for Reboot {}

pub fn resumable(
    record: &Value,
    phase: &str,
    engine: &str,
    boot: &str,
    old: &str,
    new: &str,
    index: &str,
) -> bool {
    record["phase"] == phase
        && !engine.is_empty()
        && record["engine"] == engine
        && record["boot"]
            .as_str()
            .is_some_and(|s| !s.is_empty() && s != boot)
        && record["old"] == old
        && record["new"] == new
        && record["index"] == index
}

fn engine() -> Result<String> {
    call(&["docker", "info", "--format", "{{.ID}}"])
}
fn boot() -> Result<String> {
    Ok(fs::read_to_string("/proc/sys/kernel/random/boot_id")?
        .trim()
        .to_owned())
}

pub(crate) fn checkpoint(
    phase: &'static str,
    old: &str,
    new: &str,
    index: &str,
    context: Value,
) -> Result {
    let pending = json!({"phase":phase,"engine":engine()?,"boot":boot()?,"old":old,"new":new,"index":index,"context":context});
    let mut file = tempfile::NamedTempFile::new_in(LAB)?;
    serde_json::to_writer(&mut file, &pending)?;
    file.as_file().sync_all()?;
    file.persist_noclobber(PENDING)?;
    fs::File::open(LAB)?.sync_all()?;
    Ok(())
}

pub(crate) fn resume(phase: &str, old: &str, new: &str, index: &str) -> Result<Value> {
    let directory = fs::symlink_metadata(LAB)?;
    let file = fs::symlink_metadata(PENDING)?;
    require(
        directory.is_dir()
            && directory.uid() == 0
            && directory.mode() & 0o7777 == 0o700
            && file.is_file()
            && file.nlink() == 1
            && file.uid() == 0
            && file.mode() & 0o7777 == 0o600,
        "Invalid private checkpoint",
    )?;
    let pending: Value = serde_json::from_slice(&fs::read(PENDING)?)?;
    require(
        resumable(&pending, phase, &engine()?, &boot()?, old, new, index),
        "Need the same guest after a reboot, images and phase",
    )?;
    Ok(pending["context"].clone())
}

const MAX_ARCHIVE: u64 = 64 * 1024 * 1024;
pub struct Backup {
    pub state: Value,
    pub sha256: String,
}

fn archive(path: &str, digest: Option<&str>) -> Result<Backup> {
    let info = fs::symlink_metadata(path)?;
    require(
        info.is_file()
            && info.nlink() == 1
            && info.uid() == 0
            && info.mode() & 0o7777 == 0o600
            && info.len() <= MAX_ARCHIVE,
        "Unsafe catalog backup",
    )?;
    archive_content(&fs::read(path)?, digest)
}

pub fn archive_content(bytes: &[u8], expected_digest: Option<&str>) -> Result<Backup> {
    let sha256 = oci::sha256(bytes);
    if let Some(expected) = expected_digest {
        require(expected == sha256, "Catalog backup digest changed")?;
    }
    let mut decoder = flate2::bufread::GzDecoder::new(bytes);
    let mut tar = tar::Archive::new((&mut decoder).take(MAX_ARCHIVE + 1));
    let mut pointer = String::new();
    let mut state = None;
    for entry in tar.entries()? {
        let entry = entry?;
        let path = entry.path()?.into_owned();
        if path == Path::new("./current") || path == Path::new("current") {
            pointer = serde_json::from_reader(entry)?;
        } else if !pointer.is_empty() && path.ends_with(format!("{pointer}/state.json")) {
            state = Some(serde_json::from_reader(entry)?);
        }
    }
    // tar stops on the first zero header. Consume the remaining padding and
    // the gzip trailer, including its CRC, before trusting the committed state.
    let mut remaining = tar.into_inner();
    let mut padding = Vec::new();
    (&mut remaining).take(65537).read_to_end(&mut padding)?;
    require(
        remaining.limit() > 0
            && (512..=65536).contains(&padding.len())
            && padding.len() % 512 == 0
            && padding.iter().all(|&b| b == 0)
            && decoder.into_inner().is_empty(),
        "Incomplete catalog backup or trailing data",
    )?;
    Ok(Backup {
        state: state.ok_or("Missing committed catalog")?,
        sha256,
    })
}

pub(crate) fn snapshot(volume: &str, directory: &str, image: &str) -> Result<Backup> {
    fs::DirBuilder::new().mode(0o700).create(directory)?;
    let binary = std::env::current_exe()?;
    let output = command(&[
        binary.to_str().ok_or("Missing xtask path")?,
        "snapshot",
        volume,
        directory,
    ])
    .env("OP_UTILITY_IMAGE", image)
    .output()?;
    checked(output, "Snapshot stopped volume")?;
    archive(&format!("{directory}/catalog.tar.gz"), None)
}

fn restore(image: &str) -> Result {
    let path = format!("{STATE}/catalog.tar.gz");
    let prior = archive(&path, None)?.state;
    require(
        catalog_matches(&prior, &INITIAL),
        "Stale pre-upgrade backup",
    )?;
    // Use a new, empty volume. Never extract into the active catalog or the host.
    let volume = format!("qa-restore-{}", installer::uuid()?);
    let output = command(&[
        "docker",
        "run",
        "-i",
        "--rm",
        "--log-driver",
        "none",
        "--pull",
        "never",
        "--network",
        "none",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--user",
        "10001:10001",
        "--security-opt",
        "no-new-privileges",
        "--mount",
        &format!("type=volume,src={volume},dst=/var/lib/outbound-proxy"),
        "--entrypoint",
        "/usr/bin/tar",
        image,
        "-C",
        "/var/lib/outbound-proxy",
        "-xzf",
        "-",
    ])
    .stdin(fs::File::open(path)?)
    .output()?;
    checked(output, "Restore isolated volume")?;
    require(
        snapshot(&volume, &format!("{LAB}/restored"), image)?.state == prior,
        "Offline restore mismatch",
    )
}

pub(crate) fn record() -> Result<Value> {
    read_record(Path::new(STATE))
}

fn read_record(state: &Path) -> Result<Value> {
    Ok(serde_json::from_slice(&fs::read(
        state.join("deployment.json"),
    )?)?)
}

fn default_status(image: &str, port: u16, names: &[&str]) -> Result<String> {
    let id = default_service()?;
    let view = ready(&id, image)?;
    let status: Value = serde_json::from_str(&call(&[WRAPPER, "status"])?)?;
    require(
        status["settings"]["port"] == port
            && status["settings"]["image"] == image
            && status["recovery_required"] == false
            && catalog_matches(&view, names)
            && view["enabled"] == false
            && view["docker"] == true
            && view["failover"] == true
            && view["selected"].is_null()
            && view["deployment"]["endpoints"]
                == json!([format!("127.0.0.1:{port}"), format!("{LAN}:{port}")]),
        "Wrong deployment after change",
    )?;
    load::logs_clean(&id)?;
    Ok(id)
}

fn interruption_ready(state: &Path) -> Result<bool> {
    let current = read_record(state)?;
    if current["pending"]["port"] != 19188 {
        return Ok(false);
    }
    // publish_existing keeps the old inode until the exchange is durable.
    for entry in fs::read_dir(state)? {
        if entry?
            .file_name()
            .as_encoded_bytes()
            .starts_with(b".outbound-proxy-recovery-")
        {
            return Ok(false);
        }
    }
    // Persist its removal and check that the pending record survived the sync.
    fs::File::open(state)?.sync_all()?;
    Ok(read_record(state)? == current)
}

pub(crate) fn interrupt() -> Result {
    let state = Path::new(STATE);
    require(record()?["pending"].is_null(), "Deployment already pending")?;
    let mut child = command(&[WRAPPER, "reconfigure", "--port", "19188"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let start = Instant::now();
    loop {
        if interruption_ready(state)? {
            child.kill()?;
            require(
                child.wait()?.signal() == Some(9) && interruption_ready(state)?,
                "Deployment missed the interruption point",
            )?;
            return Ok(());
        }
        require(
            child.try_wait()?.is_none(),
            "Reconfiguration ended without a journal",
        )?;
        if start.elapsed() > Duration::from_secs(90) {
            child.kill()?;
            child.wait()?;
            return Err("Missing durable deployment journal".into());
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn first_install(old: &str, new: &str) -> Result {
    call(&[WRAPPER, "install", "--image", new])?;
    call(&[WRAPPER, "remove"])?;
    let pins = fs::read_to_string("scripts/installer.sha256")?;
    let pin = pins
        .lines()
        .find_map(|s| s.strip_suffix("  linux-amd64"))
        .filter(|h| oci::hex(h, 64))
        .ok_or("Missing Linux installer pin")?;
    let installer = format!("{STATE}/installer-{pin}/installer");
    require(
        oci::sha256(&fs::read(&installer)?) == pin,
        "Cached installer mismatch",
    )?;
    let output = command(&[
        &installer,
        "install",
        "--image",
        old,
        "--clients",
        "--inventory",
        "--lan",
        LAN,
        "--subnet",
        "192.0.2.0/26",
    ])
    .env("OP_INSTALLER_SHA256", pin)
    .env("OP_SELECTED_IMAGE", old)
    .env("OP_UTILITY_IMAGE", new)
    .output()?;
    checked(output, "Install historical image using reviewed helper")?;
    Ok(())
}

pub(crate) fn default_upgrade(old: &str, new: &str, index: &str) -> Result<Value> {
    fs::DirBuilder::new().mode(0o700).create(LAB)?;
    first_install(old, new)?;
    let id = default_service()?;
    ready(&id, old)?;
    let conflict = TcpListener::bind("127.0.0.1:18988")?;
    let failure = command(&[WRAPPER, "reconfigure", "--port", "18988"]).output()?;
    require(
        failure.status.code() == Some(1)
            && default_service()? == id
            && record()?["pending"].is_null(),
        "Port conflict changed service",
    )?;
    drop(conflict);
    for (name, port) in [("first", 29999), ("second", 29998)] {
        cli(
            &id,
            &["add", name],
            &format!("https://lab:fixture-only@127.0.0.1:{port}"),
        )?;
    }
    cli(&id, &["failover", "on"], "")?;
    cli(&id, &["docker", "on"], "")?;
    default_status(old, 18888, &INITIAL)?;
    eprintln!("Replacing the historical service with the verified candidate");
    call(&[WRAPPER, "install", "--image", new, "--port", "18988"])?;
    let id = default_status(new, 18988, &INITIAL)?;
    identities(&id)?;
    default_ingress(&id, new, 18988)?;
    restore(new)?;
    cli(
        &id,
        &["add", "after-upgrade"],
        "https://lab:fixture-only@127.0.0.1:29997",
    )?;
    eprintln!("Rolling back the image and retaining the post-upgrade edit");
    call(&[WRAPPER, "rollback"])?;
    default_status(old, 18888, &EDITED)?;
    interrupt()?;
    checkpoint(
        "resume",
        old,
        new,
        index,
        json!({"owner":record()?["owner"]}),
    )?;
    Err(Reboot("resume").into())
}

pub(crate) fn default_recover(old: &str, new: &str, context: &Value) -> Result<Value> {
    let current = record()?;
    require(
        current["owner"] == context["owner"]
            && current["pending"]["port"] == 19188
            && current["active"]["image"] == old,
        "Unexpected interrupted deployment",
    )?;
    let status: Value = serde_json::from_str(&call(&[WRAPPER, "status"])?)?;
    require(
        status["recovery_required"] == true
            && !call(&["nft", "list", "tables"])?.contains("outbound_proxy_deploy"),
        "Pending boot restored LAN",
    )?;
    call(&[WRAPPER, "reconfigure", "--port", "19188"])?;
    let id = default_status(old, 19188, &EDITED)?;
    default_ingress(&id, new, 19188)?;
    call(&[WRAPPER, "remove"])?;
    call(&[WRAPPER, "remove"])?;
    call(&[
        WRAPPER,
        "install",
        "--image",
        new,
        "--clients",
        "--inventory",
        "--lan",
        LAN,
        "--subnet",
        "192.0.2.0/26",
    ])?;
    default_status(new, 18888, &EDITED)?;
    call(&[WRAPPER, "remove"])?;
    require(
        inspect("volume", "outbound-proxy-catalog")?["Name"] == "outbound-proxy-catalog",
        "Catalog was removed",
    )?;
    let final_state = snapshot("outbound-proxy-catalog", &format!("{LAB}/retained"), new)?;
    require(
        default_backup(&final_state.state),
        "Credentials or preferences changed during recovery",
    )?;
    Ok(
        json!({"loopback_and_lan_mappings":[18988,19188],"denied":[EXCLUDED,"direct ingress","remote management"],"conflict":true,"upgrade":true,"rollback":true,"entries":EDITED,"isolated_restore":true,"interrupted":true,"reboot":true,"reinstall":true}),
    )
}
pub fn service_privileges(status: &str) -> bool {
    process_privileges(status, 10001, 10001)
}

pub fn inventory_privileges(status: &str, group: u32) -> bool {
    process_privileges(status, 10002, group)
}

fn process_privileges(status: &str, uid: u32, gid: u32) -> bool {
    let field = |key: &str| {
        status
            .lines()
            .find_map(|s| s.strip_prefix(key))
            .map(str::trim)
    };
    let matches_id = |key, id: u32| {
        let expected = id.to_string();
        field(key).is_some_and(|s| s.split_whitespace().eq([expected.as_str(); 4]))
    };
    matches_id("Uid:", uid)
        && matches_id("Gid:", gid)
        && (field("Groups:") == Some("") || (uid == 10001 && field("Groups:") == Some("10001")))
        && field("CapEff:") == Some("0000000000000000")
}

pub fn denied(code: Option<i32>, err: &str) -> bool {
    code == Some(1)
        && err.contains("nc: connect to ")
        && (err.contains("timed out") || err.contains("Connection refused"))
}
pub fn boot_order(hold: &str, docker: &str) -> bool {
    matches!((hold.parse::<u64>(),docker.parse::<u64>()),(Ok(a),Ok(b)) if a>0 && a<b)
}

const SSH: [&str; 8] = [
    "ssh",
    "-o",
    "BatchMode=yes",
    "-o",
    "ConnectTimeout=3",
    "-o",
    "StrictHostKeyChecking=yes",
    "op-guest-peer",
];
const CLIENT_IP: &str = "192.168.170.14";
const GATEWAY: &str = "192.168.170.1";
const SITE_INGRESS: &str = "172.22.240.2";
const SITE_VOLUME: &str = "qa-outbound-catalog";
const SITE_NETWORK: &str = "qa-outbound-proxy";
const SITE_CLIENT: &str = "qa-client";
const SITE_YAML: &str = include_str!("../fixtures/site-compose.yaml");
const INGRESS: &str = r#"
add table ip qa_outbound_container
flush table ip qa_outbound_container

table ip qa_outbound_container {
    chain guard {
        type filter hook prerouting priority raw; policy accept;
        ip daddr 172.22.240.2 tcp dport { 18888, 18890 } drop
        iifname != "lo" ip daddr 127.0.0.1 tcp dport { 18888, 18890 } drop
        ip daddr 192.0.2.10 tcp dport 18888 iifname != "enp0s3" drop
        ip daddr 192.0.2.10 tcp dport 18888 ip saddr != 192.0.2.0/26 drop
        ip daddr { 192.168.170.1, 192.168.170.14 } tcp dport 18888 iifname != "br-qa-proxy" drop
        ip daddr { 192.168.170.1, 192.168.170.14 } tcp dport 18888 ip saddr != 192.168.170.0/28 drop
    }
    chain publish {
        type nat hook prerouting priority -101; policy accept;
        iifname "enp0s3" ip saddr 192.0.2.0/26 ip daddr 192.0.2.10 fib daddr type local tcp dport 18888 counter dnat to 172.22.240.2:18888
        iifname "br-qa-proxy" ip saddr 192.168.170.0/28 ip daddr 192.168.170.1 tcp dport 18888 counter dnat to 192.168.170.14:18888
    }
    chain replies {
        type nat hook postrouting priority srcnat - 1; policy accept;
        oifname "br-qa-proxy" ip saddr 192.168.170.0/28 ip daddr 192.168.170.14 tcp dport 18888 ct original ip daddr 192.168.170.1 counter snat to 192.168.170.1
    }
}
"#;
const UNIT_TEXT: &str = r#"
[Unit]
Description=Guest outbound proxy LAN and existing Docker client endpoints
After=nftables.service
Before=docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /opt/qa-outbound-proxy/ingress.nft
ExecReload=/usr/sbin/nft -f /opt/qa-outbound-proxy/ingress.nft
ExecStop=-/usr/sbin/nft delete table ip qa_outbound_container

[Install]
WantedBy=multi-user.target
"#;
const HOLD: &str = r#"
add table ip qa_rust_maintenance
flush table ip qa_rust_maintenance
table ip qa_rust_maintenance {
 chain maintenance {
  type filter hook prerouting priority raw - 1; policy accept;
  ip daddr { 192.0.2.10, 172.22.240.2, 192.168.170.1, 192.168.170.14 } tcp dport 18888 counter drop
 }
}
add table bridge qa_rust_maintenance
flush table bridge qa_rust_maintenance
table bridge qa_rust_maintenance {
 chain maintenance {
  type filter hook prerouting priority -301; policy accept;
  ether type ip ip daddr 192.168.170.14 tcp dport 18888 counter drop
 }
}
"#;

fn bridge_client() -> Result<String> {
    let info = inspect("container", SITE_CLIENT)?;
    require(
        info["State"]["Running"] == true
            && info["NetworkSettings"]["Networks"][SITE_NETWORK]["IPAddress"] == "192.168.170.3",
        "Missing reserved Docker client",
    )?;
    let pid = info["State"]["Pid"]
        .as_u64()
        .filter(|n| *n > 0)
        .ok_or("Missing client PID")?;
    Ok(pid.to_string())
}

fn bridge_command() -> Result<std::process::Command> {
    Ok(command(&[
        "nsenter",
        "--target",
        &bridge_client()?,
        "--net",
        "--",
    ]))
}

fn connection(source: &str, target: &str, port: &str, allow: bool) -> Result {
    let mut cmd = if source == "bridge" {
        bridge_command()?
    } else {
        command(&SSH)
    };
    cmd.args(["nc", "-z", "-v", "-w", "2"]);
    if source != "bridge" {
        cmd.args(["-s", source]);
    }
    let output = cmd.args([target, port]).output()?;
    if if allow {
        output.status.success()
    } else {
        denied(
            output.status.code(),
            &String::from_utf8_lossy(&output.stderr),
        )
    } {
        Ok(())
    } else {
        Err(format!(
            "Unexpected network result {source} -> {target}:{port}, required connection = {allow}"
        )
        .into())
    }
}

fn peers(ingress: &str) -> Result {
    let path = checked(
        command(&SSH)
            .args(["ip", "route", "get", ingress])
            .output()?,
        "Peer route",
    )?;
    require(
        path.starts_with(&format!("{ingress} via {LAN} ")),
        "Missing direct-ingress test route",
    )?;
    for from in [PERMITTED, EXCLUDED] {
        connection(from, LAN, "26445", true)?;
        connection(from, LAN, "18890", false)?;
    }
    connection(PERMITTED, ingress, "18890", false)?;
    connection(PERMITTED, ingress, "18888", false)
}

fn lan_checks(port: &str, allow: bool) -> Result {
    connection(PERMITTED, LAN, port, allow)?;
    connection(EXCLUDED, LAN, port, false)
}

fn bridge_checks(allow: bool) -> Result {
    for ip in [CLIENT_IP, GATEWAY] {
        connection("bridge", ip, "18888", allow)?;
        connection("bridge", ip, "18890", false)?;
    }
    Ok(())
}

fn peer_traffic(label: &str) -> Result<Vec<String>> {
    let mut paths = Vec::new();
    for host in [LAN, GATEWAY, CLIENT_IP] {
        for secure in [false, true] {
            let path = format!("/{label}-{host}-{secure}");
            let mut cmd = if host == LAN {
                command(&SSH)
            } else {
                bridge_command()?
            };
            cmd.args([
                "curl",
                "-q",
                "--max-time",
                "8",
                "--noproxy",
                "unused.invalid",
                "-fsS",
            ]);
            if host == LAN {
                cmd.args(["--interface", PERMITTED]);
            }
            let origin = if secure {
                "https://origin.invalid"
            } else {
                "http://origin.invalid:26080"
            };
            cmd.args([
                "--proxy",
                &format!("http://{host}:18888"),
                &format!("{origin}{path}"),
            ]);
            let result = if secure {
                cmd.args(["--cacert", "/dev/stdin"]);
                input(cmd, &fs::read(load::CA)?)?
            } else {
                cmd.output()?
            };
            let text = checked(result, &format!("Forward {path}"))?;
            require(text == "qa-origin", "Wrong peer response")?;
            paths.push(path);
        }
    }
    Ok(paths)
}

const ENV_FILE: &str = "/opt/qa-outbound-proxy/.env";

fn settings(image: &str) -> String {
    format!("HOST_PANEL_PORT=18890\nOP_IMAGE={image}\nHOST_PROXY_PORT=18888\n")
}

pub fn site_settings(text: &str, before: &str, after: &str) -> Result<String> {
    require(text == settings(before), "Unexpected site settings")?;
    Ok(settings(after))
}

pub(crate) fn write_site(name: &str, text: &str) -> Result {
    let mut stage = tempfile::NamedTempFile::new_in(LAB)?;
    stage.write_all(text.as_bytes())?;
    stage.as_file().sync_all()?;
    stage.persist(Path::new(LAB).join(name))?;
    fs::File::open(LAB)?.sync_all()?;
    Ok(())
}

pub(crate) fn compose(image: &str, args: &[&str]) -> Result<String> {
    let file = fs::symlink_metadata(ENV_FILE)?;
    require(
        file.is_file()
            && file.nlink() == 1
            && file.uid() == 0
            && file.gid() == 0
            && file.mode() & 0o7777 == 0o600
            && fs::read_to_string(ENV_FILE)? == settings(image)
            && fs::read_to_string(format!("{LAB}/compose.yaml"))? == SITE_YAML,
        "Unsafe or changed site settings",
    )?;
    let output = command(&[
        "docker",
        "compose",
        "--project-directory",
        LAB,
        "--env-file",
        ENV_FILE,
    ])
    .current_dir(LAB)
    .args(args)
    .output()?;
    checked(output, "Site Compose")
}

pub(crate) fn launch_site(image: &str) -> Result {
    compose(image, &["config", "--quiet"])?;
    require(
        compose(image, &["config", "--images"])? == image,
        "Wrong rendered image",
    )?;
    compose(
        image,
        &["up", "-d", "--no-deps", "--pull", "never", "proxy"],
    )?;
    Ok(())
}

fn change_site(before: &str, after: &str, context: &Value) -> Result {
    require(
        maintenance_matches(&maintenance("ip")?, &maintenance("bridge")?)
            && context["ingress"] == site_policy()?,
        "Maintenance deny or site policy changed before replacement",
    )?;
    let next = site_settings(&fs::read_to_string(ENV_FILE)?, before, after)?;
    write_site(".env", &next)?;
    launch_site(after)
}

pub(crate) fn site_id(image: &str) -> Result<String> {
    let id = compose(image, &["ps", "-q", "proxy"])?;
    require(oci::hex(&id, 64), "Missing site writer")?;
    Ok(id)
}

fn install_ingress() -> Result {
    let tables = call(&["nft", "list", "tables"])?;
    require(
        !tables.contains("qa_outbound_container") && !tables.contains("qa_rust_maintenance"),
        "Unexpected fixture policy",
    )?;
    fs::write(format!("{LAB}/ingress.nft"), INGRESS)?;
    fs::write(format!("{LAB}/hold.nft"), HOLD)?;
    fs::write(UNIT, UNIT_TEXT)?;
    call(&["systemctl", "daemon-reload"])?;
    call(&["systemctl", "enable", "--now", "qa-outbound.service"])?;
    Ok(())
}

pub(crate) fn hold() -> Result {
    let path = format!("{UNIT}.d");
    fs::create_dir(&path)?;
    fs::write(
        format!("{path}/hold.conf"),
        format!("[Service]\nExecStartPre=/usr/sbin/nft -f {LAB}/hold.nft\n"),
    )?;
    call(&["systemctl", "daemon-reload"])?;
    call(&["nft", "-f", &format!("{LAB}/hold.nft")])?;
    closed()
}

fn maintenance(family: &str) -> Result<String> {
    call(&[
        "nft",
        "-s",
        "-n",
        "list",
        "table",
        family,
        "qa_rust_maintenance",
    ])
}

// Stateless numeric readback preserves the chain hooks, rule order and bindings.
// nft elides the redundant Ethernet type in the bridge rule.
fn maintenance_matches(ip: &str, bridge: &str) -> bool {
    let expected_ip = "table ip qa_rust_maintenance { chain maintenance {
        type filter hook prerouting priority -301; policy accept;
        ip daddr { 172.22.240.2, 192.0.2.10, 192.168.170.1, 192.168.170.14 }
        tcp dport 18888 counter drop } }";
    let expected_bridge = "table bridge qa_rust_maintenance { chain maintenance {
        type filter hook prerouting priority -301; policy accept;
        ip daddr 192.168.170.14 tcp dport 18888 counter drop } }";
    ip.split_whitespace().eq(expected_ip.split_whitespace())
        && bridge
            .split_whitespace()
            .eq(expected_bridge.split_whitespace())
}

pub(crate) fn site_policy() -> Result<String> {
    require(
        fs::read_to_string(format!("{LAB}/ingress.nft"))? == INGRESS
            && fs::read_to_string(format!("{LAB}/hold.nft"))? == HOLD
            && fs::read_to_string(UNIT)? == UNIT_TEXT,
        "Changed site policy files",
    )?;
    call(&[
        "nft",
        "-s",
        "-n",
        "list",
        "table",
        "ip",
        "qa_outbound_container",
    ])
}

pub(crate) fn closed() -> Result {
    require(
        maintenance_matches(&maintenance("ip")?, &maintenance("bridge")?),
        "Unexpected maintenance deny",
    )?;
    lan_checks("18888", false)?;
    bridge_checks(false)
}

pub(crate) fn activate(
    image: &str,
    label: &str,
    fixture: &load::Fixture,
    paths: &mut Vec<String>,
) -> Result {
    fixture.verify(&paths.iter().map(String::as_str).collect::<Vec<_>>())?;
    // Keep the boot hold on disk until every client passes. A failed check
    // restores both live drops in one transaction and leaves the journal.
    let mut remove = command(&["nft", "-f", "-"]);
    remove.current_dir(LAB);
    checked(
        input(
            remove,
            b"delete table ip qa_rust_maintenance\ndelete table bridge qa_rust_maintenance\n",
        )?,
        "Lift maintenance hold",
    )?;
    let checked = (|| -> Result {
        published(label, fixture, paths)?;
        load::logs_clean(&site_id(image)?)?;
        Ok(())
    })();
    if checked.is_err() {
        call(&["nft", "-f", &format!("{LAB}/hold.nft")])?;
        closed()?;
    }
    checked?;
    fs::remove_file(format!("{UNIT}.d/hold.conf"))?;
    fs::remove_dir(format!("{UNIT}.d"))?;
    call(&["systemctl", "daemon-reload"])?;
    Ok(())
}

pub(crate) fn published(label: &str, fixture: &load::Fixture, paths: &mut Vec<String>) -> Result {
    peers(SITE_INGRESS)?;
    lan_checks("18888", true)?;
    bridge_checks(true)?;
    paths.extend(peer_traffic(label)?);
    fixture.verify(&paths.iter().map(String::as_str).collect::<Vec<_>>())
}

pub(crate) fn local(
    image: &str,
    label: &str,
    catalog: &[&str],
    paths: &mut Vec<String>,
) -> Result<Value> {
    local_image(image, image, label, catalog, paths)
}

pub(crate) fn local_image(
    base: &str,
    image: &str,
    label: &str,
    catalog: &[&str],
    paths: &mut Vec<String>,
) -> Result<Value> {
    let id = site_id(base)?;
    let mut state = ready(&id, image)?;
    let live = inspect("container", &id)?;
    let networks = &live["NetworkSettings"]["Networks"];
    require(
        live["HostConfig"]["RestartPolicy"]["Name"] == "unless-stopped"
            && live["Config"]["Labels"]["com.docker.compose.project"] == "qa-outbound"
            && networks["qa-outbound_ingress"]["IPAddress"] == SITE_INGRESS
            && networks[SITE_NETWORK]["IPAddress"] == CLIENT_IP
            && live["Mounts"].as_array().is_some_and(|mounts| {
                mounts.iter().any(|m| {
                    m["Name"] == SITE_VOLUME && m["Destination"] == "/var/lib/outbound-proxy"
                })
            })
            && call(&["docker", "port", &id, "18890/tcp"])? == "127.0.0.1:18890"
            && call(&["docker", "port", &id, "18888/tcp"])? == "127.0.0.1:18888",
        "Site deployment drift",
    )?;
    require(
        catalog_matches(&state, catalog)
            && state["selected"] == "first"
            && state["enabled"] == true
            && state["running"] == true
            && state["docker"] == true
            && state["failover"] == false
            && client_present(&state),
        "Unexpected site catalog, inventory or preferences",
    )?;
    let session = call(&[
        "curl",
        "-q",
        "--noproxy",
        "*",
        "-fsS",
        "--max-time",
        "5",
        "-H",
        "Origin: http://127.0.0.1:18890",
        "-H",
        "Content-Type: application/json",
        "--data",
        "{}",
        "http://127.0.0.1:18890/api/session",
    ])?;
    require(
        crate::contract::api_matches(
            "/api/session",
            (200, session.as_bytes()),
            (200, session.as_bytes()),
        ),
        "Invalid local session",
    )?;
    for secure in [false, true] {
        let path = format!("/{label}-host-{secure}");
        load::traffic("http://127.0.0.1:18888", secure, &path)?;
        paths.push(path);
    }
    load::logs_clean(&id)?;
    state["deployment"]["image"] = Value::Null;
    Ok(state)
}

pub(crate) fn stopped(image: &str) -> Result {
    compose(image, &["stop", "proxy"])?;
    require(
        call(&[
            "docker",
            "ps",
            "-q",
            "--filter",
            &format!("volume={SITE_VOLUME}"),
        ])?
        .is_empty(),
        "Site catalog still has a writer",
    )
}

pub(crate) fn setup_site(old: &str, new: &str) -> Result<String> {
    write_site("compose.yaml", SITE_YAML)?;
    write_site(".env", &settings(old))?;
    install_ingress()?;
    call(&[
        "docker",
        "network",
        "create",
        "--internal",
        "--subnet",
        "192.168.170.0/28",
        "--gateway",
        GATEWAY,
        "--opt",
        "com.docker.network.bridge.name=br-qa-proxy",
        SITE_NETWORK,
    ])?;
    call(&["docker", "volume", "create", SITE_VOLUME])?;
    let client = call(&[
        "docker",
        "run",
        "-d",
        "--pull",
        "never",
        "--read-only",
        "--restart",
        "unless-stopped",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--name",
        SITE_CLIENT,
        "--network",
        SITE_NETWORK,
        "--ip",
        "192.168.170.3",
        "--entrypoint",
        "/usr/local/bin/access-probe",
        new,
        "listen",
        "18888",
    ])?;
    launch_site(old)?;
    let id = site_id(old)?;
    ready(&id, old)?;
    cli(&id, &["add", "first"], load::FIRST)?;
    cli(&id, &["add", "second"], load::SECOND)?;
    cli(&id, &["use", "first"], "")?;
    cli(&id, &["docker", "on"], "")?;
    cli(&id, &["enable"], "")?;
    Ok(client)
}
pub(crate) fn site_start(old: &str, new: &str, index: &str) -> Result<Value> {
    let fixture = load::Fixture::start(false)?;
    let client = setup_site(old, new)?;
    let id = site_id(old)?;
    eprintln!("Confirming the site baseline and client paths");
    let mut paths = Vec::new();
    let baseline = local(old, "baseline", &INITIAL, &mut paths)?;
    published("baseline", &fixture, &mut paths)?;
    write_site("previous.env", &fs::read_to_string(ENV_FILE)?)?;
    checkpoint(
        "site-resume",
        old,
        new,
        index,
        json!({"client":client,"id":id,"prior":baseline,"ingress":site_policy()?}),
    )?;
    eprintln!("Applying the persistent maintenance deny before stopping writers");
    hold()?;
    stopped(old)?;
    let backup = snapshot(SITE_VOLUME, &format!("{LAB}/backup"), new);
    let Some(backup) = backup
        .ok()
        .filter(|backup| site_backup(&backup.state, false))
    else {
        launch_site(old)?;
        require(
            local(old, "recovered", &INITIAL, &mut paths)? == baseline,
            "Backup recovery changed the original deployment",
        )?;
        activate(old, "recovered", &fixture, &mut paths)?;
        return Err("Snapshot failed. Verified the recovered historical service.".into());
    };
    // Keep the original journal throughout stop and backup. A partial checkpoint
    // has no digest and cannot authorize replacement after reboot.
    let mut pending: Value = serde_json::from_slice(&fs::read(PENDING)?)?;
    pending["context"]["backup_sha256"] = backup.sha256.into();
    write_site("pending.json", &serde_json::to_string(&pending)?)?;
    Err(Reboot("site-resume").into())
}

pub(crate) fn site_resume(old: &str, new: &str, context: &Value) -> Result<Value> {
    let fixture = load::Fixture::start(true)?;
    call(&["systemctl", "is-active", "--quiet", "qa-outbound.service"])?;
    let entered =
        |unit: &str, property: &str| call(&["systemctl", "show", "--value", "-p", property, unit]);
    require(
        boot_order(
            &entered("qa-outbound.service", "ActiveEnterTimestampMonotonic")?,
            &entered("docker.service", "ExecMainStartTimestampMonotonic")?,
        ),
        "Late boot hold",
    )?;
    let id = context["id"]
        .as_str()
        .filter(|s| oci::hex(s, 64))
        .ok_or("Missing prior site ID")?;
    let prior = inspect("container", id)?;
    // Docker detaches the stopped writer's endpoint. Failed ARP for that
    // address cannot establish the deny. Repeat the probes after local recovery.
    let writers = call(&[
        "docker",
        "ps",
        "-q",
        "--filter",
        &format!("volume={SITE_VOLUME}"),
    ])?;
    require(
        prior["Image"] == old
            && inspect("container", SITE_CLIENT)?["Id"] == context["client"]
            && context["ingress"] == site_policy()?
            && stopped_with_hold(
                &prior,
                &writers,
                &maintenance("ip")?,
                &maintenance("bridge")?,
            ),
        "Writer, peer or maintenance policy changed during reboot",
    )?;
    bridge_client()?;
    let digest = context["backup_sha256"]
        .as_str()
        .ok_or("Missing catalog backup digest")?;
    let saved = archive(&format!("{LAB}/backup/catalog.tar.gz"), Some(digest))?.state;
    require(
        fs::read_to_string(format!("{LAB}/previous.env"))? == settings(old)
            && site_backup(&saved, false)
            && snapshot(SITE_VOLUME, &format!("{LAB}/stopped"), new)?.state == saved,
        "Catalog changed during reboot",
    )?;
    eprintln!("Replacing the stopped site writer with LAN and Docker clients denied");
    change_site(old, new, context)?;
    let mut paths = Vec::new();
    let active = local(new, "candidate", &INITIAL, &mut paths)?;
    require(
        active == context["prior"],
        "Site view changed during replacement",
    )?;
    let id = site_id(new)?;
    identities(&id)?;
    crate::browser::site(&id, &fixture)?;
    closed()?;
    activate(new, "candidate", &fixture, &mut paths)?;
    cli(&id, &["add", "after-upgrade"], load::THIRD)?;
    let edited = local(new, "edited", &EDITED, &mut paths)?;
    hold()?;
    stopped(new)?;
    let latest = snapshot(SITE_VOLUME, &format!("{LAB}/latest"), new)?;
    require(
        site_backup(&latest.state, true),
        "Missing post-upgrade edit",
    )?;
    eprintln!("Reverting only the image, retaining the edited catalog");
    change_site(new, old, context)?;
    require(
        local(old, "rollback", &EDITED, &mut paths)? == edited,
        "Rollback changed the edited catalog",
    )?;
    closed()?;
    activate(old, "rollback", &fixture, &mut paths)?;
    require(
        inspect("container", SITE_CLIENT)?["Id"] == context["client"] && !Path::new(STATE).exists(),
        "Unexpected site adoption or peer replacement",
    )?;
    Ok(
        json!({"project":"qa-outbound","volume":SITE_VOLUME,"rollback":old,"entries":EDITED,"reboot_hold":true,
        "offline_backup":true,"uid_checks":true,"allowed":["loopback",PERMITTED,GATEWAY,CLIENT_IP],
        "denied":[EXCLUDED,SITE_INGRESS,"remote management"],"verified_origin_requests_after_reboot":paths.len()}),
    )
}

pub fn local_only(binding: &str, port: u16) -> bool {
    binding == format!("127.0.0.1:{port}")
}

// The unchanged installer image has no laboratory root. Exercise the real LAN
// mapping with a disposable HTTP listener sharing only the network namespace.
// The separate CA overlay exercises authenticated forwarding on both images.
fn default_ingress(service: &str, image: &str, port: u16) -> Result {
    require(
        local_only(&call(&["docker", "port", service, "18888/tcp"])?, port)
            && local_only(&call(&["docker", "port", service, "18890/tcp"])?, 18890),
        "Unexpected published ports",
    )?;
    let _connectivity = TcpListener::bind((LAN, 26445))?;
    let id = call(&[
        "docker",
        "run",
        "-d",
        "--rm",
        "--pull",
        "never",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--network",
        &format!("container:{service}"),
        "--entrypoint",
        "/usr/local/bin/access-probe",
        image,
        "listen",
        "18888",
    ])?;
    require(oci::hex(&id, 64), "Missing disposable listener")?;
    let result = (|| -> Result {
        wait(10, "loopback listener", || {
            call(&[
                "curl",
                "-q",
                "--noproxy",
                "*",
                "-fsS",
                "--max-time",
                "3",
                &format!("http://127.0.0.1:{port}/"),
            ])
            .is_ok_and(|s| s == "loopback probe")
        })?;
        peers("172.29.240.2")?;
        lan_checks(&port.to_string(), true)?;
        let text = checked(
            command(&SSH)
                .args([
                    "curl",
                    "-q",
                    "--noproxy",
                    "unused.invalid",
                    "-fsS",
                    "--interface",
                    PERMITTED,
                    "--max-time",
                    "5",
                    &format!("http://{LAN}:{port}/"),
                ])
                .output()?,
            "LAN mapping",
        )?;
        require(text == "loopback probe", "Incorrect permitted LAN response")?;
        call(&[
            "docker",
            "run",
            "--rm",
            "--pull",
            "never",
            "--network",
            "outbound-proxy-clients",
            "--read-only",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--entrypoint",
            "/usr/local/bin/access-probe",
            image,
            "closed",
            "18890",
            "172.29.241.1",
            "172.29.241.2",
        ])?;
        Ok(())
    })();
    call(&["docker", "stop", &id])?;
    result
}
pub fn site_backup(state: &Value, edited: bool) -> bool {
    let mut entries = vec![
        json!({"name":"first","uri":load::FIRST}),
        json!({"name":"second","uri":load::SECOND}),
    ];
    if edited {
        entries.push(json!({"name":"after-upgrade","uri":load::THIRD}));
    }
    state
        == &json!({"upstreams":entries,"enabled":true,"selected":"first","docker":true,"failover":false,"interval":60,"port":18888})
}
pub fn default_backup(view: &Value) -> bool {
    let entries=EDITED.iter().zip([29999,29998,29997]).map(|(name,port)|
        json!({"name":name,"uri":format!("https://lab:fixture-only@127.0.0.1:{port}")})).collect::<Vec<_>>();
    view == &json!({"upstreams":entries,"enabled":false,"selected":null,"docker":true,"failover":true,"interval":60,"port":18888})
}
pub fn stopped_with_hold(writer: &Value, writers: &str, ip: &str, bridge: &str) -> bool {
    writer["State"]["Running"] == false && writers.is_empty() && maintenance_matches(ip, bridge)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interruption_waits_for_pending_exchange_cleanup() -> Result {
        let state = tempfile::tempdir()?;
        let record = state.path().join("deployment.json");
        let old = state
            .path()
            .join(".outbound-proxy-recovery-67465dd4-d991-4b45-9f34-28fe467613ab");
        fs::write(&record, br#"{"pending":null}"#)?;
        assert!(!interruption_ready(state.path())?);
        fs::rename(&record, &old)?;
        fs::write(&record, br#"{"pending":{"port":19188}}"#)?;
        assert!(!interruption_ready(state.path())?);
        fs::remove_file(old)?;
        assert!(interruption_ready(state.path())?);
        Ok(())
    }
}
