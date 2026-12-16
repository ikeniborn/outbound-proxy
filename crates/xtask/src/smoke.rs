//! Offline image qualification and installation on a disposable Linux VM.
use crate::{contract, oci};
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    os::unix::fs::MetadataExt,
    path::Path,
    process::{Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

pub(crate) type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

pub fn catalog_matches(status: &Value, expected: &[&str]) -> bool {
    status["upstreams"].as_array().is_some_and(|entries| {
        entries
            .iter()
            .map(|u| u["name"].as_str())
            .eq(expected.iter().copied().map(Some))
    })
}

pub(crate) const STATE: &str = "/var/lib/outbound-proxy-deployment";
pub(crate) const LAB: &str = "/opt/qa-outbound-proxy";
pub(crate) const UNIT: &str = "/etc/systemd/system/qa-outbound.service";
pub(crate) const WRAPPER: &str = "scripts/docker-proxy.sh";

pub(crate) fn require(success: bool, message: &'static str) -> Result {
    if success {
        Ok(())
    } else {
        Err(message.into())
    }
}

// Do not inherit credentials, proxy variables, contexts or tool overrides.
pub(crate) fn command(args: &[&str]) -> Command {
    let mut cmd = Command::new(args[0]);
    cmd.args(&args[1..])
        .env_clear()
        .env("PATH", "/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
        .env("HOME", "/root")
        .env("LC_ALL", "C")
        .env("DOCKER_HOST", "unix:///var/run/docker.sock")
        .env("COMPOSE_DISABLE_ENV_FILE", "1");
    cmd
}

pub(crate) fn input(mut cmd: Command, data: &[u8]) -> Result<Output> {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let sent = child.stdin.take().unwrap().write_all(data);
    let output = child.wait_with_output()?;
    sent?;
    Ok(output)
}

pub(crate) fn checked(result: Output, action: &str) -> Result<String> {
    if !result.status.success() {
        return Err(format!("{action} failed ({})", result.status).into());
    }
    Ok(String::from_utf8(result.stdout)?.trim().to_owned())
}

pub(crate) fn call(args: &[&str]) -> Result<String> {
    checked(
        command(args).output()?,
        &args[..args.len().min(2)].join(" "),
    )
}

pub(crate) fn wait(seconds: u64, label: &str, mut check: impl FnMut() -> bool) -> Result {
    let start = Instant::now();
    while !check() {
        if start.elapsed() >= Duration::from_secs(seconds) {
            return Err(format!("Timed out waiting for {label}").into());
        }
        thread::sleep(Duration::from_millis(200));
    }
    Ok(())
}

pub fn matches_image(image: &Value, id: &str, revision: &str) -> bool {
    image["Id"] == id
        && image["Architecture"] == "amd64"
        && image["Os"] == "linux"
        && image["Config"]["Labels"]["org.opencontainers.image.revision"] == revision
}

pub fn empty(containers: &str, volumes: &str, networks: &str) -> bool {
    let mut names: Vec<_> = networks.lines().collect();
    names.sort_unstable();
    containers.is_empty() && volumes.is_empty() && names == ["bridge", "host", "none"]
}

pub(crate) fn guard(resuming: bool) -> Result {
    let marker = Path::new("/etc/outbound-proxy-disposable");
    let msg = "Require a root-owned 0600 disposable VM marker";
    let meta = marker.symlink_metadata().map_err(|_| msg)?;
    require(
        meta.is_file()
            && meta.nlink() == 1
            && meta.uid() == 0
            && meta.mode() & 0o7777 == 0o600
            && fs::read_to_string(marker)?.trim() == "outbound-proxy-disposable-vm",
        msg,
    )?;
    require(
        call(&["id", "-u"])? == "0"
            && call(&["uname", "-m"])? == "x86_64"
            && call(&[
                "docker",
                "info",
                "--format",
                "{{.OSType}}/{{.Architecture}}",
            ])? == "linux/x86_64",
        "Require root on a native Linux AMD64 guest",
    )?;
    if !resuming {
        for path in [
            STATE,
            LAB,
            UNIT,
            &format!("{UNIT}.d"),
            "/etc/systemd/system/outbound-proxy-lan.service",
            "/etc/outbound-proxy",
            "/var/lib/outbound-proxy",
        ] {
            require(
                Path::new(path)
                    .symlink_metadata()
                    .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound),
                "Require a disposable VM with no installation",
            )?;
        }
        require(
            empty(
                &call(&["docker", "ps", "-aq"])?,
                &call(&["docker", "volume", "ls", "-q"])?,
                &call(&["docker", "network", "ls", "--format", "{{.Name}}"])?,
            ),
            "Require a fresh Docker daemon without containers, volumes or custom networks",
        )?;
    }
    Ok(())
}

fn blob(layout: &Path, digest: &str) -> Result<Vec<u8>> {
    let name = digest
        .strip_prefix("sha256:")
        .filter(|h| oci::hex(h, 64))
        .ok_or("Invalid digest")?;
    let data = fs::read(layout.join("blobs/sha256").join(name))?;
    require(
        oci::sha256(&data) == name,
        "OCI blob changed after verification",
    )?;
    Ok(data)
}

// Pin every byte of the projection again. Skopeo 1.13 cannot select the platform
// from this producer's index. Give both Docker stores the same AMD64 descriptor.
fn project(layout: &Path, destination: &Path, image: &oci::Verified) -> Result {
    let index: Value = serde_json::from_slice(&blob(layout, &image.index)?)?;
    let manifest = index["manifests"]
        .as_array()
        .and_then(|list| list.iter().find(|m| m["digest"] == image.amd64_manifest))
        .ok_or("Missing AMD64 manifest")?;
    let target = destination.join("blobs/sha256");
    fs::create_dir_all(&target)?;
    let bytes = blob(layout, &image.amd64_manifest)?;
    let image_manifest: Value = serde_json::from_slice(&bytes)?;
    fs::write(target.join(&image.amd64_manifest[7..]), bytes)?;
    for item in image_manifest["layers"]
        .as_array()
        .ok_or("Missing layers")?
        .iter()
        .chain([&image_manifest["config"]])
    {
        let digest = item["digest"].as_str().ok_or("Missing digest")?;
        let bytes = blob(layout, digest)?;
        fs::write(target.join(&digest[7..]), bytes)?;
    }
    fs::write(
        destination.join("index.json"),
        serde_json::to_vec(&json!({"schemaVersion":2,"manifests":[manifest]}))?,
    )?;
    fs::write(
        destination.join("oci-layout"),
        br#"{"imageLayoutVersion":"1.0.0"}"#,
    )?;
    Ok(())
}

pub(crate) fn load(layout: &Path, image: &oci::Verified, containerd: bool) -> Result {
    let stage = oci::staging(Path::new("/tmp"))?;
    let source = stage.path().join("amd64");
    project(layout, &source, image)?;
    let archive = stage.path().join("image.tar");
    let path = source.to_str().ok_or("Invalid staging path")?;
    let tar = archive.to_str().ok_or("Invalid archive path")?;
    if containerd {
        call(&[
            "tar",
            "-cf",
            tar,
            "-C",
            path,
            "index.json",
            "oci-layout",
            "blobs",
        ])?;
    } else {
        let policy = stage.path().join("policy.json");
        fs::write(
            &policy,
            serde_json::to_vec(&json!({
                "default":[{"type":"reject"}],
                "transports":{"oci":{(path):[{"type":"insecureAcceptAnything"}]}}
            }))?,
        )?;
        call(&[
            "skopeo",
            "--override-arch",
            "amd64",
            "--policy",
            policy.to_str().unwrap(),
            "copy",
            &format!("oci:{path}"),
            &format!(
                "docker-archive:{tar}:outbound-proxy:trial-{}",
                installer::uuid()?
            ),
        ])?;
    }
    call(&["docker", "load", "-i", tar])?;
    Ok(())
}

pub(crate) fn inspect(kind: &str, object: &str) -> Result<Value> {
    let mut results: Vec<Value> =
        serde_json::from_str(&call(&["docker", kind, "inspect", object])?)?;
    require(results.len() == 1, "Expected one inspected Docker object")?;
    Ok(results.pop().unwrap())
}

pub(crate) fn cli(service: &str, args: &[&str], uri: &str) -> Result<Value> {
    let mut cmd = command(&["docker", "exec", "-i", service, "outbound-proxy"]);
    cmd.args(args);
    let data = checked(input(cmd, uri.as_bytes())?, &format!("CLI {}", args[0]))?;
    Ok(contract::status(data.as_bytes())?)
}

pub(crate) fn ready(id: &str, image: &str) -> Result<Value> {
    let live = inspect("container", id)?;
    require(
        live["Image"] == image && live["Config"]["Image"] == image,
        "Wrong running image",
    )?;
    wait(30, "local service", || cli(id, &["status"], "").is_ok())?;
    let view = cli(id, &["status"], "")?;
    require(
        view["deployment"]["image"] == image && view["recovery_pending"] == false,
        "Unexpected running deployment",
    )?;
    Ok(view)
}

pub(crate) fn default_service() -> Result<String> {
    let id = call(&[
        "docker",
        "ps",
        "-q",
        "--no-trunc",
        "--filter",
        "label=com.docker.compose.project=outbound-proxy",
        "--filter",
        "label=com.docker.compose.service=proxy",
    ])?;
    require(oci::hex(&id, 64), "Expected one default service")?;
    Ok(id)
}

fn smoke(image: &str) -> Result {
    call(&[WRAPPER, "install", "--local-only", "--image", image])?;
    let checked = installed(image);
    call(&[WRAPPER, "remove"])?;
    checked?;
    let status: Value = serde_json::from_str(&call(&[WRAPPER, "status"])?)?;
    require(
        removed(
            &status,
            &call(&["docker", "ps", "-aq"])?,
            &call(&["docker", "volume", "ls", "-q"])?,
        ),
        "Removal changed the catalog or retained resources",
    )
}

fn installed(image: &str) -> Result {
    let id = default_service()?;
    let view = ready(&id, image)?;
    let mut expected: Value = serde_json::from_str(include_str!("../fixtures/status.json"))?;
    expected["deployment"]["image"] = json!(image);
    require(
        view == expected && cli(&id, &["list"], "")? == view,
        "Invalid fresh installation",
    )?;
    require(
        call(&["docker", "port", &id, "18890/tcp"])? == "127.0.0.1:18890",
        "Panel must be local only",
    )?;
    crate::browser::smoke(&id, image)?;
    let status: Value = serde_json::from_str(&call(&[WRAPPER, "status"])?)?;
    require(
        status["settings"]["image"] == image && status["recovery_required"] == false,
        "Incorrect installed settings",
    )?;
    Ok(())
}

pub(crate) fn evidence(operation: &str, data: Value) -> Result {
    let path = Path::new("dist/evidence");
    fs::create_dir_all(path)?;
    let mut file = tempfile::NamedTempFile::new_in(path)?;
    serde_json::to_writer_pretty(&mut file, &data)?;
    file.persist(path.join(format!("{operation}.json")))?;
    Ok(())
}

pub fn run(op: &str, layout: &Path) -> Result {
    let phase = std::env::var_os("OP_REHEARSAL_PHASE").unwrap_or_default();
    let phase = phase.to_str().ok_or("Invalid OP_REHEARSAL_PHASE")?;
    require(
        phase.is_empty()
            || (op == "rehearse"
                && matches!(
                    phase,
                    "browser" | "hourly" | "site" | "site-resume" | "resume"
                )),
        "Unexpected OP_REHEARSAL_PHASE",
    )?;
    let revision = std::env::var("OP_REVISION").map_err(|_| "Set OP_REVISION")?;
    let approved = std::env::var("OP_INDEX_DIGEST").map_err(|_| "Set OP_INDEX_DIGEST")?;
    let verified = oci::validate_layout(layout, &revision)?;
    require(verified.index == approved, "Unapproved OCI index")?;
    let resuming = matches!(phase, "resume" | "site-resume");
    guard(resuming)?;
    let containerd = call(&["docker", "info", "--format", "{{json .DriverStatus}}"])?
        .contains("io.containerd.snapshotter.v1");
    let candidate = if containerd {
        &verified.amd64_manifest
    } else {
        &verified.amd64_config
    };
    if !resuming {
        load(layout, &verified, containerd)?;
    }
    require(
        matches_image(&inspect("image", candidate)?, candidate, &revision),
        "Wrong candidate identity after load",
    )?;
    if op != "smoke" {
        let old = if containerd {
            contract::AMD64_MANIFEST
        } else {
            contract::AMD64_CONFIG
        };
        require(
            matches_image(
                &inspect("image", old)?,
                old,
                "138c95e9c407013848d623b81dfb2396e48fb616",
            ),
            "Wrong historical image",
        )?;
        let (name, report) = match (op, phase) {
            ("rehearse", "") => (
                "rehearse",
                crate::rehearsal::default_upgrade(old, candidate, &approved)?,
            ),
            ("rehearse", "resume") => {
                let context = crate::rehearsal::resume(phase, old, candidate, &approved)?;
                (
                    "rehearse",
                    crate::rehearsal::default_recover(old, candidate, &context)?,
                )
            }
            ("rehearse", "site") => (
                "site",
                crate::rehearsal::site_start(old, candidate, &approved)?,
            ),
            ("rehearse", "site-resume") => {
                let context = crate::rehearsal::resume(phase, old, candidate, &approved)?;
                (
                    "site",
                    crate::rehearsal::site_resume(old, candidate, &context)?,
                )
            }
            ("compare", "") => ("compare", crate::load::compare(old, candidate)?),
            ("rehearse", "browser") => ("browser", crate::browser::compare(old, candidate)?),
            ("rehearse", "hourly") => ("hourly", crate::load::hourly(old, candidate)?),
            _ => return Err("Unknown rehearsal phase".into()),
        };
        evidence(
            name,
            json!({"revision":revision,"index":approved,"old":old,"new":candidate,"platform":"linux/amd64",
              "candidate_manifest":verified.amd64_manifest,"candidate_config":verified.amd64_config,
              "baseline":contract::BASELINE_IMAGE,"results":report}),
        )?;
        if resuming {
            fs::remove_file(format!("{LAB}/pending.json"))?;
        }
        return Ok(());
    }
    smoke(candidate)?;
    evidence(
        op,
        json!({"revision":revision,"index":approved,"image":candidate,"platform":"linux/amd64","install":true,"panel":true,"csrf":true,"failover":true,"retained_volume":true,"remove":true}),
    )
}
pub fn removed(status: &Value, containers: &str, volumes: &str) -> bool {
    status.get("settings") == Some(&Value::Null)
        && status["recovery_required"] == false
        && containers.is_empty()
        && volumes.lines().any(|name| name == "outbound-proxy-catalog")
}
