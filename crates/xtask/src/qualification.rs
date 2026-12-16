//! Run only from the trusted master checkout. Never execute artifact content.
//! The first step emits validated identifiers. The separate publication step
//! requires those exact outputs and repeats all mutable eligibility checks.
use serde_json::Value;
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use xtask::oci::{self, hex, sha256};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

const REPO: &str = "ikeniborn/outbound-proxy";
const PRODUCER: &str = ".github/workflows/pr-image.yml";
const IMAGE: &str = "docker://ghcr.io/ikeniborn/outbound-proxy";
const MAX_API: u64 = 8 * 1024 * 1024;

fn command(program: &str) -> Result<Command> {
    let mut cmd = Command::new(program);
    cmd.env_clear()
        .env("PATH", env::var_os("PATH").ok_or("Missing PATH")?)
        .env("HOME", env::var("RUNNER_TEMP")?)
        .stdin(Stdio::null())
        .stderr(Stdio::null());
    Ok(cmd)
}

fn capture(cmd: &mut Command, limit: u64) -> Result<Vec<u8>> {
    let mut child = cmd.stdout(Stdio::piped()).spawn()?;
    let mut bytes = vec![];
    let result = child
        .stdout
        .take()
        .unwrap()
        .take(limit + 1)
        .read_to_end(&mut bytes);
    if result.is_err() || bytes.len() as u64 > limit {
        let _ = child.kill();
    }
    let status = child.wait()?;
    result?;
    if !status.success() || bytes.len() as u64 > limit {
        return Err("Remote client or artifact reader failed".into());
    }
    Ok(bytes)
}

fn gh(path: &str) -> Result<Command> {
    let mut cmd = command("gh")?;
    cmd.env("GH_TOKEN", env::var("GH_TOKEN")?)
        .env("GH_HOST", "github.com")
        .args(["api", &format!("repos/{REPO}/{path}")]);
    Ok(cmd)
}

fn api(path: &str) -> Result<Value> {
    let bytes = capture(&mut gh(path)?, MAX_API)?;
    serde_json::from_slice(&bytes).map_err(|_| "Invalid GitHub response".into())
}

fn output(name: &str, text: &str) -> Result {
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(env::var(name)?)?;
    writeln!(file, "{text}")?;
    Ok(())
}

fn id(value: &Value) -> Result<u64> {
    value
        .as_u64()
        .filter(|v| *v > 0)
        .ok_or_else(|| "Invalid GitHub identifier".into())
}

fn commit(value: &Value) -> Result<&str> {
    value
        .as_str()
        .filter(|s| hex(s, 40))
        .ok_or_else(|| "Invalid commit ID".into())
}

fn repo(value: &Value, repository_id: u64) -> bool {
    value["full_name"] == REPO && value["id"] == repository_id
}

fn check_workflow(revision: &str, trusted: &[u8]) -> Result {
    let mut cmd = gh(&format!("contents/{PRODUCER}?ref={revision}"))?;
    cmd.args(["-H", "Accept: application/vnd.github.raw+json"]);
    if capture(&mut cmd, MAX_API)? != trusted {
        return Err("Unreviewed producer workflow".into());
    }
    Ok(())
}

fn version(tag: &str) -> bool {
    let Some(parts) = tag.strip_prefix('v') else {
        return false;
    };
    parts.split('.').count() == 3
        && parts.split('.').all(|p| {
            !p.is_empty()
                && (p == "0" || !p.starts_with('0'))
                && p.bytes().all(|b| b.is_ascii_digit())
        })
}

fn promotion(tag: &str, repository_id: u64) -> Result<(u64, String)> {
    if !version(tag) {
        return Err("Expected a vX.Y.Z release".into());
    }
    let release = api(&format!("releases/tags/{tag}"))?;
    if release["tag_name"] != tag || release["draft"] != false || release["prerelease"] != false {
        return Err("Expected a published release".into());
    }
    let revision = commit(&api(&format!("commits/{tag}"))?["sha"])?.to_owned();
    let pulls = api(&format!("commits/{revision}/pulls"))?;
    if !pulls.as_array().is_some_and(|prs| {
        prs.iter().any(|pr| {
            pr["merged_at"].as_str().is_some_and(|s| !s.is_empty())
                && pr["merge_commit_sha"] == revision
                && repo(&pr["head"]["repo"], repository_id)
                && pr["head"]["ref"] == "test"
                && repo(&pr["base"]["repo"], repository_id)
                && pr["base"]["ref"] == "master"
        })
    }) {
        return Err("Release does not identify a merged test promotion".into());
    }
    let runs = api(&format!("actions/workflows/pr-image.yml/runs?event=push&branch=master&status=success&head_sha={revision}&per_page=1"))?;
    Ok((id(&runs["workflow_runs"][0]["id"])?, revision))
}

fn preview(run: &Value, event: &Value, repo_id: u64, rev: &str, trusted: &[u8]) -> Result<String> {
    let [pr] = run["pull_requests"]
        .as_array()
        .ok_or("Missing associated PR")?
        .as_slice()
    else {
        return Err("Expected one associated PR".into());
    };
    let number = id(&pr["number"])?;
    let base = commit(&pr["base"]["sha"])?;
    let associated = &event["pull_requests"];
    if pr["base"]["ref"] != "test"
        || pr["head"]["sha"] != rev
        || associated.as_array().map(Vec::len) != Some(1)
        || associated[0]["number"] != number
        || associated[0]["head"]["sha"] != rev
        || associated[0]["base"]["ref"] != "test"
        || associated[0]["base"]["sha"] != base
    {
        return Err("Unexpected pull request association".into());
    }
    let pull = api(&format!("pulls/{number}"))?;
    if pull["number"] != number
        || pull["state"] != "open"
        || !repo(&pull["head"]["repo"], repo_id)
        || !repo(&pull["base"]["repo"], repo_id)
        || pull["base"]["ref"] != "test"
        || pull["head"]["sha"] != rev
        || pull["head"]["ref"] != run["head_branch"]
    {
        return Err("Preview requires an open same-repository PR at this commit".into());
    }
    check_workflow(base, trusted)?;
    Ok(format!("pr-{number}-{rev}"))
}

fn current_test(rev: &str) -> Result {
    if api("git/ref/heads/test")?["object"]["sha"] != rev {
        return Err("Integrated branch has moved".into());
    }
    Ok(())
}

struct Artifact {
    tag: String,
    revision: String,
    run: u64,
    attempt: u64,
    id: u64,
    checksum: String,
}

fn select() -> Result<Option<Artifact>> {
    let sha = env::var("GITHUB_SHA")?;
    let repository_id: u64 = env::var("GITHUB_REPOSITORY_ID")?.parse()?;
    let publisher = format!("{REPO}/.github/workflows/publish-image.yml@refs/heads/master");
    let payload: Value = serde_json::from_slice(&fs::read(env::var("GITHUB_EVENT_PATH")?)?)?;
    if repository_id == 0
        || !repo(&payload["repository"], repository_id)
        || env::var("GITHUB_REPOSITORY")? != REPO
        || env::var("GITHUB_REF")? != "refs/heads/master"
        || env::var("GITHUB_WORKFLOW_REF")? != publisher
        || env::var("GITHUB_WORKFLOW_SHA")? != sha
        || !hex(&sha, 40)
    {
        return Err("Unexpected publisher identity".into());
    }
    let event = &payload["workflow_run"];
    let (run_id, release) = match env::var("GITHUB_EVENT_NAME")?.as_str() {
        "workflow_run"
            if payload["action"] == "completed"
                && repo(&event["head_repository"], repository_id) =>
        {
            (id(&event["id"])?, None)
        }
        "workflow_dispatch" if payload["ref"] == "refs/heads/master" => {
            let tag = payload["inputs"]["version"]
                .as_str()
                .ok_or("Missing version")?;
            let (run, rev) = promotion(tag, repository_id)?;
            (run, Some((tag, rev)))
        }
        _ => return Err("Ineligible publication event".into()),
    };
    let workflow = api("actions/workflows/pr-image.yml")?;
    let workflow_id = id(&workflow["id"])?;
    if workflow["path"] != PRODUCER
        || workflow["name"] != "Verify image"
        || workflow["state"] != "active"
    {
        return Err("Unexpected producer workflow".into());
    }
    let current = api(&format!("actions/runs/{run_id}"))?;
    let attempt = id(&current["run_attempt"])?;
    let path = format!("actions/runs/{run_id}/attempts/{attempt}");
    let run = api(&path)?;
    let rev = commit(&run["head_sha"])?;
    let matches_run = |data: &Value| {
        data["id"] == run_id
            && data["run_attempt"] == attempt
            && data["workflow_id"] == workflow_id
            && data["path"] == PRODUCER
            && data["status"] == "completed"
            && data["conclusion"] == "success"
            && repo(&data["repository"], repository_id)
            && repo(&data["head_repository"], repository_id)
            && data["head_sha"] == rev
            && data["head_branch"] == run["head_branch"]
            && data["event"] == run["event"]
    };
    if !matches_run(&run) || !matches_run(&current) || (release.is_none() && !matches_run(event)) {
        return Err("Producer run does not match the successful attempt".into());
    }
    let trusted = fs::read(PRODUCER)?;
    check_workflow(&sha, &trusted)?;
    check_workflow(rev, &trusted)?;
    let tag = match (release, run["event"].as_str(), run["head_branch"].as_str()) {
        (None, Some("pull_request"), Some(_)) => {
            preview(&run, event, repository_id, rev, &trusted)?
        }
        (None, Some("push"), Some("test")) => {
            current_test(rev)?;
            format!("test-{rev}")
        }
        (Some((tag, expected)), Some("push"), Some("master")) if rev == expected => tag.to_owned(),
        _ => return Err("No publication channel for this run".into()),
    };
    let jobs = api(&format!("{path}/jobs?per_page=100"))?;
    let all = jobs["jobs"].as_array().ok_or("Missing producer jobs")?;
    let mut verify = all.iter().filter(|job| job["name"] == "verify");
    let job = verify.next().ok_or("Missing verification job")?;
    if jobs["total_count"] != all.len() || verify.next().is_some() {
        return Err("Ambiguous producer jobs".into());
    }
    if tag.starts_with("pr-") && job["conclusion"] == "skipped" {
        return Ok(None);
    }
    if job["conclusion"] != "success" {
        return Err("Image verification did not succeed".into());
    }
    let name = format!("oci-{run_id}-{attempt}-{rev}");
    let result = api(&format!("actions/runs/{run_id}/artifacts?name={name}"))?;
    let [artifact] = result["artifacts"]
        .as_array()
        .ok_or("Missing artifacts")?
        .as_slice()
    else {
        return Err("Expected one unique image artifact".into());
    };
    let producer = &artifact["workflow_run"];
    let checksum = artifact["digest"]
        .as_str()
        .ok_or("Missing artifact checksum")?;
    if result["total_count"] != 1
        || artifact["name"] != name
        || artifact["expired"] != false
        || producer["id"] != run_id
        || producer["head_sha"] != rev
        || producer["repository_id"] != repository_id
        || producer["head_repository_id"] != repository_id
        || !checksum.strip_prefix("sha256:").is_some_and(|s| hex(s, 64))
    {
        return Err("Unexpected artifact identity".into());
    }
    Ok(Some(Artifact {
        tag,
        revision: rev.to_owned(),
        run: run_id,
        attempt,
        id: id(&artifact["id"])?,
        checksum: checksum.to_owned(),
    }))
}

// Info-ZIP streams a symlink's payload just like a regular file. Check the
// single-disk producer ZIP's central attributes before handing it to unzip.
fn regular_member(bytes: &[u8]) -> bool {
    const NAME: &[u8] = b"image.oci.tar";
    let Some(end) = bytes.last_chunk::<22>() else {
        return false;
    };
    // Exactly one central directory entry, no other disks and no ZIP comment.
    if &end[..12] != b"PK\x05\x06\0\0\0\0\x01\0\x01\0" || end[20..] != [0, 0] {
        return false;
    }
    let word =
        |data: &[u8], offset: usize| u16::from_le_bytes([data[offset], data[offset + 1]]) as usize;
    let size = |data: &[u8], offset: usize| {
        u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap()) as usize
    };
    let Some((local, central)) = bytes[..bytes.len() - 22].split_at_checked(size(end, 16)) else {
        return false;
    };
    if local.len() < 30 + NAME.len()
        || !local.starts_with(b"PK\x03\x04")
        || central.len() < 46 + NAME.len()
        || !central.starts_with(b"PK\x01\x02")
        || central.len() != size(end, 12)
        || central.len() != 46 + NAME.len() + word(central, 30) + word(central, 32)
        || word(central, 34) != 0
        || size(central, 42) != 0
        || word(central, 28) != NAME.len()
        || &central[46..46 + NAME.len()] != NAME
        || word(local, 26) != NAME.len()
        || &local[30..30 + NAME.len()] != NAME
        || local[6..10] != central[8..12]
        || word(central, 8) & !0x80e != 0 // Compression options, data descriptor and UTF-8 only.
        || !matches!(word(central, 10), 0 | 8)
        || size(central, 24) as u64 > oci::MAX_ARCHIVE
    {
        return false;
    }
    // The upper attribute word is the Unix mode. Also reject conflicting DOS
    // volume, directory, device and reparse-point bits in the lower word.
    let mode = word(central, 40);
    let regular = match central[5] {
        3 => mode & 0o170000 == 0o100000,
        0 => mode == 0,
        _ => false,
    };
    if !regular || word(central, 38) & 0x458 != 0 {
        return false;
    }
    let start = 30 + NAME.len() + word(local, 28);
    let Some(tail) = local
        .get(start..)
        .and_then(|data| data.get(size(central, 20)..))
    else {
        return false;
    };
    if word(central, 8) & 8 == 0 {
        tail.is_empty() && local[14..26] == central[16..28]
    } else {
        // A streaming producer can place the CRC and sizes after the data.
        local[14..26] == [0; 12]
            && (tail == &central[16..28]
                || tail.strip_prefix(b"PK\x07\x08") == Some(&central[16..28]))
    }
}

impl Artifact {
    fn qualify(&self, temp: &Path) -> Result {
        let stage = oci::staging(temp)?;
        let zip = stage.path().join("download.zip");
        let archive = stage.path().join("candidate.tar");
        let bytes = capture(
            &mut gh(&format!("actions/artifacts/{}/zip", self.id))?,
            oci::MAX_ARCHIVE + 1024 * 1024,
        )?;
        if format!("sha256:{}", sha256(&bytes)) != self.checksum {
            return Err("GitHub archive checksum mismatch".into());
        }
        if !regular_member(&bytes) {
            return Err("Expected one regular image.oci.tar ZIP member".into());
        }
        fs::write(&zip, bytes)?;
        if capture(command("unzip")?.args(["-Z", "-1"]).arg(&zip), 1024)? != b"image.oci.tar\n" {
            return Err("Unexpected ZIP member".into());
        }
        // Never allow the ZIP reader to materialize paths, permissions or links.
        fs::write(
            &archive,
            capture(
                command("unzip")?.arg("-p").arg(&zip).arg("image.oci.tar"),
                oci::MAX_ARCHIVE,
            )?,
        )?;
        let verified = oci::verify(&archive, &temp.join("layout"), &self.revision)?;
        output(
            "GITHUB_STEP_SUMMARY",
            &format!(
                "Build run {}, attempt {}, artifact {}, archive digest **{}**",
                self.run, self.attempt, self.id, self.checksum
            ),
        )?;
        output(
            "GITHUB_OUTPUT",
            &format!(
                "tag={}\nrevision={}\ndigest={}\nartifact_id={}\narchive_digest={}",
                self.tag, self.revision, verified.index, self.id, self.checksum
            ),
        )
    }

    fn publish(&self, temp: &Path) -> Result {
        if env::var("TAG")? != self.tag
            || env::var("REVISION")? != self.revision
            || env::var("ARTIFACT_ID")? != self.id.to_string()
            || env::var("ARCHIVE_DIGEST")? != self.checksum
        {
            return Err("Publication inputs changed after qualification".into());
        }
        let layout = temp.join("layout");
        let verified = oci::validate_layout(&layout, &self.revision)?;
        let digest = verified.index;
        if env::var("DIGEST")? != digest {
            return Err("Verified index changed after qualification".into());
        }
        let tag = format!("{IMAGE}:{}", self.tag);
        let canonical = format!("{IMAGE}@{digest}");
        let layout = layout
            .to_str()
            .filter(|p| !p.contains(':'))
            .ok_or("Invalid layout path")?;
        if !inspect(&tag, &digest, true)? {
            copy(&format!("oci:{layout}"), &canonical, &digest)?;
            if self.tag.starts_with('v')
                && api(&format!("commits/{}", self.tag))?["sha"] != self.revision
            {
                return Err("Release tag moved".into());
            }
            if !inspect(&tag, &digest, true)? {
                copy(&canonical, &tag, &digest)?;
            }
        }
        if self.tag.starts_with("test-") {
            current_test(&self.revision)?;
            copy(&canonical, &format!("{IMAGE}:test"), &digest)?;
        } else if self.tag.starts_with('v') && api("releases/latest")?["tag_name"] == self.tag {
            copy(&canonical, &format!("{IMAGE}:stable"), &digest)?;
        }
        let revision = &self.revision;
        let tag = &self.tag;
        output(
            "GITHUB_STEP_SUMMARY",
            &format!(
                "Qualified Git revision **{revision}**\n\nImage tag **ghcr.io/{REPO}:{tag}**\n\nInstall **ghcr.io/{REPO}@{digest}**"
            ),
        )
    }
}

fn skopeo() -> Result<Command> {
    let mut cmd = command("skopeo")?;
    cmd.env("REGISTRY_AUTH_FILE", env::var("REGISTRY_AUTH_FILE")?);
    Ok(cmd)
}

// Hash the raw index. A platform-specific image digest cannot identify this release.
fn inspect(target: &str, digest: &str, allow_missing: bool) -> Result<bool> {
    let out = skopeo()?
        .args(["inspect", "--raw", target])
        .stderr(Stdio::piped())
        .output()?;
    if !out.status.success() {
        let error = String::from_utf8_lossy(&out.stderr);
        if allow_missing
            && error
                .trim()
                .trim_end_matches('"')
                .to_ascii_lowercase()
                .ends_with(": manifest unknown")
        {
            return Ok(false);
        }
        return Err("Cannot inspect destination index".into());
    }
    if format!("sha256:{}", sha256(&out.stdout)) != digest {
        return Err("Destination digest mismatch or immutable tag collision".into());
    }
    Ok(true)
}

fn copy(src: &str, dst: &str, digest: &str) -> Result {
    if !skopeo()?
        .args(["copy", "--all", "--preserve-digests", src, dst])
        .stdout(Stdio::null())
        .status()?
        .success()
    {
        return Err("Registry copy failed".into());
    }
    inspect(dst, digest, false)?;
    Ok(())
}

pub fn run(publish: bool) -> Result {
    if publish && env::var("GHCR_PUBLISH_ENABLED")? != "true" {
        return Err("Publication is disabled".into());
    }
    let temp = env::var("RUNNER_TEMP")?;
    let temp = Path::new(&temp);
    match (select()?, publish) {
        (None, false) => output(
            "GITHUB_STEP_SUMMARY",
            "Documentation-only PR. No image to publish.",
        ),
        (None, true) => Err("No qualified image".into()),
        (Some(artifact), false) => artifact.qualify(temp),
        (Some(artifact), true) => artifact.publish(temp),
    }
}
