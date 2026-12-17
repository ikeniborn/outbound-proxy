//! Exercise the real qualification CLI and ZIP reader. Replace only remote clients.
use super::*;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

const MASTER: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const BASE: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const PRODUCER: &str = ".github/workflows/pr-image.yml";
const TRUSTED: &str = "name: Verify image\n";
const GH: &str = r#"#!/bin/sh
set -eu
[ "$GH_TOKEN" = only-gh ] && [ -z "${REGISTRY_AUTH_FILE-}" ] && [ -z "${EXTRA_SECRET-}" ] || exit 99
[ "$1" = api ] || exit 98
case "$2" in
    repos/ikeniborn/outbound-proxy/*) path=${2#repos/ikeniborn/outbound-proxy/} ;;
    *) exit 97 ;;
esac
rev=0123456789abcdef0123456789abcdef01234567
case "$path" in
    actions/workflows/pr-image.yml) f=workflow ;;
    actions/runs/50) f=current ;;
    actions/runs/50/attempts/2) f=attempt ;;
    actions/runs/50/attempts/2/jobs?per_page=100) f=jobs ;;
    pulls/42) f=pull ;;
    git/ref/heads/test) f=ref ;;
    "actions/runs/50/artifacts?name=oci-50-2-$rev") f=artifacts ;;
    actions/artifacts/107/zip) f=artifact.zip ;;
    contents/.github/workflows/pr-image.yml?ref=*)
        [ "$3" = -H ] && [ "$4" = 'Accept: application/vnd.github.raw+json' ] || exit 96
        f=${path##*=} ;;
    releases/tags/v1.2.3) f=release ;;
    releases/latest) f=latest ;;
    commits/v1.2.3) f=commit ;;
    commits/$rev/pulls) f=merged ;;
    "actions/workflows/pr-image.yml/runs?event=push&branch=master&status=success&head_sha=$rev&per_page=1") f=runs ;;
    *) exit 95 ;;
esac
exec /bin/cat "$f"
"#;

const SKOPEO: &str = r#"#!/bin/sh
set -eu
[ -z "${GH_TOKEN-}" ] && [ "$REGISTRY_AUTH_FILE" = "$PWD/auth" ] && [ -z "${EXTRA_SECRET-}" ] || exit 99
image=docker://ghcr.io/ikeniborn/outbound-proxy
read -r digest < digest
case "$1" in
    inspect)
        [ "$2" = --raw ] || exit 98
        target=${3#"$image"}
        if [ ! -e "registry/$target" ]; then
            echo 'registry: manifest unknown' >&2
            exit 1
        fi
        exec /bin/cat "registry/$target"
        ;;
    copy)
        [ "$2" = --all ] && [ "$3" = --preserve-digests ] || exit 97
        case "$4" in
            "oci:$PWD/temp/layout") src=$PWD/temp/layout/blobs/sha256/${digest#sha256:} ;;
            "$image@$digest") src=registry/@$digest ;;
            *) exit 96 ;;
        esac
        target=${5#"$image"}
        if [ -e "corrupt$target" ]; then echo wrong > "registry/$target"; else /bin/cp "$src" "registry/$target"; fi
        ;;
    *) exit 95 ;;
esac
"#;

struct Run {
    dir: tempfile::TempDir,
    event: &'static str,
    digest: String,
    tag: String,
    checksum: String,
}

impl Run {
    fn new(channel: &str) -> Self {
        let dir = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let root = dir.path();
        let digest = fixture(root, "");
        for path in ["bin", "temp", "registry", ".github/workflows"] {
            fs::create_dir_all(root.join(path)).unwrap();
        }
        for (name, body) in [
            ("gh", GH),
            ("skopeo", SKOPEO),
            (
                "unzip",
                r#"#!/bin/sh
[ -z "${GH_TOKEN-}" ] && [ -z "${REGISTRY_AUTH_FILE-}" ] && [ -z "${EXTRA_SECRET-}" ] || exit 99
if [ "$1" = -p ]; then : > read-payload; fi
exec /usr/bin/unzip "$@"
"#,
            ),
        ] {
            let path = root.join("bin").join(name);
            fs::write(&path, body).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        for path in [PRODUCER, MASTER, BASE, REV] {
            fs::write(root.join(path), TRUSTED).unwrap();
        }
        fs::write(root.join("digest"), format!("{digest}\n")).unwrap();
        fs::write(root.join("auth"), "fixture").unwrap();
        assert!(Command::new("/usr/bin/zip")
            .env_clear()
            .current_dir(root)
            .args(["-qX0", "artifact.zip", "image.oci.tar"])
            .status()
            .unwrap()
            .success());
        let checksum = format!(
            "sha256:{}",
            hash(&fs::read(root.join("artifact.zip")).unwrap())
        );
        let (event, source, branch, tag) = match channel {
            "pr" => (
                "workflow_run",
                "pull_request",
                "feature",
                format!("pr-42-{REV}"),
            ),
            "test" => ("workflow_run", "push", "test", format!("test-{REV}")),
            "master" => ("workflow_run", "push", "master", String::new()),
            "release" => (
                "workflow_dispatch",
                "push",
                "master",
                String::from("v1.2.3"),
            ),
            _ => panic!(),
        };
        let run = Self {
            dir,
            event,
            digest,
            tag,
            checksum,
        };
        let repo = json!({"id":10,"full_name":REPO});
        let assoc = json!({"number":42, "head":{"sha":REV},"base":{"ref":"test","sha":BASE}});
        let prs = if channel == "pr" { vec![assoc] } else { vec![] };
        let data = json!({"id":50,"workflow_id":39,"path":PRODUCER,"run_attempt":2,
            "status":"completed","conclusion":"success","repository":repo,"head_repository":repo,
            "event":source,"head_sha":REV,"head_branch":branch,"pull_requests":prs});
        let mut payload = json!({"repository":repo});
        if channel == "release" {
            payload["inputs"] = json!({"version":"v1.2.3"});
            payload["ref"] = json!("refs/heads/master");
        } else {
            payload["workflow_run"] = data.clone();
            payload["action"] = json!("completed");
        }
        run.write("event", payload);
        run.write(
            "workflow",
            json!({"id":39,"path":PRODUCER,"name":"Verify image","state":"active"}),
        );
        run.write("current", data.clone());
        run.write("attempt", data);
        run.write(
            "jobs",
            json!({"total_count":1,"jobs":[{"name":"verify","conclusion":"success"}]}),
        );
        run.write("pull",json!({"state":"open","number":42,"base":{"repo":repo,"ref":"test","sha":BASE},"head":{"repo":repo,"ref":"feature","sha":REV}}));
        run.write("ref", json!({"object":{"sha":REV}}));
        run.write("artifacts",json!({"total_count":1,"artifacts":[{"id":107,"name":format!("oci-50-2-{REV}"),"expired":false,
            "digest":run.checksum,"workflow_run":{"id":50,"head_sha":REV,"repository_id":10,"head_repository_id":10}}]}));
        run.write(
            "release",
            json!({"tag_name":"v1.2.3","draft":false,"prerelease":false}),
        );
        run.write("latest", json!({"tag_name":"v1.2.3"}));
        run.write("merged",json!([{"merged_at":"2026-09-11T00:00:00Z","merge_commit_sha":REV,"head":{"repo":repo,"ref":"test"},"base":{"repo":repo,"ref":"master"}}]));
        run.write("commit", json!({"sha":REV}));
        run.write("runs", json!({"workflow_runs":[{"id":50}]}));
        run
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn write(&self, file: &str, data: Value) {
        fs::write(self.path(file), data.to_string()).unwrap();
    }

    fn change(&self, file: &str, field: &str, to: Value) {
        let mut data: Value = serde_json::from_slice(&fs::read(self.path(file)).unwrap()).unwrap();
        *data.pointer_mut(field).unwrap() = to;
        self.write(file, data);
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_xtask"));
        cmd.current_dir(self.dir.path())
            .env_clear()
            .arg("qualify")
            .env("PATH", self.path("bin"))
            .env("GH_TOKEN", "only-gh")
            .env("EXTRA_SECRET", "never-inherited")
            .env("GITHUB_REPOSITORY", REPO)
            .env("GITHUB_REPOSITORY_ID", "10")
            .env(
                "GITHUB_WORKFLOW_REF",
                format!("{REPO}/.github/workflows/publish-image.yml@refs/heads/master"),
            )
            .env("GITHUB_SHA", MASTER)
            .env("GITHUB_WORKFLOW_SHA", MASTER)
            .env("GITHUB_REF", "refs/heads/master")
            .env("GITHUB_EVENT_NAME", self.event)
            .env("GITHUB_EVENT_PATH", self.path("event"))
            .env("RUNNER_TEMP", self.path("temp"))
            .env("GITHUB_OUTPUT", self.path("output"))
            .env("GITHUB_STEP_SUMMARY", self.path("summary"));
        cmd
    }

    fn qualify(&self) {
        let out = self.command().output().unwrap();
        assert!(out.status.success(), "{out:?}");
        let output = fs::read_to_string(self.path("output")).unwrap();
        for field in [
            format!("tag={}", self.tag),
            format!("revision={REV}"),
            format!("digest={}", self.digest),
            String::from("artifact_id=107"),
            format!("archive_digest={}", self.checksum),
        ] {
            assert!(output.lines().any(|line| line == field), "{output:?}");
        }
        assert!(self.path("temp/layout/index.json").exists());
        assert_eq!(fs::read_dir(self.path("registry")).unwrap().count(), 0);
    }

    fn publish(&self) -> Command {
        let mut command = self.command();
        command
            .arg("--publish")
            .env("TAG", &self.tag)
            .env("REVISION", REV)
            .env("DIGEST", &self.digest)
            .env("ARTIFACT_ID", "107")
            .env("ARCHIVE_DIGEST", &self.checksum)
            .env("GHCR_PUBLISH_ENABLED", "true")
            .env("REGISTRY_AUTH_FILE", self.path("auth"));
        command
    }

    fn rejected(&self, command: &mut Command, case: &str) {
        let out = command.output().unwrap();
        assert_eq!(out.status.code(), Some(1), "{case}: {out:?}");
        assert!(!format!("{out:?}").contains("Usage:"), "{case}: {out:?}");
        assert!(!format!("{out:?}").contains("only-gh"), "{case}");
        assert!(
            !self.path(&format!("registry/@{}", self.digest)).exists(),
            "{case}"
        );
    }
}

#[test]
fn only_eligible_channels_receive_the_qualified_index() {
    for (channel, latest, alias) in [
        ("pr", false, ""),
        ("test", false, "test"),
        ("release", false, ""),
        ("release", true, "stable"),
    ] {
        let run = Run::new(channel);
        if !latest {
            run.change("latest", "/tag_name", json!("v2.0.0"));
        }
        run.qualify();
        let published = run.publish().output().unwrap();
        assert!(published.status.success(), "{channel}: {published:?}");
        for tag in [&run.tag, alias] {
            if !tag.is_empty() {
                let bytes = fs::read(run.path(&format!("registry/:{tag}"))).unwrap();
                assert_eq!(format!("sha256:{}", hash(&bytes)), run.digest);
            }
        }
        assert_eq!(
            fs::read_dir(run.path("registry")).unwrap().count(),
            if alias.is_empty() { 2 } else { 3 }
        );
    }
}

#[test]
fn documentation_only_pull_has_no_publication_outputs() {
    let run = Run::new("pr");
    run.change("jobs", "/jobs/0/conclusion", json!("skipped"));
    let out = run.command().output().unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(!run.path("temp/layout").exists());
    assert!(!run.path("output").exists());
}

#[test]
fn provenance_failures_stop_before_transfer() {
    for (channel, file, field, to) in [
        (
            "pr",
            "event",
            "/repository/full_name",
            json!("fork/project"),
        ),
        (
            "pr",
            "event",
            "/workflow_run/head_repository/full_name",
            json!("fork/project"),
        ),
        ("pr", "event", "/workflow_run/event", json!("push")),
        ("pr", "event", "/workflow_run/run_attempt", json!(1)),
        (
            "pr",
            "event",
            "/workflow_run/pull_requests/0/number",
            json!(35),
        ),
        ("pr", "workflow", "/id", json!(43)),
        (
            "pr",
            "attempt",
            "/path",
            json!(".github/workflows/other.yml"),
        ),
        ("pr", "attempt", "/run_attempt", json!(1)),
        ("pr", "attempt", "/head_sha", json!(BASE)),
        ("pr", "attempt", "/conclusion", json!("failure")),
        ("pr", "current", "/run_attempt", json!(3)),
        ("pr", "attempt", "/pull_requests", json!([])),
        (
            "pr",
            "attempt",
            "/head_repository/full_name",
            json!("fork/project"),
        ),
        ("pr", "pull", "/head/repo/full_name", json!("fork/project")),
        ("pr", "pull", "/state", json!("closed")),
        ("pr", "pull", "/head/sha", json!(BASE)),
        ("pr", "pull", "/base/ref", json!("master")),
        ("pr", "jobs", "/jobs/0/conclusion", json!("failure")),
        ("pr", "artifacts", "/total_count", json!(2)),
        ("pr", "artifacts", "/artifacts/0/id", json!(108)),
        ("pr", "artifacts", "/artifacts/0/expired", json!(true)),
        (
            "pr",
            "artifacts",
            "/artifacts/0/name",
            json!(format!("oci-50-1-{REV}")),
        ),
        (
            "pr",
            "artifacts",
            "/artifacts/0/workflow_run/head_repository_id",
            json!(11),
        ),
        (
            "pr",
            "artifacts",
            "/artifacts/0/digest",
            json!(format!("sha256:{}", "0".repeat(64))),
        ),
        ("test", "ref", "/object/sha", json!(BASE)),
        ("release", "release", "/draft", json!(true)),
        ("release", "release", "/prerelease", json!(true)),
        ("release", "event", "/inputs/version", json!("v1.02.3")),
        ("release", "merged", "/0/head/ref", json!("feature")),
        ("release", "merged", "/0/merge_commit_sha", json!(BASE)),
        ("release", "attempt", "/head_branch", json!("test")),
    ] {
        let run = Run::new(channel);
        run.change(file, field, to);
        run.rejected(&mut run.command(), field);
        assert!(!run.path("temp/layout").exists(), "{field}");
        assert!(!run.path("output").exists(), "{field}");
    }
    for file in [PRODUCER, REV, BASE, MASTER] {
        let run = Run::new("pr");
        fs::write(run.path(file), b"unreviewed").unwrap();
        run.rejected(&mut run.command(), file);
    }
    let promotion = Run::new("master");
    promotion.rejected(&mut promotion.command(), "master push without release");
}

#[test]
fn publishing_checks_qualification_again_and_rejects_collisions() {
    let run = Run::new("test");
    run.qualify();
    for (name, value) in [
        ("GHCR_PUBLISH_ENABLED", "false"),
        ("DIGEST", "other"),
        ("REVISION", BASE),
        ("ARCHIVE_DIGEST", "wrong"),
        ("ARTIFACT_ID", "88"),
        ("TAG", "stable"),
        ("GITHUB_REF", "refs/heads/test"),
        ("GITHUB_WORKFLOW_SHA", BASE),
        ("GITHUB_WORKFLOW_REF", PRODUCER),
    ] {
        run.rejected(run.publish().env(name, value), name);
    }
    run.change("ref", "/object/sha", json!(BASE));
    run.rejected(&mut run.publish(), "test moved");
    run.change("ref", "/object/sha", json!(REV));
    let tag = run.path(&format!("registry/:{}", run.tag));
    fs::write(&tag, b"occupied").unwrap();
    run.rejected(&mut run.publish(), "collision");
    assert_eq!(fs::read(&tag).unwrap(), b"occupied");
    fs::remove_file(tag).unwrap();
    let index = run.path("temp/layout/index.json");
    let outside = run.path("foreign.json");
    fs::rename(&index, &outside).unwrap();
    std::os::unix::fs::symlink(&outside, &index).unwrap();
    run.rejected(&mut run.publish(), "linked layout member");
    fs::remove_file(index).unwrap();
    fs::write(run.path("temp/layout/index.json"), b"{}").unwrap();
    run.rejected(&mut run.publish(), "layout changed");
}

#[test]
fn matching_release_tag_can_advance_stable_on_a_later_approved_run() {
    let run = Run::new("release");
    run.change("latest", "/tag_name", json!("v2.0.0"));
    run.qualify();
    assert!(run.publish().output().unwrap().status.success());
    assert!(!run.path("registry/:stable").exists());
    run.change("latest", "/tag_name", json!("v1.2.3"));
    assert!(run.publish().output().unwrap().status.success());
    let bytes = fs::read(run.path("registry/:stable")).unwrap();
    assert_eq!(format!("sha256:{}", hash(&bytes)), run.digest);
}

#[test]
fn destination_index_and_each_tag_are_checked_after_copy() {
    for target in ["digest", "version", "stable"] {
        let run = Run::new("release");
        run.qualify();
        let key = match target {
            "digest" => format!("@{}", run.digest),
            "version" => format!(":{}", run.tag),
            _ => ":stable".to_string(),
        };
        fs::write(run.path(&format!("corrupt{key}")), b"").unwrap();
        let out = run.publish().output().unwrap();
        assert_eq!(out.status.code(), Some(1), "{target}: {out:?}");
        assert!(run.path(&format!("registry/{key}")).exists(), "{target}");
        if target != "stable" {
            assert!(!run.path("registry/:stable").exists());
        }
    }
}

fn streaming_zip(run: &mut Run, conflicting_crc: bool) {
    let mut bytes = fs::read(run.path("artifact.zip")).unwrap();
    let offset = bytes
        .windows(4)
        .rposition(|sig| sig == b"PK\x01\x02")
        .unwrap();
    let mut descriptor = b"PK\x07\x08".to_vec();
    descriptor.extend_from_slice(&bytes[14..26]);
    bytes[14..26].fill(0);
    if conflicting_crc {
        bytes[14] = 1;
    }
    bytes[6] |= 8;
    bytes[offset + 8] |= 8;
    bytes.splice(offset..offset, descriptor);
    let eocd = bytes.len() - 22;
    bytes[eocd + 16..eocd + 20].copy_from_slice(&((offset + 16) as u32).to_le_bytes());
    fs::write(run.path("artifact.zip"), &bytes).unwrap();
    run.checksum = format!("sha256:{}", hash(&bytes));
    run.change("artifacts", "/artifacts/0/digest", json!(run.checksum));
}

#[test]
fn streaming_zip_with_a_regular_member_and_data_descriptor_qualifies() {
    let mut run = Run::new("test");
    streaming_zip(&mut run, false);
    run.qualify();
}

#[test]
fn conflicting_stream_metadata_is_rejected_before_reading_the_tar() {
    let mut run = Run::new("test");
    streaming_zip(&mut run, true);
    run.rejected(&mut run.command(), "conflicting metadata");
    assert!(!run.path("read-payload").exists());
}

#[test]
fn zip_member_type_is_verified_before_reading_the_tar() {
    let mut accepted = vec![];
    for (case, attributes) in [
        ("symlink", 0o120777_u32 << 16),
        ("fifo", 0o010644_u32 << 16),
        ("directory", 0o040755_u32 << 16),
        ("conflicting DOS directory", (0o100644_u32 << 16) | 0x10),
    ] {
        let run = Run::new("test");
        let mut bytes = fs::read(run.path("artifact.zip")).unwrap();
        let offset = bytes
            .windows(4)
            .rposition(|sig| sig == b"PK\x01\x02")
            .unwrap();
        bytes[offset + 38..offset + 42].copy_from_slice(&attributes.to_le_bytes());
        fs::write(run.path("artifact.zip"), &bytes).unwrap();
        run.change(
            "artifacts",
            "/artifacts/0/digest",
            json!(format!("sha256:{}", hash(&bytes))),
        );
        let out = run.command().output().unwrap();
        if out.status.code() != Some(1)
            || run.path("temp/layout").exists()
            || run.path("read-payload").exists()
            || run.path("output").exists()
        {
            accepted.push(case);
        }
    }
    assert!(
        accepted.is_empty(),
        "accepted ZIP member types: {accepted:?}"
    );
}

#[test]
fn matching_zip_checksum_does_not_authorize_untrusted_content() {
    for case in [
        "extra member",
        "bad archive",
        "unreviewed installer",
        "scripts/outbound_proxy/web/qrcodegen.js",
        "docs/security/qr-encoder-license.txt",
        "docs/security/rust-notices.txt",
    ] {
        let run = Run::new("test");
        match case {
            "extra member" => {
                let status = Command::new("/usr/bin/zip")
                    .env_clear()
                    .current_dir(run.dir.path())
                    .args(["-qX0", "artifact.zip", "digest"])
                    .status()
                    .unwrap();
                assert!(status.success());
            }
            "bad archive" => fs::write(run.path("artifact.zip"), b"broken ZIP").unwrap(),
            "unreviewed installer" => {
                fs::write(run.path("scripts/installer.sha256"), b"unreviewed").unwrap()
            }
            source => fs::write(run.path(source), b"unreviewed").unwrap(),
        }
        let bytes = fs::read(run.path("artifact.zip")).unwrap();
        run.change(
            "artifacts",
            "/artifacts/0/digest",
            json!(format!("sha256:{}", hash(&bytes))),
        );
        run.rejected(&mut run.command(), case);
        assert_eq!(fs::read_dir(run.path("temp")).unwrap().count(), 0, "{case}");
        assert!(!run.path("output").exists(), "{case}");
    }
}
