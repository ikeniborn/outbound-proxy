use sha2::{Digest, Sha256};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

#[test]
fn rejects_changed_offline_builder_before_unpacking() {
    let source = tempfile::tempdir().unwrap();
    fs::write(source.path().join("zig.tar.xz"), b"unreviewed").unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .current_dir(source.path())
        .env("OP_BUILD_INPUTS", source.path())
        .args(["installers", "--candidate"])
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("zig.tar.xz"));
    assert!(!source.path().join("dist").exists());
}

#[test]
fn image_requires_a_full_commit_and_reviewed_payloads() {
    let source = tempfile::tempdir().unwrap();
    let mut image = Command::new(env!("CARGO_BIN_EXE_xtask"));
    image.current_dir(source.path()).arg("image");
    let result = image.env("OP_REVISION", "HEAD").output().unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("OP_REVISION"));
    let root = source.path();
    fs::create_dir_all(root.join("dist/installers")).unwrap();
    fs::create_dir(root.join("scripts")).unwrap();
    fs::write(root.join("scripts/installer.sha256"), "").unwrap();
    for file in [
        "darwin-amd64",
        "darwin-arm64",
        "linux-amd64",
        "linux-arm64",
        "windows-amd64.exe",
    ] {
        fs::write(root.join("dist/installers").join(file), b"unreviewed").unwrap();
    }
    let result = image.env("OP_REVISION", "a".repeat(40)).output().unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("installer.sha256"));
    assert!(!root.join("dist/image.oci.tar").exists());
}

struct Fixture {
    dir: tempfile::TempDir,
    id: String,
    payload: Vec<u8>,
    hash: String,
}

const REPO: &str = "ghcr.io/ikeniborn/outbound-proxy";

#[cfg(target_os = "linux")]
fn executable(path: &Path, script: &str) {
    fs::write(path, script).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn native_fixture() -> &'static [u8] {
    static EXE: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    EXE.get_or_init(|| {
        let directory = tempfile::tempdir().unwrap();
        let output = directory.path().join("fixture.exe");
        let status = Command::new("rustc")
            .args(["--edition=2021", "-Cstrip=symbols", "-o"])
            .arg(&output)
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/bootstrap.rs"))
            .status()
            .unwrap();
        assert!(status.success());
        fs::read(output).unwrap()
    })
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir(root.join("scripts")).unwrap();
        let payload = native_fixture().to_vec();
        let docker = root.join(format!("docker{}", std::env::consts::EXE_SUFFIX));
        fs::write(&docker, &payload).unwrap();
        #[cfg(unix)]
        {
            fs::set_permissions(&docker, fs::Permissions::from_mode(0o755)).unwrap();
            let wrapper = include_str!("../../../scripts/docker-proxy.sh").replace(
                "/var/lib/outbound-proxy-deployment",
                root.join("state").to_str().unwrap(),
            );
            fs::write(root.join("scripts/docker-proxy.sh"), wrapper).unwrap();
        }
        #[cfg(target_os = "linux")]
        executable(&root.join("uname"), "#!/bin/sh\necho 'Linux x86_64'\n");
        #[cfg(windows)]
        fs::write(
            root.join("scripts/docker-proxy.ps1"),
            include_bytes!("../../../scripts/docker-proxy.ps1"),
        )
        .unwrap();
        let hash = Sha256::digest(&payload)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        fs::write(root.join("scripts/installer.sha256"),format!(
            "{hash}  linux-amd64\n{hash}  darwin-amd64\n{hash}  darwin-arm64\n{hash}  windows-amd64.exe\n"
        )).unwrap();
        Self {
            dir,
            id: format!("sha256:{}", "a".repeat(64)),
            payload,
            hash,
        }
    }

    fn file(&self, name: &str) -> std::path::PathBuf {
        self.dir.path().join(name)
    }
    #[cfg(any(windows, target_os = "linux"))]
    fn cache(&self) -> PathBuf {
        self.file("state").join(format!("installer-{}", self.hash))
    }

    fn archive(&self, name: &str, kind: tar::EntryType, mode: u32) {
        let mut tar = tar::Builder::new(fs::File::create(self.file("payload.tar")).unwrap());
        let mut header = tar::Header::new_gnu();
        header.set_mode(mode);
        header.set_uid(0);
        header.set_gid(0);
        header.set_entry_type(kind);
        if kind.is_symlink() {
            header.set_link_name("marker").unwrap();
        }
        let bytes = if kind.is_file() {
            self.payload.as_slice()
        } else {
            b""
        };
        header.set_size(bytes.len() as u64);
        header.set_cksum();
        tar.append_data(&mut header, name, bytes).unwrap();
        tar.finish().unwrap();
    }

    #[cfg(unix)]
    fn shell(&self) -> Command {
        let mut command = Command::new("sh");
        command
            .arg("scripts/docker-proxy.sh")
            .env("HOME", self.dir.path().canonicalize().unwrap());
        self.configure(&mut command, "unix:///run/docker.sock");
        command
    }

    fn configure(&self, command: &mut Command, endpoint: &str) {
        #[cfg(windows)]
        let system = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32");
        #[cfg(unix)]
        let system = PathBuf::from("/usr/bin");
        let mut paths = vec![self.dir.path().to_owned(), system];
        #[cfg(unix)]
        paths.push(PathBuf::from("/bin"));
        #[cfg(windows)]
        paths.push(paths[1].join("WindowsPowerShell/v1.0"));
        command
            .current_dir(self.dir.path())
            .env("PATH", std::env::join_paths(paths).unwrap())
            .env("ENDPOINT", endpoint)
            .env("FIXTURE_ID", &self.id)
            .env("DOCKER_CONTEXT", "default")
            .env("DOCKER_HOST", "tcp://untrusted.invalid")
            .env("OP_SELECTED_IMAGE", "untrusted")
            .env("OP_UTILITY_IMAGE", "untrusted");
    }

    #[cfg(windows)]
    fn powershell(&self) -> Command {
        let binary = PathBuf::from(std::env::var_os("SystemRoot").unwrap())
            .join("System32/WindowsPowerShell/v1.0/powershell.exe");
        let mut cmd = Command::new(binary);
        cmd.args([
            "-NoProfile",
            "-NonInteractive",
            "-File",
            "scripts/docker-proxy.ps1",
            "-StateDir",
        ])
        .arg(self.file("state"));
        self.configure(&mut cmd, "npipe:////./pipe/docker_engine");
        cmd
    }

    fn clean(&self) {
        assert!(!self.file("container").exists());
        if self.file("state").exists() {
            for entry in fs::read_dir(self.file("state")).unwrap() {
                let name = entry.unwrap().file_name();
                assert!(
                    name.to_str().unwrap().starts_with("installer-"),
                    "stale stage {name:?}"
                );
            }
        }
    }

    fn run(&self, cmd: &mut Command, code: i32) {
        let result = cmd.output().unwrap();
        assert_eq!(
            result.status.code(),
            Some(code),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        self.clean();
    }
}

#[test]
#[cfg(unix)]
fn shell_help_describes_each_action_without_docker() {
    let f = Fixture::new();
    for action in ["", "install", "reconfigure", "status", "rollback", "remove"] {
        for flag in ["-h", "--help"] {
            let mut command = f.shell();
            if !action.is_empty() {
                command.arg(action);
            }
            let output = command.arg(flag).output().unwrap();
            assert_eq!(output.status.code(), Some(0), "{action} {flag}");
            assert!(output.stderr.is_empty());
            let help = String::from_utf8_lossy(&output.stdout);
            assert!(help.contains("usage:") && help.contains(action));
            if action.is_empty() {
                for verb in ["install", "reconfigure", "status", "rollback", "remove"] {
                    assert!(help.contains(verb));
                }
            } else if matches!(action, "install" | "reconfigure") {
                for option in [
                    "--image",
                    "--port",
                    "--lan",
                    "--subnet",
                    "--local-only",
                    "--clients",
                    "--no-clients",
                    "--inventory",
                    "--no-inventory",
                    "--wireguard",
                    "--no-wireguard",
                    "--wg-bind",
                    "--wg-endpoint",
                    "--wg-port",
                    "--https-config",
                    "--no-https",
                ] {
                    assert!(help.contains(option), "{help}");
                }
            } else {
                assert!(!help.contains("--image"));
            }
            assert!(!f.file("trace").exists());
        }
    }
}

#[test]
#[cfg(unix)]
fn shell_syntax_errors_are_redacted_before_docker() {
    let f = Fixture::new();
    let cases: &[&[&str]] = &[
        &[],
        &["unknown-private-value"],
        &["restore-lan"],
        &["status", "--other"],
        &["status", "--image", "private-value"],
        &["rollback", "--clients"],
        &["remove", "--port", "8080"],
        &["install", "private-value"],
        &["install", "-Image", "private-value"],
        &["reconfigure", "--unknown=private-value"],
        &["install", "--state-dir", "private-value"],
        &["install", "--image"],
        &["install", "--image="],
        &["install", "--image", "--clients"],
        &["install", "--image=a", "--image=b"],
        &["install", "--port"],
        &["install", "--port="],
        &["install", "--port", "private-value"],
        &["reconfigure", "--port=8080.5"],
        &["reconfigure", "--port", "--no-clients"],
        &["reconfigure", "--subnet"],
        &["install", "--lan", "--subnet", "192.0.2.0/26"],
        &["install", "--lan", "192.0.2.10", "--local-only"],
        &["reconfigure", "--local-only", "--lan=192.0.2.10"],
        &["reconfigure", "--local-only=true"],
        &["install", "--clients=false"],
        &["install", "--clients", "--no-clients"],
        &["reconfigure", "--no-inventory", "--inventory"],
        &["install", "--no-inventory=private-value"],
        &["install", "--wireguard", "--no-wireguard"],
        &["install", "--wireguard", "--wireguard"],
        &["install", "--no-wireguard", "--wg-endpoint=192.168.1.2"],
        &["install", "--wg-bind", "192.168.1.2"],
        &["install", "--wireguard", "--wg-bind=private-value"],
        &["install", "--wireguard", "--wg-endpoint=1.2.3.256"],
        &["install", "--wireguard", "--wg-port", "65536"],
        &["install", "--wireguard", "--wg-port=0"],
        &[
            "install",
            "--wireguard",
            "--wg-port",
            "5000",
            "--wg-port=5001",
        ],
        &["status", "--no-wireguard"],
        &["status", "--no-https"],
        &["install", "--https-config"],
        &["install", "--https-config=relative.json"],
        &["install", "--https-config", "/config.json", "--no-https"],
        &["reconfigure", "--no-https", "--https-config=/config.json"],
        &[
            "install",
            "--image=ghcr.io/ikeniborn/outbound-proxy:test",
            "--bogus",
        ],
    ];
    for args in cases {
        let output = f.shell().args(*args).output().unwrap();
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty());
        let message = String::from_utf8_lossy(&output.stderr);
        assert!(
            message.contains("usage:") && !message.contains("private-value"),
            "{args:?}"
        );
        assert!(!f.file("trace").exists(), "{args:?}");
    }
}

#[test]
#[cfg(target_os = "linux")]
fn shell_passes_explicit_and_cached_install_options_to_the_verified_helper() {
    let f = Fixture::new();
    f.archive("linux-amd64", tar::EntryType::Regular, 0o755);
    let id = &f.id;
    let image = format!("--image={id}");
    let args = [
        "install",
        &image,
        "--port=18888",
        "--lan=192.0.2.10",
        "--subnet",
        "192.0.2.0/26",
        "--clients",
        "--inventory",
    ];
    f.run(f.shell().args(args), 0);
    assert_eq!(
        fs::read_to_string(f.file("ran")).unwrap(),
        format!("{id}\n{id}\nunix:///run/docker.sock\n{}\n", args.join("\n"))
    );
    fs::remove_file(f.file("payload.tar")).unwrap();
    let cached = [
        "install",
        "--port",
        "18988",
        "--local-only",
        "--no-inventory",
        "--no-clients",
    ];
    f.run(f.shell().args(cached), 0);
    assert_eq!(
        fs::read_to_string(f.file("ran")).unwrap(),
        format!("\n{id}\nunix:///run/docker.sock\n{}\n", cached.join("\n"))
    );
    for port in ["-1", "80", "18889", "18890", "65536"] {
        f.run(
            f.shell()
                .args(["install", "--port", port])
                .env("MARKER_EXIT", "1"),
            1,
        );
        assert!(fs::read_to_string(f.file("ran"))
            .unwrap()
            .ends_with(&format!("--port\n{port}\n")));
    }
    let trace = fs::read_to_string(f.file("trace")).unwrap();
    assert!(!trace.lines().any(|line| line.starts_with("pull ")));
    assert_eq!(trace.matches("create ").count(), 1);
    fs::remove_file(f.file("ran")).unwrap();
    f.run(f.shell().arg("install").env("REMOVED_IMAGE", id), 1);
    assert!(!f.file("ran").exists());
}

#[test]
#[cfg(target_os = "linux")]
fn never_runs_an_unverified_local_installer() {
    for case in [
        "tamper",
        "missing",
        "link",
        "writable",
        "directory",
        "wrong-name",
    ] {
        let mut f = Fixture::new();
        if case == "tamper" {
            f.payload.extend_from_slice(b"# changed");
        }
        let kind = match case {
            "link" => tar::EntryType::Symlink,
            "directory" => tar::EntryType::Directory,
            _ => tar::EntryType::Regular,
        };
        let name = if case == "wrong-name" {
            "unexpected"
        } else {
            "linux-amd64"
        };
        if case != "missing" {
            f.archive(name, kind, if case == "writable" { 0o777 } else { 0o755 });
        }
        f.run(f.shell().args(["install", "--image", &f.id]), 1);
        assert!(
            f.file("copied").exists(),
            "did not validate an image payload"
        );
        assert!(!f.file("ran").exists(), "{case}");
        assert!(!f.cache().exists(), "{case}");
    }
}

#[test]
#[cfg(target_os = "linux")]
fn uses_local_id_without_pull_and_revalidates_recovery() {
    let f = Fixture::new();
    f.archive("linux-amd64", tar::EntryType::Regular, 0o755);
    f.run(
        f.shell()
            .args(["install", "--image", &f.id, "--port", "19999"]),
        0,
    );
    let id = &f.id;
    assert_eq!(
        fs::read_to_string(f.file("ran")).unwrap(),
        format!("{id}\n{id}\nunix:///run/docker.sock\ninstall\n--image\n{id}\n--port\n19999\n")
    );
    let trace = fs::read_to_string(f.file("trace")).unwrap();
    assert!(!trace.lines().any(|line| line.starts_with("pull ")));
    assert!(trace.lines().any(|line| line.starts_with("create ")
        && line.contains("--pull never")
        && line.contains("--network none")
        && line.ends_with(id)));
    assert!(trace.contains(":/opt/outbound-proxy/installers/linux-amd64 -"));
    fs::remove_file(f.file("payload.tar")).unwrap();
    for action in ["status", "rollback", "remove", "reconfigure", "install"] {
        f.run(f.shell().arg(action).env("MARKER_EXIT", "7"), 7);
        assert_eq!(
            fs::read_to_string(f.file("ran")).unwrap(),
            format!("\n{id}\nunix:///run/docker.sock\n{action}\n")
        );
    }
    fs::remove_file(f.file("ran")).unwrap();
    fs::write(
        f.cache().join("installer"),
        [f.payload.as_slice(), b"\n# tampered"].concat(),
    )
    .unwrap();
    f.run(f.shell().arg("rollback"), 1);
    f.run(f.shell().arg("install"), 1);
    assert!(!f.file("ran").exists());
    assert_eq!(
        fs::read_to_string(f.file("trace"))
            .unwrap()
            .matches("create ")
            .count(),
        1
    );
}

#[test]
#[cfg(target_os = "linux")]
fn follows_the_digest_of_the_pull_even_if_the_tag_moves() {
    let f = Fixture::new();
    f.archive("linux-amd64", tar::EntryType::Regular, 0o755);
    let tag = format!("{REPO}:test");
    f.run(
        f.shell()
            .args(["reconfigure", "--image", &tag, "--no-clients"]),
        0,
    );
    let selected = format!("{REPO}@{}", f.id);
    assert_eq!(fs::read_to_string(f.file("ran")).unwrap(),format!("{selected}\n{selected}\nunix:///run/docker.sock\nreconfigure\n--image\n{tag}\n--no-clients\n"));
    let trace = fs::read_to_string(f.file("trace")).unwrap();
    assert_eq!(trace.matches(&tag).count(), 1);
    assert!(trace.contains(&format!("pull {tag}\n")));
    assert!(trace
        .lines()
        .any(|line| line.starts_with("create ") && line.ends_with(&selected)));
}

#[test]
#[cfg(target_os = "linux")]
fn rejects_untrusted_context_identity_and_directory() {
    for case in ["remote", "directory", "identity", "unsupported"] {
        let f = Fixture::new();
        let mut cmd = f.shell();
        match case {
            "remote" => {
                cmd.env("ENDPOINT", "tcp://example.invalid");
            }
            "identity" => {
                cmd.env("FIXTURE_ID", format!("sha256:{}", "b".repeat(64)));
            }
            "directory" => {
                fs::create_dir(f.file("state")).unwrap();
                fs::set_permissions(f.file("state"), fs::Permissions::from_mode(0o777)).unwrap();
            }
            _ => executable(&f.file("uname"), "#!/bin/sh\necho 'Linux riscv64'\n"),
        }
        f.run(cmd.args(["install", "--image", &f.id]), 1);
        assert!(!f.file("copied").exists());
        assert!(!f.file("ran").exists());
    }
}

// Exercise PowerShell itself on the AMD64 test host. Substitute only Windows identity and ACL reads.
#[cfg(target_os = "linux")]
const WINDOWS: &str = r#"
function Get-Acl([string]$LiteralPath) {
    $acl = [PSCustomObject]@{}
    $acl | Add-Member ScriptMethod GetOwner { [PSCustomObject]@{ Value = 'S-1-5-21-1' } }
    $acl | Add-Member ScriptMethod GetAccessRules {
        if ($env:FOREIGN -eq "empty") { return }
        $sid = if ($env:FOREIGN) { 'S-1-1-0' } else { 'S-1-5-21-1' }
        [PSCustomObject]@{ AccessControlType = 'Allow'; IdentityReference = [PSCustomObject]@{ Value = $sid } }
    }
    $acl
}
"#;

#[cfg(target_os = "linux")]
impl Fixture {
    fn powershell(&self) -> Command {
        let root = self.dir.path();
        let wrapper = include_str!("../../../scripts/docker-proxy.ps1")
            .replace(
                "[Security.Principal.WindowsIdentity]::GetCurrent().User",
                "([PSCustomObject]@{Value='S-1-5-21-1'})",
            )
            .replace(
                "$ErrorActionPreference = 'Stop'",
                &format!("$ErrorActionPreference = 'Stop'\n{WINDOWS}"),
            );
        fs::write(root.join("scripts/docker-proxy.ps1"), wrapper).unwrap();
        fs::create_dir_all(self.file("state")).unwrap();
        let bin = std::env::split_paths(&std::env::var_os("PATH").unwrap())
            .map(|p| p.join("pwsh"))
            .find(|p| p.is_file())
            .expect("Install PowerShell for the wrapper tests");
        let mut cmd = Command::new(bin.canonicalize().unwrap());
        cmd.args([
            "-NoProfile",
            "-NonInteractive",
            "-File",
            "scripts/docker-proxy.ps1",
            "-StateDir",
        ])
        .arg(self.file("state"))
        .env("OS", "Windows_NT")
        .env("PROCESSOR_ARCHITECTURE", "AMD64")
        .env_remove("PROCESSOR_ARCHITEW6432");
        self.configure(&mut cmd, "npipe:////./pipe/docker_engine");
        cmd
    }
}

#[test]
#[cfg(any(windows, target_os = "linux"))]
fn powershell_runs_verified_payload_then_rechecks_offline() {
    let f = Fixture::new();
    f.archive("windows-amd64.exe", tar::EntryType::Regular, 0o755);
    f.run(
        f.powershell().args([
            "-Action",
            "install",
            "-Image",
            &f.id,
            "-Clients",
            "-NoInventory",
            "-Port",
            "19999",
        ]),
        0,
    );
    let args = fs::read_to_string(f.file("ran")).unwrap();
    let id = &f.id;
    assert!(
        args.starts_with(&format!("{id}\n{id}\nnpipe:////./pipe/docker_engine\n")),
        "{args}"
    );
    assert!(
        args.contains("-Clients\n")
            && args.contains("-NoInventory\n")
            && args.contains("-Port\n19999\n"),
        "{args}"
    );
    let trace = fs::read_to_string(f.file("trace")).unwrap();
    assert!(!trace.lines().any(|line| line.starts_with("pull ")));
    assert!(trace.contains(":/opt/outbound-proxy/installers/windows-amd64.exe -"));
    for action in ["rollback", "install"] {
        f.run(
            f.powershell()
                .args(["-Action", action])
                .env("MARKER_EXIT", "7"),
            7,
        );
        let cached = fs::read_to_string(f.file("ran")).unwrap();
        assert!(cached.starts_with(&format!("\n{id}\n")));
        assert!(cached.contains(&format!("-Action\n{action}\n")));
    }
    fs::remove_file(f.file("ran")).unwrap();
    fs::write(
        f.cache().join("installer.exe"),
        [f.payload.as_slice(), b"\n# tampered"].concat(),
    )
    .unwrap();
    f.run(f.powershell().args(["-Action", "remove"]), 1);
    assert!(!f.file("ran").exists());
}

#[test]
#[cfg(any(windows, target_os = "linux"))]
fn powershell_rejects_unsafe_payloads_and_acl() {
    for case in ["tamper", "link", "foreign", "empty"] {
        if cfg!(windows) && matches!(case, "foreign" | "empty") {
            // Only the Linux fixture injects foreign ACLs.
            continue;
        }
        let mut f = Fixture::new();
        if case == "tamper" {
            f.payload.extend_from_slice(b"# changed");
        }
        f.archive(
            "windows-amd64.exe",
            if case == "link" {
                tar::EntryType::Symlink
            } else {
                tar::EntryType::Regular
            },
            0o755,
        );
        let mut cmd = f.powershell();
        if matches!(case, "foreign" | "empty") {
            cmd.env("FOREIGN", case);
        }
        f.run(cmd.args(["-Action", "install", "-Image", &f.id]), 1);
        assert_eq!(
            f.file("copied").exists(),
            !matches!(case, "foreign" | "empty")
        );
        assert!(!f.file("ran").exists());
        assert!(!f.cache().exists());
    }
}

#[test]
#[cfg(any(windows, target_os = "linux"))]
fn powershell_rejects_remote_windows_engine_foreign_image_and_pull_failure() {
    for (case, expected) in [
        ("remote", "local Docker Desktop named pipe"),
        ("windows", "Linux containers"),
        ("foreign", "reviewed tag"),
        ("pull", "Docker pull exited"),
        ("ambiguous", "unique image digest"),
    ] {
        let f = Fixture::new();
        f.archive("windows-amd64.exe", tar::EntryType::Regular, 0o755);
        let mut cmd = f.powershell();
        if case == "remote" {
            cmd.env("ENDPOINT", "npipe:////remote/pipe/docker");
        }
        let image = if case == "foreign" {
            "other/image:latest".to_string()
        } else {
            format!("{REPO}:test")
        };
        let output = cmd
            .env("FIXTURE_ERROR", case)
            .args(["-Action", "install", "-Image", &image])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{case}");
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains(expected), "{case}: {error}");
        let trace = fs::read_to_string(f.file("trace")).unwrap();
        assert_eq!(
            trace.contains("pull "),
            matches!(case, "pull" | "ambiguous")
        );
        assert!(!trace.contains("create "));
        assert!(!f.file("ran").exists());
        f.clean();
    }
}

#[test]
#[cfg(any(windows, target_os = "linux"))]
fn desktop_reconfiguration_keeps_the_digest_after_tag_change() {
    let f = Fixture::new();
    f.archive("windows-amd64.exe", tar::EntryType::Regular, 0o755);
    let digest = format!("{REPO}@{}", f.id);
    let tag = format!("{REPO}:test");
    for reference in [&digest, &tag] {
        f.run(
            f.powershell()
                .args(["-Action", "reconfigure", "-Image", reference, "-LocalOnly"]),
            0,
        );
        let args = fs::read_to_string(f.file("ran")).unwrap();
        assert!(args.starts_with(&format!("{digest}\n{digest}\n")));
        assert!(args.contains(&format!("-Image\n{reference}\n")));
    }
    let trace = fs::read_to_string(f.file("trace")).unwrap();
    assert_eq!(trace.matches(&tag).count(), 1);
    assert_eq!(
        trace
            .lines()
            .filter(|line| line.starts_with("create ") && line.ends_with(&digest))
            .count(),
        2
    );
}

#[test]
#[cfg(unix)]
fn darwin_uses_the_private_desktop_cache_and_original_arguments() {
    let f = Fixture::new();
    let target = if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
        "darwin-amd64"
    } else {
        "darwin-arm64"
    };
    f.archive(target, tar::EntryType::Regular, 0o755);
    #[cfg(target_os = "linux")]
    {
        executable(&f.file("uname"), "#!/bin/sh\necho 'Darwin arm64'\n");
        executable(&f.file("id"), "#!/bin/sh\necho 501\n");
        executable(
            &f.file("stat"),
            "#!/bin/sh\nexec /usr/bin/stat -c '501:%a:%h' \"$3\"\n",
        );
    }
    fs::create_dir_all(f.file("Library/Application Support")).unwrap();
    let digest = format!("{REPO}@{}", f.id);
    f.run(f.shell().args(["install", "--image", &digest]), 0);
    assert!(f
        .file("Library/Application Support/outbound-proxy")
        .join(format!("installer-{}/installer", f.hash))
        .is_file());
    assert!(fs::read_to_string(f.file("ran"))
        .unwrap()
        .ends_with(&format!("install\n--image\n{digest}\n")));
    fs::remove_file(f.file("ran")).unwrap();
    fs::write(
        f.file("scripts/installer.sha256"),
        format!("{}  {target}\n", "0".repeat(64)),
    )
    .unwrap();
    f.run(f.shell().args(["install", "--image", &digest]), 1);
    f.run(f.shell().arg("rollback"), 1);
    assert!(!f.file("ran").exists());
    assert!(
        fs::read_dir(f.file("Library/Application Support/outbound-proxy"))
            .unwrap()
            .all(|e| !e
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".bootstrap."))
    );
}

#[test]
#[cfg(target_os = "linux")]
fn refuses_a_world_writable_stage_and_a_malformed_local_descriptor() {
    for case in ["stage", "descriptor"] {
        let f = Fixture::new();
        f.archive("linux-amd64", tar::EntryType::Regular, 0o755);
        let mut command = f.shell();
        if case == "stage" {
            executable(
                &f.file("mktemp"),
                "#!/bin/sh\ndir=$(/usr/bin/mktemp \"$@\")\nchmod 777 \"$dir\"\necho \"$dir\"\n",
            );
        } else {
            command.env("MALFORMED_ID", "1");
        }
        f.run(command.args(["install", "--image", &f.id]), 1);
        assert!(!f.file("copied").exists(), "{case}");
        assert!(!f.file("ran").exists(), "{case}");
    }
}

#[cfg(any(windows, target_os = "linux"))]
fn recovery_after_rejected_update(start: fn(&Fixture) -> Command, name: &str) {
    let f = Fixture::new();
    let windows = name.ends_with(".exe");
    let action = |verb: &str| {
        let mut cmd = start(&f);
        if windows {
            cmd.arg("-Action");
        }
        cmd.arg(verb);
        cmd
    };
    let flag = if windows { "-Image" } else { "--image" };
    f.archive(name, tar::EntryType::Regular, 0o755);
    f.run(action("install").args([flag, &f.id]), 0);
    let next = format!("sha256:{}", "b".repeat(64));
    f.run(
        action("reconfigure")
            .args([flag, &next])
            .env("OTHER_ID", &next)
            .env("MARKER_EXIT", "7"),
        7,
    );
    assert!(fs::read_to_string(f.file("ran"))
        .unwrap()
        .starts_with(&format!("{next}\n{next}\n")));
    f.run(&mut action("status"), 0);
    assert!(fs::read_to_string(f.file("ran"))
        .unwrap()
        .starts_with(&format!("\n{}\n", f.id)));
}

#[cfg(any(windows, target_os = "linux"))]
fn committed_receipt_failure(start: fn(&Fixture) -> Command, name: &str) {
    let f = Fixture::new();
    f.archive(name, tar::EntryType::Regular, 0o755);
    let mut cmd = start(&f);
    if name.ends_with(".exe") {
        cmd.args(["-Action", "install", "-Image"]);
    } else {
        cmd.args(["install", "--image"]);
    }
    let result = cmd.arg(&f.id).env("BLOCK_RECEIPT", "1").output().unwrap();
    let diagnostic = String::from_utf8_lossy(&result.stderr);
    assert!(f.file("ran").exists());
    assert_eq!(result.status.code(), Some(1), "{diagnostic}");
    assert!(
        diagnostic.contains("applied") && diagnostic.contains("status"),
        "{diagnostic}"
    );
    assert!(!diagnostic.contains("Deployment failed"));
    assert!(f.cache().join("utility-image.saved").is_file());
    assert!(f.cache().join("utility-image").is_dir());
    assert!(!fs::read_dir(f.cache()).unwrap().any(|e| e
        .unwrap()
        .file_name()
        .to_string_lossy()
        .starts_with(".utility.")));
    f.clean();
}

#[test]
#[cfg(target_os = "linux")]
fn shell_reports_committed_receipt_failure() {
    committed_receipt_failure(Fixture::shell, "linux-amd64");
}

#[test]
#[cfg(any(windows, target_os = "linux"))]
fn powershell_reports_committed_receipt_failure() {
    committed_receipt_failure(Fixture::powershell, "windows-amd64.exe");
}

#[cfg(any(windows, target_os = "linux"))]
fn retry_without_first_image(start: fn(&Fixture) -> Command, name: &str) {
    let f = Fixture::new();
    let windows = name.ends_with(".exe");
    let next = format!("sha256:{}", "b".repeat(64));
    let action = |verb: &str| {
        let mut cmd = start(&f);
        if windows {
            cmd.arg("-Action");
        }
        cmd.arg(verb).env("OTHER_ID", &next);
        cmd
    };
    let flag = if windows { "-Image" } else { "--image" };
    f.archive(name, tar::EntryType::Regular, 0o755);
    f.run(
        action("install")
            .args([flag, &f.id])
            .env("MARKER_EXIT", "7"),
        7,
    );
    // Interrupted first deployments can still inspect pending state while A is local.
    f.run(&mut action("status"), 0);
    fs::remove_file(f.file("ran")).unwrap();
    f.run(action("status").env("REMOVED_IMAGE", &f.id), 1);
    assert!(!f.file("ran").exists());
    f.run(
        action("install")
            .args([flag, &next])
            .env("REMOVED_IMAGE", &f.id),
        0,
    );
    assert!(fs::read_to_string(f.file("ran"))
        .unwrap()
        .starts_with(&format!("{next}\n{next}\n")));
    f.run(action("status").env("REMOVED_IMAGE", &f.id), 0);
    assert!(fs::read_to_string(f.file("ran"))
        .unwrap()
        .starts_with(&format!("\n{next}\n")));
    fs::remove_file(f.cache().join("utility-image")).unwrap();
    f.run(&mut action("rollback"), 1);
    f.run(action("reconfigure").args([flag, &next]), 0);
    f.run(&mut action("status"), 0);
}

#[test]
#[cfg(target_os = "linux")]
fn shell_retries_without_first_image() {
    retry_without_first_image(Fixture::shell, "linux-amd64");
}

#[test]
#[cfg(any(windows, target_os = "linux"))]
fn powershell_retries_without_first_image() {
    retry_without_first_image(Fixture::powershell, "windows-amd64.exe");
}

#[cfg(any(windows, target_os = "linux"))]
fn retry_transient_cleanup(start: fn(&Fixture) -> Command, name: &str) {
    let f = Fixture::new();
    let windows = name.ends_with(".exe");
    let status = || {
        let mut cmd = start(&f);
        if windows {
            cmd.arg("-Action");
        }
        cmd.arg("status");
        cmd
    };
    let install = || {
        let mut cmd = start(&f);
        if windows {
            cmd.args(["-Action", "install", "-Image", &f.id]);
        } else {
            cmd.args(["install", "--image", &f.id]);
        }
        cmd
    };
    f.archive(name, tar::EntryType::Regular, 0o755);
    f.run(&mut install(), 0);
    fs::remove_file(f.file("ran")).unwrap();
    let result = install().env("FAIL_RM", "1").output().unwrap();
    assert!(!result.status.success());
    assert!(f.file("container").exists());
    assert!(!f.file("ran").exists());
    let other = if windows {
        "npipe:////./pipe/other"
    } else {
        "unix:///run/other.sock"
    };
    let another_image = format!("sha256:{}", "c".repeat(64));
    for (key, value) in [
        ("ENDPOINT", other),
        ("WRONG_OWNER", "1"),
        ("CLEANUP_IMAGE", &another_image),
        ("CLEANUP_STATUS", "running"),
    ] {
        let result = status().env(key, value).output().unwrap();
        assert!(!result.status.success());
        assert!(f.file("container").exists());
        assert!(!f.file("ran").exists());
        assert_eq!(
            fs::read_to_string(f.file("trace"))
                .unwrap()
                .lines()
                .filter(|s| s.starts_with("rm "))
                .count(),
            2
        );
    }
    f.run(&mut status(), 0);
    assert!(f.file("ran").exists());
}

#[test]
#[cfg(target_os = "linux")]
fn shell_preserves_utility_on_rejection() {
    recovery_after_rejected_update(Fixture::shell, "linux-amd64");
}
#[test]
#[cfg(any(target_os = "linux", windows))]
fn powershell_preserves_utility_on_rejection() {
    recovery_after_rejected_update(Fixture::powershell, "windows-amd64.exe");
}

#[test]
#[cfg(target_os = "linux")]
fn shell_retries_cleanup_only_on_verified_daemon_and_container() {
    retry_transient_cleanup(Fixture::shell, "linux-amd64");
}
#[test]
#[cfg(any(target_os = "linux", windows))]
fn powershell_retries_cleanup_only_on_verified_daemon_and_container() {
    retry_transient_cleanup(Fixture::powershell, "windows-amd64.exe");
}

#[test]
#[cfg(target_os = "linux")]
fn interrupted_cache_publication_keeps_previous_boot_checksum_valid() {
    let mut f = Fixture::new();
    f.archive("linux-amd64", tar::EntryType::Regular, 0o755);
    f.run(f.shell().args(["install", "--image", &f.id]), 0);
    fs::remove_file(f.file("ran")).unwrap();
    let previous = fs::read(f.file("scripts/installer.sha256")).unwrap();
    f.payload.extend_from_slice(b"other-version");
    let hash = Sha256::digest(&f.payload)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    fs::write(
        f.file("scripts/installer.sha256"),
        format!("{hash}  linux-amd64\n"),
    )
    .unwrap();
    f.archive("linux-amd64", tar::EntryType::Regular, 0o755);
    executable(
        &f.file("mv"),
        "#!/bin/sh\n/bin/mv \"$@\" || exit 1\nkill -TERM \"$PPID\"\n",
    );
    f.run(f.shell().args(["reconfigure", "--image", &f.id]), 1);
    assert!(!f.file("ran").exists());
    assert!(Command::new("/usr/bin/sha256sum")
        .args(["--strict", "--check", "--status"])
        .arg(f.cache().join("installer.sha256"))
        .status()
        .unwrap()
        .success());
    fs::write(f.file("scripts/installer.sha256"), previous).unwrap();
    f.run(f.shell().arg("status"), 0);
}

#[test]
#[cfg(target_os = "linux")]
fn shell_passes_gateway_options_and_cached_removal_to_the_pinned_helper() {
    let f = Fixture::new();
    f.archive("linux-amd64", tar::EntryType::Regular, 0o755);
    for args in [
        &[
            "install",
            "--image",
            &f.id,
            "--wireguard",
            "--wg-bind=192.0.2.10",
            "--wg-endpoint",
            "93.184.216.34",
        ][..],
        &["reconfigure", "--wg-port=51825", "--wireguard"],
        &["reconfigure", "--no-wireguard"],
        &["reconfigure", "--https-config", "/etc/proxy.json"],
        &["reconfigure", "--https-config=/etc/proxy.json"],
        &["reconfigure", "--no-https"],
    ] {
        f.run(f.shell().args(args), 0);
        assert!(fs::read_to_string(f.file("ran"))
            .unwrap()
            .ends_with(&format!("\n{}\n", args.join("\n"))));
    }
}
