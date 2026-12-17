//! Run the real CLI against inert files and synthetic command output.
#![cfg(unix)]

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, Output},
};

const DEPENDENCY: &str = "pyo3-ffi";
const BAD_SHEBANG: &str = "#!/usr/bin/python3";
const INVOCATION: &str = r#"Command::new("python3").spawn();"#;
const COMMAND_ALIAS: &str = r#"const COMMAND: &str = "python3";"#;

fn script(path: &Path, body: &str) {
    fs::write(path, format!("#!/bin/sh\nset -eu\n{body}\n")).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

fn audit(path: &str, body: Option<&str>, mode: &str, package: &str) -> Output {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    if let Some(text) = body {
        let file = root.join(path);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, text).unwrap();
    }
    script(
        &root.join("git"),
        r#"[ "$1" = ls-files ]
printf '%s %040d 0\t%s\0' "$MODE" 0 "$FILE""#,
    );
    script(
        &root.join("cargo"),
        r#"[ "$1" = metadata ]
printf '{"packages":[{"name":"%s"}]}' "$PACKAGE""#,
    );
    Command::new(env!("CARGO_BIN_EXE_xtask"))
        .current_dir(root)
        .env_clear()
        .env("PATH", root)
        .env("FILE", path)
        .env("MODE", mode)
        .env("PACKAGE", package)
        .arg("check-retirement")
        .output()
        .unwrap()
}

fn rejected(output: Output, field: &str) {
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let reason = String::from_utf8_lossy(&output.stderr);
    assert!(reason.contains(field), "{field}: {reason}");
}

#[test]
fn rejects_hidden_commands_in_scripts_workflows_and_generated_inputs() {
    for text in [
        "#!/usr/bin/env python3",
        "python -m pytest",
        "pip install playwright",
        "exec /usr/local/bin/python3.12 -I $file",
        "run: pythonw.exe app",
        "uv run task",
        "if true; then py'thon'3 script; fi",
        "cmd=py\\\nthon3",
        "run: ${{ 'PYTHON.EXE' }} -c secret",
        "uses: actions/setup-python@v5",
        "& \"C:\\tools\\python.exe\" -I script",
        "Command::new(\"python3\")",
        "RUN apt-get install -y tinyproxy-bin",
        "COPY stunnel4 /bin/",
        "image: example/wireguard:stable",
        "image : example/wireguard:stable",
        "image: 'registry.example:5000/edge/wireguard:latest'",
        "FROM ghcr.io/example/wireguard@sha256:abcd",
        "docker pull wireguard:stable",
        "docker run --rm example/wireguard",
        "docker run --name proxy example/wireguard:stable",
        "from pathlib import Path",
    ] {
        for (name, mode) in [
            ("tool", "100755"),
            ("build.rs", "100644"),
            (".github/workflows/test.yml", "100644"),
        ] {
            rejected(audit(name, Some(text), mode, "proxy"), name);
        }
    }
}

#[test]
fn rejects_manifests_build_inputs_and_resolved_dependencies() {
    for path in [
        "tool.PY",
        "vendor/lib.pyc",
        "vendor/lib.whl",
        "tutorial.ipynb",
        "tools/requirements-dev.txt",
        "pyproject.toml",
        "Pipfile.lock",
        "scripts/native/job.plist",
        "scripts/outbound-proxy",
        "tests/windows-deploy.ps1",
        "nested/Cargo.lock",
    ] {
        rejected(audit(path, Some(""), "100644", "proxy"), path);
    }
    for (name, item) in [
        ("Cargo.toml", "bridge = { package = 'pyo3', version = '1' }"),
        ("Cargo.lock", "name = 'cpython'"),
        (
            "crates/xtask/build-inputs.txt",
            "hash dep.deb https://h/libpython3.11.deb",
        ),
    ] {
        rejected(audit(name, Some(item), "100644", "proxy"), name);
    }
    rejected(
        audit("Cargo.toml", Some(""), "100644", DEPENDENCY),
        DEPENDENCY,
    );
}

#[test]
fn rejects_missing_linked_or_disguised_executables() {
    rejected(audit("lost", None, "100644", "proxy"), "lost");
    rejected(audit("link", Some("other"), "120000", "proxy"), "link");
    let path = "docs/tool.md";
    rejected(audit(path, Some(BAD_SHEBANG), "100755", "proxy"), path);
    rejected(audit(path, Some(BAD_SHEBANG), "100644", "proxy"), path);
    rejected(
        audit(".gitignore", Some(BAD_SHEBANG), "100644", "proxy"),
        ".gitignore",
    );
    let example = format!("~~~bash\n{INVOCATION}\n~~~");
    rejected(audit(path, Some(&example), "100644", "proxy"), path);
}

#[test]
fn permits_historical_prose_and_current_rust_commands() {
    for (name, source) in [
        ("docs/source-transfer.md", "The prior image used Python."),
        ("Dockerfile", "FROM scratch"),
        (
            "scripts/docker-proxy.ps1",
            "$path = 'npipe:////./pipe/docker_engine'",
        ),
        ("ci.yml", "run: cargo test --locked --workspace"),
    ] {
        let out = audit(name, Some(source), "100644", "proxy");
        assert!(out.status.success(), "{out:?}");
    }
}

#[test]
fn permits_gateway_paths_and_flags_in_the_existing_image() {
    for (name, source) in [
        (
            "docs/profiles/wireguard-outbound-gateway.yaml",
            "topic: wireguard-outbound-gateway",
        ),
        ("crates/proxy/src/wireguard.rs", "fn status() {}"),
        (
            "scripts/outbound_proxy/web/wireguard.js",
            "fetch('/api/wireguard')",
        ),
        (
            "scripts/install.sh",
            "docker run proxy:stable install --wireguard",
        ),
        (
            "scripts/install.sh",
            "docker run --name wireguard example/outbound-proxy:stable",
        ),
        (
            "compose.yaml",
            "image: example/outbound-proxy:dev-wireguard-outbound-gateway",
        ),
    ] {
        let out = audit(name, Some(source), "100644", "gateway");
        assert!(out.status.success(), "{name}: {out:?}");
    }
}

#[test]
fn inert_audit_examples_cannot_exempt_a_real_invocation() {
    for (name, source) in [
        (
            "crates/xtask/src/retirement.rs",
            include_str!("../src/retirement.rs"),
        ),
        (
            "crates/xtask/tests/retirement.rs",
            include_str!("retirement.rs"),
        ),
    ] {
        let out = audit(name, Some(source), "100644", "proxy");
        assert!(out.status.success(), "{out:?}");
        let bad = format!("{source}\n{INVOCATION}");
        rejected(audit(name, Some(&bad), "100644", "proxy"), name);
        rejected(audit(name, Some(COMMAND_ALIAS), "100644", "proxy"), name);
    }
}

#[test]
fn publisher_entry_only_runs_the_checked_master_qualifier() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("target/debug")).unwrap();
    script(
        &root.join("git"),
        r#"[ "$*" = "rev-parse HEAD" ]; echo "$HEAD""#,
    );
    script(
        &root.join("target/debug/xtask"),
        r#"[ "$*" = qualify ]; echo qualified"#,
    );
    let valid = "a".repeat(40);
    for (event, branch, head, accepted) in [
        ("workflow_run", "master", valid.as_str(), true),
        ("workflow_dispatch", "master", valid.as_str(), true),
        ("pull_request", "master", valid.as_str(), false),
        ("workflow_run", "test", valid.as_str(), false),
        ("workflow_run", "master", "wrong", false),
    ] {
        let out = Command::new("/bin/bash")
            .current_dir(root)
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../.github/workflows/qualify-image.sh"
            ))
            .env_clear()
            .env("PATH", root)
            .env("GITHUB_EVENT_NAME", event)
            .env("GITHUB_SHA", &valid)
            .env("GITHUB_REF", format!("refs/heads/{branch}"))
            .env("HEAD", head)
            .output()
            .unwrap();
        assert_eq!(out.status.success(), accepted, "{event}: {out:?}");
        assert_eq!(out.stdout == b"qualified\n", accepted);
    }
}
