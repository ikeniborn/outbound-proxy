//! Check tracked inputs and Cargo's locked dependency resolution without running any scanned file.
use serde_json::Value;
use std::{fs, path::Path, process::Command};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const TOOLS: &str = "py pyc pyw pyo pyz pyx pyi pyd whl ipynb pipx pipenv venv virtualenv uv poetry pyo3 maturin setuptools pyinstaller pypi tinyproxy";
const PREFIXES: &str = "python pythonw cython cpython libpython pypy pip pytest stunnel";
const OCI_EXAMPLES: &str = "usr/bin/stunnel usr/bin/.wh.stunnel usr/bin/python3";
const BOOT_FILE: &str = "{STATE}/restore-lan.py";
const MANIFESTS: &str = "pyproject.toml pipfile pipfile.lock uv.lock poetry.lock setup.cfg tox.ini environment.yml .python-version";
const NATIVE: &str = "scripts/outbound-proxy scripts/container-cli scripts/install-outbound-proxy.sh scripts/uninstall-outbound-proxy.sh scripts/verify-install.sh scripts/windows-lan.ps1 tests/windows-deploy.ps1";

fn wireguard_image(line: &str) -> bool {
    // Match the image name, excluding registry, tag, digest and CLI flags.
    if !line.contains("wireguard") {
        return false;
    }
    let images = line
        .match_indices("image")
        .filter_map(|(i, key)| line[i + key.len()..].trim_start().strip_prefix([':', '=']));
    let commands = ["from ", "docker pull ", "docker run "]
        .into_iter()
        .filter_map(|prefix| line.split_once(prefix).map(|(_, args)| args));
    images.chain(commands).any(|args| {
        let mut words = args.split_whitespace();
        while let Some(arg) = words.next() {
            if arg == "--name" {
                words.next();
                continue;
            }
            if arg.starts_with('-') {
                continue;
            }
            let name = arg
                .rsplit('/')
                .next()
                .unwrap()
                .split([':', '@'])
                .next()
                .unwrap();
            if name.split(['-', '_', '.']).any(|part| part == "wireguard") {
                return true;
            }
        }
        false
    })
}

fn forbidden(input: &str) -> bool {
    let lower = input.to_ascii_lowercase();
    let joined = lower.replace(['\'', '"', '`', '\\'], "");
    let contains_tool = |text: &str| {
        text.split(|c: char| !c.is_ascii_alphanumeric())
            .any(|token| {
                TOOLS.split_whitespace().any(|name| token == name)
                    || PREFIXES.split_whitespace().any(|name| {
                        token
                            .strip_prefix(name)
                            .is_some_and(|tail| tail.bytes().all(|c| c.is_ascii_digit()))
                    })
            })
    };
    wireguard_image(&joined) || contains_tool(&lower) || (lower != joined && contains_tool(&joined))
}

fn retired_path(path: &str) -> bool {
    let path = path.to_ascii_lowercase();
    let name = path.rsplit('/').next().unwrap();
    MANIFESTS.split_whitespace().any(|item| item == name)
        || (name.starts_with("requirements") && name.ends_with(".txt"))
        || (name == "cargo.lock" && name != path)
        || path.starts_with("scripts/native/")
        || path.starts_with("scripts/legacy/")
        || NATIVE.split_whitespace().any(|item| item == path)
        || forbidden(&path)
}

fn inert(path: &str, line: &str) -> bool {
    // Limit exceptions to ban declarations, archive rejection examples and the old boot file's cleanup.
    match path {
        "crates/xtask/src/retirement.rs" => [
            "const TOOLS:",
            "const PREFIXES:",
            "const MANIFESTS:",
            "const OCI_EXAMPLES:",
            "const BOOT_FILE:",
        ]
        .iter()
        .any(|name| line.starts_with(name)),
        "crates/xtask/tests/retirement.rs" => {
            (line.starts_with('"') && line.ends_with("\","))
                || (line.starts_with("(\"") && line.ends_with("\"),"))
                || [
                    "const DEPENDENCY:",
                    "const BAD_SHEBANG:",
                    "const INVOCATION:",
                    "const COMMAND_ALIAS:",
                ]
                .iter()
                .any(|name| line.starts_with(name))
        }
        "crates/xtask/tests/oci.rs" => OCI_EXAMPLES
            .split_whitespace()
            .any(|name| line == format!("\"{name}\",")),
        "crates/installer/src/linux.rs" | "crates/installer/tests/policy.rs" => {
            line.contains(BOOT_FILE) && !forbidden(&line.replace(BOOT_FILE, ""))
        }
        "deny.toml" => line.starts_with("deny = ["),
        _ => false,
    }
}

fn rejected(path: &str, executable: bool, text: &str) -> bool {
    if retired_path(path) || text.contains('\0') {
        return true;
    }
    let markdown = !executable && path.ends_with(".md");
    let ignore = !executable && matches!(path, ".gitignore" | ".iwikiignore");
    let mut fenced = false;
    let joined = text.replace("\\\r\n", "").replace("\\\n", "");
    joined.lines().any(|line| {
        let line = line.trim();
        if markdown && (line.starts_with("```") || line.starts_with("~~~")) {
            fenced = !fenced;
        }
        if !line.starts_with("#!")
            && (ignore || (markdown && (!fenced || path.starts_with("docs/superpowers/"))))
        {
            return false;
        }
        if inert(path, line) {
            return false;
        }
        forbidden(line)
            || line.starts_with("import ")
            || (line.starts_with("from ") && line.contains(" import "))
            || (line.starts_with("def ") && line.ends_with(':'))
    })
}

fn output(program: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(program).args(args).output()?;
    if !out.status.success() || out.stdout.is_empty() {
        return Err(format!("Cannot inspect inputs with {program}").into());
    }
    Ok(String::from_utf8(out.stdout)?)
}

pub fn check() -> Result<()> {
    let files = output(
        "git",
        &["ls-files", "--stage", "--full-name", "-z", "--", ":/"],
    )?;
    let mut problems = Vec::new();
    for file in files.split_terminator('\0') {
        let (index, path) = file.split_once('\t').ok_or("Malformed Git index entry")?;
        let mode = index.split_whitespace().next();
        let data = Path::new(path);
        if !matches!(mode, Some("100644" | "100755"))
            || !data.symlink_metadata().is_ok_and(|m| m.is_file())
            || !fs::read_to_string(data)
                .is_ok_and(|text| !rejected(path, mode == Some("100755"), &text))
        {
            problems.push(format!("tracked input: {path}"));
        }
    }
    let metadata: Value = serde_json::from_str(&output(
        "cargo",
        &["metadata", "--locked", "--offline", "--format-version=1"],
    )?)?;
    for package in metadata["packages"]
        .as_array()
        .ok_or("Missing Cargo packages")?
    {
        let name = package["name"]
            .as_str()
            .ok_or("Missing Cargo package name")?;
        if forbidden(name) {
            problems.push(format!("dependency: {name}"));
        }
    }
    if !problems.is_empty() {
        return Err(format!("Retired or unreadable inputs:\n{}", problems.join("\n")).into());
    }
    Ok(())
}
