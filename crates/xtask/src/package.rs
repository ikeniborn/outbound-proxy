//! Run in a clean x86-64 Linux builder. Only the packaging operations need /inputs.
//! The reviewed Rust toolchain, workspace and Cargo cache have fixed mount paths.
use flate2::{write::GzEncoder, Compression};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::env;
use std::error::Error;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

type Result<T = ()> = std::result::Result<T, Box<dyn Error>>;

const TARGETS: [(&str, &str); 5] = [
    ("linux-amd64", "x86_64-unknown-linux-musl"),
    ("linux-arm64", "aarch64-unknown-linux-musl"),
    ("darwin-amd64", "x86_64-apple-darwin"),
    ("darwin-arm64", "aarch64-apple-darwin"),
    ("windows-amd64.exe", "x86_64-pc-windows-gnu"),
];

const BUILD: &str = "/src/target/packager";
const STAGED: &str = "dist/installers";
const REVIEWED: &str = "scripts/installer.sha256";

fn sha256(data: &[u8]) -> String {
    use std::fmt::Write;
    let mut hex = String::with_capacity(64);
    for byte in Sha256::digest(data) {
        write!(hex, "{byte:02x}").unwrap();
    }
    hex
}

fn check_inputs(runtime: bool) -> Result<Vec<PathBuf>> {
    let source = env::var_os("OP_BUILD_INPUTS").unwrap_or_else(|| "/inputs".into());
    let mut paths = Vec::new();
    for line in include_str!("../build-inputs.txt").lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        let [digest, name, _] = fields.as_slice() else {
            return Err("Malformed build-inputs.txt".into());
        };
        if *name != "zig.tar.xz"
            && (name.starts_with("debian/") || name.starts_with("xray/")) != runtime
        {
            continue;
        }
        let path = Path::new(&source).join(name);
        let bytes = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        if sha256(&bytes) != *digest {
            return Err(format!("SHA-256 mismatch for {name}").into());
        }
        paths.push(path);
    }
    Ok(paths)
}

fn command(program: &str) -> Command {
    let mut command = Command::new(program);
    command.env_clear().envs([
        (
            "PATH",
            "/src/target/packager/win/usr/bin:/rust/bin:/usr/bin",
        ),
        ("LD_LIBRARY_PATH", "/rust/lib"),
        ("HOME", "/home/build"),
        ("CARGO_HOME", "/home/build"),
        ("SOURCE_DATE_EPOCH", "1672531200"),
        ("TZ", "UTC"),
        ("LANG", "C"),
    ]);
    command
}

fn run(cmd: &mut Command) -> Result {
    let status = cmd.status()?;
    if !status.success() {
        return Err(format!("{cmd:?} returned {status}").into());
    }
    Ok(())
}

struct Build;

impl Drop for Build {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(BUILD);
    }
}

impl Build {
    fn prepare(runtime: bool) -> Result<Self> {
        let inputs = check_inputs(runtime)?;
        if env::current_dir()? != Path::new("/src")
            || !command("/rust/bin/rustc")
                .arg("-V")
                .output()?
                .stdout
                .starts_with(b"rustc 1.96.1 ")
        {
            return Err("Build in /src with Rust 1.96.1 mounted at /rust".into());
        }
        fs::create_dir_all("target")?;
        fs::create_dir(BUILD)?;
        let build = Build;
        for path in inputs {
            if path.ends_with("zig.tar.xz") {
                run(command("tar")
                    .args(["-C", BUILD, "--strip-components=1", "-xJf"])
                    .arg(path))?;
            } else if path.ends_with("xray.zip") {
                let folder = Path::new(BUILD).join(path.parent().unwrap().file_name().unwrap());
                run(command("unzip")
                    .arg("-q")
                    .arg(path)
                    .args(["xray", "-d"])
                    .arg(folder))?;
            } else {
                let folder = if runtime {
                    path.parent().unwrap().file_name().unwrap()
                } else {
                    std::ffi::OsStr::new("win")
                };
                run(command("dpkg-deb")
                    .arg("-x")
                    .arg(&path)
                    .arg(Path::new(BUILD).join(folder)))?;
            }
        }
        Ok(build)
    }

    fn build(&self, target: &str, runtime: bool) -> Result<PathBuf> {
        let arch = target.split('-').next().unwrap();
        let mut cargo = command("/rust/bin/cargo");
        cargo.args([
            "build",
            "--locked",
            "--offline",
            "--release",
            "--target",
            target,
            "--bins",
        ]);
        cargo.envs([
            ("CARGO_PROFILE_RELEASE_STRIP", "none"),
            ("ZIG_GLOBAL_CACHE_DIR", "/home/build/zig-global"),
            ("ZIG_LOCAL_CACHE_DIR", "/home/build/zig-local"),
        ]);
        if runtime {
            cargo.args(["-p", "proxy", "-p", "inventory", "-p", "gateway"]);
        } else {
            cargo.args(["-p", "installer"]);
        }
        let key = target.replace('-', "_");
        let target_env = format!("CARGO_TARGET_{}", key.to_ascii_uppercase());
        let linker = format!("{target_env}_LINKER");
        if target.ends_with("windows-gnu") {
            cargo.env(linker, "x86_64-w64-mingw32-gcc-posix").env(
                format!("{target_env}_RUSTFLAGS"),
                "-Clink-arg=-Wl,--no-insert-timestamp,-s",
            );
        } else if target.ends_with("apple-darwin") {
            let cc = zig_cc(arch, "macos.11.0", "-liconv")?;
            cargo
                .env(linker, cc)
                .env("MACOSX_DEPLOYMENT_TARGET", "11.0")
                .env("SDKROOT", format!("{BUILD}/lib/libc/darwin"));
        } else {
            cargo.env(linker, "rust-lld");
            if runtime {
                let cc = zig_cc(arch, "linux-musl", "--target=*-unknown-linux-musl")?;
                cargo
                    .env(format!("CC_{key}"), cc)
                    .env(format!("AR_{key}"), "llvm-ar-18")
                    .env(format!("CFLAGS_{key}"), "-fsanitize-trap=undefined")
                    .env("AWS_LC_SYS_USE_SYSTEM", "0")
                    .env("AWS_LC_SYS_CMAKE_BUILDER", "0");
            }
        }
        run(&mut cargo)?;
        Ok(Path::new("target").join(target).join("release"))
    }
}

// Zig supplies libSystem on Darwin without a separate iconv stub. Keep undefined symbol checks.
// For Linux, replace cc-rs' Rust target triple with Zig's musl triple.
fn zig_cc(arch: &str, os: &str, omit: &str) -> Result<String> {
    let path = format!("{BUILD}/{arch}-{os}-cc");
    fs::write(
        &path,
        format!(
            r#"#!/bin/sh
for arg do
    shift
    case "$arg" in {omit}) ;; *) set -- "$@" "$arg" ;; esac
done
exec {BUILD}/zig cc -target {arch}-{os} "$@"
"#
        ),
    )?;
    run(command("chmod").args(["755", &path]))?;
    Ok(path)
}

type Payloads = Vec<(&'static str, Vec<u8>)>;

fn payloads(candidate: bool) -> Result<Payloads> {
    let mut payloads = Vec::new();
    let mut manifest = String::new();
    for (name, _) in TARGETS {
        let path = Path::new(STAGED).join(name);
        if !fs::symlink_metadata(&path)?.is_file() {
            return Err(format!("Invalid installer payload {name}").into());
        }
        let bytes = fs::read(path)?;
        manifest.push_str(&format!("{}  {name}\n", sha256(&bytes)));
        payloads.push((name, bytes));
    }
    if candidate {
        fs::write("dist/installer.sha256", manifest)?;
    } else if manifest != fs::read_to_string(REVIEWED)? {
        return Err(format!("Installer digest mismatch against {REVIEWED}").into());
    }
    Ok(payloads)
}

pub fn installers(candidate: bool) -> Result {
    let build = Build::prepare(false)?;
    fs::create_dir_all(STAGED)?;
    for (name, target) in TARGETS {
        let dir = build.build(target, false)?;
        let binary = if name.ends_with(".exe") {
            "installer.exe"
        } else {
            "installer"
        };
        fs::copy(dir.join(binary), Path::new(STAGED).join(name))?;
    }
    payloads(candidate)?;
    Ok(())
}

type Archive = tar::Builder<Vec<u8>>;

fn add(tar: &mut Archive, path: &str, mode: u32, data: &[u8]) -> Result {
    let mut header = tar::Header::new_ustar();
    header.set_entry_type(tar::EntryType::Regular);
    header.set_mode(mode);
    header.set_size(data.len() as u64);
    header.set_mtime(1672531200);
    header.set_cksum();
    tar.append_data(&mut header, path, data)?;
    Ok(())
}

fn runtime(arch: &str, bin: &Path, installers: &Payloads) -> Result<Vec<u8>> {
    let mut layer = Archive::new(Vec::new());
    for (path, uid, gid, mode) in xtask::oci::DIRECTORIES {
        let mut header = tar::Header::new_ustar();
        header.set_entry_type(tar::EntryType::Directory);
        header.set_uid(uid);
        header.set_gid(gid);
        header.set_mode(mode);
        header.set_size(0);
        header.set_mtime(1672531200);
        layer.append_data(&mut header, path, &[][..])?;
    }
    for name in [
        "proxy",
        "gateway",
        "inventory",
        "outbound-proxy",
        "access-probe",
    ] {
        add(
            &mut layer,
            &format!("usr/local/bin/{name}"),
            0o755,
            &fs::read(bin.join(name))?,
        )?;
    }
    for (name, bytes) in installers {
        add(
            &mut layer,
            &format!("opt/outbound-proxy/installers/{name}"),
            0o755,
            bytes,
        )?;
    }
    for (path, bytes) in xtask::oci::assets()? {
        add(&mut layer, &path, 0o644, &bytes)?;
    }
    let xray = fs::read(Path::new(BUILD).join(arch).join("xray"))?;
    if sha256(&xray) != xtask::oci::xray_pin(arch)? {
        return Err("Unexpected Xray binary".into());
    }
    add(&mut layer, "usr/local/bin/xray", 0o755, &xray)?;
    let usr = Path::new(BUILD).join(arch).join("usr");
    for (name, dest) in [
        ("dash", "bin/sh"),
        ("ping", "bin/ping"),
        ("tar", "usr/bin/tar"),
        ("gzip", "usr/bin/gzip"),
        ("tini", "usr/bin/tini"),
    ] {
        add(
            &mut layer,
            dest,
            0o755,
            &fs::read(usr.join("bin").join(name))?,
        )?;
    }
    let (tuple, loader) = match arch {
        "amd64" => ("x86_64-linux-gnu", "lib64/ld-linux-x86-64.so.2"),
        "arm64" => ("aarch64-linux-gnu", "lib/ld-linux-aarch64.so.1"),
        _ => return Err("Unsupported runtime architecture".into()),
    };
    let lib = usr.join("lib").join(tuple);
    add(
        &mut layer,
        loader,
        0o755,
        &fs::read(lib.join(Path::new(loader).file_name().unwrap()))?,
    )?;
    for name in [
        "libacl.so.1",
        "libcap.so.2",
        "libidn2.so.0",
        "libselinux.so.1",
        "libc.so.6",
        "libpcre2-8.so.0",
        "libunistring.so.5",
    ] {
        add(
            &mut layer,
            &format!("lib/{tuple}/{name}"),
            0o644,
            &fs::read(lib.join(name))?,
        )?;
    }
    let mut certs = fs::read_dir(usr.join("share/ca-certificates/mozilla"))?
        .map(|entry| entry.map(|e| e.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    certs.sort();
    let mut pem = Vec::new();
    for cert in certs {
        if cert.extension().is_some_and(|s| s == "crt") {
            pem.extend(fs::read(cert)?);
        }
    }
    let pins = include_str!("../../../scripts/ca-certificates.sha256");
    if sha256(&pem) != xtask::oci::ca_pin(pins)? {
        return Err("Unexpected CA root bundle".into());
    }
    add(&mut layer, "etc/ssl/certs/ca-certificates.crt", 0o644, &pem)?;
    Ok(layer.into_inner()?)
}

fn blob(archive: &mut Archive, kind: &str, data: &[u8]) -> Result<Value> {
    let hash = sha256(data);
    add(archive, &format!("blobs/sha256/{hash}"), 0o644, data)?;
    Ok(json!({
        "mediaType":format!("application/vnd.oci.image.{kind}"),
        "digest":format!("sha256:{hash}"),
        "size":data.len(),
    }))
}

fn platform(archive: &mut Archive, arch: &str, revision: &str, layer: &[u8]) -> Result<Value> {
    let config = json!({
        "os":"linux","architecture":arch,
        "config":{
            "User":"10001:10001",
            "Entrypoint":["/usr/local/bin/proxy"],
            "Env":["PATH=/usr/local/bin:/usr/bin:/bin"],
            "Labels":{
                "org.opencontainers.image.revision":revision,
                "io.github.ikeniborn.outbound-proxy.standalone-failover":"automatic",
                "org.opencontainers.image.source":"https://github.com/ikeniborn/outbound-proxy"
            }
        },
        "rootfs":{"type":"layers","diff_ids":[format!("sha256:{}",sha256(layer))]}
    });
    let config = blob(archive, "config.v1+json", &serde_json::to_vec(&config)?)?;
    let mut gzip = GzEncoder::new(Vec::new(), Compression::fast());
    gzip.write_all(layer)?;
    let layer = blob(archive, "layer.v1.tar+gzip", &gzip.finish()?)?;
    let manifest = json!({
        "schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json",
        "config":config,"layers":[layer],
    });
    let mut descriptor = blob(archive, "manifest.v1+json", &serde_json::to_vec(&manifest)?)?;
    descriptor["platform"] = json!({"os":"linux","architecture":arch});
    Ok(descriptor)
}

pub fn image() -> Result {
    let revision = env::var("OP_REVISION").unwrap_or_default();
    if revision.len() != 40
        || !revision
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err("Set OP_REVISION to the full reviewed Git commit".into());
    }
    let installers = payloads(false)?;
    let build = Build::prepare(true)?;
    let mut archive = Archive::new(Vec::new());
    let mut platforms = Vec::new();
    fs::create_dir_all("dist/runtime")?;
    for (name, target) in &TARGETS[..2] {
        let arch = name.strip_prefix("linux-").unwrap();
        let layer = runtime(arch, &build.build(target, true)?, &installers)?;
        fs::write(format!("dist/runtime/{arch}.tar"), &layer)?;
        platforms.push(platform(&mut archive, arch, &revision, &layer)?);
    }
    let index = json!({
        "schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json",
        "manifests":platforms,
    });
    let descriptor = blob(&mut archive, "index.v1+json", &serde_json::to_vec(&index)?)?;
    let layout = json!({"schemaVersion":2,"manifests":[descriptor]});
    add(
        &mut archive,
        "index.json",
        0o644,
        &serde_json::to_vec(&layout)?,
    )?;
    add(
        &mut archive,
        "oci-layout",
        0o644,
        br#"{"imageLayoutVersion":"1.0.0"}"#,
    )?;
    let mut output = tempfile::NamedTempFile::new_in("dist")?;
    output.write_all(&archive.into_inner()?)?;
    output.persist("dist/image.oci.tar")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn scratch_image_binds_revision_to_the_runtime_layer() {
        let revision = "a".repeat(40);
        let mut archive = tar::Builder::new(Vec::new());
        let index = platform(&mut archive, "amd64", &revision, b"runtime layer").unwrap();
        assert_eq!(index["platform"]["architecture"], "amd64");
        let archive = archive.into_inner().unwrap();
        let mut tar = tar::Archive::new(&archive[..]);
        let mut blobs = std::collections::BTreeMap::new();
        for entry in tar.entries().unwrap() {
            let mut file = entry.unwrap();
            let mut data = Vec::new();
            file.read_to_end(&mut data).unwrap();
            let hash = sha256(&data);
            assert_eq!(
                file.path().unwrap(),
                Path::new(&format!("blobs/sha256/{hash}"))
            );
            blobs.insert(format!("sha256:{hash}"), data);
        }
        let blob = |desc: &serde_json::Value| {
            let bytes = &blobs[desc["digest"].as_str().unwrap()];
            assert_eq!(bytes.len() as u64, desc["size"].as_u64().unwrap());
            bytes
        };
        let manifest: serde_json::Value = serde_json::from_slice(blob(&index)).unwrap();
        let config: serde_json::Value = serde_json::from_slice(blob(&manifest["config"])).unwrap();
        assert_eq!(
            config["config"]["Labels"]["org.opencontainers.image.revision"],
            revision
        );
        assert_eq!(config["config"]["Entrypoint"][0], "/usr/local/bin/proxy");
        assert_eq!(config["config"]["User"], "10001:10001");
        assert_eq!(
            config["rootfs"]["diff_ids"][0],
            format!("sha256:{}", sha256(b"runtime layer"))
        );
        let mut payload = String::new();
        flate2::read::GzDecoder::new(&blob(&manifest["layers"][0])[..])
            .read_to_string(&mut payload)
            .unwrap();
        assert_eq!(payload, "runtime layer");
    }
}
