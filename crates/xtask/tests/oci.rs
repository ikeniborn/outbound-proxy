use flate2::{write::GzEncoder, Compression};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output};
use tar::{Builder, EntryType, Header};

const REV: &str = "0123456789abcdef0123456789abcdef01234567";
const REPO: &str = "ikeniborn/outbound-proxy";

fn hash(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

type Tar = Builder<Vec<u8>>;

fn add(tar: &mut Tar, path: &str, mode: u32, kind: EntryType, data: &[u8]) {
    let mut header = Header::new_ustar();
    header.set_mode(mode);
    header.set_entry_type(kind);
    if kind == EntryType::Symlink {
        header.set_link_name("other").unwrap();
    }
    header.set_size(data.len() as u64);
    header.set_mtime(1672531200);
    header.set_cksum();
    tar.append_data(&mut header, path, data).unwrap();
}

const ASSETS: [(&str, &str); 9] = [
    (
        "licenses/xray-license.txt",
        "docs/security/xray-license.txt",
    ),
    ("web/index.html", "scripts/outbound_proxy/web/index.html"),
    ("web/style.css", "scripts/outbound_proxy/web/style.css"),
    ("web/language.js", "scripts/outbound_proxy/web/language.js"),
    ("web/app.js", "scripts/outbound_proxy/web/app.js"),
    (
        "web/wireguard.js",
        "scripts/outbound_proxy/web/wireguard.js",
    ),
    (
        "web/qrcodegen.js",
        "scripts/outbound_proxy/web/qrcodegen.js",
    ),
    (
        "licenses/qr-encoder-license.txt",
        "docs/security/qr-encoder-license.txt",
    ),
    (
        "licenses/rust-notices.txt",
        "docs/security/rust-notices.txt",
    ),
];

fn helpers(layer: &mut Tar, bad: &str) -> String {
    let mut pins = String::new();
    for helper in [
        "linux-amd64",
        "linux-arm64",
        "darwin-amd64",
        "darwin-arm64",
        "windows-amd64.exe",
    ] {
        pins.push_str(&format!("{}  {helper}\n", hash(helper.as_bytes())));
        let data = if bad == "pin" && helper == "darwin-arm64" {
            "changed"
        } else {
            helper
        };
        add(
            layer,
            &format!("opt/outbound-proxy/installers/{helper}"),
            0o755,
            EntryType::Regular,
            data.as_bytes(),
        );
    }
    if bad == "hidden" {
        add(
            layer,
            "usr/bin/stunnel",
            0o755,
            EntryType::Regular,
            b"example of an unreviewed executable",
        );
    }
    pins
}

fn runtime(mut layer: Tar, arm: bool, bad: &str) -> Vec<u8> {
    for (path, uid, gid, mode) in [
        ("var/lib/outbound-proxy/", 10001, 10001, 0o700),
        ("var/lib/outbound-gateway/", 10003, 10003, 0o700),
        ("run/op-control/", 10003, 10001, 0o2710),
        ("run/op-data/", 10001, 10003, 0o2710),
        ("tmp/", 0, 0, 0o1777),
    ] {
        let mut header = Header::new_ustar();
        header.set_entry_type(EntryType::Directory);
        header.set_uid(uid + u64::from(bad == format!("uid {path}")));
        header.set_gid(gid + u64::from(bad == format!("gid {path}")));
        header.set_mode(if bad == format!("mode {path}") {
            mode ^ 0o2000
        } else {
            mode
        });
        header.set_size(0);
        layer.append_data(&mut header, path, &[][..]).unwrap();
    }
    let (tuple, loader) = if arm {
        ("aarch64-linux-gnu", "lib/ld-linux-aarch64.so.1")
    } else {
        ("x86_64-linux-gnu", "lib64/ld-linux-x86-64.so.2")
    };
    let mut elf = [0; 64];
    elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    elf[18] = if arm && bad != "elf" { 183 } else { 62 };
    for path in [
        "usr/local/bin/proxy",
        "usr/local/bin/gateway",
        "usr/local/bin/inventory",
        "usr/local/bin/outbound-proxy",
        "usr/local/bin/access-probe",
        "bin/sh",
        "bin/ping",
        "usr/bin/tar",
        "usr/bin/gzip",
        "usr/bin/tini",
        loader,
    ] {
        if (bad == "missing" && path == "bin/ping") || bad == format!("missing {path}") {
            continue;
        }
        let mode = if bad == "setuid" && path == "bin/ping" {
            0o4755
        } else {
            0o755
        };
        let mut executable = elf.to_vec();
        if path == "usr/local/bin/proxy" {
            for (asset, _) in ASSETS {
                if asset.starts_with("web/") && bad != format!("embedded {asset}") {
                    executable.extend_from_slice(asset.as_bytes());
                }
            }
        }
        if bad == format!("architecture {path}") {
            executable[18] = if arm { 62 } else { 183 };
        }
        add(&mut layer, path, mode, EntryType::Regular, &executable);
    }
    for lib in [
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
            &format!("lib/{tuple}/{lib}"),
            0o644,
            EntryType::Regular,
            &elf,
        );
    }
    add(
        &mut layer,
        "usr/local/bin/xray",
        0o755,
        EntryType::Regular,
        if bad == "changed xray" {
            b"changed"
        } else {
            b"pinned"
        },
    );
    let ca = if bad == "untrusted CA" {
        &b"changed trust roots"[..]
    } else {
        b"fixture trust roots"
    };
    add(
        &mut layer,
        "etc/ssl/certs/ca-certificates.crt",
        0o644,
        EntryType::Regular,
        ca,
    );
    for (path, _) in ASSETS {
        if bad == format!("missing {path}") {
            continue;
        }
        let kind = if bad == "symlink" && path.ends_with("app.js") {
            EntryType::Symlink
        } else {
            EntryType::Regular
        };
        let mode = if bad == format!("writable {path}") {
            0o666
        } else {
            0o644
        };
        let data = if bad == format!("changed {path}") {
            b"changed"
        } else {
            path.as_bytes()
        };
        add(
            &mut layer,
            &format!("opt/outbound-proxy/{path}"),
            mode,
            kind,
            data,
        );
    }
    match bad {
        "secret" => add(
            &mut layer,
            "var/lib/outbound-gateway/state.json",
            0o600,
            EntryType::Regular,
            b"synthetic private state",
        ),
        "hidden" => add(
            &mut layer,
            "usr/bin/.wh.stunnel",
            0o000,
            EntryType::Regular,
            &[],
        ),
        "overlay" => add(
            &mut layer,
            "opt/outbound-proxy/installers/linux-amd64",
            0o755,
            EntryType::Regular,
            b"x",
        ),
        "forbidden" => add(
            &mut layer,
            "usr/bin/python3",
            0o755,
            EntryType::Regular,
            &elf,
        ),
        _ => {}
    }
    let mut raw = layer.into_inner().unwrap();
    if bad == "trailing" {
        raw.extend([1; 512]);
    }
    raw
}

type Blobs = BTreeMap<String, Vec<u8>>;
fn blob(blobs: &mut Blobs, kind: &str, bytes: Vec<u8>) -> Value {
    let digest = hash(&bytes);
    let descriptor = json!({"mediaType":format!("application/vnd.oci.image.{kind}"),"digest":format!("sha256:{digest}"),"size":bytes.len()});
    blobs.insert(format!("blobs/sha256/{digest}"), bytes);
    descriptor
}

fn fixture(dir: &Path, bad: &str) -> String {
    for (path, source) in ASSETS {
        let source = dir.join(source);
        fs::create_dir_all(source.parent().unwrap()).unwrap();
        fs::write(source, path.as_bytes()).unwrap();
    }
    fs::write(
        dir.join("scripts/ca-certificates.sha256"),
        format!("{}  ca-certificates.crt\n", hash(b"fixture trust roots")),
    )
    .unwrap();
    fs::write(
        dir.join("scripts/xray.sha256"),
        format!("{0}  amd64\n{0}  arm64\n", hash(b"pinned")),
    )
    .unwrap();
    let mut blobs = Blobs::new();
    let mut images = vec![];
    for arch in ["amd64", "arm64"] {
        let arm = arch == "arm64";
        let bad = match (arm, bad) {
            (false, case) if case.starts_with("amd64/") => &case[6..],
            (false, "AMD64 CA") | (true, "ARM64 CA") => "untrusted CA",
            (false, _) => "",
            (true, _) => bad,
        };
        let mut layers = vec![];
        let mut ids = vec![];
        let mut layer = Tar::new(vec![]);
        let pins = helpers(&mut layer, bad);
        fs::write(dir.join("scripts/installer.sha256"), pins).unwrap();
        let mut raw_layers = vec![];
        if bad == "extra layer" {
            raw_layers.push(layer.into_inner().unwrap());
            layer = Tar::new(vec![]);
        }
        raw_layers.push(runtime(layer, arm, bad));
        for raw in &raw_layers {
            let mut gzip = GzEncoder::new(vec![], Compression::fast());
            gzip.write_all(raw).unwrap();
            let mut zipped = gzip.finish().unwrap();
            if bad == "extra gzip" {
                zipped.extend([0; 32]);
            }
            layers.push(blob(&mut blobs, "layer.v1.tar+gzip", zipped));
            ids.push(format!("sha256:{}", hash(raw)));
        }
        match bad {
            "empty layer" => {
                let mut gzip = GzEncoder::new(vec![], Compression::fast());
                gzip.write_all(&[0; 1024]).unwrap();
                layers.push(blob(
                    &mut blobs,
                    "layer.v1.tar+gzip",
                    gzip.finish().unwrap(),
                ));
                ids.push(format!("sha256:{}", hash(&[0; 1024])));
            }
            "diff id" => ids[0] = format!("sha256:{}", "0".repeat(64)),
            "url" => layers[0]["urls"] = json!(["https://example.invalid/"]),
            "data" => layers[0]["data"] = json!("dGVzdA=="),
            "digest" => layers[0]["digest"] = json!("sha256:../index.json"),
            "size" => layers[0]["size"] = json!(3),
            "media" => layers[0]["mediaType"] = json!("application/zip"),
            _ => {}
        }
        let mut cfg = json!({
            "os":"linux","architecture":arch,
            "config":{"User":"10001:10001","Entrypoint":["/usr/local/bin/proxy"],
                "Env":["PATH=/usr/local/bin:/usr/bin:/bin"],
                "Labels":{
                    "org.opencontainers.image.revision":REV,
                    "io.github.ikeniborn.outbound-proxy.standalone-failover":"automatic",
                    "org.opencontainers.image.source":format!("https://github.com/{REPO}")}},
            "rootfs":{"type":"layers","diff_ids":ids}
        });
        match bad {
            "revision" => {
                cfg["config"]["Labels"]["org.opencontainers.image.revision"] = json!("0".repeat(40))
            }
            "failover" => {
                cfg["config"]["Labels"]["io.github.ikeniborn.outbound-proxy.standalone-failover"] =
                    json!("off")
            }
            "source" => {
                cfg["config"]["Labels"]["org.opencontainers.image.source"] =
                    json!("https://example.invalid")
            }
            "config" => cfg["architecture"] = json!("amd64"),
            "root" => cfg["config"]["User"] = json!("0"),
            "entrypoint" => cfg["config"]["Entrypoint"] = json!(["/usr/local/bin/gateway"]),
            _ => {}
        }
        let config = blob(&mut blobs, "config.v1+json", cfg.to_string().into_bytes());
        let manifest = json!({"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":config,"layers":layers});
        let mut image = blob(
            &mut blobs,
            "manifest.v1+json",
            manifest.to_string().into_bytes(),
        );
        image["platform"] = json!({"os":"linux","architecture":arch});
        images.push(image);
    }
    if bad == "platform" {
        images[1] = images[0].clone();
    }
    let index = json!({"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":images});
    let descriptor = blob(&mut blobs, "index.v1+json", index.to_string().into_bytes());
    let digest = descriptor["digest"].as_str().unwrap().to_owned();
    let root = match bad {
        "root array" => json!([2, null, [descriptor]]).to_string(),
        "descriptor array" => json!({"schemaVersion":2,"manifests":[[
            descriptor["mediaType"],descriptor["size"],descriptor["digest"],null
        ]]})
        .to_string(),
        "duplicate key" => {
            format!(r#"{{"schemaVersion":2,"schemaVersion":2,"manifests":[{descriptor}]}}"#)
        }
        _ => json!({"schemaVersion":2,"manifests":[descriptor]}).to_string(),
    };
    if bad == "corrupt" {
        let layer = blobs
            .values_mut()
            .find(|b| b.starts_with(&[31, 139]))
            .unwrap();
        layer[15] ^= 1;
    }
    if bad == "stray" {
        blob(&mut blobs, "layer.v1.tar+gzip", vec![0]);
    }
    let mut archive = Tar::new(vec![]);
    for (name, data) in blobs {
        add(&mut archive, &name, 0o644, EntryType::Regular, &data);
    }
    add(
        &mut archive,
        "index.json",
        0o644,
        EntryType::Regular,
        root.as_bytes(),
    );
    let layout = br#"{"imageLayoutVersion":"1.0.0"}"#;
    let kind = if bad == "link" {
        EntryType::Symlink
    } else {
        EntryType::Regular
    };
    add(&mut archive, "oci-layout", 0o644, kind, layout);
    match bad {
        "duplicate" => add(&mut archive, "oci-layout", 0o644, kind, layout),
        "path" => add(&mut archive, "extraneous", 0o644, kind, layout),
        _ => {}
    }
    fs::write(dir.join("image.oci.tar"), archive.into_inner().unwrap()).unwrap();
    digest
}

fn verify(dir: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_xtask"))
        .current_dir(dir)
        .args(["verify-oci", "image.oci.tar", "layout", REV])
        .output()
        .unwrap()
}

#[test]
fn complete_single_layer_images_are_verified_before_publishing_the_layout() {
    let dir = tempfile::tempdir().unwrap();
    let digest = fixture(dir.path(), "");
    let output = verify(dir.path());
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, format!("{digest}\n").as_bytes());
    assert!(dir.path().join("layout/index.json").is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = dir.path().join("layout").metadata().unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o700);
    }
    assert!(!verify(dir.path()).status.success());
}

#[test]
fn positional_objects_and_duplicate_keys_are_rejected() {
    let mut accepted = vec![];
    for case in ["root array", "descriptor array", "duplicate key"] {
        let dir = tempfile::tempdir().unwrap();
        fixture(dir.path(), case);
        let output = verify(dir.path());
        if output.status.code() != Some(1) || dir.path().join("layout").exists() {
            accepted.push(case);
        }
    }
    assert!(accepted.is_empty(), "invalid OCI objects: {accepted:?}");
}

#[test]
fn both_platforms_require_the_reviewed_trust_roots() {
    let mut accepted = vec![];
    for case in ["AMD64 CA", "ARM64 CA", "changed xray"] {
        let dir = tempfile::tempdir().unwrap();
        fixture(dir.path(), case);
        let output = verify(dir.path());
        if output.status.code() != Some(1) || dir.path().join("layout").exists() {
            accepted.push(case);
        }
    }
    assert!(accepted.is_empty(), "changed trust roots: {accepted:?}");
}

#[test]
fn each_platform_requires_the_gateway_reviewed_assets_and_private_volume_metadata() {
    let mut cases = vec![
        "root".to_owned(),
        "entrypoint".into(),
        "extra layer".into(),
        "secret".into(),
    ];
    for path in ["usr/local/bin/proxy", "usr/local/bin/gateway"] {
        cases.push(format!("missing {path}"));
        cases.push(format!("architecture {path}"));
    }
    for (path, _) in ASSETS {
        if path.starts_with("web/") {
            cases.push(format!("embedded {path}"));
        }
        for change in ["missing", "changed", "writable"] {
            cases.push(format!("{change} {path}"));
        }
    }
    for path in [
        "var/lib/outbound-proxy/",
        "var/lib/outbound-gateway/",
        "run/op-control/",
        "run/op-data/",
        "tmp/",
    ] {
        for change in ["uid", "gid", "mode"] {
            cases.push(format!("{change} {path}"));
        }
    }
    for case in cases {
        for prefix in ["amd64/", ""] {
            let dir = tempfile::tempdir().unwrap();
            let case = format!("{prefix}{case}");
            fixture(dir.path(), &case);
            let output = verify(dir.path());
            assert_eq!(output.status.code(), Some(1), "{case}: {output:?}");
            assert!(output.stdout.is_empty(), "{case}");
            assert!(!dir.path().join("layout").exists(), "{case}");
        }
    }
}

#[test]
fn tampering_is_rejected_without_exposing_a_partial_layout() {
    for case in [
        "corrupt",
        "revision",
        "source",
        "failover",
        "config",
        "root",
        "platform",
        "pin",
        "path",
        "duplicate",
        "link",
        "symlink",
        "hidden",
        "forbidden",
        "overlay",
        "setuid",
        "missing",
        "elf",
        "trailing",
        "extra gzip",
        "empty layer",
        "diff id",
        "url",
        "data",
        "digest",
        "size",
        "media",
        "stray",
    ] {
        let dir = tempfile::tempdir().unwrap();
        fixture(dir.path(), case);
        let output = verify(dir.path());
        assert_eq!(output.status.code(), Some(1), "{case}: {output:?}");
        assert!(
            !String::from_utf8_lossy(&output.stderr).contains("Usage:"),
            "{case}: {output:?}"
        );
        assert!(output.stdout.is_empty(), "{case}");
        assert!(!dir.path().join("layout").exists(), "{case}");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 3, "{case}");
    }
}

#[test]
fn platforms_must_be_exactly_the_two_linux_targets() {
    use xtask::oci::platforms;
    assert!(platforms(&["linux/arm64", "linux/amd64"]));
    assert!(!platforms(&["linux/amd64", "linux/amd64"]));
    assert!(!platforms(&["linux/amd64", "linux/arm64", "linux/386"]));
}

#[cfg(unix)]
#[path = "fixtures/qualification.rs"]
mod qualification;
