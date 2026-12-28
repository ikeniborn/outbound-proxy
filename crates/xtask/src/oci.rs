//! Verify the closed layout produced by the Rust packager. Never unpack a layer.
use flate2::bufread::GzDecoder;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use tar::{EntryType, Header};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

pub const MAX_ARCHIVE: u64 = 128 * 1024 * 1024;
const MAX_ROOTFS: u64 = 192 * 1024 * 1024;
const MAX_JSON: u64 = 64 * 1024;
const INDEX: &str = "application/vnd.oci.image.index.v1+json";
const MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const CONFIG: &str = "application/vnd.oci.image.config.v1+json";
const LAYER: &str = "application/vnd.oci.image.layer.v1.tar+gzip";

pub const DIRECTORIES: [(&str, u64, u64, u32); 5] = [
    ("var/lib/outbound-proxy/", 10001, 10001, 0o700),
    ("var/lib/outbound-gateway/", 10003, 10003, 0o700),
    ("run/op-control/", 10003, 10001, 0o2710),
    ("run/op-data/", 10001, 10003, 0o2710),
    ("tmp/", 0, 0, 0o1777),
];

pub fn assets() -> Result<BTreeMap<String, Vec<u8>>> {
    let mut assets = BTreeMap::new();
    for (source, dest, files) in [
        (
            "scripts/outbound_proxy/web",
            "web",
            &[
                "app.js",
                "language.js",
                "index.html",
                "style.css",
                "wireguard.js",
                "qrcodegen.js",
            ][..],
        ),
        (
            "docs/security",
            "licenses",
            &[
                "xray-license.txt",
                "qr-encoder-license.txt",
                "rust-notices.txt",
            ][..],
        ),
    ] {
        for name in files {
            let bytes = read(&Path::new(source).join(name), MAX_ROOTFS)?;
            if bytes.is_empty() {
                return Err("Missing reviewed asset".into());
            }
            assets.insert(format!("opt/outbound-proxy/{dest}/{name}"), bytes);
        }
    }
    Ok(assets)
}

pub struct Verified {
    pub index: String,
    pub amd64_manifest: String,
    pub amd64_config: String,
}

pub fn platforms(actual: &[&str]) -> bool {
    actual.len() == 2 && actual.contains(&"linux/amd64") && actual.contains(&"linux/arm64")
}

pub fn hex(text: &str, len: usize) -> bool {
    text.len() == len
        && text
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

pub fn sha256(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut hash = String::with_capacity(64);
    for b in Sha256::digest(bytes) {
        write!(hash, "{b:02x}").unwrap();
    }
    hash
}

pub fn xray_pin(arch: &str) -> Result<String> {
    let manifest = fs::read_to_string("scripts/xray.sha256")?;
    let suffix = format!("  {arch}");
    let mut hashes = manifest
        .lines()
        .filter_map(|line| line.strip_suffix(&suffix));
    let digest = hashes.next().ok_or("Missing Xray pin")?;
    if hashes.next().is_some() || !hex(digest, 64) {
        return Err("Invalid Xray pin".into());
    }
    Ok(digest.into())
}

pub fn ca_pin(manifest: &str) -> Result<&str> {
    manifest
        .trim_end()
        .strip_suffix("  ca-certificates.crt")
        .filter(|hash| hex(hash, 64))
        .ok_or_else(|| "Invalid CA bundle pin".into())
}

fn read(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let meta = path.symlink_metadata()?;
    if !meta.is_file() || meta.len() > limit {
        return Err("Invalid OCI file type or size".into());
    }
    #[cfg(unix)]
    if std::os::unix::fs::MetadataExt::nlink(&meta) != 1 {
        return Err("Unexpected file link".into());
    }
    let bytes = fs::read(path)?;
    if bytes.len() as u64 != meta.len() {
        return Err("OCI file changed during verification".into());
    }
    Ok(bytes)
}

// Raw iteration makes PAX, sparse and GNU extension records visible to the allowlist.
fn members(bytes: &[u8], mut visit: impl FnMut(&str, &Header, &[u8]) -> Result) -> Result {
    let mut archive = tar::Archive::new(bytes);
    let mut seen = false;
    for entry in archive.entries()?.raw(true) {
        let entry = entry?;
        seen = true;
        let header = entry.header();
        if header.as_ustar().is_none() || header.link_name_bytes().is_some() {
            return Err("Unexpected tar extension or link".into());
        }
        let path = header.path_bytes();
        let data = &bytes[entry.raw_file_position() as usize..];
        let size = usize::try_from(entry.size())?;
        visit(
            std::str::from_utf8(&path)?,
            header,
            data.get(..size).ok_or("Truncated tar entry")?,
        )?;
    }
    let tail = archive.into_inner();
    if !seen || tail.len() < 512 || !tail.len().is_multiple_of(512) || tail.iter().any(|&b| b != 0)
    {
        return Err("Truncated or concatenated tar archive".into());
    }
    Ok(())
}

pub fn staging(parent: &Path) -> std::io::Result<tempfile::TempDir> {
    let builder = &mut tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    builder.tempdir_in(parent)
}

pub fn verify(archive: &Path, layout: &Path, revision: &str) -> Result<Verified> {
    if !matches!(layout.symlink_metadata(), Err(err) if err.kind() == std::io::ErrorKind::NotFound)
    {
        return Err("Choose a new layout directory".into());
    }
    let parent = layout
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let stage = staging(parent)?;
    fs::create_dir_all(stage.path().join("blobs/sha256"))?;
    members(&read(archive, MAX_ARCHIVE)?, |name, header, data| {
        if header.entry_type() != EntryType::Regular
            || !(matches!(name, "index.json" | "oci-layout")
                || name
                    .strip_prefix("blobs/sha256/")
                    .is_some_and(|id| hex(id, 64)))
        {
            return Err("Unexpected OCI archive member".into());
        }
        fs::File::create_new(stage.path().join(name))?.write_all(data)?;
        Ok(())
    })
    .map_err(|_| "Invalid OCI archive")?;
    let verified = validate_layout(stage.path(), revision)?;
    fs::rename(stage.path(), layout)?;
    Ok(verified)
}

// Deserialize the original bytes to catch duplicate keys. Struct deserialization
// also accepts positional arrays, so compare every nested shape with its object form.
fn document<T: DeserializeOwned + Serialize>(data: &[u8]) -> Result<T> {
    let value: T = serde_json::from_slice(data)?;
    if serde_json::from_slice::<Value>(data)? != serde_json::to_value(&value)? {
        return Err("Invalid OCI object shape".into());
    }
    Ok(value)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Descriptor {
    media_type: String,
    size: u64,
    digest: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    platform: Option<Platform>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Platform {
    os: String,
    architecture: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Index {
    schema_version: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    media_type: Option<String>,
    manifests: Vec<Descriptor>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Manifest {
    schema_version: u32,
    media_type: String,
    config: Descriptor,
    layers: Vec<Descriptor>,
}

struct Layout<'a> {
    path: &'a Path,
    used: BTreeSet<String>,
    remaining: u64,
}

impl Layout<'_> {
    fn blob(&mut self, desc: &Descriptor, media: &str) -> Result<Vec<u8>> {
        let id = desc
            .digest
            .strip_prefix("sha256:")
            .ok_or("Invalid digest")?;
        if !hex(id, 64)
            || desc.media_type != media
            || desc.platform.is_some() != (media == MANIFEST)
        {
            return Err("Invalid OCI descriptor".into());
        }
        if self.used.insert(id.to_owned()) {
            self.remaining = self
                .remaining
                .checked_sub(desc.size)
                .ok_or("Layout too large")?;
        }
        let limit = if media == LAYER {
            MAX_ARCHIVE
        } else {
            MAX_JSON
        };
        let bytes = read(
            &self.path.join("blobs/sha256").join(id),
            desc.size.min(limit),
        )?;
        if bytes.len() as u64 != desc.size || sha256(&bytes) != id {
            return Err("OCI descriptor mismatch".into());
        }
        Ok(bytes)
    }

    fn image(
        &mut self,
        desc: &Descriptor,
        arch: &str,
        revision: &str,
        pins: &str,
        ca: &str,
    ) -> Result<String> {
        let manifest: Manifest =
            document(&self.blob(desc, MANIFEST)?).map_err(|_| "Invalid OCI manifest")?;
        if manifest.schema_version != 2
            || manifest.media_type != MANIFEST
            || manifest.layers.len() != 1
        {
            return Err("Unexpected OCI manifest".into());
        }
        let config = self.blob(&manifest.config, CONFIG)?;
        let assets = assets()?;
        let xray = xray_pin(arch)?;
        let mut files = runtime(arch, pins, ca, &assets)?;
        files.insert("usr/local/bin/xray".into(), File::Pinned(0o755, &xray));
        let compressed = self.blob(&manifest.layers[0], LAYER)?;
        let mut decoder = GzDecoder::new(compressed.as_slice());
        let mut raw = Vec::new();
        decoder
            .by_ref()
            .take(MAX_ROOTFS + 1)
            .read_to_end(&mut raw)?;
        if raw.len() as u64 > MAX_ROOTFS || !decoder.into_inner().is_empty() {
            return Err("Oversized OCI layer or extra gzip content".into());
        }
        let diff_id = format!("sha256:{}", sha256(&raw));
        members(&raw, |path, header, data| {
            let file = files.remove(path).ok_or("Unexpected or duplicate file")?;
            file.check(header, data, arch)?;
            // The panel serves include_str! bytes from the executable.
            if path == "usr/local/bin/proxy" {
                for (name, bytes) in &assets {
                    if name.starts_with("opt/outbound-proxy/web/")
                        && !data.windows(bytes.len()).any(|window| window == bytes)
                    {
                        return Err("Missing reviewed panel asset in proxy".into());
                    }
                }
            }
            Ok(())
        })
        .map_err(|_| "Invalid runtime file, installer pin or CA bundle")?;
        if !files.is_empty() {
            return Err("Incomplete runtime filesystem".into());
        }
        // Compare the exact packager JSON. This also excludes duplicate keys,
        // overridden commands and any unreviewed configuration fields.
        let expected = json!({
            "os":"linux","architecture":arch,
            "config":{
                "User":"10001:10001","Entrypoint":["/usr/local/bin/proxy"],
                "Env":["PATH=/usr/local/bin:/usr/bin:/bin"],
                "Labels":{
                    "org.opencontainers.image.revision":revision,
                    "io.github.ikeniborn.outbound-proxy.standalone-failover":"automatic",
                    "org.opencontainers.image.source":"https://github.com/ikeniborn/outbound-proxy"
                }
            },
            "rootfs":{"type":"layers","diff_ids":[diff_id]}
        });
        if config != serde_json::to_vec(&expected)? {
            return Err(
                "OCI configuration does not match the reviewed platform, revision or layers".into(),
            );
        }
        Ok(manifest.config.digest)
    }
}

fn entries(path: &Path) -> Result<usize> {
    if !path.symlink_metadata()?.is_dir() {
        return Err("Invalid OCI directory".into());
    }
    Ok(path
        .read_dir()?
        .try_fold(0, |n, entry| entry.map(|_| n + 1))?)
}

/// Run from the trusted checkout. Compare the returned index with the approved
/// digest before handing this directory to an image consumer.
pub fn validate_layout(path: &Path, revision: &str) -> Result<Verified> {
    if !hex(revision, 40)
        || entries(path)? != 3
        || entries(&path.join("blobs"))? != 1
        || read(&path.join("oci-layout"), MAX_JSON)? != br#"{"imageLayoutVersion":"1.0.0"}"#
    {
        return Err("Invalid layout or commit ID".into());
    }
    let count = entries(&path.join("blobs/sha256"))?;
    let root: Index = document(&read(&path.join("index.json"), MAX_JSON)?)
        .map_err(|_| "Invalid OCI layout index")?;
    if root.schema_version != 2 || root.media_type.is_some() || root.manifests.len() != 1 {
        return Err("Expected one OCI index".into());
    }
    let mut layout = Layout {
        path,
        used: BTreeSet::new(),
        remaining: MAX_ARCHIVE,
    };
    let descriptor = &root.manifests[0];
    let index: Index =
        document(&layout.blob(descriptor, INDEX)?).map_err(|_| "Invalid OCI index")?;
    let names = index
        .manifests
        .iter()
        .filter_map(|m| m.platform.as_ref())
        .map(|p| format!("{}/{}", p.os, p.architecture))
        .collect::<Vec<_>>();
    if index.schema_version != 2
        || index.media_type.as_deref() != Some(INDEX)
        || names.len() != index.manifests.len()
        || !platforms(&names.iter().map(String::as_str).collect::<Vec<_>>())
    {
        return Err("Expected exactly linux/amd64 and linux/arm64".into());
    }
    let pins = fs::read_to_string("scripts/installer.sha256")?;
    let certificate_manifest = fs::read_to_string("scripts/ca-certificates.sha256")?;
    let ca = ca_pin(&certificate_manifest)?;
    let mut verified = None;
    for image in &index.manifests {
        let arch = &image.platform.as_ref().unwrap().architecture;
        let config = layout.image(image, arch, revision, &pins, ca)?;
        if arch == "amd64" {
            verified = Some(Verified {
                index: descriptor.digest.clone(),
                amd64_manifest: image.digest.clone(),
                amd64_config: config,
            });
        }
    }
    if layout.used.len() != count {
        return Err("Unreferenced OCI blob".into());
    }
    verified.ok_or_else(|| "Missing AMD64 manifest".into())
}

enum File<'a> {
    Directory(u64, u64, u32),
    Elf(u32),
    Asset(&'a [u8]),
    Pinned(u32, &'a str),
}

impl File<'_> {
    fn check(&self, header: &Header, data: &[u8], arch: &str) -> Result {
        let (mode, uid, gid, kind) = match self {
            Self::Directory(uid, gid, mode) => (*mode, *uid, *gid, EntryType::Directory),
            Self::Asset(expected) => {
                if data != *expected {
                    return Err("Asset differs from reviewed checkout".into());
                }
                (0o644, 0, 0, EntryType::Regular)
            }
            Self::Elf(mode) => {
                let machine = if arch == "amd64" { 62 } else { 183 };
                if !data.starts_with(b"\x7fELF\x02\x01\x01")
                    || data.get(18..20) != Some(&[machine, 0])
                {
                    return Err("Unexpected ELF architecture".into());
                }
                (*mode, 0, 0, EntryType::Regular)
            }
            Self::Pinned(mode, pin) => {
                if sha256(data) != *pin {
                    return Err("Runtime file pin mismatch".into());
                }
                (*mode, 0, 0, EntryType::Regular)
            }
        };
        // The packager leaves both USTAR owner fields all-NUL for root.
        let owner = header.as_ustar().ok_or("Expected a USTAR header")?;
        let root = uid == 0 && gid == 0 && owner.uid == [0; 8] && owner.gid == [0; 8];
        if header.entry_type() != kind
            || header.mode()? != mode
            || (!root && (header.uid()? != uid || header.gid()? != gid))
            || data.is_empty() != (kind == EntryType::Directory)
        {
            return Err("Unsafe runtime member".into());
        }
        Ok(())
    }
}

// The scratch image has one layer. Require every reviewed path exactly once.
fn runtime<'a>(
    arch: &str,
    pins: &'a str,
    ca: &'a str,
    assets: &'a BTreeMap<String, Vec<u8>>,
) -> Result<BTreeMap<String, File<'a>>> {
    let mut files = BTreeMap::new();
    for (path, uid, gid, mode) in DIRECTORIES {
        files.insert(path.into(), File::Directory(uid, gid, mode));
    }
    let (tuple, loader) = match arch {
        "amd64" => ("x86_64-linux-gnu", "lib64/ld-linux-x86-64.so.2"),
        "arm64" => ("aarch64-linux-gnu", "lib/ld-linux-aarch64.so.1"),
        _ => return Err("Unexpected architecture".into()),
    };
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
        files.insert(path.into(), File::Elf(0o755));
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
        files.insert(format!("lib/{tuple}/{lib}"), File::Elf(0o644));
    }
    files.insert(
        "etc/ssl/certs/ca-certificates.crt".into(),
        File::Pinned(0o644, ca),
    );
    for (path, bytes) in assets {
        files.insert(path.clone(), File::Asset(bytes));
    }
    let mut lines = pins.lines();
    for helper in [
        "linux-amd64",
        "linux-arm64",
        "darwin-amd64",
        "darwin-arm64",
        "windows-amd64.exe",
    ] {
        let pin = lines
            .next()
            .and_then(|line| line.strip_suffix(&format!("  {helper}")))
            .filter(|hash| hex(hash, 64))
            .ok_or("Invalid reviewed installer manifest")?;
        files.insert(
            format!("opt/outbound-proxy/installers/{helper}"),
            File::Pinned(0o755, pin),
        );
    }
    if lines.next().is_some() {
        return Err("Extra installer manifest entry".into());
    }
    Ok(files)
}
