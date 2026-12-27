//! All listeners share the last verified local country database.
use crate::{transport::Transport, Error};
use gateway_api::{Profile, Routing};
use maxminddb::{geoip2::Country, Reader};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io::{ErrorKind, Read},
    net::Ipv4Addr,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    sync::{Arc, RwLock},
};

const MAX_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Update {
    checked_at: u64,
    ok: bool,
}

#[derive(Clone, Default)]
struct Snapshot {
    reader: Option<Arc<Reader<Vec<u8>>>>,
    bytes: Option<usize>,
    stamp: Option<(u64, u64, i64, i64)>,
    update: Option<Update>,
    failed: bool,
}

#[derive(Default)]
pub(crate) struct GeoIp(RwLock<Snapshot>);

fn open(path: &Path) -> Result<Option<File>, Error> {
    match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(file) => Ok(Some(file)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(_) => Err(Error::InvalidSettings),
    }
}

fn read(file: File, limit: u64) -> Result<Vec<u8>, Error> {
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > limit {
        return Err(Error::InvalidSettings);
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != meta.len() {
        return Err(Error::InvalidSettings);
    }
    Ok(bytes)
}

fn source(db: &Reader<Vec<u8>>) -> Option<&'static str> {
    let meta = db.metadata();
    // Other Sapics products share this type, including the end-user location database.
    let description = meta.description.get("en").map(String::as_str);
    match (meta.database_type.as_str(), meta.ip_version, description) {
        ("GeoLite2-Country", _, _) => Some("maxmind"),
        ("Country (compat=GeoLite2-Country)", 4, Some("ip-location-db - server-country")) => {
            Some("sapics")
        }
        _ => None,
    }
}

fn verified(bytes: Vec<u8>) -> Result<Reader<Vec<u8>>, Error> {
    let db = Reader::from_source(bytes).map_err(|_| Error::InvalidSettings)?;
    if source(&db).is_none() {
        return Err(Error::InvalidSettings);
    }
    db.verify().map_err(|_| Error::InvalidSettings)?;
    Ok(db)
}

/// Bind the host's pending rename to the exact bytes verified through the read-only mount.
pub fn check_geoip(path: &Path) -> Result<String, Error> {
    check_geoip_for(path, None)
}

/// Reject a valid file from a different provider before publishing it.
pub fn check_geoip_for(path: &Path, expected: Option<&str>) -> Result<String, Error> {
    let bytes = read(open(path)?.ok_or(Error::InvalidSettings)?, MAX_BYTES)?;
    let digest = Sha256::digest(&bytes);
    let db = verified(bytes)?;
    if expected.is_some() && expected != source(&db) {
        return Err(Error::InvalidSettings);
    }
    Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
}

pub(crate) struct Status {
    pub bytes: Option<usize>,
    pub epoch: Option<u64>,
    pub source: Option<&'static str>,
    pub update: Option<Update>,
    pub failed: bool,
}

impl GeoIp {
    pub(crate) fn status(&self) -> Status {
        let state = self.0.read().unwrap();
        Status {
            bytes: state.bytes,
            epoch: state.reader.as_ref().map(|db| db.metadata().build_epoch),
            source: state.reader.as_deref().and_then(source),
            update: state.update,
            failed: state.failed,
        }
    }
}

impl Snapshot {
    fn reload(&mut self, path: &Path) -> Result<(), Error> {
        let Some(file) = open(path)? else {
            self.failed = self.reader.is_some() || self.update.is_some();
            return Ok(());
        };
        let meta = file.metadata()?;
        let stamp = (meta.dev(), meta.ino(), meta.ctime(), meta.ctime_nsec());
        if self.stamp != Some(stamp) {
            let bytes = read(file, MAX_BYTES)?;
            let size = bytes.len();
            self.reader = Some(Arc::new(verified(bytes)?));
            self.bytes = Some(size);
            self.stamp = Some(stamp);
        }
        self.failed = false;
        Ok(())
    }
}

fn last_update(path: &Path) -> Result<Option<Update>, Error> {
    open(&path.with_file_name("update.json"))?
        .map(|file| serde_json::from_slice(&read(file, 128)?).map_err(|_| Error::InvalidSettings))
        .transpose()
}

impl Transport {
    pub fn load_geoip(&mut self, path: &Path) -> Result<(), Error> {
        // One background writer. Verify outside the lock and publish both fields together.
        let mut next = self.geoip.0.read().unwrap().clone();
        let update = last_update(path);
        next.update = update.as_ref().ok().copied().flatten();
        let result = next.reload(path);
        next.failed |= result.is_err() || update.is_err();
        *self.geoip.0.write().unwrap() = next;
        result
    }

    pub(crate) fn profile_for_host<'a>(
        &self,
        rules: &'a Routing,
        host: &str,
    ) -> Result<Option<&'a Profile>, Error> {
        match host.parse() {
            Ok(ip) => self.profile_for_ip(rules, ip),
            Err(_) => Ok(rules.matching_name(host)),
        }
    }

    pub(crate) fn profile_for_ip<'a>(
        &self,
        rules: &'a Routing,
        ip: Ipv4Addr,
    ) -> Result<Option<&'a Profile>, Error> {
        let snapshot = self.geoip.0.read().unwrap().reader.clone();
        rules.matching_ip(ip, |ip| {
            let db = snapshot.as_ref().ok_or(Error::Refused)?;
            let row = db
                .lookup(ip.into())
                .and_then(|hit| hit.decode::<Country>())
                .map_err(|_| Error::Refused)?;
            Ok(match row {
                Some(row) => [row.country.iso_code, row.registered_country.iso_code],
                None => [None, None],
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine};
    use serde_json::json;

    #[allow(dead_code)]
    mod support {
        use crate as proxy;
        include!("../tests/support/mod.rs");
    }

    fn rules() -> Routing {
        serde_json::from_value(json!({"enabled":true, "profiles":[
            {"name":"rest","domains":["*"],"upstreams":[]},
            {"name":"west","domains":[],"countries":["US","FR"],"upstreams":[]},
            {"name":"east","domains":["example.org"],"countries":["RU","DE"],"subnets":["8.8.9.9/32"],"upstreams":[]}
        ]})).unwrap()
    }

    #[test]
    fn sapics_server_country_is_distinct_from_other_compatible_databases() {
        let mut bytes = STANDARD
            .decode(include_str!("../tests/support/country.b64").trim())
            .unwrap();
        // Keep the synthetic tree. Replace its MMDB metadata with the Sapics IPv4 header.
        for (old, new) in [
            (
                &b"\x50GeoLite2-Country"[..],
                &b"\x5d\x04Country (compat=GeoLite2-Country)"[..],
            ),
            (
                &b"\x4cRouting test"[..],
                &b"\x5d\x02ip-location-db - server-country"[..],
            ),
        ] {
            let at = bytes.windows(old.len()).position(|v| v == old).unwrap();
            bytes.splice(at..at + old.len(), new.iter().copied());
        }
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("country.mmdb");
        std::fs::write(&file, &bytes).unwrap();
        let mut transport = support::Ca::new().geo_transport();
        assert_eq!(transport.geoip.status().source, Some("maxmind"));
        assert!(check_geoip_for(&file, Some("maxmind")).is_err());
        assert_eq!(
            check_geoip_for(&file, Some("sapics")).unwrap(),
            check_geoip(&file).unwrap()
        );
        transport.load_geoip(&file).unwrap();
        assert_eq!(transport.geoip.status().source, Some("sapics"));
        let rules = rules();
        let route = |t: &Transport| {
            t.profile_for_host(&rules, "8.8.8.8")
                .unwrap()
                .unwrap()
                .name
                .clone()
        };
        assert_eq!(route(&transport), "east");

        for (field, replacement) in [
            (&b"server-country"[..], &b"client-country"[..]),
            (&b"ip_version\xa1\x04"[..], &b"ip_version\xa1\x06"[..]),
        ] {
            let mut other = bytes.clone();
            let at = other.windows(field.len()).position(|v| v == field).unwrap();
            other[at..at + field.len()].copy_from_slice(replacement);
            std::fs::write(&file, other).unwrap();
            assert!(transport.load_geoip(&file).is_err());
            assert_eq!(transport.geoip.status().source, Some("sapics"));
            assert_eq!(route(&transport), "east");
        }
    }

    #[test]
    fn geoip_shared_reader_keeps_last_good() {
        let mut transport = support::Ca::new().transport();
        let listener = transport.clone();
        let rules = rules();
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("GeoLite2-Country.mmdb");

        let route = || {
            listener
                .profile_for_host(&rules, "77.88.55.55")
                .unwrap()
                .unwrap()
                .name
                .as_str()
        };

        let mut bytes = STANDARD
            .decode(include_str!("../tests/support/country.b64").trim())
            .unwrap();
        let original = bytes.clone();
        std::fs::write(&file, &bytes).unwrap();
        transport.load_geoip(&file).unwrap();
        assert_eq!(route(), "east");

        let at = bytes.windows(2).position(|w| w == b"RU").unwrap();
        bytes[at..at + 2].copy_from_slice(b"FR");
        assert_eq!(bytes.len(), original.len());
        let next = dir.path().join("country.next");
        std::fs::write(&next, &bytes).unwrap();
        std::fs::rename(&next, &file).unwrap();
        transport.load_geoip(&file).unwrap();
        assert_eq!(route(), "west");

        std::fs::write(&file, b"not an mmdb at all").unwrap();
        assert!(transport.load_geoip(&file).is_err());
        assert_eq!(route(), "west");
        assert_eq!(transport.geoip.status().bytes, Some(original.len()));

        std::fs::remove_file(&file).unwrap();
        transport.load_geoip(&file).unwrap();
        assert_eq!(route(), "west");

        std::fs::write(&file, &original).unwrap();
        transport.load_geoip(&file).unwrap();
        assert_eq!(route(), "east");
    }

    #[test]
    fn geoip_reports_host_and_reader_failures_independently() {
        let mut transport = support::Ca::new().transport();
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("GeoLite2-Country.mmdb");
        let update = dir.path().join("update.json");
        assert!(check_geoip(&file).is_err());
        std::fs::write(&file, b"broken").unwrap();
        assert!(check_geoip(&file).is_err());
        std::fs::write(&update, br#"{"checked_at":42,"ok":true}"#).unwrap();
        assert!(transport.load_geoip(&file).is_err());
        let status = transport.geoip.status();
        assert!(status.epoch.is_none() && status.failed && status.update.unwrap().ok);

        let bytes = STANDARD
            .decode(include_str!("../tests/support/country.b64").trim())
            .unwrap();
        std::fs::write(&file, bytes).unwrap();
        assert_eq!(check_geoip(&file).unwrap().len(), 64);
        std::fs::write(&update, br#"{"checked_at":43,"ok":false}"#).unwrap();
        transport.load_geoip(&file).unwrap();
        let status = transport.geoip.status();
        assert_eq!(status.epoch, Some(1700000000));
        let check = status.update.unwrap();
        assert_eq!(check.checked_at, 43);
        assert!(!check.ok && !status.failed);

        std::fs::remove_file(&update).unwrap();
        std::os::unix::fs::symlink(&file, &update).unwrap();
        let mut restarted = support::Ca::new().transport();
        restarted.load_geoip(&file).unwrap();
        let status = restarted.geoip.status();
        assert_eq!(status.epoch, Some(1700000000));
        assert!(status.update.is_none() && status.failed);
    }

    #[test]
    fn geoip_reads_both_fields_and_skips_unknown_addresses() {
        let transport = support::Ca::new().geo_transport();
        let mut rules = rules();
        assert_eq!(transport.geoip.status().epoch.unwrap(), 1700000000);
        for (host, expected) in [
            ("8.8.8.8", "east"),
            ("8.8.9.8", "west"),
            ("8.8.9.9", "east"),
            ("1.1.1.1", "rest"),
            ("www.example.org", "east"),
            ("www.example.net", "rest"),
        ] {
            assert_eq!(
                transport
                    .profile_for_host(&rules, host)
                    .unwrap()
                    .unwrap()
                    .name,
                expected
            );
        }
        for (index, expected) in [(2, "west"), (1, "east")] {
            let mut one = rules.clone();
            one.profiles.remove(index);
            assert_eq!(
                transport
                    .profile_for_host(&one, "77.88.55.55")
                    .unwrap()
                    .unwrap()
                    .name,
                expected
            );
        }
        for _ in 0..2 {
            assert!(rules.valid([]));
            assert_eq!(
                transport
                    .profile_for_host(&rules, "77.88.55.55")
                    .unwrap()
                    .unwrap()
                    .name,
                "east"
            );
            rules.profiles.reverse();
        }
        rules.profiles[2].disabled = true;
        assert!(transport
            .profile_for_host(&rules, "77.88.55.55")
            .unwrap()
            .is_none());
    }

    #[test]
    fn geoip_missing_or_invalid_blocks_only_lookups_that_need_it() {
        let mut transport = support::Ca::new().transport();
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("missing.mmdb");
        transport.load_geoip(&db).unwrap();
        let mut rules = rules();
        assert_eq!(
            transport.profile_for_host(&rules, "8.8.8.8").err(),
            Some(Error::Refused)
        );
        for host in ["8.8.9.9", "www.example.org"] {
            assert_eq!(
                transport
                    .profile_for_host(&rules, host)
                    .unwrap()
                    .unwrap()
                    .name,
                "east"
            );
        }
        for p in &mut rules.profiles {
            p.countries.clear();
        }
        assert_eq!(
            transport
                .profile_for_host(&rules, "8.8.8.8")
                .unwrap()
                .unwrap()
                .name,
            "rest"
        );

        let file = tempfile::NamedTempFile::new().unwrap();
        file.as_file().set_len(MAX_BYTES + 1).unwrap();
        assert!(transport.load_geoip(file.path()).is_err());
        let mut bytes = STANDARD
            .decode(include_str!("../tests/support/country.b64").trim())
            .unwrap();
        std::fs::write(file.path(), &bytes[..60]).unwrap();
        assert!(transport.load_geoip(file.path()).is_err());
        let index = bytes.windows(8).position(|w| w == b"GeoLite2").unwrap();
        bytes[index] = b'X';
        std::fs::write(file.path(), &bytes).unwrap();
        assert!(transport.load_geoip(file.path()).is_err());
        bytes[index] = b'G';
        bytes[..3].fill(0xff);
        std::fs::write(file.path(), &bytes).unwrap();
        assert!(transport.load_geoip(file.path()).is_err());
        assert!(transport.geoip.status().epoch.is_none());
    }
}
