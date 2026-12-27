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

fn verified(bytes: Vec<u8>) -> Result<Reader<Vec<u8>>, Error> {
    let db = Reader::from_source(bytes).map_err(|_| Error::InvalidSettings)?;
    if db.metadata().database_type != "GeoLite2-Country" {
        return Err(Error::InvalidSettings);
    }
    db.verify().map_err(|_| Error::InvalidSettings)?;
    Ok(db)
}

/// Bind the host's pending rename to the exact bytes verified through the read-only mount.
pub fn check_geoip(path: &Path) -> Result<String, Error> {
    let bytes = read(open(path)?.ok_or(Error::InvalidSettings)?, MAX_BYTES)?;
    let digest = Sha256::digest(&bytes);
    verified(bytes)?;
    Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
}

impl GeoIp {
    pub(crate) fn status(&self) -> (Option<u64>, Option<Update>, bool) {
        let state = self.0.read().unwrap();
        (
            state.reader.as_ref().map(|db| db.metadata().build_epoch),
            state.update,
            state.failed,
        )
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
            self.reader = Some(Arc::new(verified(read(file, MAX_BYTES)?)?));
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
        let (epoch, check, failed) = transport.geoip.status();
        assert!(epoch.is_none() && failed && check.unwrap().ok);

        let bytes = STANDARD
            .decode(include_str!("../tests/support/country.b64").trim())
            .unwrap();
        std::fs::write(&file, bytes).unwrap();
        assert_eq!(check_geoip(&file).unwrap().len(), 64);
        std::fs::write(&update, br#"{"checked_at":43,"ok":false}"#).unwrap();
        transport.load_geoip(&file).unwrap();
        let (epoch, check, failed) = transport.geoip.status();
        assert_eq!(epoch, Some(1700000000));
        let check = check.unwrap();
        assert_eq!(check.checked_at, 43);
        assert!(!check.ok && !failed);

        std::fs::remove_file(&update).unwrap();
        std::os::unix::fs::symlink(&file, &update).unwrap();
        let mut restarted = support::Ca::new().transport();
        restarted.load_geoip(&file).unwrap();
        let (epoch, check, failed) = restarted.geoip.status();
        assert_eq!(epoch, Some(1700000000));
        assert!(check.is_none() && failed);
    }

    #[test]
    fn geoip_reads_both_fields_and_skips_unknown_addresses() {
        let transport = support::Ca::new().geo_transport();
        let mut rules = rules();
        assert_eq!(transport.geoip.status().0.unwrap(), 1700000000);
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
        assert!(transport.geoip.status().0.is_none());
    }
}
