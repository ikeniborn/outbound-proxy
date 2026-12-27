//! Optional country database. All listeners share the verified startup snapshot.
use crate::{transport::Transport, Error};
use gateway_api::{Profile, Routing};
use maxminddb::{geoip2::Country, Reader};
use std::{
    fs::OpenOptions,
    io::{ErrorKind, Read},
    net::Ipv4Addr,
    os::unix::fs::OpenOptionsExt,
    path::Path,
    sync::Arc,
};

const MAX_BYTES: u64 = 64 * 1024 * 1024;

impl Transport {
    pub fn load_geoip(&mut self, path: &Path) -> Result<(), Error> {
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
            .open(path)
        {
            Ok(file) => file,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
            Err(_) => return Err(Error::InvalidSettings),
        };
        let meta = file.metadata().map_err(|_| Error::InvalidSettings)?;
        if !meta.is_file() || meta.len() > MAX_BYTES {
            return Err(Error::InvalidSettings);
        }
        let mut bytes = Vec::with_capacity(meta.len() as usize);
        file.take(MAX_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::InvalidSettings)?;
        if bytes.len() as u64 != meta.len() {
            return Err(Error::InvalidSettings);
        }
        let db = Reader::from_source(bytes).map_err(|_| Error::InvalidSettings)?;
        if db.metadata().database_type != "GeoLite2-Country" {
            return Err(Error::InvalidSettings);
        }
        db.verify().map_err(|_| Error::InvalidSettings)?;
        self.geoip = Some(Arc::new(db));
        Ok(())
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
        rules.matching_ip(ip, |ip| {
            let db = self.geoip.as_ref().ok_or(Error::Refused)?;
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
    fn geoip_reads_both_fields_and_skips_unknown_addresses() {
        let transport = support::Ca::new().geo_transport();
        let mut rules = rules();
        assert_eq!(
            transport.geoip.as_ref().unwrap().metadata().build_epoch,
            1700000000
        );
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
        assert!(transport.geoip.is_none());
    }
}
