//! Private, optional outgoing routes shared by the catalog and backup verifier.
use crate::Instance;
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Exit {
    Proxy,
    Direct,
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub name: String,
    pub default: Exit,
    pub domains: Vec<String>,
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Assignment {
    pub id: u64,
    pub key_fingerprint: String,
    pub profile: String,
}

#[derive(Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Routing {
    pub profiles: Vec<Profile>,
    pub published: Option<String>,
    pub docker: Option<String>,
    pub devices: Vec<Assignment>,
}

impl Routing {
    pub fn is_empty(&self) -> bool {
        self == &Self::default()
    }

    pub fn profile(&self, name: Option<&str>) -> Option<&Profile> {
        let name = name?;
        self.profiles.iter().find(|p| p.name == name)
    }

    pub fn device(&self, peer: Instance) -> Option<&Profile> {
        let binding = self.devices.iter().find(|d| d.id == peer.id)?;
        if STANDARD.encode(peer.key_fingerprint) != binding.key_fingerprint {
            return None;
        }
        self.profile(Some(&binding.profile))
    }

    pub fn valid(&self) -> bool {
        let mut names = HashSet::new();
        let mut ids = HashSet::new();
        self.profiles.len() <= 32
            && self.devices.len() <= 253
            && self
                .profiles
                .iter()
                .all(|p| p.valid() && names.insert(&p.name))
            && self
                .published
                .iter()
                .chain(&self.docker)
                .all(|n| names.contains(n))
            && self.devices.iter().all(|d| {
                d.id != 0
                    && ids.insert(d.id)
                    && names.contains(&d.profile)
                    && d.key_fingerprint.len() == 44
                    && STANDARD.decode_slice(&d.key_fingerprint, &mut [0; 32]) == Ok(32)
            })
    }
}

impl Profile {
    fn valid(&self) -> bool {
        let mut seen = HashSet::new();
        !self.name.is_empty()
            && self.name.len() <= 64
            && self.name.trim() == self.name
            && !self.name.chars().any(char::is_control)
            && self.domains.len() <= 128
            && self.domains.iter().map(String::len).sum::<usize>() <= 8192
            && self
                .domains
                .iter()
                .all(|s| crate::dns::domain_suffix(s) && seen.insert(s))
    }

    /// A listed suffix selects the other exit. An IP or absent name uses the default.
    pub fn direct(&self, host: Option<&str>) -> bool {
        let listed = host.is_some_and(|host| {
            let host = host.strip_suffix('.').unwrap_or(host);
            self.domains.iter().any(|domain| {
                let mut labels = host.rsplit('.');
                domain.rsplit('.').all(|part| {
                    labels
                        .next()
                        .is_some_and(|label| label.eq_ignore_ascii_case(part))
                })
            })
        });
        (self.default == Exit::Direct) != listed
    }
}
