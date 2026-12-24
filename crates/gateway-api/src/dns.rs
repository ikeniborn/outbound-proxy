//! Private upstream and profile DNS settings shared by catalog and backup validation.
use crate::Policy;
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, net::Ipv4Addr};

#[derive(Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DnsMode {
    #[default]
    Default,
    Custom,
    Smart,
    Split,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Doh,
    Dot,
}

impl Protocol {
    pub fn port(self) -> u16 {
        match self {
            Self::Doh => 443,
            Self::Dot => 853,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provider {
    pub protocol: Protocol,
    pub tls_name: String,
    pub addresses: Vec<Ipv4Addr>,
}

#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsRules {
    pub mode: DnsMode,
    pub provider: Option<Provider>,
    pub domains: Vec<String>,
    pub block_dot: bool,
}

pub fn domain(name: &str) -> bool {
    name.contains('.') && domain_suffix(name)
}

pub(crate) fn domain_suffix(name: &str) -> bool {
    name.len() <= 253
        && name
            .rsplit('.')
            .next()
            .is_some_and(|last| last.bytes().any(|b| b.is_ascii_lowercase()))
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

impl Provider {
    pub(crate) fn valid(&self) -> bool {
        domain(&self.tls_name)
            && (1..=3).contains(&self.addresses.len())
            && self
                .addresses
                .iter()
                .enumerate()
                .all(|(i, ip)| Policy::is_public(*ip) && !self.addresses[..i].contains(ip))
    }
}

impl DnsRules {
    pub fn is_default(&self) -> bool {
        self == &Self::default()
    }

    pub fn valid(&self) -> bool {
        if self.mode == DnsMode::Default {
            return self.provider.is_none() && self.domains.is_empty();
        }
        let Some(p) = &self.provider else {
            return false;
        };
        if !p.valid() {
            return false;
        }
        if self.mode != DnsMode::Split {
            return self.domains.is_empty();
        }
        let mut seen = HashSet::new();
        (1..=128).contains(&self.domains.len())
            && self.domains.iter().map(String::len).sum::<usize>() <= 8192
            && self.domains.iter().all(|s| domain(s) && seen.insert(s))
    }
}
