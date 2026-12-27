//! Private outgoing routes shared by the catalog and backup verifier.
use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashSet},
    net::Ipv4Addr,
};

/// ISO 3166-1 alpha-2 codes accepted by the catalog and the panel.
pub fn country_codes() -> impl Iterator<Item = &'static str> {
    // Each fixed-width pair is one country. Keep the codes in alphabetical order.
    const CODES: &str = concat!(
        "ADAEAFAGAIALAMAOAQARASATAUAWAXAZBABBBDBEBFBGBHBIBJBLBMBNBOBQBRBSBTBVBWBYBZCACCCDCFCG",
        "CHCICKCLCMCNCOCRCUCVCWCXCYCZDEDJDKDMDODZECEEEGEHERESETFIFJFKFMFOFRGAGBGDGEGFGGGHGIGL",
        "GMGNGPGQGRGSGTGUGWGYHKHMHNHRHTHUIDIEILIMINIOIQIRISITJEJMJOJPKEKGKHKIKMKNKPKRKWKYKZLA",
        "LBLCLILKLRLSLTLULVLYMAMCMDMEMFMGMHMKMLMMMNMOMPMQMRMSMTMUMVMWMXMYMZNANCNENFNGNINLNONP",
        "NRNUNZOMPAPEPFPGPHPKPLPMPNPRPSPTPWPYQARERORSRURWSASBSCSDSESGSHSISJSKSLSMSNSOSRSSSTSV",
        "SXSYSZTCTDTFTGTHTJTKTLTMTNTOTRTTTVTWTZUAUGUMUSUYUZVAVCVEVGVIVNVUWFWSYEYTZAZMZW",
    );
    (0..CODES.len()).step_by(2).map(|i| &CODES[i..i + 2])
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub name: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disabled: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub member_dns: BTreeMap<String, crate::Provider>,
    pub domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subnets: Vec<Ipv4Net>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub countries: Vec<String>,
    pub upstreams: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<crate::DnsRules>,
    #[serde(default = "default_domain", skip_serializing_if = "is_default_domain")]
    pub check_domain: String,
}

#[derive(Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Routing {
    pub enabled: bool,
    pub profiles: Vec<Profile>,
}

fn default_domain() -> String {
    "example.com".into()
}

fn is_default_domain(domain: &str) -> bool {
    domain == "example.com"
}

fn suffix(domain: &str) -> &str {
    let domain = domain.strip_prefix("*.").unwrap_or(domain);
    domain.strip_suffix('.').unwrap_or(domain)
}

impl Profile {
    pub fn has_rules(&self) -> bool {
        !self.domains.is_empty() || !self.subnets.is_empty() || !self.countries.is_empty()
    }

    pub fn dns_for(&self, member: &str) -> crate::DnsRules {
        let mut rules = self.dns.clone().unwrap_or_default();
        if let Some(provider) = self.member_dns.get(member) {
            rules.mode = crate::DnsMode::Custom;
            rules.provider = Some(provider.clone());
            rules.domains.clear();
        }
        rules
    }
}

impl Routing {
    /// Preserve the v0.7 catalog shape until the next operator edit. A
    /// missing policy inherits the selected resolver when the catalog loads.
    pub fn legacy_vpn(upstreams: Vec<String>) -> Self {
        Self {
            enabled: true,
            profiles: vec![Profile {
                name: "Default".into(),
                disabled: false,
                member_dns: Default::default(),
                domains: vec!["*".into()],
                subnets: vec![],
                countries: vec![],
                upstreams,
                dns: None,
                check_domain: default_domain(),
            }],
        }
    }

    pub fn inherit_dns(&mut self, policy: &crate::DnsRules) {
        if self.enabled {
            for profile in &mut self.profiles {
                profile.dns.get_or_insert_with(|| policy.clone());
            }
        }
    }

    pub fn vpn_ready(&self) -> bool {
        self.enabled
            && self
                .profiles
                .iter()
                .any(|p| !p.disabled && p.has_rules() && !p.upstreams.is_empty())
    }

    pub fn active_member(&self, name: &str) -> bool {
        self.enabled
            && self
                .profiles
                .iter()
                .any(|p| !p.disabled && p.has_rules() && p.upstreams.iter().any(|u| u == name))
    }

    pub fn same_routes(&self, other: &Self) -> bool {
        self.enabled == other.enabled
            && self.profiles.len() == other.profiles.len()
            && self.profiles.iter().zip(&other.profiles).all(|(a, b)| {
                a.name == b.name
                    && a.disabled == b.disabled
                    && a.domains == b.domains
                    && a.subnets == b.subnets
                    && a.countries == b.countries
                    && (a.disabled || a.upstreams == b.upstreams)
            })
    }

    pub fn is_empty(&self) -> bool {
        !self.enabled && self.profiles.is_empty()
    }

    pub fn has_countries(&self) -> bool {
        self.profiles.iter().any(|p| !p.countries.is_empty())
    }

    /// The caller supplies country codes in priority order, only when needed.
    pub fn matching_ip<'a, E>(
        &self,
        ip: Ipv4Addr,
        lookup: impl FnOnce(Ipv4Addr) -> Result<[Option<&'a str>; 2], E>,
    ) -> Result<Option<&Profile>, E> {
        if !self.enabled {
            return Ok(None);
        }
        // Paused rules reserve their targets, including higher-priority country matches.
        if let Some(p) = self
            .profiles
            .iter()
            .find(|p| p.subnets.iter().any(|net| net.contains(&ip)))
        {
            return Ok((!p.disabled).then_some(p));
        }
        if self.has_countries() {
            for code in lookup(ip)?.into_iter().flatten() {
                if let Some(p) = self
                    .profiles
                    .iter()
                    .find(|p| p.countries.iter().any(|c| c == code))
                {
                    return Ok((!p.disabled).then_some(p));
                }
            }
        }
        Ok(self.matching_name(""))
    }

    pub fn matching_name(&self, host: &str) -> Option<&Profile> {
        if !self.enabled {
            return None;
        }
        let host = host.strip_suffix('.').unwrap_or(host);
        let mut fallback = None;
        for profile in &self.profiles {
            for domain in &profile.domains {
                if domain == "*" {
                    fallback = (!profile.disabled).then_some(profile);
                    continue;
                }
                let mut labels = host.rsplit('.');
                if suffix(domain).rsplit('.').all(|part| {
                    labels
                        .next()
                        .is_some_and(|label| label.eq_ignore_ascii_case(part))
                }) {
                    // Disabled suffixes reserve their names for DIRECT, even with an active wildcard.
                    return (!profile.disabled).then_some(profile);
                }
            }
        }
        fallback
    }

    pub fn valid<'a>(&self, upstreams: impl IntoIterator<Item = &'a str>) -> bool {
        if self.profiles.len() > 32 {
            return false;
        }
        let mut available: HashSet<_> = upstreams.into_iter().collect();
        let mut names = HashSet::new();
        let mut domains = HashSet::new();
        let mut subnets = Vec::new();
        let mut countries = HashSet::new();
        for p in &self.profiles {
            if p.dns.as_ref().is_some_and(|dns| !dns.valid())
                || p.member_dns
                    .iter()
                    .any(|(name, provider)| !provider.valid() || !p.upstreams.contains(name))
                || !p.check_domain.contains('.')
                || !crate::dns::domain_suffix(&p.check_domain)
                || p.name.is_empty()
                || p.name.len() > 64
                || p.name.trim() != p.name
                || p.name.chars().any(char::is_control)
                || !names.insert(&p.name)
                || p.domains.len() > 128
                || p.subnets.len() > 128
                || p.domains.iter().map(String::len).sum::<usize>() > 8192
                || !p
                    .upstreams
                    .iter()
                    .all(|name| available.remove(name.as_str()))
            {
                return false;
            }
            for code in &p.countries {
                if !country_codes().any(|c| c == code) || !countries.insert(code) {
                    return false;
                }
            }
            for net in &p.subnets {
                if net.addr() != net.network() || !crate::Policy::public_subnet(*net) {
                    return false;
                }
                subnets.push((net.addr(), net.broadcast()));
            }
            for rule in &p.domains {
                let domain = suffix(rule).to_ascii_lowercase();
                if (rule != "*" && !crate::dns::domain_suffix(&domain)) || !domains.insert(domain) {
                    return false;
                }
            }
        }
        subnets.sort_unstable();
        if subnets.windows(2).any(|pair| pair[0].1 >= pair[1].0) {
            return false;
        }
        // Collect first so nested rules conflict regardless of insertion order.
        for domain in &domains {
            let mut name = domain.as_str();
            while let Some((_, parent)) = name.split_once('.') {
                if domains.contains(parent) {
                    return false;
                }
                name = parent;
            }
        }
        !self.enabled || available.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn activation_uses_only_members_of_enabled_profiles_with_domains() {
        let mut rules = Routing::legacy_vpn(vec!["work".into()]);
        assert!(rules.active_member("work"));
        assert!(!rules.active_member("other"));
        rules.enabled = false;
        assert!(!rules.active_member("work"));
        rules.enabled = true;
        rules.profiles[0].disabled = true;
        assert!(!rules.active_member("work"));
        rules.profiles[0].disabled = false;
        rules.profiles[0].domains.clear();
        assert!(!rules.active_member("work"));
    }

    #[test]
    fn check_domain_is_a_hostname_independent_of_matching_and_omitted_by_default() {
        let original =
            r#"{"enabled":true,"profiles":[{"name":"a","domains":["ru"],"upstreams":["one"]}]}"#;
        let mut rules: Routing = serde_json::from_str(original).unwrap();
        assert_eq!(serde_json::to_string(&rules).unwrap(), original);
        let custom = original.replace(
            "\"domains\"",
            "\"check_domain\":\"test.example\",\"domains\"",
        );
        rules = serde_json::from_str(&custom).unwrap();
        assert!(rules.valid(["one"]));
        assert!(rules.matching_name("test.example").is_none());
        for domain in [
            "",
            "localhost",
            "*.ru",
            "user@a.test",
            "https://a.test",
            "a.test:443",
            "1.2.3.4",
            "a..test",
            "a.test/path",
        ] {
            let changed: Routing =
                serde_json::from_str(&custom.replace("test.example", domain)).unwrap();
            assert!(!changed.valid(["one"]), "{domain}");
        }
    }
}
