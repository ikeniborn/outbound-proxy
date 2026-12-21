//! Private outgoing routes shared by the catalog and backup verifier.
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub name: String,
    pub domains: Vec<String>,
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

impl Routing {
    /// Preserve the v0.7 catalog shape until the next operator edit. A
    /// missing policy inherits the selected resolver when the catalog loads.
    pub fn legacy_vpn(upstreams: Vec<String>) -> Self {
        Self {
            enabled: true,
            profiles: vec![Profile {
                name: "Default".into(),
                domains: vec!["*".into()],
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
                .any(|p| !p.domains.is_empty() && !p.upstreams.is_empty())
    }

    pub fn same_routes(&self, other: &Self) -> bool {
        self.enabled == other.enabled
            && self.profiles.len() == other.profiles.len()
            && self.profiles.iter().zip(&other.profiles).all(|(a, b)| {
                a.name == b.name && a.domains == b.domains && a.upstreams == b.upstreams
            })
    }

    pub fn is_empty(&self) -> bool {
        !self.enabled && self.profiles.is_empty()
    }

    pub fn matching(&self, host: &str) -> Option<&Profile> {
        if !self.enabled {
            return None;
        }
        let host = host.strip_suffix('.').unwrap_or(host);
        let mut fallback = None;
        for profile in &self.profiles {
            for domain in &profile.domains {
                if domain == "*" {
                    fallback = Some(profile);
                    continue;
                }
                let mut labels = host.rsplit('.');
                if suffix(domain).rsplit('.').all(|part| {
                    labels
                        .next()
                        .is_some_and(|label| label.eq_ignore_ascii_case(part))
                }) {
                    return Some(profile);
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
        for p in &self.profiles {
            if p.dns.as_ref().is_some_and(|dns| !dns.valid())
                || !p.check_domain.contains('.')
                || !crate::dns::domain_suffix(&p.check_domain)
                || p.name.is_empty()
                || p.name.len() > 64
                || p.name.trim() != p.name
                || p.name.chars().any(char::is_control)
                || !names.insert(&p.name)
                || p.domains.len() > 128
                || p.domains.iter().map(String::len).sum::<usize>() > 8192
                || !p
                    .upstreams
                    .iter()
                    .all(|name| available.remove(name.as_str()))
            {
                return false;
            }
            for rule in &p.domains {
                let domain = suffix(rule).to_ascii_lowercase();
                if (rule != "*" && !crate::dns::domain_suffix(&domain)) || !domains.insert(domain) {
                    return false;
                }
            }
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
        assert!(rules.matching("test.example").is_none());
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
