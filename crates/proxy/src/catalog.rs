use crate::Error;
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use zeroize::Zeroize;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub name: String,
    pub uri: String,
    #[serde(default, skip_serializing_if = "gateway_api::DnsRules::is_default")]
    pub dns: gateway_api::DnsRules,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub upstreams: Vec<Entry>,
    pub selected: Option<String>,
    pub port: u16,
    pub enabled: bool,
    pub docker: bool,
    pub failover: bool,
    pub interval: u64,
    #[serde(default, skip_serializing_if = "gateway_api::Routing::is_empty")]
    pub routing: gateway_api::Routing,
}

#[derive(PartialEq, Eq, Hash)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub(crate) vless: Option<gateway_api::Vless>,
}

impl std::fmt::Debug for State {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("State { .. }")
    }
}

impl std::fmt::Debug for Entry {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("Entry { .. }")
    }
}

impl std::fmt::Debug for Endpoint {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("Endpoint { .. }")
    }
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.uri.zeroize();
    }
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        self.username.zeroize();
        self.password.zeroize();
    }
}

pub(crate) fn decode_stored(bytes: &[u8]) -> Result<State, Error> {
    let state: State = crate::strict_json(bytes).ok_or(Error::InvalidSettings)?;
    state.validate()?;
    Ok(state)
}

pub fn decode(bytes: &[u8]) -> Result<State, Error> {
    Ok(decode_stored(bytes)?.with_inherited_dns())
}

impl State {
    // Snapshot the legacy resolver before a change of selection.
    pub(crate) fn with_inherited_dns(mut self) -> Self {
        if let Some(selected) = self
            .upstreams
            .iter()
            .find(|e| Some(&e.name) == self.selected.as_ref())
        {
            self.routing.inherit_dns(&selected.dns);
        }
        self
    }

    pub(crate) fn selected_dns(&self) -> Option<gateway_api::DnsRules> {
        self.upstreams
            .iter()
            .find(|e| Some(&e.name) == self.selected.as_ref())
            .map(|e| e.dns.clone())
    }

    pub fn validate(&self) -> Result<(), Error> {
        if !self
            .routing
            .valid(self.upstreams.iter().map(|e| e.name.as_str()))
        {
            return Err(Error::InvalidSettings);
        }
        if self.interval == 0 {
            return Err(Error::InvalidInterval);
        }
        match self.port {
            18890 => return Err(Error::ReservedPanelPort),
            0..=1023 | 18889 => return Err(Error::InvalidPort),
            _ => {}
        }
        let mut names = HashSet::new();
        let mut endpoints = HashSet::new();
        for entry in &self.upstreams {
            if !entry.dns.valid() {
                return Err(Error::InvalidSettings);
            }
            let name = &entry.name;
            if name.len() > 64
                || !name.starts_with(|c: char| c.is_ascii_alphanumeric())
                || !name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
            {
                return Err(Error::InvalidName);
            }
            let endpoint = parse_uri(&entry.uri)?;
            if !names.insert(name) || !endpoints.insert(endpoint) {
                return Err(Error::Duplicate);
            }
        }
        match &self.selected {
            Some(name) if !names.contains(name) => Err(Error::UnknownSelection),
            None if self.enabled => Err(Error::MissingSelection),
            _ => Ok(()),
        }
    }
}

fn credential(raw: &str) -> Result<String, Error> {
    let mut value = percent_decode_str(raw)
        .decode_utf8()
        .map_err(|_| Error::InvalidUri)?
        .into_owned();
    if value.is_empty()
        || !value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._~!$&'()*+,;=/-".contains(&c))
    {
        value.zeroize();
        return Err(Error::InvalidUri);
    }
    Ok(value)
}

/// Decode only for endpoint comparison and use. Preserve the stored URI verbatim.
pub fn parse_uri(uri: &str) -> Result<Endpoint, Error> {
    if uri.starts_with("vless://") {
        let v = gateway_api::Vless::parse(uri).ok_or(Error::InvalidUri)?;
        return Ok(Endpoint {
            host: v.host.clone(),
            port: v.port,
            username: String::new(),
            password: String::new(),
            vless: Some(v),
        });
    }
    let (scheme, authority) = uri.split_once("://").ok_or(Error::InvalidUri)?;
    if !scheme.eq_ignore_ascii_case("https")
        || !uri.bytes().all(|c| c.is_ascii_graphic())
        || authority.contains('/')
    {
        return Err(Error::InvalidUri);
    }
    // The old URL splitter accepts empty query and fragment components.
    let authority = authority.strip_suffix('#').unwrap_or(authority);
    let authority = authority.strip_suffix('?').unwrap_or(authority);
    let (userinfo, server) = authority.split_once('@').ok_or(Error::InvalidUri)?;
    let (username, password) = userinfo.split_once(':').ok_or(Error::InvalidUri)?;
    let (host, port) = match server.split_once(':') {
        None => (server, 443),
        Some((host, digits)) if digits.bytes().all(|c| c.is_ascii_digit()) => {
            (host, digits.parse::<u16>().map_err(|_| Error::InvalidUri)?)
        }
        _ => return Err(Error::InvalidUri),
    };
    if port == 0
        || !host.starts_with(|c: char| c.is_ascii_alphanumeric())
        || !host
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b".-".contains(&c))
    {
        return Err(Error::InvalidUri);
    }
    Ok(Endpoint {
        host: host.to_ascii_lowercase(),
        port,
        username: credential(username)?,
        password: credential(password)?,
        vless: None,
    })
}

impl Default for State {
    fn default() -> Self {
        Self {
            upstreams: Vec::new(),
            selected: None,
            port: 18888,
            enabled: false,
            docker: false,
            failover: false,
            interval: 60,
            routing: Default::default(),
        }
    }
}
