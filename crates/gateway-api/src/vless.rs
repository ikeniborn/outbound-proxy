//! Shared validation for live catalog entries and offline restore.
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use std::collections::BTreeMap;

#[derive(PartialEq, Eq, Hash)]
pub struct Vless {
    pub host: String,
    pub port: u16,
    pub id: String,
    pub sni: String,
    pub fingerprint: String,
    pub reality: Option<(String, String, String)>,
    pub vision: bool,
    pub alpn: Vec<String>,
}

fn hostname(value: &str) -> bool {
    value.len() <= 253
        && value.split('.').all(|part| {
            !part.is_empty()
                && part.len() <= 63
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

impl Vless {
    pub fn parse(uri: &str) -> Option<Self> {
        let link = uri.strip_prefix("vless://")?.split('#').next()?;
        if !link.bytes().all(|b| b.is_ascii_graphic()) {
            return None;
        }
        let (authority, query) = link.split_once('?')?;
        let (id, server) = authority.split_once('@')?;
        let (host, port) = server.trim_end_matches('/').split_once(':')?;
        let port = port.parse::<u16>().ok()?;
        if port == 0
            || !hostname(host)
            || id.len() != 36
            || !id.bytes().enumerate().all(|(i, b)| {
                if matches!(i, 8 | 13 | 18 | 23) {
                    b == b'-'
                } else {
                    b.is_ascii_hexdigit()
                }
            })
        {
            return None;
        }
        let mut params = BTreeMap::new();
        for pair in query.split('&') {
            let (key, raw) = pair.split_once('=')?;
            let value = percent_encoding::percent_decode_str(raw)
                .decode_utf8()
                .ok()?
                .into_owned();
            if value.chars().any(char::is_control) || params.insert(key, value).is_some() {
                return None;
            }
        }
        if !matches!(params.remove("type").as_deref(), None | Some("tcp" | "raw"))
            || params.remove("encryption").is_some_and(|v| v != "none")
            || params.remove("headerType").is_some_and(|v| v != "none")
            || params
                .remove("allowInsecure")
                .is_some_and(|v| v != "0" && v != "false")
        {
            return None;
        }
        let reality = match params.remove("security")?.as_str() {
            "tls" => None,
            "reality" => {
                let key = params.remove("pbk")?;
                let sid = params.remove("sid").unwrap_or_default();
                let path = params.remove("spx").unwrap_or_else(|| "/".into());
                if URL_SAFE_NO_PAD.decode(&key).ok()?.len() != 32
                    || sid.len() > 16
                    || sid.len() % 2 != 0
                    || !sid.bytes().all(|b| b.is_ascii_hexdigit())
                    || !path.starts_with('/')
                {
                    return None;
                }
                Some((key, sid.to_ascii_lowercase(), path))
            }
            _ => return None,
        };
        let sni = params.remove("sni").unwrap_or_else(|| host.into());
        let fingerprint = params.remove("fp").unwrap_or_else(|| "chrome".into());
        let vision = match params.remove("flow").as_deref() {
            None | Some("") => false,
            Some("xtls-rprx-vision") => true,
            _ => return None,
        };
        let mut alpn = Vec::new();
        if let Some(protocols) = params.remove("alpn") {
            for protocol in protocols.split(',') {
                if !matches!(protocol, "h2" | "http/1.1") {
                    return None;
                }
                alpn.push(protocol.into());
            }
        }
        if !params.is_empty()
            || !hostname(&sni)
            || !matches!(
                fingerprint.as_str(),
                "chrome" | "firefox" | "safari" | "ios" | "edge" | "android"
            )
        {
            return None;
        }
        Some(Self {
            host: host.to_ascii_lowercase(),
            port,
            id: id.to_ascii_lowercase(),
            sni: sni.to_ascii_lowercase(),
            fingerprint,
            reality,
            vision,
            alpn,
        })
    }
}
