//! Shared HTTPS server validation for the live catalog and offline restore.
use std::net::Ipv4Addr;

pub struct HttpsServer {
    pub host: String,
    pub port: u16,
    pub sni: Option<String>,
}

impl HttpsServer {
    /// Parse the part after the credentials. Keep legacy empty query and fragment suffixes.
    pub fn parse(server: &str) -> Option<Self> {
        let server = server.strip_suffix('#').unwrap_or(server);
        let (address, query) = server.split_once('?').unwrap_or((server, ""));
        let (host, digits) = address.split_once(':').unwrap_or((address, "443"));
        let port = digits.parse::<u16>().ok()?;
        if port == 0
            || !digits.bytes().all(|c| c.is_ascii_digit())
            || !host.starts_with(|c: char| c.is_ascii_alphanumeric())
            || !host
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b".-".contains(&c))
        {
            return None;
        }
        let sni = if query.is_empty() {
            None
        } else {
            host.parse::<Ipv4Addr>().ok()?;
            let name = query.strip_prefix("sni=")?.to_ascii_lowercase();
            if !name.contains('.') || !crate::dns::domain_suffix(&name) {
                return None;
            }
            Some(name)
        };
        Some(Self {
            host: host.to_ascii_lowercase(),
            port,
            sni,
        })
    }
}
