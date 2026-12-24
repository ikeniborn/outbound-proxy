//! Verified DNS over HTTPS or TLS for the chosen VPN route.
use crate::{
    catalog::Entry,
    transport::{self, Transport},
    vpn::{open_checked, TunnelIo},
    Error,
};
use gateway_api::{dns_question, matches_question, DnsMode, DnsRules, Policy, Protocol};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    body::Bytes,
    client::conn::http1,
    header::{ACCEPT, CONTENT_LENGTH, CONTENT_TYPE, HOST, TRANSFER_ENCODING},
    Request, StatusCode,
};
use hyper_util::rt::TokioIo;
use std::{
    net::{Ipv4Addr, SocketAddrV4},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::oneshot,
};
use tokio_rustls::client::TlsStream;

const ADDRESS: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 443);
const HOSTNAME: &str = "cloudflare-dns.com";
const MEDIA: &str = "application/dns-message";

struct Connection {
    sender: http1::SendRequest<Full<Bytes>>,
    driver: http1::Connection<TokioIo<TlsStream<TunnelIo>>, Full<Bytes>>,
}

// Routing suffixes contain only ASCII letters, digits and hyphens. Preserve
// label boundaries even when the question contains binary data or literal dots.
pub(crate) fn routing_name(wire: &[u8]) -> Result<String, Error> {
    let mut name = dns_question(wire).ok_or(Error::Upstream)?;
    let mut host = String::new();
    while name[0] != 0 {
        let end = 1 + usize::from(name[0]);
        if !host.is_empty() {
            host.push('.');
        }
        for &byte in &name[1..end] {
            host.push(if byte.is_ascii_alphanumeric() || byte == b'-' {
                byte as char
            } else {
                '_'
            });
        }
        name = &name[end..];
    }
    Ok(host)
}

// Compare complete wire labels. A literal dot inside one label is not a separator.
pub(crate) fn uses_provider(rules: &DnsRules, wire: &[u8]) -> Result<bool, Error> {
    let question = dns_question(wire).ok_or(Error::Upstream)?;
    match rules.mode {
        DnsMode::Default => Ok(false),
        DnsMode::Custom | DnsMode::Smart => Ok(true),
        DnsMode::Split => {
            let mut labels = Vec::new();
            let mut name = question;
            while name[0] != 0 {
                let end = 1 + usize::from(name[0]);
                labels.push(&name[1..end]);
                name = &name[end..];
            }
            Ok(rules.domains.iter().any(|suffix| {
                let mut actual = labels.iter().rev();
                suffix.rsplit('.').all(|label| {
                    actual
                        .next()
                        .is_some_and(|s| s.eq_ignore_ascii_case(label.as_bytes()))
                })
            }))
        }
    }
}

pub(crate) fn allowed(rules: &DnsRules, policy: &Policy) -> bool {
    rules.valid()
        && (!matches!(rules.mode, DnsMode::Default | DnsMode::Split) || policy.allows_tcp(ADDRESS))
        && rules.provider.as_ref().is_none_or(|p| {
            p.addresses
                .iter()
                .all(|ip| policy.allows_tcp(SocketAddrV4::new(*ip, p.protocol.port())))
        })
}

pub struct Resolver {
    transport: Transport,
    entry: Option<Arc<Entry>>,
    connection: Option<Box<Connection>>,
}

impl Resolver {
    pub fn new(transport: Transport, entry: Arc<Entry>, policy: &Policy) -> Result<Self, Error> {
        if !allowed(&entry.dns, policy) {
            return Err(Error::Upstream);
        }
        Ok(Self {
            transport,
            entry: Some(entry),
            connection: None,
        })
    }

    pub(crate) fn direct(transport: Transport, policy: &Policy) -> Result<Self, Error> {
        if !policy.allows_tcp(ADDRESS) {
            return Err(Error::Upstream);
        }
        Ok(Self {
            transport,
            entry: None,
            connection: None,
        })
    }

    fn upstream(&self) -> Option<&str> {
        self.entry.as_ref().map(|e| e.name.as_str())
    }

    async fn tls(&self, address: SocketAddrV4, host: &str) -> Result<TlsStream<TunnelIo>, Error> {
        let tunnel = match &self.entry {
            Some(entry) => open_checked(&self.transport, entry, address).await?,
            None if address == ADDRESS => TunnelIo::direct(address).await?,
            None => return Err(Error::Upstream),
        };
        transport::Phase::ResolverTls.enter();
        let tls = self.transport.tls(host, tunnel).await?;
        transport::Phase::DnsQuery.enter();
        Ok(tls)
    }

    async fn dot(&self, address: SocketAddrV4, host: &str, wire: &[u8]) -> Result<Vec<u8>, Error> {
        let mut tls = self.tls(address, host).await?;
        let io = |_| Error::Upstream;
        tls.write_u16(wire.len() as u16).await.map_err(io)?;
        tls.write_all(wire).await.map_err(io)?;
        tls.flush().await.map_err(io)?;
        let size = tls.read_u16().await.map_err(io)?;
        let mut reply = vec![0; usize::from(size)];
        tls.read_exact(&mut reply).await.map_err(io)?;
        matches_question(wire, &reply)
            .then_some(reply)
            .ok_or(Error::Upstream)
    }

    async fn connect(&self, address: SocketAddrV4, host: &str) -> Result<Box<Connection>, Error> {
        let tls = self.tls(address, host).await?;
        let (sender, driver) = transport::client()
            .handshake(TokioIo::new(tls))
            .await
            .map_err(|_| Error::Upstream)?;
        Ok(Box::new(Connection { sender, driver }))
    }

    /// The VPN session owns the setup deadline and the peer grant.
    pub async fn query(&mut self, wire: &[u8]) -> Result<Vec<u8>, Error> {
        self.query_with_pool(wire, None, transport::SETUP).await
    }

    pub(crate) async fn query_with_pool(
        &mut self,
        wire: &[u8],
        pool: Option<&Pool>,
        budget: Duration,
    ) -> Result<Vec<u8>, Error> {
        transport::Phase::DnsQuery.enter();
        let custom = match &self.entry {
            Some(entry) => uses_provider(&entry.dns, wire)?,
            None => {
                dns_question(wire).ok_or(Error::Upstream)?;
                false
            }
        };
        if !custom {
            if let Some(pool) = pool {
                pool.checkout(self).await;
            }
            return self.https(ADDRESS, HOSTNAME, wire).await;
        }
        let entry = self.entry.clone().ok_or(Error::Upstream)?;
        let p = entry.dns.provider.as_ref().ok_or(Error::Upstream)?;
        // The idle pool is exclusively for the built-in resolver.
        self.connection = None;
        let mut last = Error::Upstream;
        for ip in &p.addresses {
            let address = SocketAddrV4::new(*ip, p.protocol.port());
            let attempt = async {
                match p.protocol {
                    Protocol::Doh => self.https(address, &p.tls_name, wire).await,
                    Protocol::Dot => self.dot(address, &p.tls_name, wire).await,
                }
            };
            let result = transport::bounded(budget / p.addresses.len() as u32, attempt).await;
            self.connection = None;
            match result {
                Ok(_) | Err(Error::Refused) => return result,
                Err(Error::Timeout) => last = Error::Timeout,
                Err(_) => last = Error::Upstream,
            }
        }
        Err(last)
    }

    async fn https(
        &mut self,
        address: SocketAddrV4,
        host: &str,
        wire: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let request = Request::post("/dns-query")
            .header(HOST, host)
            .header(ACCEPT, MEDIA)
            .header(CONTENT_TYPE, MEDIA)
            .body(Full::new(Bytes::copy_from_slice(wire)))
            .map_err(|_| Error::Upstream)?;
        // Keep the entire connection in the future until a complete verified reply.
        // Cancellation drops both halves, including during a reused exchange.
        let mut connection = match self.connection.take() {
            Some(connection) => connection,
            None => self.connect(address, host).await?,
        };
        let response = connection.sender.send_request(request);
        let receive = async {
            let response = response.await.map_err(|_| Error::Upstream)?;
            let headers = response.headers();
            let mut types = headers.get_all(CONTENT_TYPE).iter();
            if response.status() != StatusCode::OK {
                transport::Phase::RemoteStatus(response.status()).enter();
                return Err(Error::Upstream);
            }
            if !types
                .next()
                .is_some_and(|t| t.as_bytes().eq_ignore_ascii_case(MEDIA.as_bytes()))
                || types.next().is_some()
                || headers.contains_key(CONTENT_LENGTH) && headers.contains_key(TRANSFER_ENCODING)
            {
                return Err(Error::Upstream);
            }
            if let Some(length) = headers.get(CONTENT_LENGTH) {
                let size = length.to_str().ok().and_then(|s| s.parse::<u16>().ok());
                if !matches!(size, Some(12..)) {
                    return Err(Error::Upstream);
                }
            }
            let bytes = Limited::new(response.into_body(), 65535)
                .collect()
                .await
                .map_err(|_| Error::Upstream)?
                .to_bytes();
            matches_question(wire, &bytes)
                .then(|| bytes.to_vec())
                .ok_or(Error::Upstream)
        };
        tokio::pin!(receive);
        tokio::select! {
            biased;
            // A fully framed reply may already be buffered when the peer closes.
            _ = &mut connection.driver => receive.await,
            result = &mut receive => {
                let reply = result?;
                if !connection.sender.is_closed() {
                    self.connection = Some(connection);
                }
                Ok(reply)
            }
        }
    }
}

// Only a fully consumed HTTP connection may change hands. The previous grant
// owns it until a new authorized request takes it. Replacement wakes the old
// owner. A revoked or disconnected owner drops its channel and the connection.
type Checkout = oneshot::Sender<Box<Connection>>;

#[derive(Default)]
pub(crate) struct Pool(Mutex<Option<Idle>>);

// Only the built-in provider can park here. Within a route snapshot each
// upstream belongs to at most one profile and has a unique name.
struct Idle {
    upstream: Option<String>,
    sender: oneshot::Sender<Checkout>,
}

impl Pool {
    pub async fn checkout(&self, resolver: &mut Resolver) {
        let idle = self.0.lock().unwrap().take();
        if let Some(idle) = idle {
            let (send, receive) = oneshot::channel();
            if idle.upstream.as_deref() == resolver.upstream() && idle.sender.send(send).is_ok() {
                resolver.connection = receive.await.ok();
            }
        }
    }

    pub async fn park(&self, resolver: Resolver) {
        let upstream = resolver.upstream().map(str::to_owned);
        let Some(mut connection) = resolver.connection else {
            return;
        };
        let (idle, request) = oneshot::channel();
        *self.0.lock().unwrap() = Some(Idle {
            upstream,
            sender: idle,
        });
        tokio::select! {
            biased;
            _ = &mut connection.driver => {}
            _ = tokio::time::sleep(Duration::from_secs(600)) => {}
            result = request => {
                if let Ok(checkout) = result { let _ = checkout.send(connection); }
            }
        }
    }
}
