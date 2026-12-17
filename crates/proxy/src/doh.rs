//! DNS over verified HTTPS inside the route's authenticated CONNECT tunnel.
use crate::{
    catalog::Entry,
    transport::{self, Transport},
    vpn::{open, TunnelIo},
    Error,
};
use gateway_api::{dns_question, matches_question, Policy};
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
use tokio::sync::oneshot;
use tokio_rustls::client::TlsStream;

const ADDRESS: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 443);
const HOSTNAME: &str = "cloudflare-dns.com";
const MEDIA: &str = "application/dns-message";

struct Connection {
    sender: http1::SendRequest<Full<Bytes>>,
    driver: http1::Connection<TokioIo<TlsStream<TunnelIo>>, Full<Bytes>>,
}

pub struct Resolver {
    transport: Transport,
    entry: Arc<Entry>,
    connection: Option<Box<Connection>>,
}

impl Resolver {
    pub fn new(transport: Transport, entry: Arc<Entry>, policy: &Policy) -> Result<Self, Error> {
        if !policy.allows_tcp(ADDRESS) {
            return Err(Error::Upstream);
        }
        Ok(Self {
            transport,
            entry,
            connection: None,
        })
    }

    async fn connect(&self) -> Result<Box<Connection>, Error> {
        let tunnel = open(&self.transport, &self.entry, ADDRESS).await?;
        let tls = self.transport.tls(HOSTNAME, tunnel).await?;
        let (sender, driver) = transport::client()
            .handshake(TokioIo::new(tls))
            .await
            .map_err(|_| Error::Upstream)?;
        Ok(Box::new(Connection { sender, driver }))
    }

    /// The VPN session owns the setup deadline and the peer grant.
    pub async fn query(&mut self, wire: &[u8]) -> Result<Vec<u8>, Error> {
        dns_question(wire).ok_or(Error::Upstream)?;
        let request = Request::post("/dns-query")
            .header(HOST, HOSTNAME)
            .header(ACCEPT, MEDIA)
            .header(CONTENT_TYPE, MEDIA)
            .body(Full::new(Bytes::copy_from_slice(wire)))
            .map_err(|_| Error::Upstream)?;
        // Keep the entire connection in the future until a complete verified reply.
        // Cancellation drops both halves, including during a reused exchange.
        let mut connection = match self.connection.take() {
            Some(connection) => connection,
            None => self.connect().await?,
        };
        let response = connection.sender.send_request(request);
        let receive = async {
            let response = response.await.map_err(|_| Error::Upstream)?;
            let headers = response.headers();
            let mut types = headers.get_all(CONTENT_TYPE).iter();
            if response.status() != StatusCode::OK
                || !types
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
pub(crate) struct Pool(Mutex<Option<oneshot::Sender<Checkout>>>);

impl Pool {
    pub async fn checkout(&self, resolver: &mut Resolver) {
        let idle = self.0.lock().unwrap().take();
        if let Some(idle) = idle {
            let (send, receive) = oneshot::channel();
            if idle.send(send).is_ok() {
                resolver.connection = receive.await.ok();
            }
        }
    }

    pub async fn park(&self, resolver: Resolver) {
        let Some(mut connection) = resolver.connection else {
            return;
        };
        let (idle, request) = oneshot::channel();
        *self.0.lock().unwrap() = Some(idle);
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
