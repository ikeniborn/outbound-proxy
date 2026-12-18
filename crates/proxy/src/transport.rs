//! Single-use proxy connections. No request pooling or retries.

use crate::{
    catalog::{parse_uri, Endpoint, Entry},
    forward::tunnel_ready,
    upstream::{Channels, Stream},
    Error,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use http_body_util::{BodyExt, Empty};
use hyper::{
    body::Bytes,
    client::conn::http1,
    header::{HeaderValue, HOST, PROXY_AUTHORIZATION},
    Request, StatusCode,
};
use hyper_util::rt::TokioIo;
use rustls::{
    pki_types::{pem::PemObject, CertificateDer, ServerName},
    ClientConfig, RootCertStore,
};
use std::{future::Future, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    time::{timeout, Instant},
};
use tokio_rustls::{client::TlsStream, TlsConnector};
use zeroize::Zeroizing;

const CA_FILE: &str = "/etc/ssl/certs/ca-certificates.crt";
const PROBE_TARGET: &str = "example.com:443";
const MEASURE: Duration = Duration::from_secs(5);
pub(crate) const SETUP: Duration = Duration::from_secs(15);
pub(crate) const HEAD_LIMIT: usize = 32768;

#[derive(Clone)]
pub struct Transport {
    tls_connector: TlsConnector,
    pub(crate) channels: Arc<Channels>,
}

pub async fn connect(entry: &Entry) -> Result<TlsStream<TcpStream>, Error> {
    Transport::system()?.connect(entry).await
}

pub async fn probe(entry: &Entry) -> Result<(), Error> {
    Transport::system()?.probe(entry).await
}

pub(crate) async fn bounded<T>(
    duration: Duration,
    operation: impl Future<Output = Result<T, Error>>,
) -> Result<T, Error> {
    timeout(duration, operation)
        .await
        .map_err(|_| Error::Timeout)?
}

impl Transport {
    pub fn system() -> Result<Self, Error> {
        Self::from_pem(&std::fs::read(CA_FILE).map_err(|_| Error::TrustRoots)?)
    }

    pub fn from_pem(pem: &[u8]) -> Result<Self, Error> {
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(pem) {
            roots
                .add(cert.map_err(|_| Error::TrustRoots)?)
                .map_err(|_| Error::TrustRoots)?;
        }
        if roots.is_empty() {
            return Err(Error::TrustRoots);
        }
        let config = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|_| Error::TrustRoots)?
        .with_root_certificates(roots)
        .with_no_client_auth();
        Ok(Self {
            tls_connector: TlsConnector::from(Arc::new(config)),
            channels: Arc::default(),
        })
    }

    pub(crate) async fn tls<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        host: &str,
        io: S,
    ) -> Result<TlsStream<S>, Error> {
        let name = ServerName::try_from(host.to_owned()).map_err(|_| Error::InvalidUri)?;
        self.tls_connector
            .connect(name, io)
            .await
            .map_err(|_| Error::Upstream)
    }

    async fn dial(&self, endpoint: &Endpoint) -> Result<TlsStream<TcpStream>, Error> {
        if endpoint.vless.is_some() {
            return Err(Error::InvalidUri);
        }
        let tcp = TcpStream::connect((endpoint.host.as_str(), endpoint.port))
            .await
            .map_err(|_| Error::Upstream)?;
        self.tls(&endpoint.host, tcp).await
    }

    pub async fn connect(&self, entry: &Entry) -> Result<TlsStream<TcpStream>, Error> {
        bounded(SETUP, self.dial(&parse_uri(&entry.uri)?)).await
    }

    pub(crate) async fn authenticated(
        &self,
        entry: &Entry,
    ) -> Result<(Stream, Option<HeaderValue>), Error> {
        let endpoint = parse_uri(&entry.uri)?;
        let channel = self.channels.get(entry);
        if let Some(vless) = &endpoint.vless {
            let stream = bounded(SETUP, channel.vless(vless)).await?;
            return Ok((stream, None));
        }
        let tls = bounded(SETUP, self.dial(&endpoint)).await?;
        Ok((Stream::https(tls, channel), Some(authorization(&endpoint)?)))
    }

    /// The caller resolves DNS and times the TCP dial separately.
    pub async fn measure_connect(&self, entry: &Entry, tcp: TcpStream) -> Result<Duration, Error> {
        let endpoint = parse_uri(&entry.uri)?;
        if endpoint.vless.is_some() {
            // Local HTTP CONNECT alone cannot prove VLESS authentication.
            drop(tcp);
            let start = Instant::now();
            bounded(MEASURE, self.probe(entry)).await?;
            return Ok(start.elapsed());
        }
        let tls = bounded(MEASURE, self.tls(&endpoint.host, tcp)).await?;
        let auth = authorization(&endpoint)?;
        let start = Instant::now();
        let (status, _) = bounded(MEASURE, tunnel(tls, PROBE_TARGET, Some(auth))).await?;
        if !tunnel_ready(status.as_u16()) {
            return Err(Error::Upstream);
        }
        Ok(start.elapsed())
    }

    pub async fn probe(&self, entry: &Entry) -> Result<(), Error> {
        bounded(SETUP, async {
            let (tls, auth) = self.authenticated(entry).await?;
            self.check_tunnel(tls, auth).await
        })
        .await
    }

    /// Probe an active local listener. Only that listener supplies upstream credentials.
    pub async fn probe_via(&self, frontend: SocketAddr) -> Result<(), Error> {
        bounded(SETUP, async {
            let tcp = TcpStream::connect(frontend)
                .await
                .map_err(|_| Error::Upstream)?;
            self.check_tunnel(tcp, None).await
        })
        .await
    }

    async fn check_tunnel<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: S,
        auth: Option<HeaderValue>,
    ) -> Result<(), Error> {
        let (status, parts) = tunnel(stream, PROBE_TARGET, auth).await?;
        // A TLS server cannot send application bytes before our ClientHello.
        if status != StatusCode::OK || !parts.read_buf.is_empty() {
            return Err(Error::Upstream);
        }
        let tls = self.tls("example.com", parts.io.into_inner()).await?;
        let request = Request::get("/")
            .header(HOST, "example.com")
            .header("connection", "close")
            .body(Empty::<Bytes>::new())
            .map_err(|_| Error::Upstream)?;
        let (mut sender, connection) = client()
            .handshake(TokioIo::new(tls))
            .await
            .map_err(|_| Error::Upstream)?;
        let receive = async move {
            let mut response = sender
                .send_request(request)
                .await
                .map_err(|_| Error::Upstream)?;
            if response.status() != StatusCode::OK {
                return Err(Error::Upstream);
            }
            while let Some(frame) = response.body_mut().frame().await {
                frame.map_err(|_| Error::Upstream)?;
            }
            Ok(())
        };
        tokio::pin!(receive);
        tokio::select! {
            result = &mut receive => result,
            _ = connection => receive.await,
        }
    }
}

fn authorization(endpoint: &Endpoint) -> Result<HeaderValue, Error> {
    let credentials = Zeroizing::new(format!("{}:{}", endpoint.username, endpoint.password));
    let mut encoded = Zeroizing::new(String::from("Basic "));
    STANDARD.encode_string(credentials.as_bytes(), &mut encoded);
    let mut auth = HeaderValue::from_str(&encoded).map_err(|_| Error::InvalidUri)?;
    auth.set_sensitive(true);
    Ok(auth)
}

pub(crate) fn client() -> http1::Builder {
    let mut builder = http1::Builder::new();
    builder.max_header_size(HEAD_LIMIT).max_buf_size(HEAD_LIMIT);
    builder
}

pub(crate) async fn tunnel<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    target: &str,
    auth: Option<HeaderValue>,
) -> Result<(StatusCode, http1::Parts<TokioIo<S>>), Error> {
    let mut request = Request::connect(target).header(HOST, target);
    if let Some(auth) = auth {
        request = request.header(PROXY_AUTHORIZATION, auth);
    }
    let request = request
        .body(Empty::<Bytes>::new())
        .map_err(|_| Error::Upstream)?;
    let (mut sender, mut connection) = client()
        .handshake(TokioIo::new(stream))
        .await
        .map_err(|_| Error::Upstream)?;
    let reply = sender.send_request(request);
    drop(sender);
    // Take ownership of the stream and read-ahead for every successful CONNECT.
    // Hyper's automatic upgrade path treats 204 as an ordinary empty response.
    // Stop at the response headers. A refusal may have an unbounded body,
    // and a 204 may already have tunnel bytes in hyper's read buffer.
    tokio::pin!(reply);
    let response = tokio::select! {
        result = &mut reply => result,
        _ = std::future::poll_fn(|cx| connection.poll_without_shutdown(cx)) => reply.await,
    }
    .map_err(|_| Error::Upstream)?;
    Ok((response.status(), connection.into_parts()))
}
