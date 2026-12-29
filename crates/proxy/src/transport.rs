//! Single-use proxy connections. Never replay application requests.

use crate::{
    catalog::{parse_uri, Endpoint, Entry},
    forward::tunnel_ready,
    quality::SetupFailure,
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
use std::{
    collections::VecDeque,
    future::Future,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};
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
    pub(crate) geoip: Arc<crate::geoip::GeoIp>,
    pub(crate) channels: Arc<Channels>,
    pub(crate) analytics: Arc<crate::analytics::Analytics>,
    pub(crate) docker: Arc<crate::docker::Clients>,
    errors: Arc<Mutex<VecDeque<serde_json::Value>>>,
}

pub async fn connect(entry: &Entry) -> Result<TlsStream<TcpStream>, Error> {
    Transport::system()?.connect(entry).await
}

pub async fn probe(entry: &Entry) -> Result<(), Error> {
    Transport::system()?.probe(entry).await
}

// A deadline can expire outside the operation it interrupts. Scope the last
// phase to one setup future, including nested DNS tunnels and member retries.
tokio::task_local! {
    static PHASE: std::cell::Cell<Phase>;
}

#[derive(Clone, Copy)]
pub(crate) enum Phase {
    Setup,
    Lookup,
    Tcp,
    Tls,
    Connect,
    Vless,
    HttpHeaders,
    ResolverTls,
    DnsQuery,
    RemoteStatus(StatusCode),
}

impl Phase {
    pub(crate) fn enter(self) {
        // Private probes and non-routing calls do not produce routing errors.
        let _ = PHASE.try_with(|phase| phase.set(self));
    }

    pub(crate) fn reason(self, timed_out: bool, fallback: impl ToString) -> String {
        match self {
            // Routing may normalize a remote refusal or retry it. Keep only the
            // final status code, never the peer's reason phrase or headers.
            Self::RemoteStatus(status) => return status.to_string(),
            _ if !timed_out => return fallback.to_string(),
            Self::Setup => "Timeout during connection setup",
            Self::Lookup => "Timeout during address lookup",
            Self::Tcp => "Timeout during TCP connection",
            Self::Tls => "Timeout during TLS handshake",
            Self::Connect => "Timeout during proxy CONNECT",
            Self::Vless => "Timeout during VLESS setup",
            Self::HttpHeaders => "Timeout waiting for HTTP response headers",
            Self::ResolverTls => "Timeout during DNS resolver TLS handshake",
            Self::DnsQuery => "Timeout during DNS query",
        }
        .to_owned()
    }
}

pub(crate) async fn track_setup<F: Future>(operation: F) -> (F::Output, Phase) {
    PHASE
        .scope(std::cell::Cell::new(Phase::Setup), async {
            let result = operation.await;
            (result, PHASE.with(std::cell::Cell::get))
        })
        .await
}

pub(crate) async fn bounded<T>(
    duration: Duration,
    operation: impl Future<Output = Result<T, Error>>,
) -> Result<T, Error> {
    timeout(duration, operation)
        .await
        .map_err(|_| Error::Timeout)?
}

pub(crate) enum Prepared {
    Http(Stream, Option<HeaderValue>, Arc<crate::upstream::Channel>),
    Tunnel(StatusCode, Stream, Bytes),
}

impl Transport {
    // Visible only in authenticated routing data. Never retain a URL, header or payload.
    pub(crate) fn record_failure(
        &self,
        source: &str,
        host: &str,
        profile: Option<&gateway_api::Profile>,
        reason: &str,
    ) {
        let host = crate::analytics::safe_host(host);
        let mut errors = self.errors.lock().unwrap();
        if errors.len() == 100 {
            errors.pop_back();
        }
        errors.push_front(serde_json::json!({
            "time": SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default().as_secs(),
            "source": source, "host": host, "profile": profile.map(|p| &p.name),
            "reason": if profile.is_some_and(|p| p.upstreams.is_empty()) { "No upstream in profile" } else { reason },
        }));
    }

    pub(crate) fn routing_errors(&self) -> VecDeque<serde_json::Value> {
        self.errors.lock().unwrap().clone()
    }

    pub(crate) fn profile_candidates<'a>(
        &self,
        entries: &'a [Entry],
        members: &[String],
    ) -> Vec<(bool, &'a Entry, Arc<crate::upstream::Channel>)> {
        let mut candidates: Vec<_> = entries
            .iter()
            .filter(|entry| members.contains(&entry.name))
            .map(|entry| {
                let channel = self.channels.get(entry);
                (channel.unavailable(), entry, channel)
            })
            .collect();
        candidates.sort_by_key(|(unavailable, ..)| *unavailable);
        candidates
    }

    /// Try only profile members, in catalog order within each availability group.
    /// A failed measurement lowers priority but cannot permanently disable a route.
    pub(crate) async fn prepare_profile<'a>(
        &self,
        entries: &'a [Entry],
        route: &mut crate::analytics::Attempt<'a>,
        observation: &crate::quality::Observation,
        target: Option<&str>,
        budget: Duration,
    ) -> Result<Prepared, Error> {
        let members = &route.profile.ok_or(Error::InvalidSettings)?.upstreams;
        let candidates = self.profile_candidates(entries, members);
        let deadline = Instant::now() + budget;
        let mut last = Error::Upstream;
        let count = candidates.len();
        for (index, (_, entry, channel)) in candidates.into_iter().enumerate() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(Error::Timeout);
            }
            // Reaching the next candidate proves that the previous setup failed.
            // The caller records the last attempt once the response is known.
            if route.upstream.is_some() {
                self.analytics.record(route, false);
            }
            route.upstream = Some(&entry.name);
            observation.select(route.upstream);
            let attempt = async {
                let (stream, auth) = self.authenticated(entry).await?;
                let Some(target) = target else {
                    return Ok(Prepared::Http(stream, auth, channel.clone()));
                };
                let (status, parts) = tunnel(stream, target, auth).await?;
                Ok(Prepared::Tunnel(
                    status,
                    parts.io.into_inner(),
                    parts.read_buf,
                ))
            };
            match bounded(remaining / (count - index) as u32, attempt).await {
                Ok(Prepared::Tunnel(status, _, _)) if status.is_server_error() => {
                    last = Error::Upstream;
                }
                Ok(result) => {
                    // Policy refusals are final. Do not try to bypass a rejected CONNECT.
                    if matches!(&result, Prepared::Tunnel(status, ..) if status.is_success()) {
                        channel.observed(true);
                    }
                    return Ok(result);
                }
                Err(error) => last = error,
            }
            channel.observed(false);
        }
        Err(last)
    }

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
            geoip: Arc::default(),
            channels: Arc::default(),
            analytics: Arc::default(),
            docker: Arc::default(),
            errors: Arc::default(),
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
        Phase::Lookup.enter();
        let addresses = crate::upstream_dns::resolve(&endpoint.host, endpoint.port)
            .await
            .map_err(|_| Error::Upstream)?;
        Phase::Tcp.enter();
        let tcp = TcpStream::connect(addresses.as_slice())
            .await
            .map_err(|_| Error::Upstream)?;
        Phase::Tls.enter();
        self.tls(endpoint.tls_name(), tcp).await
    }

    pub async fn connect(&self, entry: &Entry) -> Result<TlsStream<TcpStream>, Error> {
        bounded(SETUP, self.dial(&parse_uri(&entry.uri)?)).await
    }

    pub(crate) async fn authenticated(
        &self,
        entry: &Entry,
    ) -> Result<(Stream, Option<HeaderValue>), Error> {
        Phase::Setup.enter();
        let endpoint = parse_uri(&entry.uri)?;
        let channel = self.channels.get(entry);
        if let Some(vless) = &endpoint.vless {
            Phase::Vless.enter();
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
        let tls = bounded(MEASURE, self.tls(endpoint.tls_name(), tcp)).await?;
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
            self.check_tunnel(tls, auth, None).await
        })
        .await
    }

    /// Probe an active local listener. Only that listener supplies upstream credentials.
    pub async fn probe_via(&self, frontend: SocketAddr) -> Result<(), Error> {
        bounded(SETUP, async {
            let tcp = TcpStream::connect(frontend)
                .await
                .map_err(|_| Error::Upstream)?;
            self.check_tunnel(tcp, None, None).await
        })
        .await
    }

    /// Keep DNS and HTTPS on this member, including when it is a reserve.
    /// Pin CONNECT to a vetted answer and use the domain only for TLS and Host.
    pub(crate) async fn resolve_https(
        &self,
        entry: &Entry,
        domain: &str,
        policy: &gateway_api::Policy,
        budget: Duration,
    ) -> Result<std::net::SocketAddrV4, (Error, SetupFailure)> {
        let mut wire = b"\0\0\x01\0\0\x01\0\0\0\0\0\0".to_vec();
        for label in domain.split('.') {
            wire.push(label.len() as u8);
            wire.extend_from_slice(label.as_bytes());
        }
        wire.extend_from_slice(b"\0\0\x01\0\x01");
        let mut resolver = crate::doh::Resolver::new(self.clone(), Arc::new(entry.clone()), policy)
            .map_err(|error| (error, SetupFailure::DnsFailure))?;
        // Share the deadline across the configured DNS addresses.
        let answer = Box::pin(resolver.query_with_pool(&wire, None, budget))
            .await
            .map_err(|error| (error, SetupFailure::DnsFailure))?;
        drop(resolver);
        let ips = gateway_api::ipv4_response(&answer).map_err(|error| {
            let cause = match error {
                gateway_api::Ipv4AnswerError::NxDomain => SetupFailure::DnsNxdomain,
                gateway_api::Ipv4AnswerError::InvalidResponse => SetupFailure::DnsFailure,
            };
            (Error::Upstream, cause)
        })?;
        if ips.is_empty() {
            return Err((Error::Upstream, SetupFailure::DnsNoIpv4));
        }
        ips.into_iter()
            .map(|ip| std::net::SocketAddrV4::new(ip, 443))
            .find(|addr| policy.allows_tcp(*addr))
            .ok_or((Error::Upstream, SetupFailure::AddressBlocked))
    }

    pub(crate) async fn probe_domain(
        &self,
        entry: &Entry,
        domain: &str,
        policy: &gateway_api::Policy,
        frontend: Option<SocketAddr>,
        budget: Duration,
    ) -> Result<(), Error> {
        bounded(budget, async {
            // Exercise the active listener on both failover attempts, even on DNS failure.
            let frontend = match frontend {
                Some(address) => Some(
                    TcpStream::connect(address)
                        .await
                        .map_err(|_| Error::Upstream)?,
                ),
                None => None,
            };
            let target = self
                .resolve_https(entry, domain, policy, budget)
                .await
                .map_err(|(error, _)| error)?
                .to_string();
            if let Some(stream) = frontend {
                self.check_tunnel(stream, None, Some((&target, domain)))
                    .await
            } else {
                let (stream, auth) = self.authenticated(entry).await?;
                self.check_tunnel(stream, auth, Some((&target, domain)))
                    .await
            }
        })
        .await
    }

    async fn check_tunnel<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: S,
        auth: Option<HeaderValue>,
        profile_site: Option<(&str, &str)>,
    ) -> Result<(), Error> {
        let (target, domain) = profile_site.unwrap_or((PROBE_TARGET, "example.com"));
        let (status, parts) = tunnel(stream, target, auth).await?;
        // A TLS server cannot send application bytes before our ClientHello.
        if status != StatusCode::OK || !parts.read_buf.is_empty() {
            return Err(Error::Upstream);
        }
        let tls = self.tls(domain, parts.io.into_inner()).await?;
        let request = Request::get("/")
            .header(HOST, domain)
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
            // Do not follow redirects or download an arbitrary site body.
            if profile_site.is_some() {
                return (response.status().is_success() || response.status().is_redirection())
                    .then_some(())
                    .ok_or(Error::Upstream);
            }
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
    Phase::Connect.enter();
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
    if !response.status().is_success() {
        Phase::RemoteStatus(response.status()).enter();
    }
    Ok((response.status(), connection.into_parts()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[allow(dead_code)]
    mod support {
        use crate as proxy;
        include!("../tests/support/mod.rs");
    }
    use support::{authenticated, head, listener, within, Ca};

    #[tokio::test]
    async fn profile_selection_respects_availability_and_never_escapes_the_pool() {
        within(async {
            let ca = Ca::new();
            let transport = ca.transport();
            let other = listener().await;
            let primary = listener().await;
            let backup = listener().await;
            let entry = |name: &str, addr| Entry {
                name: name.into(),
                uri: format!("https://fixture:fixture%2Dpass@{addr}"),
                dns: Default::default(),
            };
            let entries = [
                entry("outside", other.local_addr().unwrap()),
                entry("one", primary.local_addr().unwrap()),
                entry("two", backup.local_addr().unwrap()),
            ];
            transport.channels.sync(&entries);
            let profile = gateway_api::Profile {
                disabled: false,
                member_dns: Default::default(),
                check_domain: "example.com".into(),
                dns: None,
                name: "example".into(),
                countries: vec![],
                subnets: vec![],
                domains: vec!["example.com".into()],
                upstreams: vec!["two".into(), "one".into()],
            };
            let open = async || {
                let mut route = crate::analytics::Attempt {
                    client: Some(transport.analytics.docker("192.0.2.1".parse().unwrap())),
                    source: "Docker",
                    host: "example.com",
                    profile: Some(&profile),
                    upstream: None,
                };
                let result = transport
                    .prepare_profile(
                        &entries,
                        &mut route,
                        &crate::quality::Observation::new(&transport.analytics, "Docker"),
                        Some("example.com:443"),
                        SETUP,
                    )
                    .await;
                transport.analytics.record(
                    &route,
                    matches!(result, Ok(Prepared::Tunnel(StatusCode::OK, ..))),
                );
                result
            };
            let reply = async |server: &tokio::net::TcpListener, status: u16| {
                let mut tls = ca
                    .server("127.0.0.1")
                    .accept(server.accept().await.unwrap().0)
                    .await
                    .unwrap();
                let headers = head(&mut tls).await;
                assert!(headers.starts_with("CONNECT example.com:443 "));
                assert!(authenticated(&headers));
                tls.write_all(format!("HTTP/1.1 {status} Result\r\n\r\n").as_bytes())
                    .await
                    .unwrap();
                tls.flush().await.unwrap();
            };
            let ((result, phase), ()) = tokio::join!(track_setup(open()), async {
                reply(&primary, 502).await;
                reply(&backup, 200).await;
            });
            assert!(matches!(result, Ok(Prepared::Tunnel(StatusCode::OK, ..))));
            assert!(matches!(phase, Phase::Connect));
            let rows = serde_json::to_value(transport.analytics.rows()).unwrap();
            assert_eq!(rows.as_array().unwrap().len(), 2);
            assert_eq!(rows[0]["upstream"], "two");
            assert_eq!(rows[0]["successes"], 1);
            assert_eq!(rows[1]["upstream"], "one");
            assert_eq!(rows[1]["failures"], 1);
            let clients = serde_json::to_value(transport.analytics.clients()).unwrap();
            assert_eq!(clients.as_array().unwrap().len(), 2);
            assert!(clients[0]["client"]["docker"].is_string());
            assert_eq!(clients[0]["client"], clients[1]["client"]);
            assert_eq!(clients[0]["successes"], 1);
            assert_eq!(clients[1]["failures"], 1);
            let (result, ()) = tokio::join!(open(), reply(&backup, 403));
            assert!(matches!(
                result,
                Ok(Prepared::Tunnel(StatusCode::FORBIDDEN, ..))
            ));
            let ((result, phase), ()) = tokio::join!(track_setup(open()), async {
                reply(&backup, 503).await;
                reply(&primary, 504).await;
            });
            assert!(result.is_err());
            assert_eq!(phase.reason(false, Error::Upstream), "504 Gateway Timeout");
            assert!(timeout(Duration::from_millis(50), other.accept())
                .await
                .is_err());
        })
        .await;
    }
}
