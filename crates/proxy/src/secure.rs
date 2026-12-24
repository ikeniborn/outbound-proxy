//! Dedicated authenticated ingress. No global selection or direct dial.
use crate::{
    analytics::Attempt,
    catalog::parse_uri,
    forward,
    quality::{End, Observation},
    runtime::ProfileRoutes,
    transport::{bounded, Transport, SETUP},
    vpn::{open_checked, TunnelIo},
    Error,
};
use gateway_api::Policy;
use rustls::{
    pki_types::{pem::PemObject, CertificateDer, DnsName, PrivateKeyDer},
    server::WebPkiClientVerifier,
    RootCertStore, ServerConfig,
};
use std::{net::Ipv4Addr, path::Path, sync::Arc};
use tokio::{io::AsyncWriteExt, net::TcpStream, time::Instant};
use tokio_rustls::TlsAcceptor;

pub(crate) struct Identity {
    tls: TlsAcceptor,
    devices: Vec<CertificateDer<'static>>,
}

impl Identity {
    pub fn load(dir: &Path) -> Result<Self, Error> {
        if !dir.is_absolute() {
            return Err(Error::InvalidSettings);
        }
        let certs = |name: &str| {
            CertificateDer::pem_file_iter(dir.join(name))
                .map_err(|_| Error::InvalidSettings)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| Error::InvalidSettings)
        };
        let mut roots = RootCertStore::empty();
        for ca in certs("client-ca.pem")? {
            roots.add(ca).map_err(|_| Error::InvalidSettings)?;
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .build()
                .map_err(|_| Error::InvalidSettings)?;
        let key = PrivateKeyDer::from_pem_file(dir.join("server.key"))
            .map_err(|_| Error::InvalidSettings)?;
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|_| Error::InvalidSettings)?
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs("server.pem")?, key)
            .map_err(|_| Error::InvalidSettings)?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let devices = certs("devices.pem")?;
        if devices.is_empty() {
            return Err(Error::InvalidSettings);
        }
        Ok(Self {
            tls: TlsAcceptor::from(Arc::new(config)),
            devices,
        })
    }
}

fn hostname(head: &[u8]) -> Result<String, Error> {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut request = httparse::Request::new(&mut headers);
    if request.parse(head).map_err(|_| Error::InvalidUri)? != httparse::Status::Complete(head.len())
        || request.method != Some("CONNECT")
        || request.version != Some(1)
    {
        return Err(Error::InvalidUri);
    }
    let authority = request.path.ok_or(Error::InvalidUri)?;
    let name = authority
        .strip_suffix(":443")
        .ok_or(Error::InvalidUri)?
        .to_ascii_lowercase();
    let mut hosts = request
        .headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("host"));
    // CONNECT requires a multi-label hostname, without service labels or a trailing dot.
    if DnsName::try_from(name.as_str()).is_err()
        || name.contains('_')
        || !name
            .rsplit_once('.')
            .is_some_and(|(_, last)| last.bytes().any(|b| b.is_ascii_lowercase()))
        || !hosts
            .next()
            .is_some_and(|h| h.value.eq_ignore_ascii_case(authority.as_bytes()))
        || hosts.next().is_some()
        || request.headers.iter().any(|h| {
            h.name.eq_ignore_ascii_case("content-length")
                || h.name.eq_ignore_ascii_case("transfer-encoding")
        })
    {
        return Err(Error::InvalidUri);
    }
    Ok(name)
}

pub(crate) struct Gateway {
    pub identity: Arc<Identity>,
    pub transport: Transport,
    pub routes: Arc<ProfileRoutes>,
    pub policy: Policy,
}

impl Gateway {
    async fn connect(&self, host: &str, observation: &Observation) -> Result<TunnelIo, Error> {
        let profile = self.routes.rules.matching(host).ok_or(Error::Refused)?;
        let candidates = self
            .transport
            .profile_candidates(&self.routes.entries, &profile.upstreams);
        let deadline = Instant::now() + SETUP;
        let count = candidates.len();
        for (i, (_, entry, channel)) in candidates.into_iter().enumerate() {
            // Reject provider names before either the DNS or the data tunnel can dial.
            if parse_uri(&entry.uri)?.host.parse::<Ipv4Addr>().is_err() {
                continue;
            }
            let mut member = entry.clone();
            member.dns = profile.dns_for(&member.name);
            let budget = deadline.saturating_duration_since(Instant::now()) / (count - i) as u32;
            if budget.is_zero() {
                return Err(Error::Timeout);
            }
            observation.select(Some(&member.name));
            let result = bounded(budget, async {
                let address = self
                    .transport
                    .resolve_https(&member, host, &self.policy, budget)
                    .await?;
                open_checked(&self.transport, &member, address).await
            })
            .await;
            self.transport.analytics.record(
                &Attempt {
                    source: "Secure",
                    client: None,
                    host,
                    profile: Some(profile),
                    upstream: Some(&member.name),
                },
                result.is_ok(),
            );
            match result {
                Ok(stream) => {
                    channel.observed(true);
                    return Ok(stream);
                }
                Err(Error::Refused) => return Err(Error::Refused),
                Err(_) => continue,
            }
        }
        Err(Error::Upstream)
    }

    pub async fn session(&self, tcp: TcpStream) -> Result<(), Error> {
        let (mut client, head) = bounded(SETUP, async {
            let mut client = self
                .identity
                .tls
                .accept(tcp)
                .await
                .map_err(|_| Error::Refused)?;
            let leaf = client
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|chain| chain.first())
                .ok_or(Error::Refused)?;
            if !self.identity.devices.contains(leaf) {
                return Err(Error::Refused);
            }
            let head = forward::read_head(&mut client)
                .await
                .map_err(|_| Error::InvalidUri)?;
            Ok((client, head))
        })
        .await?;
        let observation = Observation::new(&self.transport.analytics, "Secure");
        let result = match hostname(&head) {
            Ok(name) => Box::pin(self.connect(&name, &observation)).await,
            Err(error) => Err(error),
        };
        let upstream = match result {
            Ok(stream) => stream,
            Err(error) => {
                observation.end(match error {
                    Error::Refused => End::Refused,
                    Error::InvalidUri => End::InvalidRequest,
                    Error::Timeout => End::Timeout,
                    _ => End::SetupError,
                });
                let response = match error {
                    Error::Refused | Error::InvalidUri => "HTTP/1.1 403 Forbidden",
                    _ => "HTTP/1.1 502 Bad Gateway",
                };
                client
                    .write_all(
                        format!("{response}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                            .as_bytes(),
                    )
                    .await?;
                client.shutdown().await?;
                return Err(error);
            }
        };
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        client.flush().await?;
        observation.established(false);
        observation.end(
            forward::bridge(
                client,
                upstream,
                Default::default(),
                std::future::pending(),
                &observation,
            )
            .await,
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_connect_to_a_dns_name_on_443() {
        let request = |target: &str| format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
        assert_eq!(
            hostname(request("WWW.Example.org:443").as_bytes()).unwrap(),
            "www.example.org"
        );
        let long_label = format!("{}.test:443", "x".repeat(64));
        for bad in [
            &long_label[..],
            "127.0.0.1:443",
            "[::1]:443",
            "site.test:53",
            "localhost:443",
            "site.test.:443",
            "site.12-34:443",
            "_service.test:443",
            "-bad.test:443",
            "bad-.test:443",
            "site.123:443",
            "site.test",
            "user@site.test:443",
            "a..test:443",
            "a.test:0443",
        ] {
            assert!(hostname(request(bad).as_bytes()).is_err(), "{bad}");
        }
        for bad in [
            "GET https://a.test/ HTTP/1.1\r\nHost: a.test\r\n\r\n",
            "CONNECT a.test:443 HTTP/1.1\r\nHost: b.test:443\r\n\r\n",
            "CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\nContent-Length: 1\r\n\r\n",
            "CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\nTransfer-Encoding: chunked\r\n\r\n",
        ] {
            assert!(hostname(bad.as_bytes()).is_err());
        }
    }
}
