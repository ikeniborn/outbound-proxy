//! Dedicated authenticated ingress. No global selection or direct dial.
use crate::{
    analytics::{Attempt, Client},
    catalog::parse_uri,
    forward,
    password::Passwords,
    quality::{End, Observation, SetupFailure},
    runtime::ProfileRoutes,
    store::private_input,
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
use std::{
    net::{Ipv4Addr, SocketAddrV4},
    path::Path,
    sync::Arc,
};
use tokio::{io::AsyncWriteExt, net::TcpStream, time::Instant};
use tokio_rustls::{server::TlsStream, TlsAcceptor};

pub(crate) struct Identity {
    tls: TlsAcceptor,
    access: Access,
    client_roots: Arc<RootCertStore>,
}

enum Access {
    Devices(Vec<CertificateDer<'static>>),
    Password(Passwords),
}

enum Entrance {
    Devices,
    Password,
    Backend,
}

impl Identity {
    pub fn shares_client_authority(&self, other: &Self) -> bool {
        self.client_roots.roots.iter().any(|a| {
            other
                .client_roots
                .roots
                .iter()
                .any(|b| a.subject_public_key_info == b.subject_public_key_info)
        })
    }

    pub fn devices(dir: &Path) -> Result<Self, Error> {
        Self::load(dir, Entrance::Devices, None)
    }

    pub fn password(dir: &Path, backend: bool, accounts: Option<&Path>) -> Result<Self, Error> {
        Self::load(
            dir,
            if backend {
                Entrance::Backend
            } else {
                Entrance::Password
            },
            accounts,
        )
    }

    pub fn passwords(&self) -> Option<&Passwords> {
        match &self.access {
            Access::Password(accounts) => Some(accounts),
            Access::Devices(_) => None,
        }
    }

    fn load(dir: &Path, entrance: Entrance, accounts: Option<&Path>) -> Result<Self, Error> {
        if !dir.is_absolute() {
            return Err(Error::InvalidSettings);
        }
        let certs = |name: &str| {
            CertificateDer::pem_file_iter(dir.join(name))
                .map_err(|_| Error::InvalidSettings)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| Error::InvalidSettings)
        };
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let builder = ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|_| Error::InvalidSettings)?;
        let mut roots = RootCertStore::empty();
        if !matches!(entrance, Entrance::Password) {
            for ca in certs("client-ca.pem")? {
                roots.add(ca).map_err(|_| Error::InvalidSettings)?;
            }
        }
        let client_roots = Arc::new(roots);
        let builder = if matches!(entrance, Entrance::Password) {
            builder.with_no_client_auth()
        } else {
            let verifier =
                WebPkiClientVerifier::builder_with_provider(client_roots.clone(), provider)
                    .build()
                    .map_err(|_| Error::InvalidSettings)?;
            builder.with_client_cert_verifier(verifier)
        };
        let devices = matches!(entrance, Entrance::Devices);
        let access = if devices {
            let devices = certs("devices.pem")?;
            if devices.is_empty() {
                return Err(Error::InvalidSettings);
            }
            Access::Devices(devices)
        } else if let Some(accounts) = accounts {
            Access::Password(Passwords::managed(dir, accounts)?)
        } else {
            Access::Password(Passwords::new(dir)?)
        };
        let key_path = dir.join("server.key");
        let key = if devices {
            PrivateKeyDer::from_pem_file(key_path)
        } else {
            PrivateKeyDer::from_pem_reader(private_input(&key_path)?)
        }
        .map_err(|_| Error::InvalidSettings)?;
        let mut config = builder
            .with_single_cert(certs("server.pem")?, key)
            .map_err(|_| Error::InvalidSettings)?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            tls: TlsAcceptor::from(Arc::new(config)),
            access,
            client_roots,
        })
    }
}

fn parse<'a>(head: &'a [u8], policy: &Policy) -> Result<(String, Option<&'a [u8]>), Error> {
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
    let allowed = match name.parse::<Ipv4Addr>() {
        Ok(ip) => policy.allows_tcp(SocketAddrV4::new(ip, 443)),
        Err(_) => {
            DnsName::try_from(name.as_str()).is_ok()
                && !name.contains('_')
                && name
                    .rsplit_once('.')
                    .is_some_and(|(_, last)| last.bytes().any(|b| b.is_ascii_lowercase()))
        }
    };
    if !allowed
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
    let mut credentials = request
        .headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("proxy-authorization"));
    let value = credentials
        .next()
        .map(|h| h.value)
        .filter(|_| credentials.next().is_none());
    Ok((name, value))
}

pub(crate) struct Gateway {
    pub identity: Arc<Identity>,
    pub transport: Transport,
    pub routes: Arc<ProfileRoutes>,
    pub policy: Policy,
}

impl Gateway {
    async fn connect(
        &self,
        host: &str,
        client: Client,
        observation: &Observation,
    ) -> Result<TunnelIo, Error> {
        // Literal targets keep their validated address throughout the tunnel.
        let pinned = host.parse::<Ipv4Addr>().ok();
        let profile = self
            .transport
            .profile_for_host(&self.routes.rules, host)?
            .ok_or(Error::Refused)?;
        let candidates = self
            .transport
            .profile_candidates(&self.routes.entries, &profile.upstreams);
        let deadline = Instant::now() + SETUP;
        let count = candidates.len();
        let mut last_failure = SetupFailure::NoCandidate;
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
                let address = match pinned {
                    Some(ip) => SocketAddrV4::new(ip, 443),
                    None => self
                        .transport
                        .resolve_https(&member, host, &self.policy, budget)
                        .await
                        .map_err(|(error, cause)| {
                            last_failure = cause;
                            error
                        })?,
                };
                last_failure = SetupFailure::TunnelFailed;
                open_checked(&self.transport, &member, address).await
            })
            .await;
            self.transport.analytics.record(
                &Attempt {
                    source: "Secure",
                    client: Some(client),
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
                Err(Error::Timeout) => last_failure = SetupFailure::Timeout,
                Err(_) => continue,
            }
        }
        observation.setup_failed(last_failure);
        Err(Error::Upstream)
    }

    pub async fn session(&self, tcp: TcpStream) -> Result<(), Error> {
        let (mut client, head, device) = bounded(SETUP, async {
            let mut client = self
                .identity
                .tls
                .accept(tcp)
                .await
                .map_err(|_| Error::Refused)?;
            let device = if let Access::Devices(devices) = &self.identity.access {
                let leaf = client
                    .get_ref()
                    .1
                    .peer_certificates()
                    .and_then(|chain| chain.first())
                    .ok_or(Error::Refused)?;
                if !devices.contains(leaf) {
                    return Err(Error::Refused);
                }
                Some(self.transport.analytics.device(leaf.as_ref()))
            } else {
                None
            };
            let head = forward::read_head(&mut client)
                .await
                .map_err(|_| Error::InvalidUri)?;
            Ok((client, head, device))
        })
        .await?;
        let (name, value) = match parse(&head, &self.policy) {
            Ok(request) => request,
            Err(error) => {
                if matches!(self.identity.access, Access::Devices(_)) {
                    Observation::new(&self.transport.analytics, "Secure").end(End::InvalidRequest);
                }
                reject(&mut client, "403 Forbidden").await?;
                return Err(error);
            }
        };
        let mut grant = if let Access::Password(accounts) = &self.identity.access {
            match bounded(
                SETUP,
                accounts.authenticate(
                    client.get_ref().0.peer_addr()?.ip(),
                    value.unwrap_or_default(),
                ),
            )
            .await
            {
                Ok(grant) => Some(grant),
                Err(error) => {
                    let status = if error == Error::Refused {
                        "407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"proxy\""
                    } else {
                        "503 Service Unavailable"
                    };
                    reject(&mut client, status).await?;
                    return Err(error);
                }
            }
        } else {
            None
        };
        drop(head);
        if let Some(grant) = &mut grant {
            let account = self.transport.analytics.account(grant.analytics_id());
            tokio::select! {
                biased;
                _ = grant.revoked() => Err(Error::Refused),
                result = self.tunnel(client, &name, account) => result,
            }
        } else {
            self.tunnel(client, &name, device.ok_or(Error::Refused)?)
                .await
        }
    }

    async fn tunnel(
        &self,
        mut client: TlsStream<TcpStream>,
        name: &str,
        identity: Client,
    ) -> Result<(), Error> {
        let observation = Observation::new(&self.transport.analytics, "Secure");
        let result = Box::pin(self.connect(name, identity, &observation)).await;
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
                    Error::Refused | Error::InvalidUri => "403 Forbidden",
                    _ => "502 Bad Gateway",
                };
                reject(&mut client, response).await?;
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

async fn reject(client: &mut TlsStream<TcpStream>, status: &str) -> Result<(), Error> {
    client
        .write_all(
            format!("HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                .as_bytes(),
        )
        .await?;
    client.shutdown().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_ipv4_requires_port_443_and_site_permission() {
        let policy = Policy {
            dns: Ipv4Addr::UNSPECIFIED,
            excluded: vec!["91.108.4.0/24".parse().unwrap()],
        };
        let request = |target: &str| format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
        for target in ["8.8.8.8:443", "149.154.176.0:443", "149.154.159.255:443"] {
            assert!(parse(request(target).as_bytes(), &policy).is_ok());
        }
        for target in [
            "91.108.4.1:443",
            "0.0.0.0:443",
            "10.0.0.1:443",
            "169.254.169.254:443",
            "172.20.1.1:443",
            "192.168.10.1:443",
            "100.64.0.1:443",
            "224.0.0.1:443",
            "255.255.255.255:443",
            "149.154.167.51:80",
            "149.154.167.51:0443",
            "[2001:b28:f23d::1]:443",
            "127.0.0.1:443",
            "8.8.8.8:53",
            "8.8.8.8:5060",
            "8.8.8.8:8080",
        ] {
            assert!(
                parse(request(target).as_bytes(), &policy).is_err(),
                "{target}"
            );
        }
        let mismatched = b"CONNECT 149.154.167.51:443 HTTP/1.1\r\nHost: telegram.org:443\r\n\r\n";
        assert!(parse(mismatched, &policy).is_err());
    }

    #[test]
    fn require_a_valid_connect_authority_on_port_443() {
        let policy = Policy {
            dns: Ipv4Addr::UNSPECIFIED,
            excluded: Vec::new(),
        };
        let request = |target: &str| format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
        assert_eq!(
            parse(request("WWW.Example.org:443").as_bytes(), &policy)
                .unwrap()
                .0,
            "www.example.org"
        );
        let long_label = format!("{}.test:443", "x".repeat(64));
        for bad in [
            &long_label[..],
            "127.0.0.1:443",
            "[::1]:443",
            "site.test:53",
            "site.test:5060",
            "site.test:8080",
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
            assert!(parse(request(bad).as_bytes(), &policy).is_err(), "{bad}");
        }
        for bad in [
            "GET https://a.test/ HTTP/1.1\r\nHost: a.test\r\n\r\n",
            "CONNECT a.test:443 HTTP/1.1\r\nHost: b.test:443\r\n\r\n",
            "CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\nContent-Length: 1\r\n\r\n",
            "CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\nTransfer-Encoding: chunked\r\n\r\n",
        ] {
            assert!(parse(bad.as_bytes(), &policy).is_err());
        }
    }
}
