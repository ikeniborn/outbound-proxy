//! One manual check over two tunnels through a single committed VPN route.
use crate::{
    doh::Resolver,
    forward, transport,
    vpn::{open, CheckRoute},
};
use gateway_api::{has_ipv4_answer, Policy};
use http_body_util::{BodyExt, Empty, Limited};
use hyper::{
    body::Bytes,
    header::{CONNECTION, CONTENT_LENGTH, HOST, TRANSFER_ENCODING},
    Request, StatusCode,
};
use hyper_util::rt::TokioIo;
use std::net::{Ipv4Addr, SocketAddrV4};

const QUERY: &[u8] = b"\0\0\x01\0\0\x01\0\0\0\0\0\0\x03one\x03one\x03one\x03one\0\0\x01\0\x01";
const TARGET: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 443);

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    Dns,
    Https,
    ExitIp,
}

fn exit_ip(body: &[u8]) -> Option<Ipv4Addr> {
    let mut fields = std::str::from_utf8(body)
        .ok()?
        .lines()
        .filter_map(|line| line.strip_prefix("ip="));
    let ip = fields.next()?.parse().ok()?;
    (fields.next().is_none() && Policy::is_public(ip)).then_some(ip)
}

pub(crate) async fn probe(route: &CheckRoute) -> Result<Ipv4Addr, Failure> {
    let mut dns = Resolver::new(route.transport.clone(), route.entry.clone(), &route.policy)
        .map_err(|_| Failure::Dns)?;
    let reply = dns.query(QUERY).await.map_err(|_| Failure::Dns)?;
    drop(dns);
    if !has_ipv4_answer(&reply, *TARGET.ip()) {
        return Err(Failure::Dns);
    }
    trace(route).await
}

async fn trace(route: &CheckRoute) -> Result<Ipv4Addr, Failure> {
    if !route.policy.allows_tcp(TARGET) {
        return Err(Failure::Https);
    }
    let tunnel = open(&route.transport, &route.entry, TARGET)
        .await
        .map_err(|_| Failure::Https)?;
    let tls = route
        .transport
        .tls("1.1.1.1", tunnel)
        .await
        .map_err(|_| Failure::Https)?;
    let request = Request::get("/cdn-cgi/trace")
        .header(HOST, "1.1.1.1")
        .header(CONNECTION, "close")
        .body(Empty::<Bytes>::new())
        .map_err(|_| Failure::Https)?;
    let (mut sender, connection) = transport::client()
        .handshake(TokioIo::new(forward::checked_response(tls)))
        .await
        .map_err(|_| Failure::Https)?;
    let receive = async move {
        let response = sender
            .send_request(request)
            .await
            .map_err(|_| Failure::Https)?;
        let headers = response.headers();
        // checked_response rejects repeated and conflicting framing headers before Hyper.
        let framed = match headers.get(TRANSFER_ENCODING) {
            Some(value) => value.as_bytes().eq_ignore_ascii_case(b"chunked"),
            None => headers.contains_key(CONTENT_LENGTH),
        };
        if response.status() != StatusCode::OK || !framed {
            return Err(Failure::Https);
        }
        let bytes = Limited::new(response.into_body(), 4096)
            .collect()
            .await
            .map_err(|_| Failure::Https)?
            .to_bytes();
        exit_ip(&bytes).ok_or(Failure::ExitIp)
    };
    tokio::pin!(receive);
    tokio::select! {
        result = &mut receive => result,
        _ = connection => receive.await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
        sync::watch,
    };
    use tokio_rustls::server::TlsStream;

    #[allow(dead_code)]
    mod support {
        use crate as proxy;
        include!("../tests/support/mod.rs");
    }

    use support::{authenticated, head, within, Fixture};

    #[test]
    fn trace_requires_exactly_one_public_ipv4() {
        assert_eq!(
            exit_ip(b"fl=x\nip=11.22.33.44\n"),
            Some(Ipv4Addr::new(11, 22, 33, 44))
        );
        assert_eq!(exit_ip(b"ip=1.1.1.1\r\n"), Some(Ipv4Addr::new(1, 1, 1, 1)));
        for raw in [
            "",
            "ip=10.0.0.1",
            "ip=::1",
            "ip=1.1.1.1\nip=1.1.1.1",
            "ip=bad",
            "ip=bad\nip=1.1.1.1",
            "ip=1.1.1.1\nip=bad",
            "myip=1.1.1.1",
        ] {
            assert_eq!(exit_ip(raw.as_bytes()), None);
        }
    }

    const QUESTION: &[u8] =
        b"\0\0\x01\0\0\x01\0\0\0\0\0\0\x03one\x03one\x03one\x03one\0\0\x01\0\x01";

    fn answer() -> Vec<u8> {
        let mut reply = QUESTION.to_vec();
        reply[2] = 0x81;
        reply[7] = 1;
        reply.extend_from_slice(b"\xc0\x0c\0\x01\0\x01\0\0\0\x3c\0\x04\x01\x01\x01\x01");
        reply
    }

    async fn connect(f: &Fixture) -> TlsStream<TcpStream> {
        let mut outer = f.proxy().await;
        let request = head(&mut outer).await;
        assert!(request.starts_with("CONNECT 1.1.1.1:443 HTTP/1.1\r\n"));
        assert!(authenticated(&request));
        outer.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
        outer.flush().await.unwrap();
        outer
    }

    async fn serve_dns(f: &Fixture, reply: &[u8]) {
        let mut dns =
            f.ca.server("cloudflare-dns.com")
                .accept(connect(f).await)
                .await
                .unwrap();
        assert_eq!(dns.get_ref().1.server_name(), Some("cloudflare-dns.com"));
        let request = head(&mut dns).await;
        let (start, headers) = request.split_once("\r\n").unwrap();
        assert_eq!(start, "POST /dns-query HTTP/1.1");
        let headers = headers.to_ascii_lowercase();
        for header in [
            "host: cloudflare-dns.com",
            "content-type: application/dns-message",
            "accept: application/dns-message",
            "content-length: 33",
        ] {
            assert!(headers.lines().any(|line| line == header));
        }
        assert!(!headers.contains("authorization"));
        let mut query = [0; 33];
        dns.read_exact(&mut query).await.unwrap();
        assert_eq!(query, QUESTION);
        let headers = format!("HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n", reply.len());
        dns.write_all(headers.as_bytes()).await.unwrap();
        dns.write_all(reply).await.unwrap();
        dns.flush().await.unwrap();
    }

    enum Trace<'a> {
        Skip,
        WrongCertificate,
        Reply(&'a [u8]),
    }

    async fn exchange(reply: &[u8], trace: Trace<'_>) -> Result<Ipv4Addr, Failure> {
        within(async {
            let f = Fixture::new().await;
            let (_active, paused) = watch::channel(());
            let route = CheckRoute {
                id: "7".into(),
                entry: f.entry.clone(),
                transport: f.ca.transport(),
                policy: Policy::deployment("9.9.9.9:51821".parse().unwrap(), "9.9.9.9/32").unwrap(),
                paused,
            };
            let server = async {
                serve_dns(&f, reply).await;
                let response = match trace {
                    Trace::Skip => return,
                    Trace::WrongCertificate => {
                        assert!(f
                            .ca
                            .server("cloudflare-dns.com")
                            .accept(connect(&f).await)
                            .await
                            .is_err());
                        return;
                    }
                    Trace::Reply(response) => response,
                };
                let mut tls =
                    f.ca.server("1.1.1.1")
                        .accept(connect(&f).await)
                        .await
                        .unwrap();
                let request = head(&mut tls).await;
                let (start, headers) = request.split_once("\r\n").unwrap();
                assert_eq!(start, "GET /cdn-cgi/trace HTTP/1.1");
                let headers = headers.to_ascii_lowercase();
                for header in ["host: 1.1.1.1", "connection: close"] {
                    assert!(headers.lines().any(|line| line == header));
                }
                assert!(!headers.contains("authorization"));
                tls.write_all(response).await.unwrap();
                tls.flush().await.unwrap();
                tls.shutdown().await.unwrap();
            };
            let (result, ()) = tokio::join!(probe(&route), server);
            f.no_extra_connections().await;
            result
        })
        .await
    }

    #[tokio::test]
    async fn verify_dns_then_trace_through_the_same_authenticated_upstream() {
        let mut response = b"HTTP/1.1 200 OK\r\nContent-Length: 4096\r\n\r\n".to_vec();
        let size = response.len() + 4096;
        response.extend_from_slice(b"ip=11.22.33.44\nother=");
        response.resize(size, b'x');
        assert_eq!(
            exchange(&answer(), Trace::Reply(&response)).await,
            Ok(Ipv4Addr::new(11, 22, 33, 44))
        );
        let chunked =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nb\r\nip=1.1.1.1\n\r\n0\r\n\r\n";
        assert_eq!(
            exchange(&answer(), Trace::Reply(chunked)).await,
            Ok(Ipv4Addr::new(1, 1, 1, 1))
        );
    }

    #[tokio::test]
    async fn dns_failures_never_open_the_trace_tunnel() {
        let mut empty = QUESTION.to_vec();
        empty[2] = 0x81;
        assert_eq!(exchange(&empty, Trace::Skip).await, Err(Failure::Dns));
        for (offset, value) in [(13, b'x'), (3, 3), (2, 0x83), (34, 16), (48, 2)] {
            let mut bad = answer();
            bad[offset] = value;
            assert_eq!(exchange(&bad, Trace::Skip).await, Err(Failure::Dns));
        }
    }

    #[tokio::test]
    async fn trace_requires_verified_ip_tls_ok_and_a_complete_bounded_body() {
        assert_eq!(
            exchange(&answer(), Trace::WrongCertificate).await,
            Err(Failure::Https)
        );
        let oversized = [
            b"HTTP/1.1 200 OK\r\nContent-Length: 4097\r\n\r\n".as_slice(),
            &vec![b'x'; 4097],
        ]
        .concat();
        for (case, response) in [
            b"HTTP/1.1 302 Found\r\nLocation: /other\r\nContent-Length: 0\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\nip=1.1.1.1\n",
            b"HTTP/1.1 200 OK\r\n\r\nip=1.1.1.1\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nTransfer-Encoding: chunked\r\n\r\nb\r\nip=1.1.1.1\n\r\n0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nContent-Length: 11\r\n\r\nip=1.1.1.1\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nb\r\nip=1.1.1.1\n\r\n",
            &oversized,
        ].into_iter().enumerate() {
            assert_eq!(
                exchange(&answer(), Trace::Reply(response)).await,
                Err(Failure::Https),
                "case {case}"
            );
        }
        let private = b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\nip=10.0.0.1\n";
        assert_eq!(
            exchange(&answer(), Trace::Reply(private)).await,
            Err(Failure::ExitIp)
        );
    }
}
