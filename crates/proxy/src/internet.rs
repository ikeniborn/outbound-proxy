//! Manual DNS group and HTTPS checks through a single committed route.
use crate::{
    doh::{uses_provider, Resolver},
    forward, transport,
    vpn::{open, CheckRoute},
};
use gateway_api::{has_ipv4_answer, DnsMode, Policy};
use http_body_util::{BodyExt, Empty, Limited};
use hyper::{
    body::Bytes,
    header::{CONNECTION, CONTENT_LENGTH, HOST, TRANSFER_ENCODING},
    Request, StatusCode,
};
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use std::{
    future::Future,
    net::{Ipv4Addr, SocketAddrV4},
    time::Duration,
};
use tokio::{
    sync::Semaphore,
    time::{timeout_at, Instant},
};

const QUERY: &[u8] = b"\0\0\x01\0\0\x01\0\0\0\0\0\0\x03one\x03one\x03one\x03one\0\0\x01\0\x01";
const TARGET: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 443);

// Compare only fixed public resolvers. Never send a user's domain list to candidates.
const SAMPLE: &[u8] = b"\0\0\x01\0\0\x01\0\0\0\0\0\0\x07example\x03com\0\0\x01\0\x01";
const DNS_BUDGET: Duration = Duration::from_secs(5);

#[derive(serde::Serialize)]
pub(crate) struct Timing {
    provider: gateway_api::Provider,
    elapsed_ms: Option<u128>,
}

async fn measure_dns(
    transport: &transport::Transport,
    member: &crate::catalog::Entry,
    policy: &Policy,
    provider: gateway_api::Provider,
) -> Timing {
    let mut entry = member.clone();
    entry.dns = gateway_api::DnsRules {
        mode: DnsMode::Custom,
        provider: Some(provider.clone()),
        ..Default::default()
    };
    let start = Instant::now();
    let elapsed_ms = tokio::time::timeout(DNS_BUDGET, async {
        let mut resolver =
            Resolver::new(transport.clone(), std::sync::Arc::new(entry), policy).ok()?;
        let answer = Box::pin(resolver.query(SAMPLE)).await.ok()?;
        gateway_api::ipv4_answers(&answer)
            .into_iter()
            .any(|ip| policy.allows_tcp(SocketAddrV4::new(ip, 443)))
            .then(|| start.elapsed().as_millis())
    })
    .await
    .ok()
    .flatten();
    Timing {
        provider,
        elapsed_ms,
    }
}

pub(crate) async fn compare_dns<F: Future<Output = Result<(), crate::Error>>>(
    transport: &transport::Transport,
    entry: &crate::catalog::Entry,
    policy: &Policy,
    ensure_current: impl Fn() -> F,
) -> Result<Vec<Timing>, crate::Error> {
    use gateway_api::Protocol::{Doh, Dot};
    let probe = |protocol, host: &str, ip| {
        measure_dns(
            transport,
            entry,
            policy,
            gateway_api::Provider {
                protocol,
                tls_name: host.into(),
                addresses: vec![Ipv4Addr::from(ip)],
            },
        )
    };
    let mut results = Vec::new();
    // Two batches keep a slow server from starving the other candidates.
    for (yandex, cloudflare, google) in [
        ([77, 88, 8, 8], [1, 1, 1, 1], [8, 8, 8, 8]),
        ([77, 88, 8, 1], [1, 0, 0, 1], [8, 8, 4, 4]),
    ] {
        let (a, b, c) = tokio::join!(
            probe(Dot, "common.dot.dns.yandex.net", yandex),
            probe(Doh, "cloudflare-dns.com", cloudflare),
            probe(Doh, "dns.google", google),
        );
        // Reject stale credentials before opening the next batch or returning results.
        ensure_current().await?;
        results.extend([a, b, c]);
    }
    results.sort_by_key(|r| r.elapsed_ms.unwrap_or(u128::MAX));
    Ok(results)
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    Dns,
    Groups { ordinary: bool, smart: bool },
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

// No resolver override for diagnostics. Both questions use the same matcher as a device.
fn split_questions(rules: &gateway_api::DnsRules) -> Result<(Vec<u8>, Vec<u8>), Failure> {
    if uses_provider(rules, QUERY).map_err(|_| Failure::Dns)? {
        // A protected Cloudflare name must never go to the ordinary group.
        // The root NS question cannot match a configured domain.
        let root = [&QUERY[..12], b"\0\0\x02\0\x01"].concat();
        return Ok((root, QUERY.to_vec()));
    }
    let mut protected = QUERY[..12].to_vec();
    for label in rules.domains.first().ok_or(Failure::Dns)?.split('.') {
        protected.push(label.len() as u8);
        protected.extend_from_slice(label.as_bytes());
    }
    protected.extend_from_slice(b"\0\0\x01\0\x01");
    Ok((QUERY.to_vec(), protected))
}

async fn lookup(route: &CheckRoute, question: &[u8]) -> bool {
    let Ok(mut dns) = Resolver::new(route.transport.clone(), route.entry.clone(), &route.policy)
    else {
        return false;
    };
    let Ok(reply) = Box::pin(dns.query(question)).await else {
        return false;
    };
    if question == QUERY {
        return has_ipv4_answer(&reply, *TARGET.ip());
    }
    // A matched, complete reply with an answer. This is not a DNS leak test.
    reply[2] & 2 == 0 && reply[3] & 15 == 0 && reply[6..8] != [0, 0]
}

pub(crate) async fn bounded_check(
    slot: &Semaphore,
    expiry: Instant,
    work: impl Future<Output = (u16, Value)>,
) -> (u16, Value) {
    let start = Instant::now();
    if expiry <= start {
        return (403, json!({"error":"Request rejected."}));
    }
    let Ok(_permit) = slot.try_acquire() else {
        return (429, json!({"error":"Internet check already running."}));
    };
    let deadline = expiry.min(start + Duration::from_secs(15));
    // Tokio polls the work first, including when the timer is already ready.
    match timeout_at(deadline, work).await {
        Ok(reply) if Instant::now() < deadline => reply,
        _ if deadline == expiry => (403, json!({"error":"Request rejected."})),
        _ => (504, json!({"error":"Internet check timed out."})),
    }
}

pub(crate) fn check_result(
    mut body: Value,
    upstream: String,
    start: Instant,
    split: bool,
    outcome: Result<Ipv4Addr, Failure>,
) -> (u16, Value) {
    body["upstream"] = json!(upstream);
    body["elapsed_ms"] = json!(start.elapsed().as_millis());
    if split {
        let (ordinary, smart) = match &outcome {
            Err(Failure::Groups { ordinary, smart }) => (*ordinary, *smart),
            Err(Failure::Dns) => (false, false),
            _ => (true, true),
        };
        body["groups"] = json!({"ordinary":ordinary, "smart":smart});
    }
    body["result"] = match outcome {
        Ok(ip) => {
            body["exit_ip"] = json!(ip);
            json!("passed")
        }
        Err(Failure::Dns | Failure::Groups { .. }) => json!("dns"),
        Err(Failure::Https) => json!("https"),
        Err(Failure::ExitIp) => json!("exit_ip"),
    };
    (200, body)
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProfileCheck {
    pub generation: String,
    pub profile: String,
}

pub(crate) async fn check_profile(
    owner: &crate::operations::Owner,
    command: ProfileCheck,
    expiry: Instant,
) -> (u16, Value) {
    let start = Instant::now();
    let changed = || (409, json!({"error":"Route changed."}));
    let current = || owner.profile_check(command.generation.clone(), command.profile.clone());
    let route = match current().await {
        Ok(route) => route,
        Err(crate::Error::InvalidGeneration) => return changed(),
        Err(_) => return (503, json!({"error":"Profile unavailable."})),
    };
    let mut retired = route.paused.clone();
    let outcome = tokio::select! {
        biased;
        _ = retired.changed() => return changed(),
        outcome = probe(&route) => outcome,
    };
    // A health update may have changed the first choice without a catalog write.
    let Ok(latest) = current().await else {
        return changed();
    };
    if latest.entry != route.entry || !matches!(retired.has_changed(), Ok(false)) {
        return changed();
    }
    check_result(
        json!({
            "generation": route.id,
            "profile": command.profile,
            "session_remaining_secs": expiry.saturating_duration_since(start).as_secs()
        }),
        route.entry.name.clone(),
        start,
        route.entry.dns.mode == DnsMode::Split,
        outcome,
    )
}

pub(crate) async fn probe(route: &CheckRoute) -> Result<Ipv4Addr, Failure> {
    if route.entry.dns.mode == DnsMode::Split {
        let (normal, protected) = split_questions(&route.entry.dns)?;
        // Leave time for the trace and the final admission check.
        let check = async |wire: &[u8]| {
            tokio::time::timeout(std::time::Duration::from_secs(8), lookup(route, wire))
                .await
                .unwrap_or(false)
        };
        let (ordinary, smart) = tokio::join!(check(&normal), check(&protected));
        if !ordinary || !smart {
            return Err(Failure::Groups { ordinary, smart });
        }
    } else if !lookup(route, QUERY).await {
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

    #[tokio::test]
    async fn resolver_comparison_sends_authenticated_queries_and_ranks_only_valid_answers() {
        within(async {
            let f = Fixture::new().await;
            let transport = f.ca.transport();
            let policy =
                Policy::deployment("9.9.9.9:51821".parse().unwrap(), "9.9.9.9/32").unwrap();
            let server = async {
                for _ in 0..6 {
                    let mut outer = f.proxy().await;
                    let request = head(&mut outer).await;
                    assert!(authenticated(&request));
                    if !request.starts_with("CONNECT 77.88.8.8:853 ") {
                        outer
                            .write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n")
                            .await
                            .unwrap();
                        continue;
                    }
                    outer.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
                    outer.flush().await.unwrap();
                    let mut tls =
                        f.ca.server("common.dot.dns.yandex.net")
                            .accept(outer)
                            .await
                            .unwrap();
                    let mut query = vec![0; tls.read_u16().await.unwrap() as usize];
                    tls.read_exact(&mut query).await.unwrap();
                    assert_eq!(query, SAMPLE);
                    query[2] = 0x81;
                    query[7] = 1;
                    query.extend_from_slice(&answer()[QUESTION.len()..]);
                    tls.write_u16(query.len() as u16).await.unwrap();
                    tls.write_all(&query).await.unwrap();
                    tls.flush().await.unwrap();
                }
            };
            let (rows, ()) = tokio::join!(
                compare_dns(&transport, &f.entry, &policy, || std::future::ready(Ok(()))),
                server
            );
            let rows = rows.unwrap();
            assert_eq!(rows.len(), 6);
            assert_eq!(rows[0].provider.addresses, [Ipv4Addr::new(77, 88, 8, 8)]);
            assert!(rows[0].elapsed_ms.is_some());
            assert!(rows[1..].iter().all(|row| row.elapsed_ms.is_none()));
            assert!(f.entry.dns.is_default());
        })
        .await;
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
        dns_reply(f, connect(f).await, reply).await;
    }

    async fn dns_reply(f: &Fixture, outer: TlsStream<TcpStream>, reply: &[u8]) {
        let mut dns =
            f.ca.server("cloudflare-dns.com")
                .accept(outer)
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

    #[tokio::test]
    async fn split_dns_check_distinguishes_smart_failure_without_trace_or_fallback() {
        within(async {
            let mut f = Fixture::new().await;
            std::sync::Arc::make_mut(&mut f.entry).dns = serde_json::from_value(serde_json::json!({
                "mode":"split", "domains":["example.org"], "block_dot":true,
                "provider":{"protocol":"dot","addresses":["8.8.8.8"],"tls_name":"resolver.example.org"}
            })).unwrap();
            let (_active,paused) = watch::channel(());
            let route = CheckRoute {
                id:"1".into(),entry:f.entry.clone(),transport:f.ca.transport(),
                policy:Policy::deployment("9.9.9.9:51821".parse().unwrap(),"9.9.9.9/32").unwrap(),paused,
            };
            let serve = async || {
                let mut outer=f.proxy().await;
                let request=head(&mut outer).await;
                assert!(authenticated(&request));
                if request.starts_with("CONNECT 1.1.1.1:443 ") {
                    outer.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
                    outer.flush().await.unwrap();
                    dns_reply(&f,outer,&answer()).await;
                } else {
                    assert!(request.starts_with("CONNECT 8.8.8.8:853 "));
                    outer.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n").await.unwrap();
                    outer.flush().await.unwrap();
                }
            };
            let (outcome,(),())=tokio::join!(probe(&route),serve(),serve());
            assert_eq!(outcome,Err(Failure::Groups{ordinary:true,smart:false}));
            f.no_extra_connections().await;
        }).await;
    }

    #[test]
    fn split_dns_diagnostics_follow_the_policy_even_when_the_check_name_is_protected() {
        for suffix in ["example.org", "one.one.one", "one.one.one.one"] {
            let rules = gateway_api::DnsRules {
                mode: DnsMode::Split,
                domains: vec![suffix.into()],
                ..Default::default()
            };
            let (ordinary, smart) = split_questions(&rules).unwrap();
            assert!(!uses_provider(&rules, &ordinary).unwrap());
            assert!(uses_provider(&rules, &smart).unwrap());
            assert!(ordinary == QUERY || smart == QUERY);
        }
    }
}
