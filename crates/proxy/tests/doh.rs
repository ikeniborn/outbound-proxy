#[allow(dead_code)]
mod support;

use gateway_api::{dns_question, has_ipv4_answer, matches_question, Policy};
use proxy::{doh::Resolver, Error};
use support::{authenticated, head, within, Ca, Fixture};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use tokio_rustls::server::TlsStream;

const QUERY: &[u8] = b"\x00\x17\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01a\x00\x00\x01\x00\x01";
const HOST: &str = "cloudflare-dns.com";
const MEDIA: &str = "application/dns-message";

fn answer() -> Vec<u8> {
    let mut reply = QUERY.to_vec();
    reply[2] = 0x81;
    reply[7] = 1;
    reply.extend_from_slice(b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x0a\x00\x00\x01");
    reply
}

#[test]
fn one_standard_question_must_match_the_whole_validated_reply() {
    assert_eq!(dns_question(QUERY), Some(&QUERY[12..]));
    let mut reply = QUERY.to_vec();
    reply[2] = 0x81;
    assert!(matches_question(QUERY, &reply));
    assert!(matches_question(QUERY, &answer()));
    for (offset, mask) in [
        (1, 1),
        (2, 0x80),
        (2, 8),
        (3, 0x40),
        (5, 1),
        (7, 1),
        (9, 1),
        (11, 1),
        (13, 1),
        (16, 1),
        (18, 1),
        (20, 1),
        (30, 1),
    ] {
        let mut bad = answer();
        bad[offset] ^= mask;
        assert!(!matches_question(QUERY, &bad), "offset {offset}");
    }
    for end in 0..answer().len() {
        assert!(!matches_question(QUERY, &answer()[..end]));
    }
    for offset in [0, 4, 13, 15, 19, 20, 255] {
        let mut bad = answer();
        bad[20] = offset;
        assert!(!matches_question(QUERY, &bad));
    }
    for (offset, value) in [
        (2, 0x81),
        (2, 8),
        (2, 2),
        (3, 1),
        (3, 0x40),
        (5, 2),
        (7, 1),
        (9, 1),
        (11, 1),
        (12, 0xc0),
        (12, 64),
    ] {
        let mut bad = QUERY.to_vec();
        bad[offset] = value;
        assert!(dns_question(&bad).is_none());
    }
    assert!(dns_question(&[QUERY, &[0]].concat()).is_none());
}

#[test]
fn positive_ipv4_answers_require_the_question_owner_and_answer_section() {
    let ip = "10.0.0.1".parse().unwrap();
    let mut reply = answer();
    assert!(has_ipv4_answer(&reply, ip));
    assert!(!has_ipv4_answer(&reply, "10.0.0.2".parse().unwrap()));
    for offset in [9, 11] {
        reply[7] = 0;
        reply[offset] = 1;
        assert!(matches_question(QUERY, &reply));
        assert!(!has_ipv4_answer(&reply, ip));
        reply[offset] = 0;
    }
    for (offset, value) in [(2, 0x83), (3, 3), (20, 14), (24, 3)] {
        let mut bad = answer();
        bad[offset] = value;
        assert!(matches_question(QUERY, &bad));
        assert!(!has_ipv4_answer(&bad, ip));
    }

    let mut reply = answer();
    reply.splice(19..21, *b"\x01A\0");
    assert!(has_ipv4_answer(&reply, ip));
    reply[20] = b'b';
    assert!(!has_ipv4_answer(&reply, ip));
    reply[7] = 2;
    reply.extend_from_slice(&answer()[19..]);
    assert!(has_ipv4_answer(&reply, ip));
    reply[20] = b'a';
    reply[35] = 2;
    reply[37] = 19;
    assert!(has_ipv4_answer(&reply, ip));
    reply[11] = 1;
    reply.extend_from_slice(b"\0\0\x29\x04\xd0\x01\0\0\0\0\0");
    assert!(matches_question(QUERY, &reply));
    assert!(!has_ipv4_answer(&reply, ip));
}

#[test]
fn compression_into_prior_cname_and_edns_are_bounded() {
    let mut query = QUERY.to_vec();
    query[11] = 1;
    query.extend_from_slice(b"\x00\x00\x29\x04\xd0\x00\x00\x80\x00\x00\x00");
    assert_eq!(dns_question(&query), Some(&QUERY[12..]));
    *query.last_mut().unwrap() = 1;
    assert!(dns_question(&query).is_none());
    let mut reply = answer();
    reply.truncate(19);
    reply[7] = 2;
    reply.extend_from_slice(b"\xc0\x0c\x00\x05\x00\x01\x00\x00\x00\x3c\x00\x04\x01b\xc0\x0c");
    reply.extend_from_slice(b"\xc0\x1f\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x0a\x00\x00\x01");
    assert!(matches_question(QUERY, &reply));
    reply[34] = 31;
    assert!(!matches_question(QUERY, &reply));
    let mut query = QUERY[..12].to_vec();
    for _ in 0..4 {
        query.push(63);
        query.extend([b'a'; 63]);
    }
    query.extend_from_slice(&QUERY[14..]);
    assert!(dns_question(&query).is_none());
}

type Tunnel = TlsStream<TcpStream>;
type Inner = TlsStream<Tunnel>;

fn resolver(f: &Fixture) -> Resolver {
    let policy = Policy::deployment("9.9.9.9:51821".parse().unwrap(), "9.9.9.9/32").unwrap();
    Resolver::new(f.ca.transport(), f.entry.clone(), &policy).unwrap()
}

async fn connect(f: &Fixture) -> Tunnel {
    let mut upstream = f.proxy().await;
    let headers = head(&mut upstream).await;
    assert!(headers.starts_with("CONNECT 1.1.1.1:443 HTTP/1.1\r\n"));
    assert!(authenticated(&headers));
    assert_eq!(headers.lines().count(), 4);
    upstream
        .write_all(b"HTTP/1.1 200 OK\r\n\r\n")
        .await
        .unwrap();
    upstream.flush().await.unwrap();
    upstream
}

async fn accept(f: &Fixture) -> Inner {
    let tls = f.ca.server(HOST).accept(connect(f).await).await.unwrap();
    assert_eq!(tls.get_ref().1.server_name(), Some(HOST));
    tls
}

async fn request(inner: &mut Inner) {
    let headers = head(inner).await.to_ascii_lowercase();
    assert!(headers.starts_with("post /dns-query http/1.1\r\n"));
    for header in [
        "host: cloudflare-dns.com",
        "content-type: application/dns-message",
        "accept: application/dns-message",
        "content-length: 19",
    ] {
        assert!(headers.lines().any(|line| line == header));
    }
    assert!(!headers.contains("authorization"));
    let mut bytes = vec![0; QUERY.len()];
    inner.read_exact(&mut bytes).await.unwrap();
    assert_eq!(bytes, QUERY);
}

async fn send(inner: &mut Inner, status: u16, media: &str, framing: &str, body: &[u8]) {
    let headers = format!("HTTP/1.1 {status} Test\r\nContent-Type: {media}\r\n{framing}\r\n\r\n");
    inner.write_all(headers.as_bytes()).await.unwrap();
    inner.write_all(body).await.unwrap();
    inner.flush().await.unwrap();
}

#[tokio::test]
async fn reuse_verified_http_connection_and_check_destinations_independently() {
    within(async {
        let f = Fixture::new().await;
        let mut resolver = resolver(&f);
        let client = async {
            for i in 0..2 {
                assert_eq!(resolver.query(QUERY).await, Ok(answer()), "request {i}");
            }
        };
        let server = async {
            let mut inner = accept(&f).await;
            for _ in 0..2 {
                request(&mut inner).await;
                send(&mut inner, 200, MEDIA, "Content-Length: 35", &answer()).await;
            }
        };
        tokio::join!(client, server);
        f.no_extra_connections().await;
    })
    .await;
}

#[tokio::test]
async fn deployment_exclusion_and_invalid_queries_never_open_a_tunnel() {
    let f = Fixture::new().await;
    let policy =
        Policy::deployment("9.9.9.9:51821".parse().unwrap(), "9.9.9.9/32,1.1.1.0/24").unwrap();
    assert!(Resolver::new(f.ca.transport(), f.entry.clone(), &policy).is_err());
    let mut resolver = resolver(&f);
    assert_eq!(resolver.query(&answer()).await, Err(Error::Upstream));
    assert_eq!(resolver.query(&vec![0; 65536]).await, Err(Error::Upstream));
    f.no_extra_connections().await;
}

#[tokio::test]
async fn reject_resolver_name_and_ca_mismatch_without_retry() {
    for trusted in [false, true] {
        within(async {
            let f = Fixture::new().await;
            let mut resolver = resolver(&f);
            let server = async {
                let acceptor = if trusted {
                    f.ca.server("wrong.example")
                } else {
                    Ca::new().server(HOST)
                };
                assert!(acceptor.accept(connect(&f).await).await.is_err());
            };
            let (response, ()) = tokio::join!(resolver.query(QUERY), server);
            assert_eq!(response, Err(Error::Upstream));
            f.no_extra_connections().await;
        })
        .await;
    }
}

#[tokio::test]
async fn reject_redirect_wrong_type_wrong_question_and_bad_framing_without_retry() {
    let mut wrong = answer();
    wrong[1] ^= 1;
    for (status, media, framing, body) in [
        (
            302,
            MEDIA,
            "Location: https://example.invalid/\r\nContent-Length: 35",
            answer(),
        ),
        (200, "text/plain", "Content-Length: 35", answer()),
        (
            200,
            MEDIA,
            "Content-Type: text/plain\r\nContent-Length: 35",
            answer(),
        ),
        (200, MEDIA, "Content-Length: 35", wrong),
        (200, MEDIA, "Content-Length: 36", answer()),
        (200, MEDIA, "Content-Length: 65536", vec![]),
        (
            200,
            MEDIA,
            "Transfer-Encoding: chunked",
            [b"10000\r\n".as_slice(), &vec![0; 65536], b"\r\n0\r\n\r\n"].concat(),
        ),
    ] {
        within(async {
            let f = Fixture::new().await;
            let mut resolver = resolver(&f);
            let server = async {
                let mut inner = accept(&f).await;
                request(&mut inner).await;
                send(&mut inner, status, media, framing, &body).await;
                if framing == "Content-Length: 36" {
                    inner.shutdown().await.unwrap();
                }
                assert!(inner.read_u8().await.is_err());
            };
            let (result, ()) = tokio::join!(resolver.query(QUERY), server);
            assert_eq!(result, Err(Error::Upstream));
            f.no_extra_connections().await;
        })
        .await;
    }
}

fn configure(f: &mut Fixture, mode: &str, protocol: &str, addresses: &[&str]) {
    let domains = if mode == "split" {
        vec!["example.org"]
    } else {
        vec![]
    };
    std::sync::Arc::make_mut(&mut f.entry).dns = serde_json::from_value(serde_json::json!({
        "mode":mode,"block_dot":true, "domains":domains,
        "provider":{"protocol":protocol,"tls_name":"resolver.example.org","addresses":addresses}
    }))
    .unwrap();
}

fn question(labels: &[u8]) -> Vec<u8> {
    [&QUERY[..12], labels, &QUERY[14..]].concat()
}

async fn custom_tunnel(f: &Fixture, target: &str) -> Tunnel {
    let mut tls = f.proxy().await;
    let headers = head(&mut tls).await;
    assert!(authenticated(&headers));
    assert!(headers.starts_with(&format!("CONNECT {target} HTTP/1.1\r\n")));
    tls.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
    tls.flush().await.unwrap();
    tls
}

#[tokio::test]
async fn split_dns_routes_wire_labels_and_never_uses_cloudflare_after_a_provider_failure() {
    within(async {
        let mut f = Fixture::new().await;
        configure(&mut f, "split", "dot", &["8.8.8.8", "8.8.4.4"]);
        let mut dns = resolver(&f);
        for labels in [b"\x07example\x03org".as_slice(), b"\x01x\x07ExAmPlE\x03ORG"] {
            let wire = question(labels);
            let mut answer = wire.clone();
            answer[2] = 0x81;
            let server = async {
                for ip in ["8.8.8.8:853", "8.8.4.4:853"] {
                    let stream = custom_tunnel(&f, ip).await;
                    let mut tls =
                        f.ca.server("resolver.example.org")
                            .accept(stream)
                            .await
                            .unwrap();
                    assert_eq!(tls.get_ref().1.server_name(), Some("resolver.example.org"));
                    assert_eq!(tls.read_u16().await.unwrap() as usize, wire.len());
                    let mut data = vec![0; wire.len()];
                    tls.read_exact(&mut data).await.unwrap();
                    assert_eq!(data, wire);
                    let mut response = answer.clone();
                    if ip.starts_with("8.8.8.") || labels[0] == 1 {
                        response[1] ^= 1;
                    }
                    tls.write_u16(response.len() as u16).await.unwrap();
                    tls.write_all(&response).await.unwrap();
                    tls.flush().await.unwrap();
                }
            };
            let (result, ()) = tokio::join!(dns.query(&wire), server);
            if labels[0] == 1 {
                assert!(result.is_err());
            } else {
                assert_eq!(result, Ok(answer));
            }
            f.no_extra_connections().await;
        }
        for labels in [
            b"\x0anotexample\x03org".as_slice(),
            b"\x0bexample.org",
            b"\x07example\x03org\x01x",
        ] {
            let wire = question(labels);
            let mut reply = wire.clone();
            reply[2] = 0x81;
            let server = async {
                let mut tls = accept(&f).await;
                assert!(head(&mut tls).await.starts_with("POST /dns-query "));
                let mut actual = vec![0; wire.len()];
                tls.read_exact(&mut actual).await.unwrap();
                assert_eq!(actual, wire);
                send(
                    &mut tls,
                    200,
                    MEDIA,
                    &format!("Content-Length: {}\r\nConnection: close", reply.len()),
                    &reply,
                )
                .await;
            };
            let (result, ()) = tokio::join!(dns.query(&wire), server);
            assert_eq!(result, Ok(reply));
        }
    })
    .await;
}

#[tokio::test]
async fn custom_dns_requires_the_configured_tls_name_and_an_allowed_numeric_target() {
    within(async {
        let mut f = Fixture::new().await;
        configure(&mut f, "custom", "doh", &["9.9.9.9"]);
        let policy = Policy::deployment("9.9.9.9:51821".parse().unwrap(), "9.9.9.9/32").unwrap();
        assert!(Resolver::new(f.ca.transport(), f.entry.clone(), &policy).is_err());
        for mode in ["smart", "custom"] {
            configure(&mut f, mode, "doh", &["8.8.8.8"]);
            let mut dns = resolver(&f);
            let server = async {
                let stream = custom_tunnel(&f, "8.8.8.8:443").await;
                if mode == "smart" {
                    assert!(f
                        .ca
                        .server("wrong.example.org")
                        .accept(stream)
                        .await
                        .is_err());
                    return;
                }
                let mut tls =
                    f.ca.server("resolver.example.org")
                        .accept(stream)
                        .await
                        .unwrap();
                let headers = head(&mut tls).await.to_ascii_lowercase();
                assert!(headers.contains("host: resolver.example.org\r\n"));
                assert!(!headers.contains("authorization"));
                let mut wire = [0; 19];
                tls.read_exact(&mut wire).await.unwrap();
                assert_eq!(wire, QUERY);
                send(&mut tls, 200, MEDIA, "Content-Length: 35", &answer()).await;
            };
            let (result, ()) = tokio::join!(dns.query(QUERY), server);
            if mode == "smart" {
                assert!(result.is_err());
            } else {
                assert_eq!(result, Ok(answer()));
            }
            f.no_extra_connections().await;
        }
    })
    .await;
}
