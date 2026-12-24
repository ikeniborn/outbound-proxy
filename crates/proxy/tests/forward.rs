mod support;

use proxy::{forward::tunnel_ready, transport::Transport, Error};
use std::time::Duration;
use support::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[test]
fn connect_accepts_only_success_responses() {
    assert!(tunnel_ready(200));
    assert!(tunnel_ready(204));
    for status in [101, 300, 407, 502] {
        assert!(!tunnel_ready(status));
    }
}

#[tokio::test]
async fn large_post_streams_once_and_preserves_origin_authorization() {
    within(async {
        let f = Fixture::new().await;
        let origin = listener().await;
        let target = f.direct.local_addr().unwrap();
        let (mut client, session) = f.session().await;
        let request = format!("POST http://{target}/app?x=3 HTTP/1.1\r\nHost: stale.invalid\r\nContent-Length: 4194304\r\nAuthorization: Bearer origin-only\r\nProxy-Authorization: Basic client-secret\r\nProxy-Connection: keep-alive\r\nConnection: x-local, keep-alive\r\nX-Local: private\r\nKeep-Alive: timeout=42\r\n\r\n");
        client.write_all(request.as_bytes()).await.unwrap();
        let block = [0x51u8; 16384];
        client.write_all(&block).await.unwrap();
        let mut proxy = f.proxy().await;
        let headers = head(&mut proxy).await;
        assert!(headers.starts_with(&format!("POST http://{target}/app?x=3 HTTP/1.1\r\n")));
        assert!(authenticated(&headers));
        let lower = headers.to_ascii_lowercase();
        assert!(lower.contains(&format!("\r\nhost: {target}\r\n")));
        assert!(lower.contains("content-length: 4194304"));
        for private in ["client-secret", "x-local", "keep-alive", "proxy-connection", "stale.invalid"] {
            assert!(!lower.contains(private));
        }
        let mut upstream = tokio::net::TcpStream::connect(origin.local_addr().unwrap()).await.unwrap();
        let (mut server, _) = origin.accept().await.unwrap();
        // The controlled proxy consumes its own credentials before contacting the origin.
        for line in headers.split_inclusive("\r\n") {
            if !line.to_ascii_lowercase().starts_with("proxy-authorization:") {
                upstream.write_all(line.as_bytes()).await.unwrap();
            }
        }
        let received = head(&mut server).await;
        assert!(received.contains("Bearer origin-only"));
        assert!(!received.to_ascii_lowercase().contains("proxy-authorization"));
        let mut data = [0u8; 16384];
        // Waiting for this block before sending the rest detects full-body buffering.
        proxy.read_exact(&mut data).await.unwrap();
        assert!(data == block);
        tokio::join!(
            async {
                for _ in 1..256 {
                    client.write_all(&block).await.unwrap();
                }
            },
            async {
                upstream.write_all(&data).await.unwrap();
                for _ in 1..256 {
                    proxy.read_exact(&mut data).await.unwrap();
                    upstream.write_all(&data).await.unwrap();
                }
            },
            async {
                let mut buf = [0; 16384];
                for _ in 0..256 {
                    server.read_exact(&mut buf).await.unwrap();
                    assert!(buf == block);
                }
            },
        );
        proxy.write_all(b"HTTP/1.1 201 Created\r\nContent-Length: 4\r\nConnection: x-private\r\nX-Private: secret\r\nProxy-Authorization: never\r\nLocation: /ok\r\n\r\nok").await.unwrap();
        proxy.flush().await.unwrap();
        let response = head(&mut client).await.to_ascii_lowercase();
        assert!(response.starts_with("http/1.1 201"));
        assert!(response.contains("location: /ok"));
        assert!(!response.contains("x-private") && !response.contains("proxy-authorization"));
        let mut buf = [0; 2];
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ok");
        proxy.write_all(b"!!").await.unwrap();
        proxy.flush().await.unwrap();
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"!!");
        session.await.unwrap();
        f.no_extra_connections().await;
    }).await;
}

#[tokio::test]
async fn connect_carries_buffered_bytes_in_both_directions_and_preserves_half_close() {
    within(async {
        for status in [200, 204] {
            let f = Fixture::new().await;
            let (mut client, session) = f.session().await;
            client
                .write_all(format!("{}early", f.connect()).as_bytes())
                .await
                .unwrap();
            let mut upstream = f.proxy().await;
            let headers = head(&mut upstream).await;
            assert!(headers.starts_with(&format!(
                "CONNECT {} HTTP/1.1\r\n",
                f.direct.local_addr().unwrap()
            )));
            assert!(authenticated(&headers) && !headers.contains("client-secret"));
            upstream
                .write_all(format!("HTTP/1.1 {status} OK\r\n\r\nfirst").as_bytes())
                .await
                .unwrap();
            upstream.flush().await.unwrap();
            assert!(head(&mut client)
                .await
                .starts_with(&format!("HTTP/1.1 {status} ")));
            let mut bytes = [0; 5];
            client.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"first");
            upstream.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"early");
            client.shutdown().await.unwrap();
            assert_eq!(upstream.read(&mut bytes).await.unwrap(), 0);
            upstream.write_all(b"final").await.unwrap();
            upstream.shutdown().await.unwrap();
            client.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"final");
            session.await.unwrap();
            f.no_extra_connections().await;
        }
    })
    .await;
}

#[tokio::test]
async fn refuses_ambiguous_framing_invalid_targets_and_oversized_headers_before_dial() {
    within(async {
        let f = Fixture::new().await;
        let addr = f.direct.local_addr().unwrap();
        let base = format!("POST http://{addr}/ HTTP/1.1\r\nHost: {addr}\r\n");
        let mut bad = vec![
            format!("GET http://{addr}/ HTTP/1.1\r\n"),
            format!("GET http://{addr}/ HTTP/1.1\r\nHost: user@bad.invalid\r\n"),
            format!("GET http://{addr}/ HTTP/1.1\r\nHost: malformed host\r\n"),
            format!("GET http://{addr}/ HTTP/1.1\r\nHost: bad.invalid:bogus\r\n"),
            format!("CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 1\r\n"),
            format!("CONNECT http://{addr} HTTP/1.1\r\nHost: {addr}\r\n"),
            format!("GET http://user@{addr}/ HTTP/1.1\r\nHost: {addr}\r\n"),
            format!("GET https://{addr}/ HTTP/1.1\r\nHost: {addr}\r\n"),
            format!("GET http://{addr}/ HTTP/1.1\nHost: {addr}\n"),
            format!("{base}X-Huge: {}\r\n", "a".repeat(34_000)),
        ];
        for field in [
            "Content-Length: 1\r\nTransfer-Encoding: chunked",
            "transfer-encoding: chunked\r\ncontent-length: 1",
            "Content-Length: 0\r\nContent-Length: 0",
            "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked",
            "Transfer-Encoding: gzip, chunked",
            "Transfer-Encoding: chunked, chunked",
            "Content-Length: 1, 2",
            "Connection: Content-Length\r\nContent-Length: 1",
            "Host: other.invalid",
            "Content-Length : 1",
        ] {
            bad.push(format!("{base}{field}\r\n"));
        }
        for request in bad {
            let (mut client, session) = f.session().await;
            client
                .write_all(format!("{request}\r\n").as_bytes())
                .await
                .unwrap();
            let mut response = Vec::new();
            tokio::select! {
                _ = client.read_to_end(&mut response) => {},
                _ = f.upstream.accept() => panic!("upstream connected for an invalid request"),
            }
            assert!(response.starts_with(b"HTTP/1.1 4"));
            session.await.unwrap();
        }
        f.no_extra_connections().await;
    })
    .await;
}

#[tokio::test]
async fn refusal_is_returned_without_opening_a_tunnel_or_leaking_credentials() {
    within(async {
        let f = Fixture::new().await;
        let (mut client, session) = f.session().await;
        client.write_all(format!("{}early", f.connect()).as_bytes()).await.unwrap();
        let mut upstream = f.proxy().await;
        assert!(authenticated(&head(&mut upstream).await));
        upstream.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=private\r\nContent-Length: 6\r\n\r\nsecret").await.unwrap();
        upstream.flush().await.unwrap();
        let mut reply = String::new();
        client.read_to_string(&mut reply).await.unwrap();
        assert!(reply.starts_with("HTTP/1.1 407 "));
        assert!(!reply.contains("secret") && !reply.contains("private"));
        session.await.unwrap();
        assert!(upstream.read_u8().await.is_err());
        f.no_extra_connections().await;
    }).await;
}

#[tokio::test]
async fn cert_or_name_failure_never_receives_authentication_and_cannot_bypass() {
    within(async {
        let f = Fixture::new().await;
        for server in [Ca::new().server("localhost"), f.ca.server("wrong.invalid")] {
            let (mut client, session) = f.session().await;
            client.write_all(f.connect().as_bytes()).await.unwrap();
            let (raw, _) = f.upstream.accept().await.unwrap();
            assert!(server.accept(raw).await.is_err());
            let mut response = String::new();
            client.read_to_string(&mut response).await.unwrap();
            assert!(response.starts_with("HTTP/1.1 502"));
            assert!(!response.contains("fixture") && !response.contains("client-secret"));
            session.await.unwrap();
            f.no_extra_connections().await;
        }
    })
    .await;
}

#[test]
fn rejects_empty_and_malformed_roots() {
    assert!(Transport::from_pem(b"").is_err());
    let mut pem = Ca::new().pem;
    pem.push_str("-----BEGIN CERTIFICATE-----\naW52YWxpZA==\n-----END CERTIFICATE-----\n");
    assert!(Transport::from_pem(pem.as_bytes()).is_err());
}

#[tokio::test]
async fn probe_needs_both_verified_tls_hops_and_exact_200_statuses() {
    within(async {
        for (outer, inner, origin_name, success) in [
            (200, 200, "example.com", true),
            (200, 204, "example.com", false),
            (200, 200, "wrong.invalid", false),
            (204, 200, "example.com", false),
            (407, 200, "example.com", false),
        ] {
            let f = Fixture::new().await;
            let ca = f.ca.transport();
            let proxy = async {
                let mut stream = f.proxy().await;
                let headers = head(&mut stream).await;
                assert!(authenticated(&headers));
                assert!(headers.starts_with("CONNECT example.com:443 HTTP/1.1\r\n"));
                stream
                    .write_all(format!("HTTP/1.1 {outer} status\r\n\r\n").as_bytes())
                    .await
                    .unwrap();
                stream.flush().await.unwrap();
                if outer != 200 {
                    assert!(stream.read_u8().await.is_err());
                    return;
                }
                let origin = f.ca.server(origin_name).accept(stream).await;
                if origin_name != "example.com" {
                    assert!(origin.is_err());
                    return;
                }
                let mut origin = origin.unwrap();
                assert_eq!(origin.get_ref().1.server_name(), Some("example.com"));
                let request = head(&mut origin).await;
                assert!(request.starts_with("GET / HTTP/1.1\r\n"));
                assert!(request
                    .to_ascii_lowercase()
                    .contains("\r\nhost: example.com\r\n"));
                assert!(!request.to_ascii_lowercase().contains("authorization"));
                origin
                    .write_all(
                        format!("HTTP/1.1 {inner} OK\r\nContent-Length: 2\r\n\r\nok").as_bytes(),
                    )
                    .await
                    .unwrap();
                origin.flush().await.unwrap();
            };
            let (result, ()) = tokio::join!(ca.probe(&f.entry), proxy);
            assert_eq!(result.is_ok(), success);
            f.no_extra_connections().await;
        }
    })
    .await;
}

#[tokio::test]
async fn measurement_accepts_204_and_excludes_tls_time() {
    within(async {
        let f = Fixture::new().await;
        let tls = f.ca.transport();
        let tcp = tokio::net::TcpStream::connect(f.upstream.local_addr().unwrap())
            .await
            .unwrap();
        let proxy = async {
            let (socket, _) = f.upstream.accept().await.unwrap();
            assert_ne!(socket.peek(&mut [0]).await.unwrap(), 0);
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(2)).await;
            tokio::time::resume();
            let mut stream = f.ca.server("localhost").accept(socket).await.unwrap();
            assert!(authenticated(&head(&mut stream).await));
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(1)).await;
            tokio::time::resume();
            stream.write_all(b"HTTP/1.1 204 OK\r\n\r\n").await.unwrap();
            stream.flush().await.unwrap();
        };
        let (elapsed, ()) = tokio::join!(tls.measure_connect(&f.entry, tcp), proxy);
        let elapsed = elapsed.unwrap();
        assert!(elapsed >= Duration::from_secs(1));
        assert!(elapsed < Duration::from_secs(3));
    })
    .await;
}

#[tokio::test]
async fn timeout_and_disconnect_cancel_pending_setup() {
    within(async {
        let f = Fixture::new().await;
        let (mut client, session) = f.session().await;
        client.write_all(f.connect().as_bytes()).await.unwrap();
        let (mut upstream, _) = f.upstream.accept().await.unwrap();
        assert_eq!(upstream.read_u8().await.unwrap(), 22);
        drop(client);
        session.await.unwrap();
        let _ = upstream.read_to_end(&mut vec![]).await;
        f.no_extra_connections().await;
    })
    .await;

    let f = Fixture::new().await;
    let (mut client, session) = f.session().await;
    client.write_all(f.connect().as_bytes()).await.unwrap();
    let mut upstream = within(f.proxy()).await;
    within(head(&mut upstream)).await;
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(16)).await;
    tokio::time::resume();
    assert!(within(head(&mut client)).await.starts_with("HTTP/1.1 504"));
    within(session).await.unwrap();
    f.no_extra_connections().await;
}

#[tokio::test]
async fn tunnel_occupies_a_slot_until_shutdown_and_then_capacity_recovers() {
    within(async {
        let f = Fixture::new().await;
        let (mut client, session) = f.session().await;
        client.write_all(f.connect().as_bytes()).await.unwrap();
        let mut upstream = f.proxy().await;
        head(&mut upstream).await;
        upstream
            .write_all(b"HTTP/1.1 200 OK\r\n\r\n")
            .await
            .unwrap();
        upstream.flush().await.unwrap();
        head(&mut client).await;
        let mut occupied = Vec::new();
        for _ in 0..99 {
            let (_peer, socket) = pair().await;
            occupied.push(
                f.frontend
                    .admit(socket, f.entry.clone(), f.ca.transport())
                    .unwrap(),
            );
        }
        let (_peer, socket) = pair().await;
        let refused = f.frontend.admit(socket, f.entry.clone(), f.ca.transport());
        let Some(socket) = refused.err() else {
            panic!("exceeded frontend limit")
        };
        session.abort();
        assert!(session.await.unwrap_err().is_cancelled());
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        assert!(upstream.read_u8().await.is_err());
        assert!(f
            .frontend
            .admit(socket, f.entry.clone(), f.ca.transport())
            .is_ok());
    })
    .await;
}

#[tokio::test]
async fn idle_tunnel_deadline_resets_on_io() {
    let f = Fixture::new().await;
    let (mut client, session) = f.session().await;
    client.write_all(f.connect().as_bytes()).await.unwrap();
    let mut upstream = within(f.proxy()).await;
    within(head(&mut upstream)).await;
    upstream
        .write_all(b"HTTP/1.1 200 OK\r\n\r\n")
        .await
        .unwrap();
    upstream.flush().await.unwrap();
    within(head(&mut client)).await;
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(590)).await;
    tokio::time::resume();
    client.write_all(b"1").await.unwrap();
    assert_eq!(within(upstream.read_u8()).await.unwrap(), b'1');
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(590)).await;
    tokio::time::resume();
    assert!(!session.is_finished());
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(11)).await;
    tokio::time::resume();
    within(session).await.unwrap();
}

#[tokio::test]
async fn active_probe_crosses_the_admitted_frontend_and_never_authenticates_the_origin() {
    within(async {
        let f = Fixture::new().await;
        let local = listener().await;
        let transport = f.ca.transport();
        let relay = async {
            let (socket, _) = local.accept().await.unwrap();
            f.frontend
                .admit(socket, f.entry.clone(), transport.clone())
                .unwrap()
                .await;
        };
        let proxy = async {
            let mut upstream = f.proxy().await;
            let headers = head(&mut upstream).await;
            assert!(headers.starts_with("CONNECT example.com:443 HTTP/1.1\r\n"));
            assert!(authenticated(&headers));
            upstream
                .write_all(b"HTTP/1.1 200 OK\r\n\r\n")
                .await
                .unwrap();
            upstream.flush().await.unwrap();
            let mut origin = f.ca.server("example.com").accept(upstream).await.unwrap();
            let request = head(&mut origin).await;
            assert!(request.starts_with("GET / HTTP/1.1\r\n"));
            assert!(!request.to_ascii_lowercase().contains("authorization"));
            origin
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
            origin.shutdown().await.unwrap();
        };
        let (result, (), ()) = tokio::join!(
            transport.probe_via(local.local_addr().unwrap()),
            relay,
            proxy
        );
        result.unwrap();
        f.no_extra_connections().await;
    })
    .await;
}

#[tokio::test]
async fn chunked_body_is_reframed_and_drops_proxy_trailers() {
    within(async {
        let f = Fixture::new().await;
        let addr = f.direct.local_addr().unwrap();
        let (mut client, session) = f.session().await;
        let request = format!("POST http://{addr}/ HTTP/1.1\r\nHost: {addr}\r\nTransfer-Encoding: chunked\r\nTrailer: Proxy-Authorization\r\n\r\n3;foo=bar\r\nabc\r\n0\r\nProxy-Authorization: Basic private\r\n\r\n");
        client.write_all(request.as_bytes()).await.unwrap();
        let mut upstream = f.proxy().await;
        let headers = head(&mut upstream).await;
        assert!(authenticated(&headers));
        let headers = headers.to_ascii_lowercase();
        assert!(headers.contains("transfer-encoding: chunked"));
        assert!(!headers.contains("trailer:") && !headers.contains("content-length:"));
        let body = head(&mut upstream).await;
        assert!(body == "3\r\nabc\r\n0\r\n\r\n");
        upstream.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nxyz\r\n0\r\n\r\n").await.unwrap();
        upstream.flush().await.unwrap();
        assert!(head(&mut client).await.to_ascii_lowercase().contains("transfer-encoding: chunked"));
        assert!(head(&mut client).await == "3\r\nxyz\r\n0\r\n\r\n");
        session.await.unwrap();
        f.no_extra_connections().await;
    }).await;
}

#[tokio::test]
async fn dropped_upstream_after_post_is_not_replayed() {
    within(async {
        let f = Fixture::new().await;
        let addr = f.direct.local_addr().unwrap();
        let (mut client, session) = f.session().await;
        client
            .write_all(
                format!(
                    "POST http://{addr}/ HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 4\r\n\r\nonce"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut upstream = f.proxy().await;
        assert!(authenticated(&head(&mut upstream).await));
        let mut data = [0; 4];
        upstream.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"once");
        drop(upstream);
        assert!(head(&mut client).await.starts_with("HTTP/1.1 502"));
        session.await.unwrap();
        f.no_extra_connections().await;
    })
    .await;
}

#[tokio::test]
async fn disconnect_during_response_cancels_the_upstream_http_driver() {
    within(async {
        let f = Fixture::new().await;
        let addr = f.direct.local_addr().unwrap();
        let (mut client, session) = f.session().await;
        client
            .write_all(format!("GET http://{addr}/ HTTP/1.1\r\nHost: {addr}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut upstream = f.proxy().await;
        assert!(authenticated(&head(&mut upstream).await));
        upstream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2048\r\n\r\nx")
            .await
            .unwrap();
        upstream.flush().await.unwrap();
        head(&mut client).await;
        assert_eq!(client.read_u8().await.unwrap(), b'x');
        drop(client);
        session.await.unwrap();
        assert!(upstream.read_u8().await.is_err());
        f.no_extra_connections().await;
    })
    .await;
}

#[tokio::test]
async fn connect_measurement_timeout_is_distinct_from_refusal() {
    for refused in [true, false] {
        let f = Fixture::new().await;
        let tls = f.ca.transport();
        let socket = tokio::net::TcpStream::connect(f.upstream.local_addr().unwrap())
            .await
            .unwrap();
        let entry = f.entry.clone();
        let result = tokio::spawn(async move { tls.measure_connect(&entry, socket).await });
        let mut upstream = within(f.proxy()).await;
        assert!(authenticated(&within(head(&mut upstream)).await));
        if refused {
            upstream
                .write_all(b"HTTP/1.1 407 Refused\r\nContent-Length: 10000\r\n\r\n")
                .await
                .unwrap();
            upstream.flush().await.unwrap();
            assert_eq!(within(result).await.unwrap(), Err(Error::Upstream));
        } else {
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(6)).await;
            tokio::time::resume();
            assert_eq!(within(result).await.unwrap(), Err(Error::Timeout));
        }
    }
}

#[tokio::test]
async fn route_probe_has_one_deadline_for_both_hops() {
    let f = Fixture::new().await;
    let transport = f.ca.transport();
    let entry = f.entry.clone();
    let probe = tokio::spawn(async move { transport.probe(&entry).await });
    let mut upstream = within(f.proxy()).await;
    assert!(authenticated(&within(head(&mut upstream)).await));
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(10)).await;
    tokio::time::resume();
    upstream
        .write_all(b"HTTP/1.1 200 OK\r\n\r\n")
        .await
        .unwrap();
    upstream.flush().await.unwrap();
    assert_eq!(within(upstream.read_u8()).await.unwrap(), 22);
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(6)).await;
    tokio::time::resume();
    assert_eq!(within(probe).await.unwrap(), Err(Error::Timeout));
    f.no_extra_connections().await;
}

#[tokio::test]
async fn rejects_an_oversized_connect_response() {
    within(async {
        let f = Fixture::new().await;
        let (mut client, session) = f.session().await;
        client.write_all(f.connect().as_bytes()).await.unwrap();
        let mut upstream = f.proxy().await;
        assert!(authenticated(&head(&mut upstream).await));
        let reply = format!("HTTP/1.1 200 OK\r\nX-Large: {}\r\n\r\n", "a".repeat(34_000));
        upstream.write_all(reply.as_bytes()).await.unwrap();
        upstream.flush().await.unwrap();
        assert!(head(&mut client).await.starts_with("HTTP/1.1 502"));
        session.await.unwrap();
        f.no_extra_connections().await;
    })
    .await;
}

#[tokio::test]
async fn unsolicited_protocol_upgrade_never_reaches_a_client() {
    within(async {
        let f = Fixture::new().await;
        let addr = f.direct.local_addr().unwrap();
        for request in [f.connect(), format!("GET http://{addr}/ HTTP/1.1\r\nHost: {addr}\r\n\r\n")] {
            let (mut client, session) = f.session().await;
            client.write_all(request.as_bytes()).await.unwrap();
            let mut upstream = f.proxy().await;
            assert!(authenticated(&head(&mut upstream).await));
            upstream.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: other\r\nConnection: Upgrade\r\n\r\nunexpected").await.unwrap();
            upstream.flush().await.unwrap();
            let mut result = String::new();
            client.read_to_string(&mut result).await.unwrap();
            assert!(result.starts_with("HTTP/1.1 502") && !result.contains("unexpected"));
            session.await.unwrap();
            f.no_extra_connections().await;
        }
    }).await;
}

#[tokio::test]
async fn upstream_response_rejects_mixed_lengths_and_unsupported_transfer_codings() {
    within(async {
        let f = Fixture::new().await;
        let addr = f.direct.local_addr().unwrap();
        for fields in [
            "Transfer-Encoding: gzip, chunked",
            "Transfer-Encoding: gzip",
            "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked",
            "Transfer-Encoding: gzip\r\nTransfer-Encoding: chunked",
            "Transfer-Encoding: chunked\r\nContent-Length: 3",
            "Content-Length: 3\r\ntransfer-encoding: chunked",
        ] {
            let (mut client, session) = f.session().await;
            client
                .write_all(
                    format!("GET http://{addr}/ HTTP/1.1\r\nHost: {addr}\r\n\r\n").as_bytes(),
                )
                .await
                .unwrap();
            let mut upstream = f.proxy().await;
            assert!(authenticated(&head(&mut upstream).await));
            upstream
                .write_all(b"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\n")
                .await
                .unwrap();
            upstream.flush().await.unwrap();
            for chunk in fields.as_bytes().chunks(11) {
                upstream.write_all(chunk).await.unwrap();
                upstream.flush().await.unwrap();
            }
            upstream
                .write_all(b"\r\n\r\n3\r\nabc\r\n0\r\n\r\n")
                .await
                .unwrap();
            upstream.flush().await.unwrap();
            assert!(
                head(&mut client).await.starts_with("HTTP/1.1 502"),
                "accepted {fields}"
            );
            session.await.unwrap();
        }
        f.no_extra_connections().await;
    })
    .await;
}

#[tokio::test]
async fn completed_post_starts_a_response_deadline_even_after_a_long_upload() {
    let f = Fixture::new().await;
    let addr = f.direct.local_addr().unwrap();
    let (mut client, session) = f.session().await;
    client
        .write_all(
            format!("POST http://{addr}/ HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 3\r\n\r\na")
                .as_bytes(),
        )
        .await
        .unwrap();
    let mut upstream = within(f.proxy()).await;
    assert!(authenticated(&within(head(&mut upstream)).await));
    for byte in b"abc" {
        if *byte != b'a' {
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(12)).await;
            tokio::time::resume();
            client.write_all(&[*byte]).await.unwrap();
        }
        assert_eq!(within(upstream.read_u8()).await.unwrap(), *byte);
    }
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(14)).await;
    tokio::time::resume();
    assert!(!session.is_finished());
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(2)).await;
    tokio::time::resume();
    assert!(within(head(&mut client)).await.starts_with("HTTP/1.1 504"));
    within(session).await.unwrap();
    f.no_extra_connections().await;
}

#[tokio::test]
async fn early_rejection_reaches_client_before_the_upload_finishes() {
    within(async {
        let f = Fixture::new().await;
        let addr = f.direct.local_addr().unwrap();
        let (mut client, session) = f.session().await;
        client.write_all(format!("POST http://{addr}/ HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 1048576\r\n\r\na").as_bytes()).await.unwrap();
        let mut upstream = f.proxy().await;
        assert!(authenticated(&head(&mut upstream).await));
        assert_eq!(upstream.read_u8().await.unwrap(), b'a');
        upstream.write_all(b"HTTP/1.1 413 Content Too Large\r\nContent-Length: 0\r\n\r\n").await.unwrap();
        upstream.flush().await.unwrap();
        assert!(head(&mut client).await.starts_with("HTTP/1.1 413"));
        drop(client);
        session.await.unwrap();
        f.no_extra_connections().await;
    }).await;
}

#[tokio::test]
async fn empty_and_chunked_requests_also_bound_the_response_wait() {
    let f = Fixture::new().await;
    let addr = f.direct.local_addr().unwrap();
    for (method, tail) in [
        ("GET", "\r\n"),
        ("POST", "Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"),
        ("POST", "Transfer-Encoding: chunked\r\nTrailer: X-Local\r\n\r\n3\r\nabc\r\n0\r\nX-Local: trailer\r\n\r\n"),
    ] {
        let (mut client, session) = f.session().await;
        let request = format!("{method} http://{addr}/ HTTP/1.1\r\nHost: {addr}\r\n{tail}");
        client.write_all(request.as_bytes()).await.unwrap();
        let mut upstream = within(f.proxy()).await;
        assert!(authenticated(&within(head(&mut upstream)).await));
        if method == "POST" {
            assert!(within(head(&mut upstream)).await == "3\r\nabc\r\n0\r\n\r\n");
        }
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(16)).await;
        tokio::time::resume();
        assert!(within(head(&mut client)).await.starts_with("HTTP/1.1 504"));
        within(session).await.unwrap();
    }
    f.no_extra_connections().await;
}

#[tokio::test]
async fn fixed_https_authenticates_only_after_verifying_the_named_provider() {
    within(async {
        let mut f = Fixture::new().await;
        std::sync::Arc::make_mut(&mut f.entry).uri = format!(
            "https://fixture:fixture-pass@{}?sni=Exit.Invalid",
            f.upstream.local_addr().unwrap()
        );
        for name in ["exit.invalid", "wrong.invalid", "127.0.0.1"] {
            let (mut client, session) = f.session().await;
            client.write_all(f.connect().as_bytes()).await.unwrap();
            let socket = f.upstream.accept().await.unwrap().0;
            let handshake = f.ca.server(name).accept(socket).await;
            if name == "exit.invalid" {
                let mut tls = handshake.unwrap();
                assert_eq!(tls.get_ref().1.server_name(), Some("exit.invalid"));
                assert!(authenticated(&head(&mut tls).await));
                tls.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
                tls.flush().await.unwrap();
                assert!(head(&mut client).await.starts_with("HTTP/1.1 200"));
            } else {
                assert!(handshake.is_err());
                assert!(head(&mut client).await.starts_with("HTTP/1.1 502"));
            }
            drop(client);
            session.await.unwrap();
            f.no_extra_connections().await;
        }
    })
    .await;
}
