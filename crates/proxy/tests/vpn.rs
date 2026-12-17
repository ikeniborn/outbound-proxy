#[allow(dead_code)]
mod support;

use proxy::{runtime::Network, vpn::open, Error};
use std::collections::HashMap;
use support::{authenticated, head, within, Ca, Fixture};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[test]
fn installation_requires_both_gateway_settings_even_when_docker_access_is_off() {
    let mut inputs = HashMap::from([
        ("OP_MANAGEMENT_IP".into(), "127.0.0.1".into()),
        ("OP_MANAGEMENT_SOURCES".into(), "127.0.0.1".into()),
        ("OP_FORWARD_IP".into(), "127.0.0.1".into()),
        ("OP_FORWARD_SOURCES".into(), "127.0.0.1".into()),
    ]);
    assert!(!Network::configured(&inputs).unwrap().vpn_installed());
    inputs.insert("OP_WG_ENDPOINT".into(), "9.9.9.9:51821".into());
    assert!(Network::configured(&inputs).is_err());
    inputs.insert("OP_WG_EXCLUDED".into(), "9.9.9.9/32,8.8.4.0/24".into());
    let network = Network::configured(&inputs).unwrap();
    assert!(network.vpn_installed());
    assert!(!network.docker_supported());
    for invalid in [
        "",
        "invalid:443",
        "9.9.9.8:51821",
        "9.9.9.9:0",
        "[::1]:51821",
    ] {
        inputs.insert("OP_WG_ENDPOINT".into(), invalid.into());
        assert!(Network::configured(&inputs).is_err());
    }
    inputs.remove("OP_WG_ENDPOINT");
    assert!(Network::configured(&inputs).is_err());
}

#[tokio::test]
async fn authenticated_numeric_connect_preserves_read_ahead_and_half_close() {
    within(async {
        let f = Fixture::new().await;
        let transport = f.ca.transport();
        let server = async {
            let mut upstream = f.proxy().await;
            let headers = head(&mut upstream).await;
            assert!(headers.starts_with("CONNECT 1.1.1.1:443 HTTP/1.1\r\n"));
            assert!(headers
                .to_ascii_lowercase()
                .contains("\r\nhost: 1.1.1.1:443\r\n"));
            assert!(authenticated(&headers));
            assert_eq!(headers.lines().count(), 4);
            upstream
                .write_all(b"HTTP/1.1 204 OK\r\n\r\nearly")
                .await
                .unwrap();
            upstream.flush().await.unwrap();
            let mut request = vec![];
            upstream.read_to_end(&mut request).await.unwrap();
            assert_eq!(request, b"request");
            upstream.write_all(b"late").await.unwrap();
            upstream.shutdown().await.unwrap();
        };
        let client = async {
            let mut tunnel = open(&transport, &f.entry, "1.1.1.1:443".parse().unwrap())
                .await
                .unwrap();
            let mut initial = [0; 2];
            tunnel.read_exact(&mut initial).await.unwrap();
            assert_eq!(&initial, b"ea");
            tunnel.write_all(b"request").await.unwrap();
            tunnel.shutdown().await.unwrap();
            let mut tail = vec![];
            tunnel.read_to_end(&mut tail).await.unwrap();
            assert_eq!(tail, b"rlylate");
        };
        tokio::join!(client, server);
        f.no_extra_connections().await;
    })
    .await;
}

#[tokio::test]
async fn failed_tls_or_connect_never_establishes_a_tunnel_or_retries() {
    for reply in [
        b"HTTP/1.1 407 Refused\r\n\r\n".as_slice(),
        b"broken\r\n\r\n",
        b"HTTP/1.1 200 OK\r\n",
    ] {
        within(async {
            let f = Fixture::new().await;
            let transport = f.ca.transport();
            let server = async {
                let mut upstream = f.proxy().await;
                assert!(authenticated(&head(&mut upstream).await));
                upstream.write_all(reply).await.unwrap();
                upstream.flush().await.unwrap();
            };
            let (result, ()) = tokio::join!(
                open(&transport, &f.entry, "8.8.8.8:443".parse().unwrap()),
                server
            );
            assert!(matches!(result, Err(Error::Upstream)));
            f.no_extra_connections().await;
        })
        .await;
    }
    for untrusted in [false, true] {
        within(async {
            let f = Fixture::new().await;
            let transport = f.ca.transport();
            let server = async {
                let socket = f.upstream.accept().await.unwrap().0;
                let acceptor = if untrusted {
                    Ca::new().server("localhost")
                } else {
                    f.ca.server("invalid.example")
                };
                assert!(acceptor.accept(socket).await.is_err());
            };
            let (result, ()) = tokio::join!(
                open(&transport, &f.entry, "8.8.8.8:443".parse().unwrap()),
                server
            );
            assert!(matches!(result, Err(Error::Upstream)));
            f.no_extra_connections().await;
        })
        .await;
    }
}
