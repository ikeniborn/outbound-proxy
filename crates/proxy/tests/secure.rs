#[allow(dead_code)]
mod support;

use base64::{engine::general_purpose::STANDARD, Engine};
use proxy::{
    catalog::{Entry, State},
    operations::{Action, Owner},
    runtime::Network,
    store::Store,
};
use rustls::{
    pki_types::{pem::PemObject, CertificateDer, PrivatePkcs8KeyDer},
    ClientConfig, RootCertStore,
};
use serde_json::json;
use std::{fs, sync::Arc};
use support::{authenticated, head, listener, within, Ca};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::{server::TlsStream, TlsConnector};

const ADDRESS: &str = "127.0.0.4:18443";

fn pem(kind: &str, bytes: &[u8]) -> String {
    format!(
        "-----BEGIN {kind}-----\n{}\n-----END {kind}-----\n",
        STANDARD.encode(bytes)
    )
}

fn client(ca: &Ca, identity: Option<(rcgen::Certificate, rcgen::KeyPair)>) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(ca.pem.as_bytes()).unwrap())
        .unwrap();
    let config = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots);
    TlsConnector::from(Arc::new(match identity {
        Some((cert, key)) => config
            .with_client_auth_cert(
                vec![cert.der().clone()],
                PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )
            .unwrap(),
        None => config.with_no_client_auth(),
    }))
}

async fn upstream(ca: &Ca, server: &TcpListener, address: &str) -> TlsStream<TcpStream> {
    let mut tls = ca
        .server("127.0.0.1")
        .accept(server.accept().await.unwrap().0)
        .await
        .unwrap();
    let headers = head(&mut tls).await;
    assert!(
        headers.starts_with(&format!("CONNECT {address}:443 HTTP/1.1\r\n")),
        "{headers}"
    );
    assert!(authenticated(&headers));
    tls.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
    tls.flush().await.unwrap();
    tls
}

async fn dns(ca: &Ca, server: &TcpListener, ip: [u8; 4]) {
    let tunnel = upstream(ca, server, "1.1.1.1").await;
    let mut tls = ca
        .server("cloudflare-dns.com")
        .accept(tunnel)
        .await
        .unwrap();
    assert!(head(&mut tls).await.starts_with("POST /dns-query "));
    let mut wire = b"\0\0\x01\0\0\x01\0\0\0\0\0\0\x04site\x04test\0\0\x01\0\x01".to_vec();
    let mut query = vec![0; wire.len()];
    tls.read_exact(&mut query).await.unwrap();
    assert_eq!(query, wire);
    wire[2] = 0x81;
    wire[7] = 1;
    wire.extend_from_slice(b"\xc0\x0c\0\x01\0\x01\0\0\0\x3c\0\x04");
    wire.extend_from_slice(&ip);
    tls.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",wire.len()).as_bytes()).await.unwrap();
    tls.write_all(&wire).await.unwrap();
    tls.flush().await.unwrap();
}

async fn request(connector: &TlsConnector, host: &str) -> std::io::Result<String> {
    let mut tls = connector
        .connect(
            "127.0.0.4".parse::<std::net::IpAddr>().unwrap().into(),
            TcpStream::connect(ADDRESS).await?,
        )
        .await?;
    tls.write_all(format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n").as_bytes())
        .await?;
    tls.flush().await?;
    let mut reply = String::new();
    tls.read_to_string(&mut reply).await?;
    Ok(reply)
}

#[tokio::test]
async fn authenticated_profile_only_with_pinned_encrypted_dns() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let server = listener().await;
    let ca = Ca::new();
    let device = ca.issue("allowed.test");
    let (leaf, key) = ca.issue("127.0.0.4");
    fs::write(root.join("server.pem"), pem("CERTIFICATE", leaf.der())).unwrap();
    fs::write(
        root.join("server.key"),
        pem("PRIVATE KEY", &key.serialize_der()),
    )
    .unwrap();
    fs::write(root.join("client-ca.pem"), &ca.pem).unwrap();
    let mut network = Network::configured(
        &[
            ("OP_MANAGEMENT_IP", "127.0.0.4"),
            ("OP_FORWARD_IP", "127.0.0.4"),
            ("OP_MANAGEMENT_SOURCES", "127.0.0.1/32"),
            ("OP_FORWARD_SOURCES", "127.0.0.1/32"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect(),
    )
    .unwrap()
    .loopback_only(listener().await.local_addr().unwrap().port(), 0)
    .unwrap();
    assert!(network.enable_secure(std::path::Path::new("")).is_err());
    assert!(network.enable_secure(root).is_err());
    fs::write(root.join("devices.pem"), pem("CERTIFICATE", device.0.der())).unwrap();
    network.enable_secure(root).unwrap();
    let owner = Owner::new(root.join("catalog"), network.clone(), ca.transport());
    let store = Store::open(root.join("catalog")).unwrap();
    let mut state = State {
        enabled: true,
        selected: Some("named".into()),
        upstreams: vec![
            Entry {
                name: "named".into(),
                uri: format!(
                    "https://fixture:fixture-pass@localhost:{}",
                    server.local_addr().unwrap().port()
                ),
                dns: Default::default(),
            },
            Entry {
                name: "numeric".into(),
                uri: format!(
                    "https://fixture:fixture-pass@{}",
                    server.local_addr().unwrap()
                ),
                dns: Default::default(),
            },
        ],
        routing: serde_json::from_value(json!({"enabled":true,"profiles":[
            {"name":"off","domains":["off.test"],"disabled":true,"upstreams":[]},
            {"name":"named","domains":["named.test"],"upstreams":["named"]},
            {"name":"empty","domains":["empty.test"],"upstreams":[]},
            {"name":"default","domains":["*"],"upstreams":["numeric"]}
        ]}))
        .unwrap(),
        ..State::default()
    };
    store.commit(&store.stage(&state).unwrap()).unwrap();
    drop(store);
    assert!(owner.run(Action::Boot).await.unwrap().running);
    let allowed = client(&ca, Some(device));
    within(async {
        for denied in [
            client(&ca, None),
            client(&ca, Some(ca.issue("revoked.test"))),
        ] {
            assert!(request(&denied, "site.test")
                .await
                .unwrap_or_default()
                .is_empty());
        }
        // The global selection is a named endpoint. It must never receive traffic.
        for (host, status) in [
            ("off.test", 403),
            ("named.test", 502),
            ("empty.test", 502),
            ("127.0.0.1", 403),
        ] {
            assert!(request(&allowed, host)
                .await
                .unwrap()
                .starts_with(&format!("HTTP/1.1 {status}")));
        }
        let (reply, ()) = tokio::join!(
            request(&allowed, "site.test"),
            dns(&ca, &server, [127, 0, 0, 1])
        );
        assert!(reply.unwrap().starts_with("HTTP/1.1 502"));
        let (reply, ()) = tokio::join!(request(&allowed, "site.test"), async {
            drop(upstream(&ca, &server, "1.1.1.1").await);
        });
        assert!(reply.unwrap().starts_with("HTTP/1.1 502"));
        let (reply, ()) = tokio::join!(request(&allowed, "site.test"), async {
            dns(&ca, &server, [8, 8, 4, 4]).await;
            let mut tunnel = upstream(&ca, &server, "8.8.4.4").await;
            tunnel.write_all(b"pinned").await.unwrap();
            tunnel.shutdown().await.unwrap();
        });
        let reply = reply.unwrap();
        assert!(reply.starts_with("HTTP/1.1 200") && reply.ends_with("pinned"));
    })
    .await;
    owner.shutdown().await;
    assert!(TcpStream::connect(ADDRESS).await.is_err());

    // Reload a new allowlist without the original device and remove the wildcard.
    let replacement = ca.issue("replacement.test");
    fs::write(
        root.join("devices.pem"),
        pem("CERTIFICATE", replacement.0.der()),
    )
    .unwrap();
    network.enable_secure(root).unwrap();
    let owner = Owner::new(root.join("catalog"), network.clone(), ca.transport());
    state.routing.profiles.last_mut().unwrap().domains = vec!["other.test".into()];
    let store = Store::open(root.join("catalog")).unwrap();
    store.commit(&store.stage(&state).unwrap()).unwrap();
    drop(store);
    assert!(owner.run(Action::Boot).await.unwrap().running);
    within(async {
        assert!(request(&allowed, "site.test")
            .await
            .unwrap_or_default()
            .is_empty());
        let reply = request(&client(&ca, Some(replacement)), "site.test")
            .await
            .unwrap();
        assert!(reply.starts_with("HTTP/1.1 403"));
    })
    .await;
    owner.shutdown().await;

    state.routing.enabled = false;
    let store = Store::open(root.join("catalog")).unwrap();
    store.commit(&store.stage(&state).unwrap()).unwrap();
    drop(store);
    let owner = Owner::new(root.join("catalog"), network, ca.transport());
    assert!(owner.run(Action::Boot).await.unwrap().running);
    assert!(TcpStream::connect(ADDRESS).await.is_err());
    owner.shutdown().await;
}
