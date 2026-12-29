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
use std::{fs, os::unix::fs::PermissionsExt, sync::Arc};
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

async fn dns(ca: &Ca, server: &TcpListener, ip: Option<[u8; 4]>) {
    dns_reply(ca, server, "site", ip, 0).await;
}

async fn dns_reply(ca: &Ca, server: &TcpListener, label: &str, ip: Option<[u8; 4]>, rcode: u8) {
    let tunnel = upstream(ca, server, "1.1.1.1").await;
    let mut tls = ca
        .server("cloudflare-dns.com")
        .accept(tunnel)
        .await
        .unwrap();
    assert!(head(&mut tls).await.starts_with("POST /dns-query "));
    let mut wire = b"\0\0\x01\0\0\x01\0\0\0\0\0\0".to_vec();
    wire.push(label.len() as u8);
    wire.extend_from_slice(label.as_bytes());
    wire.extend_from_slice(b"\x04test\0\0\x01\0\x01");
    let mut query = vec![0; wire.len()];
    tls.read_exact(&mut query).await.unwrap();
    assert_eq!(query, wire);
    wire[2] = 0x81;
    wire[3] = rcode;
    if let Some(ip) = ip {
        wire[7] = 1;
        wire.extend_from_slice(b"\xc0\x0c\0\x01\0\x01\0\0\0\x3c\0\x04");
        wire.extend_from_slice(&ip);
    }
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
    let another = ca.issue("allowed.test");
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
    fs::write(
        root.join("devices.pem"),
        pem("CERTIFICATE", device.0.der()) + &pem("CERTIFICATE", another.0.der()),
    )
    .unwrap();
    network.enable_secure(root).unwrap();
    let mut transport = ca.geo_transport();
    let owner = Owner::new(root.join("catalog"), network.clone(), transport.clone());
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
            {"name":"off","domains":["off.test"],"disabled":true,"subnets":["8.8.4.0/24"],"upstreams":[]},
            {"name":"named","domains":["named.test"],"upstreams":["named"]},
            {"name":"empty","domains":["empty.test"],"countries":["RU","FR"],"upstreams":[]},
            {"name":"default","domains":["*"],"upstreams":["numeric"]}
        ]}))
        .unwrap(),
        ..State::default()
    };
    store.commit(&store.stage(&state).unwrap()).unwrap();
    drop(store);
    assert!(owner.run(Action::Boot).await.unwrap().running);
    let routing = panel_request(&owner, &ca, "routing", None).await;
    assert!(routing["geoip_bytes"].as_u64().unwrap() > 0);
    assert_eq!(routing["geoip_epoch"], 1700000000);
    assert_eq!(routing["geoip_source"], "maxmind");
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
            ("8.8.4.4", 403),
            ("77.88.55.55", 502),
            ("8.8.9.9", 502),
            ("127.0.0.1", 403),
        ] {
            assert!(request(&allowed, host)
                .await
                .unwrap()
                .starts_with(&format!("HTTP/1.1 {status}")));
        }
        let (reply, ()) = tokio::join!(
            request(&allowed, "site.test"),
            dns(&ca, &server, Some([127, 0, 0, 1]))
        );
        assert!(reply.unwrap().starts_with("HTTP/1.1 502"));
        let (reply, ()) = tokio::join!(request(&allowed, "site.test"), async {
            drop(upstream(&ca, &server, "1.1.1.1").await);
        });
        assert!(reply.unwrap().starts_with("HTTP/1.1 502"));
        let (reply, ()) = tokio::join!(request(&allowed, "site.test"), async {
            dns(&ca, &server, Some([8, 8, 4, 4])).await;
            let mut tunnel = upstream(&ca, &server, "8.8.4.4").await;
            tunnel.write_all(b"pinned").await.unwrap();
            tunnel.shutdown().await.unwrap();
        });
        let reply = reply.unwrap();
        assert!(reply.starts_with("HTTP/1.1 200") && reply.ends_with("pinned"));
        let quality = panel_request(&owner, &ca, "quality/details", None).await;
        assert_eq!(
            quality[0]["setup_error_details"],
            json!({"address_blocked":1, "dns_failure":1})
        );
        assert_eq!(quality[1]["setup_error_details"], json!({"no_candidate":4}));
        let rows = panel_request(&owner, &ca, "analytics/clients", None).await;
        assert_eq!(rows.as_array().unwrap().len(), 1);
        assert_eq!(rows[0]["client"]["device"].as_str().unwrap().len(), 16);
        assert_eq!(rows[0]["successes"], 1);
        assert_eq!(rows[0]["failures"], 2);
        assert!(!rows.to_string().contains("allowed.test"));
        // A second allowed leaf can carry the same subject.
        let second = client(&ca, Some(another));
        let (reply, ()) = tokio::join!(
            request(&second, "site.test"),
            dns(&ca, &server, Some([127, 0, 0, 1]))
        );
        assert!(reply.unwrap().starts_with("HTTP/1.1 502"));
        let both = panel_request(&owner, &ca, "analytics/clients", None).await;
        assert_eq!(both.as_array().unwrap().len(), 2);
        assert_ne!(both[0]["client"], rows[0]["client"]);
        assert_eq!(both[1], rows[0]);
        // A public IPv4 uses the wildcard without a DNS query or an alternate direct dial.
        let (reply, ()) = tokio::join!(request(&allowed, "8.8.8.8"), async {
            let mut up = upstream(&ca, &server, "8.8.8.8").await;
            // Move the address from the wildcard to the empty profile during a live tunnel.
            let db = root.join("GeoLite2-Country.mmdb");
            let mut bytes = STANDARD
                .decode(include_str!("support/country.b64").trim())
                .unwrap();
            let i = bytes.windows(2).position(|code| code == b"DE").unwrap();
            bytes[i..i + 2].copy_from_slice(b"FR");
            fs::write(&db, bytes).unwrap();
            transport.load_geoip(&db).unwrap();
            assert!(request(&allowed, "8.8.8.8")
                .await
                .unwrap()
                .starts_with("HTTP/1.1 502"));
            up.write_all(b"literal").await.unwrap();
            up.shutdown().await.unwrap();
        });
        assert!(reply.unwrap().ends_with("literal"));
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
    let reserve = listener().await;
    state.upstreams.push(Entry {
        name: "reserve".into(),
        uri: format!(
            "https://fixture:fixture-pass@{}",
            reserve.local_addr().unwrap()
        ),
        dns: Default::default(),
    });
    state
        .routing
        .profiles
        .last_mut()
        .unwrap()
        .upstreams
        .push("reserve".into());
    state.routing.profiles.last_mut().unwrap().domains = vec!["other.test".into()];
    state.routing.profiles.last_mut().unwrap().subnets = vec!["9.9.9.0/24".parse().unwrap()];
    let store = Store::open(root.join("catalog")).unwrap();
    store.commit(&store.stage(&state).unwrap()).unwrap();
    drop(store);
    assert!(owner.run(Action::Boot).await.unwrap().running);
    within(async {
        assert!(request(&allowed, "site.test")
            .await
            .unwrap_or_default()
            .is_empty());
        let allowed = client(&ca, Some(replacement));
        let (reply, ()) = tokio::join!(request(&allowed, "9.9.9.9"), async {
            drop(server.accept().await.unwrap());
            let mut up = upstream(&ca, &reserve, "9.9.9.9").await;
            up.write_all(b"subnet").await.unwrap();
            up.shutdown().await.unwrap();
        });
        assert!(reply.unwrap().ends_with("subnet"));
        // A recovered attempt must not leave a setup error on either member.
        let rows = panel_request(&owner, &ca, "quality/details", None).await;
        assert_eq!(rows[0]["recovered"], 1);
        assert!(rows.as_array().unwrap().iter().all(
            |row| row["setup_errors"] == json!({}) && row.get("setup_error_details").is_none()
        ));
        // A blocked answer on the first member and NXDOMAIN on the reserve count once.
        let (reply, ()) = tokio::join!(request(&allowed, "other.test"), async {
            dns_reply(&ca, &server, "other", Some([127, 0, 0, 1]), 0).await;
            dns_reply(&ca, &reserve, "other", None, 3).await;
        });
        assert!(reply.unwrap().starts_with("HTTP/1.1 502"));
        let rows = panel_request(&owner, &ca, "quality/details", None).await;
        assert_eq!(rows[0]["upstream"], "reserve");
        assert_eq!(rows[0]["setup_errors"], json!({"setup_error":1}));
        assert_eq!(rows[0]["setup_error_details"], json!({"dns_nxdomain":1}));
        assert_eq!(rows[1]["retry_failures"], 2);
        assert_eq!(rows[1]["setup_errors"], json!({}));
        assert!(rows[1].get("setup_error_details").is_none());
        for host in ["site.test", "8.8.8.8", "149.154.167.51"] {
            let reply = request(&allowed, host).await.unwrap();
            assert!(reply.starts_with("HTTP/1.1 403"));
        }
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

fn record(login: &str, password: &str) -> serde_json::Value {
    let salt = [42u8; 16];
    let mut hash = [0u8; 32];
    argon2::Argon2::default()
        .hash_password_into(password.as_bytes(), &salt, &mut hash)
        .unwrap();
    json!({"login":login,"salt":salt,"hash":hash,"limit":1,"expires":null})
}

fn basic(login: &str, password: &str) -> String {
    format!(
        "Proxy-Authorization: Basic {}\r\n",
        STANDARD.encode(format!("{login}:{password}"))
    )
}

async fn send_password(ca: &Ca, headers: &str) -> tokio_rustls::client::TlsStream<TcpStream> {
    send_target(ca, "site.test", headers).await
}

async fn send_target(
    ca: &Ca,
    target: &str,
    headers: &str,
) -> tokio_rustls::client::TlsStream<TcpStream> {
    let mut tls = client(ca, None)
        .connect(
            "127.0.0.5".parse::<std::net::IpAddr>().unwrap().into(),
            TcpStream::connect("127.0.0.5:18444").await.unwrap(),
        )
        .await
        .unwrap();
    tls.write_all(
        format!("CONNECT {target}:443 HTTP/1.1\r\nHost: {target}:443\r\n{headers}\r\n").as_bytes(),
    )
    .await
    .unwrap();
    tls
}

async fn password_request(
    ca: &Ca,
    headers: &str,
) -> (String, tokio_rustls::client::TlsStream<TcpStream>) {
    let mut tls = send_password(ca, headers).await;
    (head(&mut tls).await, tls)
}

// Exercise the real session and write paths against the owner serving CONNECT.
async fn panel_request(
    owner: &Owner,
    ca: &Ca,
    path: &str,
    body: Option<&str>,
) -> serde_json::Value {
    use proxy::{control::Service, health::Monitor, panel::Panel};
    async fn request(
        panel: &Panel,
        path: &str,
        auth: &str,
        body: Option<&str>,
    ) -> (String, serde_json::Value) {
        let (mut client, server) = support::pair().await;
        let method = if body.is_some() { "POST" } else { "GET" };
        let body = body.unwrap_or_default();
        let request = format!("{method} /api/{path} HTTP/1.1\r\nHost: 127.0.0.1:18890\r\nOrigin: http://127.0.0.1:18890\r\nContent-Type: application/json\r\n{auth}Content-Length: {}\r\n\r\n{body}", body.len());
        client.write_all(request.as_bytes()).await.unwrap();
        panel.serve(server).await;
        let headers = head(&mut client).await;
        assert!(headers.starts_with("HTTP/1.1 200"));
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        (headers, serde_json::from_slice(&reply).unwrap())
    }

    let worker = tokio::spawn(std::future::pending::<()>());
    let panel = Panel::new(
        Service::new(owner.clone(), None),
        Monitor::new(owner.entries(), ca.transport()),
        worker.abort_handle(),
    );
    let (headers, session) = request(&panel, "session", "", Some("{}")).await;
    let cookie = headers
        .split_once("Set-Cookie: ")
        .unwrap()
        .1
        .split(';')
        .next()
        .unwrap();
    let auth = format!(
        "Cookie: {cookie}\r\nX-CSRF-Token: {}\r\n",
        session["csrf"].as_str().unwrap()
    );
    let (_, reply) = request(&panel, path, &auth, body).await;
    worker.abort();
    reply
}

async fn reset_via_panel(owner: &Owner, ca: &Ca) -> String {
    let reply = panel_request(
        owner,
        ca,
        "access",
        Some(r#"{"revision":"0","login":"alice","change":{"action":"reset"}}"#),
    )
    .await;
    assert_eq!(reply["accounts"][1]["connections"], 1);
    basic("alice", reply["password"].as_str().unwrap())
}

#[tokio::test]
async fn password_challenge_and_targeted_revocation() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let server = listener().await;
    let ca = Ca::new();
    let (leaf, key) = ca.issue("127.0.0.5");
    fs::write(root.join("server.pem"), pem("CERTIFICATE", leaf.der())).unwrap();
    fs::write(
        root.join("server.key"),
        pem("PRIVATE KEY", &key.serialize_der()),
    )
    .unwrap();
    let mut network = Network::configured(
        &[
            ("OP_MANAGEMENT_IP", "127.0.0.5"),
            ("OP_FORWARD_IP", "127.0.0.5"),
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
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
    let alice = record("alice", "first");
    let bob = record("bob", "second");
    let mut expired = record("expired", "old");
    expired["expires"] = json!(1);
    let replace = |records: &[&serde_json::Value]| {
        use std::io::Write;
        let mut file = tempfile::NamedTempFile::new_in(root).unwrap();
        for row in records {
            writeln!(file, "{row}").unwrap();
        }
        file.persist(root.join("accounts.jsonl")).unwrap();
    };
    fs::set_permissions(root.join("server.key"), fs::Permissions::from_mode(0o600)).unwrap();
    assert!(network.enable_password(root).is_err());
    replace(&[&alice, &alice]);
    assert!(network.enable_password(root).is_err());
    replace(&[&alice, &bob, &expired]);
    fs::set_permissions(root.join("server.key"), fs::Permissions::from_mode(0o644)).unwrap();
    assert!(network.enable_password(root).is_err());
    fs::set_permissions(root.join("server.key"), fs::Permissions::from_mode(0o600)).unwrap();
    network.enable_password(root).unwrap();
    let device = ca.issue("phone.test");
    fs::write(root.join("client-ca.pem"), &ca.pem).unwrap();
    fs::write(root.join("devices.pem"), pem("CERTIFICATE", device.0.der())).unwrap();
    network.enable_secure(root).unwrap();
    let owner = Owner::new(root.join("catalog"), network.clone(), ca.transport());
    let store = Store::open(root.join("catalog")).unwrap();
    let mut state = State {
        enabled: true,
        selected: Some("numeric".into()),
        upstreams: vec![Entry {
            name: "numeric".into(),
            uri: format!(
                "https://fixture:fixture-pass@{}",
                server.local_addr().unwrap()
            ),
            dns: Default::default(),
        }],
        routing: serde_json::from_value(json!({"enabled":true,"profiles":[
            {"name":"off","domains":["off.test"],"disabled":true,"upstreams":[]},
            {"name":"catch-all","domains":["*"],"upstreams":["numeric"]}
        ]}))
        .unwrap(),
        ..State::default()
    };
    store.commit(&store.stage(&state).unwrap()).unwrap();
    drop(store);
    assert!(owner.run(Action::Boot).await.unwrap().running);
    let auth = basic("alice", "first");
    let other = basic("bob", "second");
    // A password must never bypass the device handshake, even with both listeners enabled.
    for identity in [None, Some(device)] {
        let trusted = identity.is_some();
        let reply = async {
            let mut tls = client(&ca, identity)
                .connect(
                    "127.0.0.5".parse::<std::net::IpAddr>().unwrap().into(),
                    TcpStream::connect("127.0.0.5:18443").await?,
                )
                .await?;
            tls.write_all(
                format!("CONNECT off.test:443 HTTP/1.1\r\nHost: off.test:443\r\n{auth}\r\n")
                    .as_bytes(),
            )
            .await?;
            let mut reply = String::new();
            tls.read_to_string(&mut reply).await?;
            Ok::<_, std::io::Error>(reply)
        }
        .await
        .unwrap_or_default();
        if trusted {
            assert!(reply.starts_with("HTTP/1.1 403"));
        } else {
            assert!(reply.is_empty());
        }
    }
    for invalid in [
        String::new(),
        "Proxy-Authorization: Basic !!!\r\n".into(),
        basic("alice", "wrong"),
        basic("missing", "first"),
        basic("expired", "old"),
        format!("{auth}{other}"),
        auth.replace("Proxy-Authorization", "Authorization"),
    ] {
        let (reply, _) = password_request(&ca, &invalid).await;
        assert!(reply.starts_with("HTTP/1.1 407") && reply.contains("Proxy-Authenticate: Basic"));
    }
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(100), server.accept())
            .await
            .is_err()
    );
    let open = |headers: String| {
        let (ca, server) = (&ca, &server);
        async move {
            let ((reply, client), up) = tokio::join!(password_request(ca, &headers), async {
                dns(ca, server, Some([8, 8, 4, 4])).await;
                upstream(ca, server, "8.8.4.4").await
            });
            assert!(reply.starts_with("HTTP/1.1 200"));
            (client, up)
        }
    };
    let (mut first, _first_up) = within(open(auth.clone())).await;
    assert!(password_request(&ca, &auth)
        .await
        .0
        .starts_with("HTTP/1.1 503"));
    let target = "149.154.167.51";
    for (host, status) in [(target, 407), ("149.154.176.1", 407), ("127.0.0.1", 403)] {
        let mut denied = send_target(&ca, host, "").await;
        assert!(head(&mut denied)
            .await
            .starts_with(&format!("HTTP/1.1 {status}")));
    }
    let (mut second, mut second_up) = within(async {
        tokio::join!(
            async {
                let mut client = send_target(&ca, target, &other).await;
                assert!(head(&mut client).await.starts_with("HTTP/1.1 200"));
                client
            },
            upstream(&ca, &server, target)
        )
    })
    .await;
    // Force backpressure before the upstream consumes the 8 MiB upload.
    within(async {
        tokio::join!(
            async {
                for n in 0..128u8 {
                    second.write_all(&vec![n; 65536]).await.unwrap();
                }
                second.flush().await.unwrap();
                assert_eq!(second.read_u8().await.unwrap(), b'K');
            },
            async {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                let mut chunk = vec![0; 65536];
                for n in 0..128u8 {
                    second_up.read_exact(&mut chunk).await.unwrap();
                    assert!(chunk.iter().all(|&b| b == n));
                }
                second_up.write_all(b"K").await.unwrap();
                second_up.flush().await.unwrap();
            }
        );
    })
    .await;
    let rows = panel_request(&owner, &ca, "analytics/clients", None).await;
    assert_eq!(rows.as_array().unwrap().len(), 2);
    for row in rows.as_array().unwrap() {
        assert_eq!(row["client"]["account"].as_str().unwrap().len(), 16);
        assert!(row.get("label").is_none());
        assert_eq!(row["successes"], 1);
        assert_eq!(row["failures"], 0);
    }
    assert_ne!(rows[0]["client"], rows[1]["client"]);
    assert!(rows
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["host"] == target && r["profile"] == "catch-all"));
    let rotated = record("alice", "new");
    replace(&[&rotated, &bob]);
    within(async {
        assert!(first.read_u8().await.is_err());
    })
    .await;
    assert!(password_request(&ca, &auth)
        .await
        .0
        .starts_with("HTTP/1.1 407"));
    second_up.write_all(b"b").await.unwrap();
    assert_eq!(within(second.read_u8()).await.unwrap(), b'b');
    let (mut renewed, mut tunnel) = within(open(basic("alice", "new"))).await;
    let pending = record("pending", "third");
    replace(&[&bob, &pending]);
    within(async {
        assert!(renewed.read_u8().await.is_err());
    })
    .await;
    assert!(within(tunnel.read_u8()).await.is_err());
    // Hold the upstream in setup. Removing the account must cancel the
    // pending DNS tunnel before any response from the provider.
    within(async {
        tokio::join!(
            async {
                let mut tls = send_password(&ca, &basic("pending", "third")).await;
                assert!(tls.read_u8().await.is_err());
            },
            async {
                let mut provider = ca
                    .server("127.0.0.1")
                    .accept(server.accept().await.unwrap().0)
                    .await
                    .unwrap();
                assert!(head(&mut provider)
                    .await
                    .starts_with("CONNECT 1.1.1.1:443 "));
                replace(&[&bob]);
                assert!(provider.read_u8().await.is_err());
            }
        );
    })
    .await;
    fs::remove_file(root.join("accounts.jsonl")).unwrap();
    assert!(within(second.read_u8()).await.is_err());
    owner.shutdown().await;

    // Migrate to panel management. Keep a second tunnel in DNS setup while
    // rotating the same login. Neither operation may disturb another login.
    replace(&[]);
    let managed = tempfile::tempdir().unwrap();
    fs::set_permissions(managed.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let file = managed.path().join("accounts.json");
    let mut alice = alice;
    alice["limit"] = json!(2);
    fs::write(
        &file,
        json!({"revision":0, "accounts":[
            {"label":"Phone","suspended":false,"record":alice},
            {"label":"Laptop","suspended":false,"record":bob}
        ]})
        .to_string(),
    )
    .unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    let mut live = network.clone();
    live.enable_managed_password(root, managed.path()).unwrap();
    let owner = Owner::new(root.join("catalog"), live, ca.transport());
    assert!(owner.run(Action::Boot).await.unwrap().running);
    // An IPv6-only name returns NOERROR with no answer to the A query.
    let ((reply, _), ()) =
        within(async { tokio::join!(password_request(&ca, &auth), dns(&ca, &server, None)) }).await;
    assert!(reply.starts_with("HTTP/1.1 502"));
    let quality = panel_request(&owner, &ca, "quality/details", None).await;
    assert_eq!(quality[0]["source"], "Secure");
    assert_eq!(quality[0]["setup_errors"], json!({"setup_error": 1}));
    assert_eq!(quality[0]["setup_error_details"], json!({"dns_no_ipv4": 1}));
    assert_eq!(quality[0]["http_errors"], 0);
    assert_eq!(quality[0]["relay"], json!({}));

    for rcode in [3, 2] {
        let ((reply, _), ()) = within(async {
            tokio::join!(
                password_request(&ca, &auth),
                dns_reply(&ca, &server, "site", None, rcode)
            )
        })
        .await;
        assert!(reply.starts_with("HTTP/1.1 502"));
    }
    let ((reply, _), ()) = within(async {
        tokio::join!(password_request(&ca, &auth), async {
            dns(&ca, &server, Some([8, 8, 4, 4])).await;
            drop(server.accept().await.unwrap());
        })
    })
    .await;
    assert!(reply.starts_with("HTTP/1.1 502"));
    // Stall the DNS tunnel past the member deadline without waiting in real time.
    let ((reply, _), _stalled) = tokio::join!(password_request(&ca, &auth), async {
        let socket = server.accept().await.unwrap();
        tokio::time::pause();
        tokio::time::advance(std::time::Duration::from_secs(16)).await;
        tokio::time::resume();
        socket
    });
    assert!(reply.starts_with("HTTP/1.1 502"));
    let detailed = panel_request(&owner, &ca, "quality/details", None).await;
    assert_eq!(
        detailed[0]["setup_error_details"],
        json!({
            "dns_no_ipv4":1, "dns_nxdomain":1, "dns_failure":1, "tunnel_failed":1, "timeout":1
        })
    );
    let summary = panel_request(&owner, &ca, "quality", None).await;
    assert_eq!(summary[0]["setup_errors"], json!({"setup_error":5}));
    assert_eq!(summary[0]["setup_errors"], detailed[0]["setup_errors"]);
    assert!(summary[0].get("setup_error_details").is_none());

    let (mut first, mut first_up) = within(open(auth.clone())).await;
    let (mut second, mut second_up) = within(open(basic("bob", "second"))).await;
    let rows = panel_request(&owner, &ca, "analytics/clients", None).await;
    assert_eq!(rows[0]["label"], "Laptop");
    assert_eq!(rows[1]["label"], "Phone");
    for excluded in ["alice", "bob", "127.0.0.", "first", "second"] {
        assert!(!rows.to_string().contains(excluded));
    }
    let totals = panel_request(&owner, &ca, "analytics", None).await;
    assert_eq!(totals.as_array().unwrap().len(), 1);
    assert_eq!(totals[0]["successes"], 2);
    assert!(totals[0].get("label").is_none() && totals[0].get("client").is_none());
    let mut waiting = send_password(&ca, &auth).await;
    let mut provider = within(async {
        let mut stream = ca
            .server("127.0.0.1")
            .accept(server.accept().await.unwrap().0)
            .await
            .unwrap();
        assert!(head(&mut stream).await.starts_with("CONNECT 1.1.1.1:443 "));
        stream
    })
    .await;
    let replacement = within(reset_via_panel(&owner, &ca)).await;
    within(async {
        assert!(first.read_u8().await.is_err());
        assert!(first_up.read_u8().await.is_err());
        assert!(waiting.read_u8().await.is_err());
        assert!(provider.read_u8().await.is_err());
    })
    .await;
    assert!(password_request(&ca, &auth)
        .await
        .0
        .starts_with("HTTP/1.1 407"));
    let _renewed = within(open(replacement)).await;
    let after = panel_request(&owner, &ca, "analytics/clients", None).await;
    assert_eq!(after[0]["label"], "Phone");
    assert_ne!(after[0]["client"], rows[1]["client"]);
    assert_eq!(after[1], rows[0]);
    assert_eq!(after[2]["client"], rows[1]["client"]);
    assert!(after[2].get("label").is_none());
    second_up.write_all(b"b").await.unwrap();
    assert_eq!(within(second.read_u8()).await.unwrap(), b'b');
    owner.shutdown().await;

    replace(&[&bob]);
    state.routing.enabled = false;
    let store = Store::open(root.join("catalog")).unwrap();
    store.commit(&store.stage(&state).unwrap()).unwrap();
    drop(store);
    let owner = Owner::new(root.join("catalog"), network, ca.transport());
    assert!(owner.run(Action::Boot).await.unwrap().running);
    for port in [18443, 18444] {
        assert!(TcpStream::connect(("127.0.0.5", port)).await.is_err());
    }
    owner.shutdown().await;
}

#[tokio::test]
async fn backend_requires_the_edge_peer_and_service_certificate_before_a_password() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
    let ca = Ca::new();
    let service = Ca::new();
    let (leaf, key) = ca.issue("127.0.0.7");
    for (name, bytes) in [
        ("server.pem", pem("CERTIFICATE", leaf.der())),
        ("server.key", pem("PRIVATE KEY", &key.serialize_der())),
        ("accounts.jsonl", record("alice", "first").to_string()),
    ] {
        fs::write(root.join(name), bytes).unwrap();
        fs::set_permissions(root.join(name), fs::Permissions::from_mode(0o600)).unwrap();
    }
    let upstream = listener().await;
    let mut env: std::collections::HashMap<String, String> = [
        ("OP_MANAGEMENT_IP", "127.0.0.6"),
        ("OP_FORWARD_IP", "127.0.0.6"),
        ("OP_MANAGEMENT_SOURCES", "127.0.0.1/32"),
        ("OP_FORWARD_SOURCES", "127.0.0.1/32"),
        ("OP_HTTPS_BACKEND_IP", "127.0.0.7"),
    ]
    .into_iter()
    .map(|(k, v)| (k.into(), v.into()))
    .collect();
    assert!(Network::configured(&env).is_err());
    env.insert("OP_HTTPS_PEER_IP".into(), "127.0.0.1".into());
    let mut network = Network::configured(&env)
        .unwrap()
        .loopback_only(listener().await.local_addr().unwrap().port(), 0)
        .unwrap();
    assert!(network.enable_password(root).is_err());
    fs::write(root.join("client-ca.pem"), &service.pem).unwrap();
    network.enable_password(root).unwrap();
    let device = ca.issue("device.test");
    fs::write(root.join("devices.pem"), pem("CERTIFICATE", device.0.der())).unwrap();
    assert!(network.enable_secure(root).is_err());
    fs::write(root.join("client-ca.pem"), &ca.pem).unwrap();
    network.enable_secure(root).unwrap();
    let owner = Owner::new(root.join("catalog"), network, ca.transport());
    let store = Store::open(root.join("catalog")).unwrap();
    let state = State {
        enabled: true,
        selected: Some("numeric".into()),
        upstreams: vec![Entry {
            name: "numeric".into(),
            uri: format!(
                "https://fixture:fixture-pass@{}",
                upstream.local_addr().unwrap()
            ),
            dns: Default::default(),
        }],
        routing: serde_json::from_value(json!({"enabled":true,"profiles":[
            {"name":"default","domains":["site.test"],"upstreams":["numeric"]}
        ]}))
        .unwrap(),
        ..State::default()
    };
    store.commit(&store.stage(&state).unwrap()).unwrap();
    drop(store);
    assert!(owner.run(Action::Boot).await.unwrap().running);
    assert!(TcpStream::connect("127.0.0.6:18444").await.is_err());
    for (peer, cert, allowed) in [
        ("127.0.0.1:0", None, false),
        ("127.0.0.1:0", Some(device), false),
        ("127.0.0.8:0", Some(service.issue("edge.test")), false),
        ("127.0.0.1:0", Some(service.issue("edge.test")), true),
    ] {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind(peer.parse().unwrap()).unwrap();
        let tcp = socket
            .connect("127.0.0.7:18444".parse().unwrap())
            .await
            .unwrap();
        let result = within(async {
            let mut tls = client(&ca, cert)
                .connect("127.0.0.7".parse::<std::net::IpAddr>().unwrap().into(), tcp)
                .await?;
            tls.write_all(b"CONNECT site.test:443 HTTP/1.1\r\nHost: site.test:443\r\n\r\n")
                .await?;
            let mut reply = [0; 12];
            tls.read_exact(&mut reply).await?;
            Ok::<_, std::io::Error>(reply)
        })
        .await;
        if allowed {
            assert_eq!(&result.unwrap(), b"HTTP/1.1 407");
        } else {
            assert!(result.is_err());
        }
    }
    owner.shutdown().await;
}
