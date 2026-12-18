#[allow(dead_code)]
mod support;
use proxy::{
    catalog::{parse_uri, Entry},
    forward::Frontend,
    transport::Transport,
};
use support::{head, listener, pair, within};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const LINK: &str = "vless://12345678-1234-1234-1234-123456789abc@127.0.0.1:1443?type=tcp&encryption=none&security=";

#[test]
fn vless_requires_verified_tcp_and_redacts_secrets() {
    let tls = format!("{LINK}tls&sni=test.example&alpn=h2%2Chttp%2F1.1#demo");
    let endpoint = parse_uri(&tls).unwrap();
    assert_eq!(endpoint.port, 1443);
    assert!(!format!("{endpoint:?}").contains("12345678"));
    for invalid in [
        "none",
        "tls&allowInsecure=1",
        "tls&type=ws",
        "tls&security=reality",
        "reality",
        "reality&pbk=bad",
        "tls&flow=other",
        "tls&sni=bad%0Dname",
    ] {
        assert!(parse_uri(&format!("{LINK}{invalid}")).is_err());
    }
    let reality = format!(
        "{LINK}reality&pbk={}&sid=12ab&spx=%2F&fp=chrome&sni=test.example",
        "A".repeat(43)
    );
    assert!(parse_uri(&reality).is_ok());
    assert!(parse_uri(&format!("{reality}&flow=xtls-rprx-vision")).is_ok());
    assert!(parse_uri(&format!("{reality}&sid=00")).is_err());
}

// The isolated interoperability lab supplies a local peer and a synthetic trust root.
#[tokio::test]
#[ignore = "requires a local Xray server and /usr/local/bin/xray"]
async fn xray_loopback() {
    let entry = std::sync::Arc::new(Entry {
        name: "local".into(),
        uri: format!("{LINK}{}", std::env::var("TEST_VLESS_OPTIONS").unwrap()),
        dns: Default::default(),
    });
    let transport = Transport::system().unwrap();
    let frontend = Frontend::new();
    for connect in [true, false] {
        let target = listener().await;
        let address = target.local_addr().unwrap();
        let (mut client, local) = pair().await;
        let task = tokio::spawn(
            frontend
                .admit(local, entry.clone(), transport.clone())
                .unwrap(),
        );
        within(async {
            let request = if connect {
                format!("CONNECT {address} HTTP/1.1\r\nHost: {address}\r\n\r\n")
            } else {
                format!("GET http://{address}/ok HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n")
            };
            client.write_all(request.as_bytes()).await.unwrap();
            if connect {
                assert!(head(&mut client).await.starts_with("HTTP/1.1 200"));
                client.write_all(b"hello").await.unwrap();
            }
            let (mut remote, _) = target.accept().await.unwrap();
            if connect {
                let mut data = [0; 5];
                remote.read_exact(&mut data).await.unwrap();
                assert_eq!(&data, b"hello");
            } else {
                let request = head(&mut remote).await;
                assert!(request.starts_with("GET /ok "));
                assert!(!request.to_lowercase().contains("proxy-authorization"));
                let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n";
                remote.write_all(reply).await.unwrap();
            }
            remote.write_all(b"ok").await.unwrap();
            if !connect {
                assert!(head(&mut client).await.starts_with("HTTP/1.1 200"));
            }
            let mut data = [0; 2];
            client.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"ok");
        })
        .await;
        task.abort();
    }
}
