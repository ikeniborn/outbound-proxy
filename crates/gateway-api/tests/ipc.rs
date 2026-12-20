#![cfg(target_os = "linux")]

use gateway_api::*;
use std::io::{self, ErrorKind};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
};

const PEER: Instance = Instance {
    id: 8,
    key_fingerprint: [0; 32],
    nonce: [12; 16],
};

async fn receive(length: u32, body: &[u8]) -> io::Result<Control> {
    let (mut tx, mut rx) = UnixStream::pair()?;
    tx.write_u32(length).await?;
    tx.write_all(body).await?;
    tx.shutdown().await?;
    read_frame(&mut rx).await
}

#[tokio::test]
async fn requires_one_strict_versioned_request() {
    let good = br#"{"version":1,"message":{"status":{"instance":null}}}"#;
    assert!(matches!(
        receive(good.len() as u32, good).await,
        Ok(Control::Status { instance: None })
    ));
    for body in [
        r#"{"version":2,"message":{"status":{"instance":null}}}"#,
        r#"{"version":1,"version":1,"message":{"status":{"instance":null}}}"#,
        r#"{"version":1,"message":{"status":{"instance":null}},"extra":false}"#,
        r#"{"version":1,"message":{"status":{"instance":null}}}{}"#,
        r#"{"version":1,"message":{"status":{}}}"#,
        r#"{"version":1,"message":{"status":{"instance":null,"instance":null}}}"#,
        r#"{"version":1,"message":{"status":{"instance":null,"path":"x"}}}"#,
        r#"[1,{"status":{"instance":null}}]"#,
        r#"{"version":1,"message":{"change":[1,{"kind":"delete","id":9}]}}"#,
        r#"{"version":1,"message":{"change":{"revision":1,"action":["delete",9]}}}"#,
        r#"{"version":1,"message":{"change":{"revision":1,"action":{"kind":"delete","id":8,"id":9}}}}"#,
        r#"{"version":1,"message":{"change":{"revision":1,"action":{"kind":"delete","id":8,"host":"x"}}}}"#,
        r#"{"version":1,"message":{"change":{"revision":1,"action":{"kind":"other","id":8}}}}"#,
        r#"{"version":1,"message":{"tcp":{"peer":null,"dst":"127.0.0.1:12"}}}"#,
    ] {
        assert!(
            matches!(receive(body.len() as u32,body.as_bytes()).await, Err(e) if e.kind()==ErrorKind::InvalidData),
            "{body}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn rejects_bad_lengths_and_stalled_frames() {
    for length in [0, 262145, u32::MAX] {
        assert!(matches!(receive(length,b"").await,Err(e) if e.kind()==ErrorKind::InvalidData));
    }
    assert!(matches!(receive(20,b"{}").await,Err(e) if e.kind()==ErrorKind::UnexpectedEof));
    let (mut tx, mut rx) = UnixStream::pair().unwrap();
    tx.write_u32(262144).await.unwrap();
    assert!(matches!(read_frame::<Control>(&mut rx).await,Err(e) if e.kind()==ErrorKind::TimedOut));
    assert_eq!(
        write_frame(&mut tx, &"x".repeat(262145))
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidData
    );
    loop {
        if let Err(e) = tx.try_write(&[0; 65536]) {
            assert_eq!(e.kind(), ErrorKind::WouldBlock);
            break;
        }
    }
    assert_eq!(
        write_frame(&mut tx, &Ack::Tcp).await.unwrap_err().kind(),
        ErrorKind::TimedOut
    );
}

#[tokio::test]
async fn change_and_dns_round_trip_without_leaking_lifetime() {
    let (mut tx, mut rx) = UnixStream::pair().unwrap();
    let change = Control::Change(Change {
        revision: 3,
        action: Mutation::Enable {
            id: 8,
            enabled: true,
        },
    });
    write_frame(&mut tx, &change).await.unwrap();
    assert_eq!(read_frame::<Control>(&mut rx).await.unwrap(), change);
    let query = Data::Dns {
        peer: PEER,
        wire: vec![255; 65535],
    };
    let (sent, received) = tokio::join!(write_frame(&mut tx, &query), read_frame::<Data>(&mut rx));
    sent.unwrap();
    assert_eq!(received.unwrap(), query);
    assert!(write_frame(
        &mut tx,
        &Ack::Dns {
            wire: vec![0; 65536]
        }
    )
    .await
    .is_err());
    let reply = Ack::Changed {
        id: Some(8),
        status: Status {
            revision: 4,
            enabled: true,
            server_public: String::from("public"),
            dns: "10.0.0.1".parse().unwrap(),
            endpoint: "192.0.2.1:51821".parse().unwrap(),
            devices: vec![Device {
                id: 8,
                name: String::from("phone"),
                key_fingerprint: String::new(),
                limits: gateway_api::Limits {
                    download_mbps: 20,
                    upload_mbps: 5,
                },
                ipv4: "10.0.0.2".parse().unwrap(),
                ipv6: "fd00::2".parse().unwrap(),
                enabled: true,
                handshake_age_secs: None,
                rx_bytes: 0,
                tx_bytes: 0,
            }],
        },
    };
    write_frame(&mut rx, &reply).await.unwrap();
    assert_eq!(read_frame::<Ack>(&mut tx).await.unwrap(), reply);
    assert!(!serde_json::to_string(&reply).unwrap().contains("nonce"));
}

#[tokio::test]
async fn tcp_is_unframed_only_after_positive_acknowledgment() {
    for ack in [Ack::Rejected(Rejection::Denied), Ack::Active, Ack::Tcp] {
        let (mut tx, mut rx) = UnixStream::pair().unwrap();
        write_frame(&mut rx, &ack).await.unwrap();
        rx.write_all(b"ok").await.unwrap();
        let dst = "1.1.1.1:443".parse().unwrap();
        let response = start_tcp(&mut tx, PEER, dst).await;
        assert_eq!(response.is_ok(), ack == Ack::Tcp);
        assert_eq!(
            read_frame::<Data>(&mut rx).await.unwrap(),
            Data::Tcp { peer: PEER, dst }
        );
        if response.is_ok() {
            let mut data = [0; 2];
            tx.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"ok");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn request_listener_rejects_pipelining_and_requires_unary_eof() {
    let status = Control::Status { instance: None };
    for count in 1..=2 {
        let (mut tx, mut rx) = UnixStream::pair().unwrap();
        for _ in 0..count {
            write_frame(&mut tx, &status).await.unwrap();
        }
        tx.shutdown().await.unwrap();
        assert_eq!(read_request::<Control>(&mut rx).await.is_ok(), count == 1);
    }
    let (mut tx, mut rx) = UnixStream::pair().unwrap();
    write_frame(&mut tx, &status).await.unwrap();
    assert_eq!(
        read_request::<Control>(&mut rx).await.unwrap_err().kind(),
        ErrorKind::TimedOut
    );
    for early in [false, true] {
        let (mut tx, mut rx) = UnixStream::pair().unwrap();
        let tcp = Data::Tcp {
            peer: PEER,
            dst: "8.8.8.8:443".parse().unwrap(),
        };
        write_frame(&mut tx, &tcp).await.unwrap();
        if early {
            tx.write_all(b"early").await.unwrap();
        }
        assert_eq!(read_request::<Data>(&mut rx).await.is_ok(), !early);
    }
}

#[tokio::test(start_paused = true)]
async fn grant_requires_ack_after_revocation_and_rejects_unverified_eof() {
    let (mut proxy, gateway) = UnixStream::pair().unwrap();
    let (cancel, revoked) = tokio::sync::oneshot::channel();
    let client = async {
        assert_eq!(read_frame::<Ack>(&mut proxy).await.unwrap(), Ack::Active);
        cancel.send(()).unwrap();
        assert_eq!(proxy.read(&mut [0]).await.unwrap(), 0);
        proxy.write_u8(1).await.unwrap();
    };
    let (result, ()) = tokio::join!(grant(gateway, async { revoked.await.unwrap() }), client);
    result.unwrap();
    let (_proxy, gateway) = UnixStream::pair().unwrap();
    assert_eq!(
        grant(
            gateway,
            tokio::time::sleep(std::time::Duration::from_secs(1))
        )
        .await
        .unwrap_err()
        .kind(),
        ErrorKind::TimedOut
    );
    let (mut proxy, gateway) = UnixStream::pair().unwrap();
    let task = tokio::spawn(grant(gateway, std::future::pending()));
    assert_eq!(read_frame::<Ack>(&mut proxy).await.unwrap(), Ack::Active);
    drop(proxy);
    assert!(task.await.unwrap().is_err());
}

#[tokio::test]
async fn pre_revoked_grant_never_authorizes() {
    let (mut proxy, gateway) = UnixStream::pair().unwrap();
    grant(gateway, async {}).await.unwrap();
    assert!(!matches!(
        read_frame::<Ack>(&mut proxy).await,
        Ok(Ack::Active)
    ));
}

// Run only as root in a disposable guest with a private empty tmpfs at /run.
// Each child has a distinct UID and GID. Only connecting children remount read-only.
#[tokio::test]
#[ignore = "requires an isolated Linux mount namespace and root"]
async fn isolated_linux_sockets() {
    use std::{
        env, fs,
        io::{BufRead, BufReader},
        os::unix::fs::{chown, MetadataExt, PermissionsExt},
        path::Path,
        process::{Command, Stdio},
    };

    for (name, role, path, owner, peer) in [
        (
            "control",
            Role::Control,
            "/run/op-control/gateway.sock",
            10003,
            10001,
        ),
        ("data", Role::Data, "/run/op-data/proxy.sock", 10001, 10003),
    ] {
        let path = Path::new(path);
        let dir = path.parent().unwrap();
        if let Ok(child) = env::var("IPC_CHILD") {
            if env::var("IPC_ROLE").unwrap() != name {
                continue;
            }
            match child.as_str() {
                "refuse" => assert!(Listener::bind(role).is_err()),
                "serve" => {
                    drop(Listener::bind(role).unwrap());
                    let listener = Listener::bind(role).unwrap();
                    assert!(Listener::bind(role).is_err());
                    let m = path.metadata().unwrap();
                    assert_eq!((m.uid(), m.gid(), m.mode() & 0o7777), (owner, peer, 0o660));
                    println!("ready");
                    for _ in 0..2 {
                        assert!(
                            matches!(listener.accept().await, Err(e) if e.kind()==ErrorKind::PermissionDenied)
                        );
                    }
                    let mut client = listener.accept().await.unwrap();
                    match role {
                        Role::Control => {
                            assert_eq!(
                                read_request::<Control>(&mut client).await.unwrap(),
                                Control::Status { instance: None }
                            );
                            write_frame(&mut client, &Ack::Rejected(Rejection::Unavailable))
                                .await
                                .unwrap();
                            let mut s = listener.accept().await.unwrap();
                            assert_eq!(
                                read_request::<Control>(&mut s).await.unwrap(),
                                Control::Status {
                                    instance: Some(PEER)
                                }
                            );
                            grant(s, std::future::pending()).await.unwrap();
                        }
                        Role::Data => {
                            assert_eq!(
                                read_request::<Data>(&mut client).await.unwrap(),
                                Data::Dns {
                                    peer: PEER,
                                    wire: vec![9; 12]
                                }
                            );
                            write_frame(&mut client, &Ack::Dns { wire: vec![7; 12] })
                                .await
                                .unwrap();
                        }
                    }
                }
                "foreign" => {
                    UnixStream::connect(path).await.unwrap();
                }
                "client" => {
                    assert!(fs::read_to_string("/proc/self/mountinfo")
                        .unwrap()
                        .lines()
                        .any(|line| line.contains(&format!(" {} ro,", dir.display()))));
                    assert!(fs::remove_file(path).is_err());
                    match role {
                        Role::Control => {
                            assert_eq!(
                                control(&Control::Status { instance: None }).await.unwrap(),
                                Ack::Rejected(Rejection::Unavailable)
                            );
                            assert_eq!(guarded(PEER, async { Ok(8) }).await.unwrap(), 8);
                        }
                        Role::Data => {
                            assert_eq!(exchange_dns(PEER, vec![9; 12]).await.unwrap(), vec![7; 12])
                        }
                    }
                }
                _ => panic!("unexpected child"),
            }
            return;
        }

        fs::create_dir(dir).unwrap();
        chown(dir, Some(owner), Some(peer)).unwrap();
        fs::set_permissions(dir, fs::Permissions::from_mode(0o2710)).unwrap();
        let child = |mode: &str, uid: u32, gid: u32| {
            let mut command = Command::new("unshare");
            command.args(["--mount","--propagation","private","--","sh","-ec",
                r#"if test "$IPC_CHILD" = client; then
                    mount --bind "$IPC_DIR" "$IPC_DIR"
                    mount -o remount,bind,ro "$IPC_DIR"
                fi
                exec setpriv --reuid="$1" --regid="$2" --groups="$3" "$4" --ignored --exact isolated_linux_sockets --nocapture"#,
                "ipc"])
                .arg(uid.to_string()).arg(gid.to_string()).arg((if mode == "foreign" { peer } else { gid }).to_string()).arg(env::current_exe().unwrap())
                .env("IPC_CHILD",mode).env("IPC_ROLE",name).env("IPC_DIR",dir);
            command
        };
        for (uid, gid) in [(10005, peer), (owner, 10005)] {
            let _foreign = std::os::unix::net::UnixListener::bind(path).unwrap();
            chown(path, Some(uid), Some(gid)).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o660)).unwrap();
            assert!(child("refuse", owner, owner).status().unwrap().success());
            assert_eq!(path.metadata().unwrap().uid(), uid);
            fs::remove_file(path).unwrap();
        }
        let mut server = child("serve", owner, owner)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        assert!(BufReader::new(server.stdout.as_mut().unwrap())
            .lines()
            .any(|line| line.unwrap() == "ready"));
        for (uid, gid) in [(10005, peer), (peer, 10005)] {
            assert!(child("foreign", uid, gid).status().unwrap().success());
        }
        assert!(child("client", peer, peer).status().unwrap().success());
        assert!(server.wait().unwrap().success());
    }
}
