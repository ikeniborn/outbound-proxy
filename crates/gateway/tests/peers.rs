#![cfg(target_os = "linux")]

use base64::{engine::general_purpose::STANDARD, Engine};
use gateway::{Gateway, PacketEvent, Packets, Store};
use gateway_api::{read_frame, Ack, Instance, Limits, Mutation, Rejection};
use gotatun::{
    noise::{index_table::IndexTable, rate_limiter::RateLimiter, Tunn, TunnResult},
    packet::Packet,
    x25519::{PublicKey, StaticSecret},
};
use std::{
    fs,
    net::{Ipv4Addr, SocketAddrV4},
    os::unix::fs::PermissionsExt,
    sync::Arc,
    time::Duration,
};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UdpSocket, UnixStream},
    time::timeout,
};

const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;
const WAIT: Duration = Duration::from_secs(2);
const QUIET: Duration = Duration::from_millis(100);

struct Client {
    key: PublicKey,
    socket: UdpSocket,
    tunnel: Tunn,
    limiter: Arc<RateLimiter>,
}

impl Client {
    async fn new(server: PublicKey, port: u16) -> Self {
        let secret = StaticSecret::random();
        let key = PublicKey::from(&secret);
        let socket = UdpSocket::bind((LOCAL, 0)).await.unwrap();
        socket.connect((LOCAL, port)).await.unwrap();
        let limiter = Arc::new(RateLimiter::new(&key, 10));
        let tunnel = Tunn::new(
            secret,
            server,
            None,
            None,
            IndexTable::from_os_rng(),
            limiter.clone(),
        );
        Self {
            key,
            socket,
            tunnel,
            limiter,
        }
    }

    fn add(&self, name: &str) -> Mutation {
        Mutation::Add {
            name: name.into(),
            public: STANDARD.encode(self.key.as_bytes()),
        }
    }

    async fn receive(&mut self) -> TunnResult {
        let mut buf = [0; 2048];
        let (len, src) = self.socket.recv_from(&mut buf).await.unwrap();
        let packet = self
            .limiter
            .verify_packet(src, Packet::from_bytes(buf[..len].into()))
            .unwrap();
        self.tunnel.handle_incoming_packet(packet)
    }

    async fn handshake(&mut self) {
        let packet = self.tunnel.format_handshake_initiation(true).unwrap();
        self.socket.send(&packet.into_bytes()).await.unwrap();
        let TunnResult::WriteToNetwork(keepalive) = self.receive().await else {
            panic!("handshake failed")
        };
        self.socket.send(&Packet::from(keepalive)).await.unwrap();
    }

    async fn send(&mut self, bytes: &[u8]) {
        let packet = self
            .tunnel
            .encapsulate_with_session(Packet::from_bytes(bytes.into()))
            .unwrap();
        self.socket.send(&packet.into_bytes()).await.unwrap();
    }
}

fn fixture() -> (TempDir, Store, PublicKey, u16) {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let key = Store::provision(dir.path()).unwrap();
    let mut store = Store::open(dir.path(), &key).unwrap();
    let server: [u8; 32] = STANDARD.decode(&key).unwrap().try_into().unwrap();
    let port = std::net::UdpSocket::bind((LOCAL, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    store.set_endpoint(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), port));
    (dir, store, PublicKey::from(server), port)
}

fn packet(src: u8, dst: u8) -> Vec<u8> {
    vec![
        0x45, 0, 0, 20, 0, 0, 0, 0, 64, 6, 0, 0, 10, 83, 0, src, 10, 83, 0, dst,
    ]
}

async fn admit(client: &mut Client, queue: &mut Packets, slot: u8) -> Instance {
    client.send(&packet(slot, 1)).await;
    let event = timeout(WAIT, queue.recv()).await.unwrap().unwrap();
    assert_eq!(event.bytes, packet(slot, 1));
    event.peer
}

#[tokio::test]
async fn live_limits_pace_both_directions_without_replacing_the_tunnel() {
    let (_dir, mut store, server, port) = fixture();
    let mut phone = Client::new(server, port).await;
    let mut tablet = Client::new(server, port).await;
    store.change(0, phone.add("phone")).unwrap();
    store.change(1, tablet.add("tablet")).unwrap();
    store
        .change(2, Mutation::Gateway { enabled: true })
        .unwrap();
    let (mut owner, mut packets) = Gateway::new(store, LOCAL).await.unwrap();
    timeout(WAIT, phone.handshake()).await.unwrap();
    timeout(WAIT, tablet.handshake()).await.unwrap();
    let peer = admit(&mut phone, &mut packets, 2).await;
    let other = admit(&mut tablet, &mut packets, 3).await;
    let (a, mut proxy) = UnixStream::pair().unwrap();
    let grants = owner.peers();
    let grant = tokio::spawn(async move { grants.grant(peer, a).await });
    assert_eq!(read_frame::<Ack>(&mut proxy).await.unwrap(), Ack::Active);
    let limits = Limits {
        download_mbps: 1,
        upload_mbps: 1,
    };
    let result = owner
        .apply(
            3,
            Mutation::Limits {
                id: peer.id,
                limits,
            },
        )
        .await
        .unwrap();
    assert_eq!(result.devices[0].limits, limits);
    assert!(result.devices[0].handshake_age_secs.is_some());
    assert_eq!(admit(&mut phone, &mut packets, 2).await, peer);
    assert_eq!(admit(&mut tablet, &mut packets, 3).await, other);
    let large = |src, dst| {
        let mut bytes = packet(src, dst);
        bytes.resize(1250, 0);
        bytes[2..4].copy_from_slice(&1250u16.to_be_bytes());
        bytes
    };
    // At 1 Mbps, 12 packets take 120 ms less the initial burst.
    let start = tokio::time::Instant::now();
    for _ in 0..12 {
        phone.send(&large(2, 1)).await;
    }
    for _ in 0..12 {
        assert_eq!(
            timeout(WAIT, packets.recv()).await.unwrap().unwrap().peer,
            peer
        );
    }
    assert!(start.elapsed() >= Duration::from_millis(95));
    let start = tokio::time::Instant::now();
    for _ in 0..12 {
        assert!(packets.try_send(PacketEvent {
            peer,
            bytes: large(1, 2)
        }));
    }
    for _ in 0..12 {
        let TunnResult::WriteToTunnel(bytes) = timeout(WAIT, phone.receive()).await.unwrap() else {
            panic!("missing paced reply");
        };
        assert_eq!(&bytes[..1250], large(1, 2));
    }
    assert!(start.elapsed() >= Duration::from_millis(95));
    owner
        .apply(
            4,
            Mutation::Limits {
                id: peer.id,
                limits: Limits::default(),
            },
        )
        .await
        .unwrap();
    assert_eq!(admit(&mut phone, &mut packets, 2).await, peer);
    assert_eq!(admit(&mut tablet, &mut packets, 3).await, other);
    // The same proxy work grant remains open across applying and lifting the cap.
    assert!(matches!(proxy.try_read(&mut [0]), Err(e) if e.kind()==std::io::ErrorKind::WouldBlock));
    proxy.write_u8(1).await.unwrap();
    timeout(WAIT, grant).await.unwrap().unwrap().unwrap();
}

#[tokio::test]
async fn authenticated_packets_are_fenced_across_reenable_without_resetting_another_tunnel() {
    let (_dir, mut store, server, port) = fixture();
    let mut first = Client::new(server, port).await;
    let mut second = Client::new(server, port).await;
    store.change(0, first.add("first")).unwrap();
    store.change(1, second.add("second")).unwrap();
    let (mut gateway, mut queue) = Gateway::new(store, LOCAL).await.unwrap();
    let peers = gateway.peers();
    assert!(!gateway.status().await.unwrap().enabled);
    assert!(std::net::UdpSocket::bind((LOCAL, port)).is_ok());
    let status = gateway
        .apply(2, Mutation::Gateway { enabled: true })
        .await
        .unwrap();
    assert!(status.enabled);
    assert!(status
        .devices
        .iter()
        .all(|d| d.handshake_age_secs.is_none()));
    timeout(WAIT, first.handshake()).await.unwrap();
    timeout(WAIT, second.handshake()).await.unwrap();
    let retired = admit(&mut first, &mut queue, 2).await;
    let survivor = admit(&mut second, &mut queue, 3).await;
    assert_eq!((retired.id, survivor.id), (1, 2));
    first.send(&packet(3, 1)).await;
    assert!(timeout(QUIET, queue.recv()).await.is_err());
    assert!(!queue.try_send(PacketEvent {
        peer: retired,
        bytes: packet(1, 3)
    }));
    assert!(queue.try_send(PacketEvent {
        peer: retired,
        bytes: packet(1, 2)
    }));
    let TunnResult::WriteToTunnel(bytes) = timeout(WAIT, first.receive()).await.unwrap() else {
        panic!("reply lost")
    };
    assert_eq!(&bytes[..20], packet(1, 2));
    let status = gateway.status().await.unwrap();
    for device in &status.devices {
        assert!(device.handshake_age_secs.is_some());
        assert!(device.rx_bytes > 0 && device.tx_bytes > 0);
    }
    assert!(status.devices[0].tx_bytes > status.devices[1].tx_bytes);
    let before = status.devices[1].rx_bytes;
    let (a, mut proxy) = UnixStream::pair().unwrap();
    let grants = peers.clone();
    let grant = tokio::spawn(async move { grants.grant(retired, a).await });
    assert_eq!(read_frame::<Ack>(&mut proxy).await.unwrap(), Ack::Active);
    let revoke = async {
        gateway
            .apply(
                3,
                Mutation::Enable {
                    id: 1,
                    enabled: false,
                },
            )
            .await
            .unwrap()
    };
    let drain = async {
        assert_eq!(proxy.read(&mut [0]).await.unwrap(), 0);
        assert!(!peers.active(&retired));
        assert!(peers.active(&survivor));
        assert_eq!(admit(&mut second, &mut queue, 3).await, survivor);
        proxy.write_u8(1).await.unwrap();
    };
    let (disabled, ()) = timeout(WAIT, async { tokio::join!(revoke, drain) })
        .await
        .unwrap();
    grant.await.unwrap().unwrap();
    assert!(disabled.devices[1].rx_bytes > before);
    assert!(timeout(QUIET, first.handshake()).await.is_err());
    gateway
        .apply(
            4,
            Mutation::Enable {
                id: 1,
                enabled: true,
            },
        )
        .await
        .unwrap();
    first.send(&packet(2, 1)).await;
    assert!(timeout(QUIET, queue.recv()).await.is_err());
    timeout(WAIT, first.handshake()).await.unwrap();
    let reenabled = admit(&mut first, &mut queue, 2).await;
    assert_ne!(retired.nonce, reenabled.nonce);
    assert!(!peers.active(&retired));
    assert!(!queue.try_send(PacketEvent {
        peer: retired,
        bytes: packet(1, 2)
    }));
    assert!(peers.active(&reenabled));
    assert_eq!(admit(&mut second, &mut queue, 3).await, survivor);
    gateway
        .apply(5, Mutation::Gateway { enabled: false })
        .await
        .unwrap();
    assert!(!peers.active(&survivor));
    assert!(!peers.active(&reenabled));
    assert!(!gateway.status().await.unwrap().enabled);
}

#[tokio::test]
async fn no_live_admission_after_failed_persistence() {
    let (dir, mut store, server, port) = fixture();
    let mut client = Client::new(server, port).await;
    store.change(0, client.add("first")).unwrap();
    store
        .change(1, Mutation::Gateway { enabled: true })
        .unwrap();
    let (mut gateway, mut queue) = Gateway::new(store, LOCAL).await.unwrap();
    timeout(WAIT, client.handshake()).await.unwrap();
    let current = admit(&mut client, &mut queue, 2).await;
    let peers = gateway.peers();
    assert_eq!(
        gateway.apply(1, Mutation::Delete { id: 1 }).await,
        Err(Rejection::Conflict)
    );
    assert!(peers.active(&current));
    fs::create_dir(dir.path().join(".state.tmp")).unwrap();
    assert_eq!(
        gateway.apply(2, Mutation::Delete { id: 1 }).await,
        Err(Rejection::Unavailable)
    );
    assert!(!peers.active(&current));
    assert!(timeout(QUIET, client.handshake()).await.is_err());
    assert_eq!(gateway.status().await, Err(Rejection::Unavailable));
}

#[tokio::test]
async fn reject_invalid_endpoints_and_udp_conflicts_before_persisting_enable() {
    for value in [
        "0.0.0.0:1",
        "192.0.2.1:0",
        "255.255.255.255:1",
        "224.0.0.1:1",
    ] {
        let (_dir, mut store, _, _) = fixture();
        store.set_endpoint(value.parse().unwrap());
        assert!(Gateway::new(store, LOCAL).await.is_err());
    }
    let (dir, store, _, port) = fixture();
    let public = store.status().server_public;
    let guard = UdpSocket::bind((LOCAL, port)).await.unwrap();
    let (mut gateway, _) = Gateway::new(store, LOCAL).await.unwrap();
    assert_eq!(
        gateway.apply(0, Mutation::Gateway { enabled: true }).await,
        Err(Rejection::Unavailable)
    );
    drop(gateway);
    drop(guard);
    assert!(!Store::open(dir.path(), &public).unwrap().status().enabled);
}

#[tokio::test]
async fn immediate_port_reuse_and_empty_gateway_enrollment() {
    let (_dir, store, server, port) = fixture();
    let mut client = Client::new(server, port).await;
    let (mut gateway, mut queue) = Gateway::new(store, LOCAL).await.unwrap();
    gateway
        .apply(0, Mutation::Gateway { enabled: true })
        .await
        .unwrap();
    gateway.apply(1, client.add("first")).await.unwrap();
    timeout(WAIT, client.handshake()).await.unwrap();
    let old = admit(&mut client, &mut queue, 2).await;
    gateway
        .apply(2, Mutation::Gateway { enabled: false })
        .await
        .unwrap();
    assert!(std::net::UdpSocket::bind((LOCAL, port)).is_ok());
    gateway
        .apply(3, Mutation::Gateway { enabled: true })
        .await
        .unwrap();
    timeout(WAIT, client.handshake()).await.unwrap();
    let current = admit(&mut client, &mut queue, 2).await;
    assert_ne!(old, current);
}

#[tokio::test]
async fn never_confirm_revocation_without_a_grant_completion() {
    for cancel in [false, true] {
        let (_dir, mut store, server, port) = fixture();
        let mut client = Client::new(server, port).await;
        store.change(0, client.add("first")).unwrap();
        store
            .change(1, Mutation::Gateway { enabled: true })
            .unwrap();
        let (mut gateway, mut queue) = Gateway::new(store, LOCAL).await.unwrap();
        timeout(WAIT, client.handshake()).await.unwrap();
        let current = admit(&mut client, &mut queue, 2).await;
        let (a, mut proxy) = UnixStream::pair().unwrap();
        let grants = gateway.peers();
        let grant = tokio::spawn(async move { grants.grant(current, a).await });
        assert_eq!(read_frame::<Ack>(&mut proxy).await.unwrap(), Ack::Active);
        if cancel {
            grant.abort();
            assert!(grant.await.unwrap_err().is_cancelled());
        } else {
            proxy.write_u8(0).await.unwrap();
            assert!(grant.await.unwrap().is_err());
        }
        assert_eq!(
            gateway.apply(2, Mutation::Delete { id: 1 }).await,
            Err(Rejection::Unavailable)
        );
        assert!(!gateway.peers().active(&current));
    }
}
