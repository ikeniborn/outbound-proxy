#[allow(dead_code)]
mod support;

use proxy::{
    catalog::{Entry, State},
    failover::due,
    operations::{Action, Owner, View},
    runtime::Network,
    store::Store,
    Error,
};
use serde_json::json;
use std::collections::HashMap;
use support::{authenticated, head, listener, within, Ca};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpSocket, TcpStream},
    time::{timeout, Duration},
};
use tokio_rustls::server::TlsStream;

fn settings() -> HashMap<String, String> {
    [
        ("OP_MANAGEMENT_IP", "127.0.0.2"),
        ("OP_MANAGEMENT_SOURCES", "127.0.0.1/32"),
        ("OP_FORWARD_IP", "127.0.0.2"),
        ("OP_FORWARD_SOURCES", "127.0.0.1/32"),
        ("OP_HOST_PORT", "23456"),
        ("OP_IMAGE", "example/proxy:test"),
        ("OP_INVENTORY_NETWORK", "site-clients"),
        ("OP_LAN_IP", "192.0.2.3"),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value.to_owned()))
    .collect()
}

#[test]
fn due_only_at_or_after_the_interval_on_standalone_running_routes() {
    assert!(!due(false, true, 61, 60));
    assert!(!due(true, false, 61, 60));
    assert!(!due(true, true, 59, 60));
    assert!(due(true, true, 60, 60));
    assert!(due(true, true, 61, 60));
}

#[test]
fn reject_ambiguous_destinations_and_broad_management_sources() {
    let mut env = settings();
    Network::configured(&env).unwrap();
    env.insert("OP_CLIENT_IP".into(), "127.0.1.2".into());
    assert!(Network::configured(&env).is_err());
    env.insert("OP_CLIENT_SUBNET".into(), "127.0.1.0/28".into());
    Network::configured(&env).unwrap();
    for (field, invalid) in [
        ("OP_CLIENT_SUBNET", "127.0.0.0/8"),
        ("OP_CLIENT_SUBNET", "127.0.1.2/28"),
        ("OP_CLIENT_SUBNET", "127.0.2.0/28"),
        ("OP_CLIENT_IP", "127.0.0.2"),
        ("OP_MANAGEMENT_IP", "0.0.0.0"),
        ("OP_MANAGEMENT_SOURCES", "127.0.0.1/32,127.0.0.0/24"),
        ("OP_MANAGEMENT_SOURCES", "127.0.1.9/32"),
        ("OP_FORWARD_SOURCES", "127.0.1.0/24"),
        ("OP_FORWARD_SOURCES", ""),
        ("OP_FORWARD_IP", "224.1.2.3"),
        ("OP_FORWARD_IP", "127.0.1.9"),
        ("OP_LAN_IP", "0.0.0.0"),
        ("OP_HOST_PORT", "18890"),
        ("OP_HOST_PORT", "18889"),
        ("OP_HOST_PORT", "0"),
    ] {
        let mut bad = env.clone();
        bad.insert(field.into(), invalid.into());
        assert!(Network::configured(&bad).is_err(), "{field}={invalid}");
    }
}

#[tokio::test]
async fn management_requires_the_configured_interface_destination_and_source() {
    let net = Network::configured(&settings())
        .unwrap()
        .loopback_only(23456, 0)
        .unwrap();
    let panel = net.bind_management().unwrap();
    let address = panel.local_addr().unwrap();
    assert_eq!(address.ip().to_string(), "127.0.0.2");
    let other = TcpSocket::new_v4().unwrap();
    other.bind("127.0.0.5:0".parse().unwrap()).unwrap();
    let mut denied = other.connect(address).await.unwrap();
    let client = TcpStream::connect(address).await.unwrap();
    let allowed = timeout(Duration::from_secs(3), panel.accept())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(allowed.peer_addr().unwrap(), client.local_addr().unwrap());
    assert_eq!(
        socket2::SockRef::from(&allowed).device().unwrap().unwrap(),
        b"lo"
    );
    assert_eq!(denied.read(&mut [0]).await.unwrap(), 0);
    let mut invalid = settings();
    invalid.insert("OP_FORWARD_IP".into(), "192.0.2.2".into());
    assert!(Network::configured(&invalid)
        .unwrap()
        .loopback_only(23456, 0)
        .is_err());
}

struct Lab {
    dir: TempDir,
    owner: Owner,
    ca: Ca,
    port: u16,
}

fn entry(name: &str, server: &TcpListener) -> Entry {
    Entry {
        dns: Default::default(),
        name: name.into(),
        uri: format!(
            "https://fixture:fixture-pass@{}",
            server.local_addr().unwrap()
        ),
    }
}

impl Lab {
    async fn new(clients: bool) -> Self {
        Self::configured(clients, false).await
    }

    async fn configured(clients: bool, vpn: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut env = settings();
        if vpn {
            env.insert("OP_WG_ENDPOINT".into(), "192.0.2.1:51821".into());
            env.insert("OP_WG_EXCLUDED".into(), "192.0.2.1/32".into());
        }
        if clients {
            env.insert("OP_CLIENT_IP".into(), "127.0.1.2".into());
            env.insert("OP_CLIENT_SUBNET".into(), "127.0.1.0/28".into());
        }
        let port = listener().await.local_addr().unwrap().port();
        let network = Network::configured(&env)
            .unwrap()
            .loopback_only(port, 0)
            .unwrap();
        let ca = Ca::new();
        let owner = Owner::new(dir.path().join("catalog"), network, ca.geo_transport());
        Self {
            dir,
            owner,
            ca,
            port,
        }
    }

    fn store(&self) -> Store {
        Store::open(self.dir.path().join("catalog")).unwrap()
    }

    fn seed(&self, entries: Vec<Entry>, selected: &str, docker: bool) {
        let store = self.store();
        let state = State {
            upstreams: entries,
            selected: Some(selected.into()),
            enabled: true,
            failover: true,
            docker,
            port: 23456,
            ..State::default()
        };
        store.commit(&store.stage(&state).unwrap()).unwrap();
    }

    async fn receive(&self, server: &TcpListener) -> TlsStream<TcpStream> {
        let (socket, _) = server.accept().await.unwrap();
        let mut tls = self.ca.server("127.0.0.1").accept(socket).await.unwrap();
        let headers = head(&mut tls).await;
        assert!(headers.starts_with("CONNECT example.com:443 HTTP/1.1"));
        assert!(authenticated(&headers));
        tls
    }

    async fn reply(&self, mut tls: TlsStream<TcpStream>, status: u16) {
        tls.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
        tls.flush().await.unwrap();
        let mut origin = self.ca.server("example.com").accept(tls).await.unwrap();
        assert!(head(&mut origin).await.starts_with("GET / HTTP/1.1"));
        origin
            .write_all(format!("HTTP/1.1 {status} status\r\nContent-Length: 0\r\n\r\n").as_bytes())
            .await
            .unwrap();
        origin.flush().await.unwrap();
    }

    async fn probe(
        &self,
        action: Action,
        server: &TcpListener,
        status: u16,
    ) -> Result<View, Error> {
        let (result, ()) = within(async {
            tokio::join!(self.owner.run(action), async {
                self.reply(self.receive(server).await, status).await
            })
        })
        .await;
        result
    }
}

#[tokio::test]
async fn catalog_actions_are_serialized_redacted_and_notify_committed_entry_changes() {
    let lab = Lab::new(false).await;
    let owner = &lab.owner;
    let mut entries = owner.entries();
    let first = owner.run(Action::Boot).await.unwrap();
    assert_eq!(
        serde_json::to_value(first).unwrap(),
        json!({
            "selected": null, "port":18888, "enabled":false, "docker":false, "failover":false,
            "interval":60, "upstreams":[], "running":false, "boot_enabled":false,
            "docker_supported":false, "recovery_pending":false,
            "deployment":{"image":"example/proxy:test","endpoints":["127.0.0.1:23456","192.0.2.3:23456"]},
            "bridge":{"name":"site-clients","status":"unavailable"}
        })
    );
    assert_eq!(
        owner.run(Action::Enable).await.unwrap_err(),
        Error::MissingSelection
    );
    assert_eq!(
        owner.run(Action::Port).await.unwrap_err().to_string(),
        "Change the published port with the deployment script"
    );
    assert_eq!(
        owner
            .run(Action::Docker(true))
            .await
            .unwrap_err()
            .to_string(),
        "Docker access is unavailable on this platform"
    );
    assert_eq!(
        owner
            .run(Action::Use("missing".into()))
            .await
            .unwrap_err()
            .to_string(),
        "Unknown upstream name"
    );
    let server = listener().await;
    let one = entry("one", &server);
    let add = owner.run(Action::Add(one.clone())).await.unwrap();
    assert_eq!(entries.borrow_and_update().len(), 1);
    assert_eq!(entries.borrow()[0].entry, one);
    assert!(!format!("{add:?}").contains("fixture"));
    let json = serde_json::to_value(add).unwrap();
    assert_eq!(
        json["upstreams"],
        json!([{"name":"one","host":"127.0.0.1","port":server.local_addr().unwrap().port()}])
    );
    assert_eq!(
        owner.run(Action::Add(one)).await.unwrap_err(),
        Error::Duplicate
    );
    owner
        .run(Action::Update {
            new_name: None,
            name: "one".into(),
            uri: None,
        })
        .await
        .unwrap();
    assert!(!entries.has_changed().unwrap());
    let generation = lab.store().current().unwrap();
    let checked = lab
        .probe(Action::Check("one".into()), &server, 200)
        .await
        .unwrap();
    assert!(checked.selected.is_none());
    assert_eq!(lab.store().current().unwrap(), generation);
    assert!(lab
        .probe(Action::Use("one".into()), &server, 204)
        .await
        .is_err());
    assert!(owner.run(Action::List).await.unwrap().selected.is_none());
    lab.probe(Action::Use("one".into()), &server, 200)
        .await
        .unwrap();
    let selected_generation = lab.store().current().unwrap();
    assert_eq!(
        owner.run(Action::Remove("one".into())).await.unwrap_err(),
        Error::SelectedUpstream
    );
    assert_eq!(lab.store().current().unwrap(), selected_generation);
    assert!(!entries.has_changed().unwrap());
    let two = listener().await;
    let other = entry("one", &two);
    owner
        .run(Action::Update {
            new_name: None,
            name: "one".into(),
            uri: Some(other.uri.clone()),
        })
        .await
        .unwrap();
    assert_eq!(entries.borrow_and_update().len(), 1);
    assert_eq!(entries.borrow()[0].entry, other);
    assert!(lab.probe(Action::Enable, &two, 503).await.is_err());
    assert!(!owner.run(Action::Status).await.unwrap().enabled);
    let enabled = lab.probe(Action::Enable, &two, 200).await.unwrap();
    assert!(enabled.enabled && enabled.running && enabled.boot_enabled);
    assert!(!owner.run(Action::Disable).await.unwrap().running);
    assert!(TcpStream::connect(("127.0.0.1", lab.port)).await.is_err());
    owner.run(Action::Add(entry("old", &server))).await.unwrap();
    owner.run(Action::Remove("old".into())).await.unwrap();
    assert_eq!(entries.borrow().len(), 1);
}

#[tokio::test]
async fn a_delayed_probe_cannot_overwrite_a_concurrent_manual_edit() {
    within(async {
        let lab = Lab::new(false).await;
        let server = listener().await;
        let other = listener().await;
        lab.owner
            .run(Action::Add(entry("old", &server)))
            .await
            .unwrap();
        let owner = lab.owner.clone();
        let probe = tokio::spawn(async move { owner.run(Action::Use("old".into())).await });
        let tls = lab.receive(&server).await;
        lab.owner
            .run(Action::Add(entry("new", &other)))
            .await
            .unwrap();
        lab.reply(tls, 200).await;
        assert_eq!(probe.await.unwrap().unwrap_err(), Error::InvalidGeneration);
        let state = lab.store().load().unwrap();
        assert_eq!(state.upstreams.len(), 2);
        assert!(state.selected.is_none());
    })
    .await;
}

#[tokio::test]
async fn boot_restores_unreachable_route_and_normalizes_deployment_settings() {
    let lab = Lab::new(false).await;
    lab.seed(vec![entry("one", &listener().await)], "one", true);
    let view = within(lab.owner.run(Action::Boot)).await.unwrap();
    assert!(view.running && view.boot_enabled && view.failover);
    assert!(!view.docker || view.docker_supported);
    let state = lab.store().load().unwrap();
    assert_eq!(state.port, 18888);
    assert!(!state.docker);
    TcpStream::connect(("127.0.0.2", lab.port)).await.unwrap();
    assert!(TcpStream::connect(("127.0.1.2", lab.port)).await.is_err());
    lab.owner.shutdown().await;
    assert!(TcpStream::connect(("127.0.0.2", lab.port)).await.is_err());
    assert!(lab.store().load().unwrap().enabled);
}

#[tokio::test]
async fn explicit_disable_clears_failed_recovery_without_rebinding() {
    let lab = Lab::new(false).await;
    lab.seed(vec![entry("one", &listener().await)], "one", true);
    let _occupied = TcpListener::bind(("127.0.0.2", lab.port)).await.unwrap();
    assert_eq!(
        lab.owner.run(Action::Boot).await.unwrap_err(),
        Error::RecoveryFailed
    );
    assert_eq!(
        lab.owner.run(Action::Recover).await.unwrap_err(),
        Error::RecoveryFailed
    );
    assert!(
        lab.owner
            .run(Action::Status)
            .await
            .unwrap()
            .recovery_pending
    );
    assert!(TcpStream::connect(("127.0.0.1", lab.port)).await.is_err());
    let view = lab.owner.run(Action::Disable).await.unwrap();
    assert!(!view.running && !view.enabled && !view.recovery_pending);
    assert_eq!(view.selected.as_deref(), Some("one"));
    let state = lab.store().load().unwrap();
    assert!(!state.docker && !state.enabled);
    assert_eq!(state.port, 18888);
}

impl Lab {
    async fn tunnel(&self, server: &TcpListener) -> (TcpStream, TlsStream<TcpStream>) {
        let mut client = TcpStream::connect(("127.0.0.2", self.port)).await.unwrap();
        client
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
            .await
            .unwrap();
        let mut peer = self.receive(server).await;
        peer.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
        peer.flush().await.unwrap();
        assert!(head(&mut client).await.starts_with("HTTP/1.1 200"));
        (client, peer)
    }

    async fn boot(&self, entries: Vec<Entry>) {
        self.seed(entries, "active", false);
        assert!(self.owner.run(Action::Boot).await.unwrap().running);
    }

    async fn reject_active_twice(&self, active: &TcpListener) {
        self.reply(within(self.receive(active)).await, 502).await;
        quiet(active).await;
        advance(2).await;
        quiet(active).await;
        advance(1).await;
        self.reply(within(self.receive(active)).await, 502).await;
    }
}

async fn quiet(server: &TcpListener) {
    assert!(timeout(Duration::from_millis(75), server.accept())
        .await
        .is_err());
}

async fn advance(seconds: u64) {
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(seconds)).await;
    tokio::time::resume();
}

async fn roundtrip(client: &mut TcpStream, peer: &mut TlsStream<TcpStream>) {
    client.write_u8(17).await.unwrap();
    assert_eq!(peer.read_u8().await.unwrap(), 17);
    peer.write_u8(23).await.unwrap();
    peer.flush().await.unwrap();
    assert_eq!(client.read_u8().await.unwrap(), 23);
}

#[tokio::test]
async fn failed_candidate_or_prepare_and_schedule_edits_keep_tunnel_until_real_cutover() {
    within(async {
        let lab = Lab::new(true).await;
        let old = listener().await;
        let other = listener().await;
        lab.boot(vec![entry("active", &old), entry("other", &other)])
            .await;
        let (mut client, mut peer) = lab.tunnel(&old).await;
        let generation = lab.store().current().unwrap();
        let third = listener().await;
        let change = Action::Update {
            new_name: None,
            name: "active".into(),
            uri: Some(entry("active", &third).uri.clone()),
        };
        assert_eq!(
            lab.probe(change, &third, 503).await.unwrap_err(),
            Error::CandidateFailed
        );
        assert_eq!(lab.store().current().unwrap(), generation);
        roundtrip(&mut client, &mut peer).await;
        assert!(lab
            .probe(Action::Use("other".into()), &other, 503)
            .await
            .is_err());
        let occupied = TcpListener::bind(("127.0.1.2", lab.port)).await.unwrap();
        assert_eq!(
            lab.probe(Action::Docker(true), &old, 200)
                .await
                .unwrap_err(),
            Error::ChangeFailed
        );
        drop(occupied);
        assert_eq!(lab.store().current().unwrap(), generation);
        assert!(!lab.owner.run(Action::Status).await.unwrap().docker);
        roundtrip(&mut client, &mut peer).await;
        lab.owner.run(Action::Failover(false)).await.unwrap();
        roundtrip(&mut client, &mut peer).await;
        let view = lab
            .probe(Action::Use("other".into()), &other, 200)
            .await
            .unwrap();
        assert_eq!(view.selected.as_deref(), Some("other"));
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        assert!(peer.read_u8().await.is_err());
        quiet(&other).await;
        let (mut next, mut upstream) = lab.tunnel(&other).await;
        roundtrip(&mut next, &mut upstream).await;
        lab.owner.shutdown().await;
        assert_eq!(next.read(&mut [0]).await.unwrap(), 0);
    })
    .await;
}

#[tokio::test]
async fn forwarding_filters_peers_and_requires_both_docker_opt_ins() {
    within(async {
        let lab = Lab::new(true).await;
        let active = listener().await;
        lab.boot(vec![entry("active", &active)]).await;
        assert!(TcpStream::connect(("127.0.1.2", lab.port)).await.is_err());
        assert_eq!(
            lab.probe(Action::Docker(true), &active, 204)
                .await
                .unwrap_err(),
            Error::CandidateFailed
        );
        assert!(TcpStream::connect(("127.0.1.2", lab.port)).await.is_err());
        assert!(
            lab.probe(Action::Docker(true), &active, 200)
                .await
                .unwrap()
                .docker
        );
        for ip in ["127.0.0.1", "127.0.0.2", "127.0.1.2"] {
            let socket = TcpSocket::new_v4().unwrap();
            socket.bind("127.0.0.55:0".parse().unwrap()).unwrap();
            let mut denied = socket
                .connect(format!("{ip}:{}", lab.port).parse().unwrap())
                .await
                .unwrap();
            denied
                .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
                .await
                .unwrap();
            assert!(head(&mut denied).await.starts_with("HTTP/1.1 403"));
        }
        quiet(&active).await;
        let socket = TcpSocket::new_v4().unwrap();
        socket.bind("127.0.1.5:0".parse().unwrap()).unwrap();
        let mut allowed = socket
            .connect(format!("127.0.1.2:{}", lab.port).parse().unwrap())
            .await
            .unwrap();
        allowed
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
            .await
            .unwrap();
        let mut peer = lab.receive(&active).await;
        peer.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
        peer.flush().await.unwrap();
        head(&mut allowed).await;
        roundtrip(&mut allowed, &mut peer).await;
        assert!(
            !lab.probe(Action::Docker(false), &active, 200)
                .await
                .unwrap()
                .docker
        );
        assert_eq!(allowed.read(&mut [0]).await.unwrap(), 0);
        assert!(TcpStream::connect(("127.0.1.2", lab.port)).await.is_err());
    })
    .await;
}

#[tokio::test]
async fn automatic_failover_waits_for_interval_and_retries_before_ordered_selection() {
    let lab = Lab::new(false).await;
    let active = listener().await;
    let first = listener().await;
    let second = listener().await;
    let last = listener().await;
    lab.boot(vec![
        entry("first", &first),
        entry("active", &active),
        entry("last", &last),
        entry("second", &second),
    ])
    .await;
    lab.owner
        .run(Action::Priority {
            name: "second".into(),
            position: 2,
        })
        .await
        .unwrap();
    let saved = lab.store().load().unwrap();
    assert_eq!(saved.upstreams[1].name, "second");
    assert_eq!(saved.selected.as_deref(), Some("active"));
    let owner = lab.owner.clone();
    let task = tokio::spawn(async move { owner.supervise().await });
    tokio::task::yield_now().await;
    advance(59).await;
    quiet(&active).await;
    advance(1).await;
    lab.reject_active_twice(&active).await;
    lab.reply(within(lab.receive(&first)).await, 503).await;
    lab.reply(within(lab.receive(&second)).await, 200).await;
    within(async {
        while lab
            .owner
            .run(Action::Status)
            .await
            .unwrap()
            .selected
            .as_deref()
            != Some("second")
        {
            tokio::task::yield_now().await;
        }
    })
    .await;
    quiet(&last).await;
    quiet(&active).await;
    let healthy = lab.probe(Action::Tick, &second, 200).await.unwrap();
    assert_eq!(healthy.selected.as_deref(), Some("second"));
    quiet(&first).await;
    lab.owner.run(Action::Failover(false)).await.unwrap();
    advance(70).await;
    lab.reply(within(lab.receive(&second)).await, 200).await;
    lab.owner.run(Action::Disable).await.unwrap();
    advance(70).await;
    quiet(&second).await;
    task.abort();
}

#[tokio::test]
async fn two_rejected_alternates_leave_the_old_route_and_tunnel_intact() {
    let lab = Lab::new(false).await;
    let active = listener().await;
    let a = listener().await;
    let b = listener().await;
    lab.boot(vec![
        entry("active", &active),
        entry("a", &a),
        entry("b", &b),
    ])
    .await;
    let (mut client, mut peer) = within(lab.tunnel(&active)).await;
    let generation = lab.store().current().unwrap();
    let owner = lab.owner.clone();
    let tick = tokio::spawn(async move { owner.run(Action::Tick).await });
    lab.reject_active_twice(&active).await;
    for server in [&a, &b] {
        lab.reply(within(lab.receive(server)).await, 502).await;
    }
    let error = within(tick).await.unwrap().unwrap_err();
    assert_eq!(
        error.to_string(),
        "Proxy candidate verification failed for all alternates"
    );
    assert_eq!(lab.store().current().unwrap(), generation);
    within(roundtrip(&mut client, &mut peer)).await;
}

#[tokio::test]
async fn a_successful_retry_or_a_concurrent_manual_change_prevents_failover() {
    let lab = Lab::new(false).await;
    let active = listener().await;
    let alternate = listener().await;
    lab.boot(vec![
        entry("active", &active),
        entry("alternate", &alternate),
    ])
    .await;
    let owner = lab.owner.clone();
    let tick = tokio::spawn(async move { owner.run(Action::Tick).await });
    lab.reply(within(lab.receive(&active)).await, 503).await;
    quiet(&active).await;
    advance(3).await;
    lab.reply(within(lab.receive(&active)).await, 200).await;
    assert_eq!(
        within(tick).await.unwrap().unwrap().selected.as_deref(),
        Some("active")
    );
    quiet(&alternate).await;

    let owner = lab.owner.clone();
    let tick = tokio::spawn(async move { owner.run(Action::Tick).await });
    lab.reject_active_twice(&active).await;
    let held = within(lab.receive(&alternate)).await;
    lab.owner.run(Action::Failover(false)).await.unwrap();
    lab.reply(held, 200).await;
    assert_eq!(
        within(tick).await.unwrap().unwrap_err(),
        Error::InvalidGeneration
    );
    assert_eq!(
        lab.probe(Action::Tick, &active, 200)
            .await
            .unwrap()
            .selected
            .as_deref(),
        Some("active")
    );
    quiet(&active).await;
}

#[tokio::test]
async fn check_preserves_selection_generation_and_the_complete_public_view() {
    let lab = Lab::new(false).await;
    let selected = listener().await;
    let other = listener().await;
    lab.owner
        .run(Action::Add(entry("selected", &selected)))
        .await
        .unwrap();
    lab.owner
        .run(Action::Add(entry("other", &other)))
        .await
        .unwrap();
    let before = lab
        .probe(Action::Use("selected".into()), &selected, 200)
        .await
        .unwrap();
    assert!(!before.enabled && !before.running);
    let generation = lab.store().current().unwrap();
    let checked = lab
        .probe(Action::Check("other".into()), &other, 200)
        .await
        .unwrap();
    let after = lab.owner.run(Action::Status).await.unwrap();
    assert_eq!(lab.store().current().unwrap(), generation);
    assert_eq!(checked.selected.as_deref(), Some("selected"));
    let expected = serde_json::to_value(before).unwrap();
    assert_eq!(serde_json::to_value(checked).unwrap(), expected);
    assert_eq!(serde_json::to_value(after).unwrap(), expected);
    quiet(&selected).await;
}

#[tokio::test]
async fn local_and_ingress_share_capacity_and_active_checks_use_the_guarded_listener() {
    let lab = Lab::new(false).await;
    let active = listener().await;
    lab.boot(vec![entry("active", &active)]).await;
    let mut held = vec![];
    for _ in 0..99 {
        held.push(TcpStream::connect(("127.0.0.1", lab.port)).await.unwrap());
    }
    let mut last = TcpStream::connect(("127.0.0.1", lab.port)).await.unwrap();
    last.write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
        .await
        .unwrap();
    let _peer = within(lab.receive(&active)).await;
    let mut excess = TcpStream::connect(("127.0.0.2", lab.port)).await.unwrap();
    assert_eq!(within(excess.read(&mut [0])).await.unwrap(), 0);
    let owner = lab.owner.clone();
    let tick = tokio::spawn(async move { owner.run(Action::Tick).await });
    quiet(&active).await;
    drop(held);
    advance(3).await;
    lab.reply(within(lab.receive(&active)).await, 200).await;
    assert!(within(tick).await.unwrap().unwrap().running);
}

#[tokio::test]
async fn restart_retries_a_failed_bind_and_stops_supervision_on_shutdown() {
    let lab = Lab::new(false).await;
    let active = listener().await;
    lab.seed(vec![entry("active", &active)], "active", false);
    let occupied = TcpListener::bind(("127.0.0.2", lab.port)).await.unwrap();
    assert_eq!(
        lab.owner.run(Action::Boot).await.unwrap_err(),
        Error::RecoveryFailed
    );
    let owner = lab.owner.clone();
    let task = tokio::spawn(async move { owner.supervise().await });
    tokio::task::yield_now().await;
    drop(occupied);
    advance(4).await;
    assert!(!lab.owner.run(Action::Status).await.unwrap().running);
    advance(1).await;
    within(async {
        while !lab.owner.run(Action::Status).await.unwrap().running {
            tokio::task::yield_now().await;
        }
    })
    .await;
    let owner = lab.owner.clone();
    let tick = tokio::spawn(async move { owner.run(Action::Tick).await });
    lab.reject_active_twice(&active).await;
    assert_eq!(within(tick).await.unwrap().unwrap_err(), Error::NoAlternate);
    assert!(lab.owner.run(Action::Status).await.unwrap().running);
    lab.owner.shutdown().await;
    within(task).await.unwrap();
}

#[tokio::test]
async fn verified_active_credential_edit_replaces_the_tunnel_only_after_success() {
    within(async {
        let lab = Lab::new(false).await;
        let active = listener().await;
        lab.boot(vec![entry("active", &active)]).await;
        let (mut client, mut peer) = lab.tunnel(&active).await;
        let edited = entry("active", &active)
            .uri
            .replace("fixture-pass", "changed");
        let mut updates = lab.owner.entries();
        for status in [503, 200] {
            let change = Action::Update {
                new_name: None,
                name: "active".into(),
                uri: Some(edited.clone()),
            };
            let owner = lab.owner.clone();
            let operation = tokio::spawn(async move { owner.run(change).await });
            let (socket, _) = active.accept().await.unwrap();
            let mut tls = lab.ca.server("127.0.0.1").accept(socket).await.unwrap();
            assert!(head(&mut tls).await.contains("Basic Zml4dHVyZTpjaGFuZ2Vk"));
            roundtrip(&mut client, &mut peer).await;
            lab.reply(tls, status).await;
            assert_eq!(operation.await.unwrap().is_ok(), status == 200);
            assert_eq!(updates.has_changed().unwrap(), status == 200);
        }
        assert_eq!(updates.borrow_and_update()[0].entry.uri, edited);
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        assert!(peer.read_u8().await.is_err());
    })
    .await;
}

#[tokio::test]
async fn legacy_opt_out_still_checks_the_standalone_route_at_the_saved_interval() {
    let lab = Lab::new(false).await;
    let active = listener().await;
    lab.seed(vec![entry("active", &active)], "active", false);
    {
        let store = lab.store();
        let mut state = store.load().unwrap();
        state.interval = 17;
        state.failover = false;
        store.commit(&store.stage(&state).unwrap()).unwrap();
    }
    lab.owner.run(Action::Boot).await.unwrap();
    let owner = lab.owner.clone();
    let task = tokio::spawn(async move { owner.supervise().await });
    tokio::task::yield_now().await;
    advance(16).await;
    quiet(&active).await;
    advance(1).await;
    lab.reply(within(lab.receive(&active)).await, 200).await;
    lab.owner.shutdown().await;
    within(task).await.unwrap();
}

#[tokio::test]
async fn automatic_failover_skips_different_vpn_dns_even_if_that_candidate_comes_first() {
    let lab = Lab::configured(false, true).await;
    let active = listener().await;
    let other = listener().await;
    let matching = listener().await;
    let mut a = entry("active", &active);
    a.dns.block_dot = true;
    let mut b = entry("matching", &matching);
    b.dns = a.dns.clone();
    lab.boot(vec![a, entry("other", &other), b]).await;
    let owner = lab.owner.clone();
    let tick = tokio::spawn(async move { owner.run(Action::Tick).await });
    lab.reject_active_twice(&active).await;
    lab.reply(within(lab.receive(&matching)).await, 200).await;
    assert_eq!(
        within(tick).await.unwrap().unwrap().selected.as_deref(),
        Some("matching")
    );
    quiet(&other).await;
}

#[tokio::test]
async fn rename_selected_preserves_private_settings_and_rejects_collisions() {
    let lab = Lab::configured(false, true).await;
    let active = listener().await;
    let backup = listener().await;
    let mut a = entry("active", &active);
    a.dns.block_dot = true;
    lab.boot(vec![a.clone(), entry("backup", &backup)]).await;
    let rename = |name: &str| Action::Update {
        name: "active".into(),
        new_name: Some(name.into()),
        uri: None,
    };
    assert_eq!(
        lab.owner.run(rename("backup")).await.unwrap_err(),
        Error::Duplicate
    );
    assert!(lab
        .owner
        .run(Action::Priority {
            name: "backup".into(),
            position: 0
        })
        .await
        .is_err());
    let view = lab.owner.run(rename("main")).await.unwrap();
    assert_eq!(view.selected.as_deref(), Some("main"));
    assert!(view.running && view.failover);
    let state = lab.store().load().unwrap();
    a.name = "main".into();
    assert_eq!(state.upstreams[0], a);
    quiet(&active).await;
}

#[tokio::test]
async fn stream_counters_follow_the_endpoint_while_a_tunnel_is_open() {
    let mut lab = Lab::new(false).await;
    let network = Network::configured(&settings())
        .unwrap()
        .loopback_only(lab.port, 0)
        .unwrap();
    let transport = lab.ca.transport();
    lab.owner = Owner::new(lab.dir.path().join("catalog"), network, transport.clone());
    let monitor = proxy::health::Monitor::new(lab.owner.entries(), transport);
    let active = listener().await;
    let standby = listener().await;
    lab.boot(vec![entry("active", &active), entry("standby", &standby)])
        .await;
    let (mut client, mut peer) = lab.tunnel(&active).await;
    let initial = monitor.snapshot();
    lab.owner
        .run(Action::Priority {
            name: "active".into(),
            position: 2,
        })
        .await
        .unwrap();
    lab.owner
        .run(Action::Update {
            name: "active".into(),
            new_name: Some("renamed".into()),
            uri: None,
        })
        .await
        .unwrap();
    within(roundtrip(&mut client, &mut peer)).await;
    let after = monitor.snapshot();
    assert_eq!(after[0].rx_bytes, 0);
    assert_eq!(after[0].tx_bytes, 0);
    assert_eq!(after[1].rx_bytes, initial[0].rx_bytes + 1);
    assert_eq!(after[1].tx_bytes, initial[0].tx_bytes + 1);
}

async fn profiled_lab(catch_all: bool) -> (Lab, TcpListener, TcpListener) {
    // Lab releases its temporary port before boot binds the three forwarding addresses.
    // Keep simultaneous profile fixtures from taking that port during setup.
    static SETUP: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _setup = SETUP.lock().await;
    let server = listener().await;
    let other = listener().await;
    let lab = Lab::new(true).await;
    lab.seed(
        vec![entry("one", &other), entry("two", &server)],
        "one",
        true,
    );
    {
        let store = lab.store();
        let mut state = store.load().unwrap();
        state.routing = serde_json::from_value(json!({
            "enabled":true, "profiles":[{"name":"work","upstreams":["two"],"domains":["example.com"]},
                        {"name":"other","upstreams":["one"],"domains":["other.org"],"countries":["RU","DE"]},
                        {"name":"empty","upstreams":[],"domains":["fail.example"],"subnets":["9.9.9.0/24"]}]
        }))
        .unwrap();
        if catch_all {
            state.routing.profiles[0].domains.push("*".into());
        }
        store.commit(&store.stage(&state).unwrap()).unwrap();
    }
    assert!(lab.owner.run(Action::Boot).await.unwrap().running);
    (lab, server, other)
}

#[tokio::test]
async fn profile_removal_ignores_the_global_choice_and_keeps_empty_matches_closed() {
    within(async {
        let (lab, remaining, removed) = profiled_lab(true).await;
        let before = lab.store().current().unwrap();
        let tick = lab.owner.run(Action::Tick).await.unwrap();
        assert!(tick.running && tick.failover);
        assert_eq!(tick.selected.as_deref(), Some("one"));
        assert_eq!(lab.store().current().unwrap(), before);
        quiet(&removed).await;
        quiet(&remaining).await;
        let view = lab
            .owner
            .run(Action::RemoveAt {
                name: "one".into(),
                generation: before.clone(),
            })
            .await
            .unwrap();
        assert!(view.running && view.enabled && !view.recovery_pending);
        assert_eq!(view.selected.as_deref(), Some("two"));
        let saved = lab.store().load().unwrap();
        assert_eq!(saved.upstreams.len(), 1);
        assert!(saved
            .routing
            .matching_name("other.org")
            .unwrap()
            .upstreams
            .is_empty());
        assert_eq!(
            saved
                .routing
                .matching_name("example.com")
                .unwrap()
                .upstreams,
            ["two"]
        );
        assert_eq!(
            lab.owner
                .run(Action::RemoveAt {
                    name: "two".into(),
                    generation: before,
                })
                .await
                .unwrap_err(),
            Error::InvalidGeneration
        );
        assert!(lab.owner.run(Action::Boot).await.unwrap().running);
        let connect = |host: &'static str| async move {
            let mut socket = TcpStream::connect(("127.0.0.2", lab.port)).await.unwrap();
            let request = format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n");
            socket.write_all(request.as_bytes()).await.unwrap();
            socket
        };
        let mut denied = connect("other.org").await;
        assert!(head(&mut denied).await.starts_with("HTTP/1.1 502"));
        quiet(&remaining).await;
        let _connected = connect("example.com").await;
        lab.receive(&remaining).await;
        quiet(&removed).await;
        lab.owner.shutdown().await;
    })
    .await;
}

#[tokio::test]
async fn published_and_docker_share_profiles_and_direct_denies_local_networks() {
    within(async {
        let (lab, upstream, other) = profiled_lab(false).await;
        let origin = listener().await;
        let addr = origin.local_addr().unwrap();
        let request = format!("CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n\r\n");
        let mut local = TcpStream::connect(("127.0.0.2", lab.port)).await.unwrap();
        local.write_all(request.as_bytes()).await.unwrap();
        assert!(head(&mut local).await.starts_with("HTTP/1.1 502"));
        quiet(&upstream).await;
        let socket = TcpSocket::new_v4().unwrap();
        socket.bind("127.0.1.5:0".parse().unwrap()).unwrap();
        let mut client = socket
            .connect(format!("127.0.1.2:{}", lab.port).parse().unwrap())
            .await
            .unwrap();
        client
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: other.org\r\n\r\n")
            .await
            .unwrap();
        let mut proxy = lab.receive(&upstream).await;
        proxy
            .write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n")
            .await
            .unwrap();
        proxy.flush().await.unwrap();
        assert!(head(&mut client).await.starts_with("HTTP/1.1 403"));
        quiet(&origin).await;

        let mut local = TcpStream::connect(("127.0.0.2", lab.port)).await.unwrap();
        local
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: other.org\r\n\r\n")
            .await
            .unwrap();
        lab.receive(&upstream).await;
        let mut local = TcpStream::connect(("127.0.0.2", lab.port)).await.unwrap();
        local
            .write_all(b"CONNECT fail.example:443 HTTP/1.1\r\nHost: fail.example\r\n\r\n")
            .await
            .unwrap();
        assert!(head(&mut local).await.starts_with("HTTP/1.1 502"));
        quiet(&other).await;
        quiet(&upstream).await;
    })
    .await;
}

#[tokio::test]
#[ignore = "Requires 93.184.216.34 on loopback in an isolated network namespace"]
async fn direct_namespace_http_and_connect_use_origin_without_proxy_credentials() {
    within(async {
        let (lab, upstream, other) = profiled_lab(false).await;
        let origin = TcpListener::bind("93.184.216.34:0").await.unwrap();
        let addr = origin.local_addr().unwrap();
        let mut client = TcpStream::connect(("127.0.0.2",lab.port)).await.unwrap();
        client.write_all(format!("GET http://{addr}/p?q=1 HTTP/1.1\r\nHost: ignored\r\nProxy-Authorization: Basic secret\r\n\r\n").as_bytes()).await.unwrap();
        let mut tcp = origin.accept().await.unwrap().0;
        let headers = head(&mut tcp).await.to_ascii_lowercase();
        assert!(headers.starts_with("get /p?q=1 http/1.1\r\n"));
        assert!(headers.contains(&format!("host: {addr}")));
        assert!(!headers.contains("authorization"));
        tcp.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await.unwrap();
        assert!(head(&mut client).await.starts_with("HTTP/1.1 200"));
        let mut payload = [0;2];
        client.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload,b"ok");
        let mut client = TcpStream::connect(("127.0.0.2",lab.port)).await.unwrap();
        client.write_all(format!("CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\nProxy-Authorization: Basic secret\r\n\r\nab").as_bytes()).await.unwrap();
        let mut tcp = origin.accept().await.unwrap().0;
        assert!(head(&mut client).await.starts_with("HTTP/1.1 200"));
        tcp.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload,b"ab");
        tcp.write_all(b"cd").await.unwrap();
        client.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload,b"cd");
        quiet(&other).await;
        quiet(&upstream).await;
    }).await;
}

#[tokio::test]
async fn live_profiles_move_http_to_a_healthy_member_without_replaying_the_body() {
    within(async {
        let (lab, primary, outside) = profiled_lab(false).await;
        let reserve = listener().await;
        lab.owner.run(Action::AddToProfile(entry("reserve",&reserve),"work".into())).await.unwrap();
        let send = async || {
            let mut client = TcpStream::connect(("127.0.0.2", lab.port)).await.unwrap();
            client.write_all(b"POST http://a.example.com/test HTTP/1.1\r\nHost: other.org\r\nContent-Length: 3\r\n\r\nabc").await.unwrap();
            client
        };
        let receive = async |listener: &TcpListener, status: u16| {
            let mut proxy = lab.ca.server("127.0.0.1").accept(listener.accept().await.unwrap().0).await.unwrap();
            let headers = head(&mut proxy).await;
            assert!(headers.starts_with("POST http://a.example.com/test HTTP/1.1"));
            assert!(authenticated(&headers));
            let mut body = [0;3];
            proxy.read_exact(&mut body).await.unwrap();
            assert_eq!(&body,b"abc");
            proxy.write_all(format!("HTTP/1.1 {status} Reply\r\nContent-Length: 0\r\n\r\n").as_bytes()).await.unwrap();
            proxy.flush().await.unwrap();
        };
        let mut first = send().await;
        receive(&primary,502).await;
        assert!(head(&mut first).await.starts_with("HTTP/1.1 502"));
        quiet(&reserve).await;
        let mut second = send().await;
        receive(&reserve,200).await;
        assert!(head(&mut second).await.starts_with("HTTP/1.1 200"));
        lab.owner.run(Action::Remove("reserve".into())).await.unwrap();
        let mut third = send().await;
        receive(&primary,200).await;
        assert!(head(&mut third).await.starts_with("HTTP/1.1 200"));
        quiet(&outside).await;
    }).await;
}

#[tokio::test]
async fn catch_all_on_published_and_docker_never_overrides_a_failing_specific_profile() {
    within(async {
        let (lab, reserve, selected) = profiled_lab(true).await;
        for docker in [false, true] {
            for (target, expected) in [("93.184.216.34", &reserve), ("77.88.55.55", &selected)] {
                let mut client = if docker {
                    let socket = TcpSocket::new_v4().unwrap();
                    socket.bind("127.0.1.5:0".parse().unwrap()).unwrap();
                    socket
                        .connect(format!("127.0.1.2:{}", lab.port).parse().unwrap())
                        .await
                        .unwrap()
                } else {
                    TcpStream::connect(("127.0.0.2", lab.port)).await.unwrap()
                };
                client
                    .write_all(
                        format!("CONNECT {target}:443 HTTP/1.1\r\nHost: other.org\r\n\r\n")
                            .as_bytes(),
                    )
                    .await
                    .unwrap();
                let mut proxy = lab
                    .ca
                    .server("127.0.0.1")
                    .accept(expected.accept().await.unwrap().0)
                    .await
                    .unwrap();
                let headers = head(&mut proxy).await;
                assert!(headers.starts_with(&format!("CONNECT {target}:443 HTTP/1.1")));
                assert!(authenticated(&headers));
                proxy.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
                proxy.flush().await.unwrap();
                assert!(head(&mut client).await.starts_with("HTTP/1.1 200"));
            }
        }
        for target in ["fail.example", "9.9.9.9"] {
            let mut client = TcpStream::connect(("127.0.0.2", lab.port)).await.unwrap();
            client
                .write_all(
                    format!("CONNECT {target}:443 HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes(),
                )
                .await
                .unwrap();
            assert!(head(&mut client).await.starts_with("HTTP/1.1 502"));
        }
        quiet(&reserve).await;
        quiet(&selected).await;
    })
    .await;
}
