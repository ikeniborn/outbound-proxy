#[allow(dead_code)]
mod support;

use proxy::{
    catalog::{Entry, State},
    health::{next_due, Monitor},
    operations::{Action, Owner},
    runtime::Network,
    store::Store,
    Error,
};
use serde_json::{json, Value};
use std::sync::Arc;
use support::{authenticated, head, listener, within, Ca};
use tokio::{
    io::AsyncWriteExt,
    net::{TcpListener, TcpStream},
    sync::watch,
    time::{self, Duration},
};
use tokio_rustls::server::TlsStream;

#[test]
fn manual_checks_preserve_the_original_deadline() {
    assert_eq!(next_due(900, 3600), 3600);
    assert_eq!(next_due(3600, 3600), 7200);
    assert_eq!(next_due(3601, 3600), 7201);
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

async fn receive(ca: &Ca, server: &TcpListener, valid: bool) -> TlsStream<TcpStream> {
    within(async {
        let (socket, _) = server.accept().await.unwrap();
        let mut tls = ca.server("127.0.0.1").accept(socket).await.unwrap();
        let headers = head(&mut tls).await;
        assert!(headers.starts_with("CONNECT example.com:443 HTTP/1.1\r\n"));
        assert_eq!(authenticated(&headers), valid);
        tls
    })
    .await
}

async fn reply(mut tls: TlsStream<TcpStream>, status: u16) {
    tls.write_all(format!("HTTP/1.1 {status} Proxy\r\n\r\n").as_bytes())
        .await
        .unwrap();
    tls.flush().await.unwrap();
}

async fn completed(monitor: &Monitor) -> Value {
    within(async {
        loop {
            let rows = json!(monitor.snapshot());
            let items = rows.as_array().unwrap();
            if !items.is_empty()
                && items
                    .iter()
                    .all(|row| row["checking"] == false && row["health"].is_object())
            {
                return rows;
            }
            time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
}

async fn advance(seconds: u64) {
    time::pause();
    time::advance(Duration::from_secs(seconds)).await;
    time::resume();
}

async fn quiet(server: &TcpListener) {
    assert!(time::timeout(Duration::from_millis(25), server.accept())
        .await
        .is_err());
}

async fn network() -> Network {
    Network::configured(
        &[
            ("OP_MANAGEMENT_IP", "127.0.0.2"),
            ("OP_MANAGEMENT_SOURCES", "127.0.0.1/32"),
            ("OP_FORWARD_IP", "127.0.0.2"),
            ("OP_FORWARD_SOURCES", "127.0.0.1/32"),
        ]
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect(),
    )
    .unwrap()
    .loopback_only(listener().await.local_addr().unwrap().port(), 0)
    .unwrap()
}

#[tokio::test]
async fn disabled_boot_manual_and_hourly_checks_preserve_route_and_row_order() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("catalog");
    let store = Store::open(&root).unwrap();
    let first = listener().await;
    let second = listener().await;
    let state = State {
        upstreams: vec![entry("west", &first), entry("east", &second)],
        selected: Some("west".into()),
        failover: true,
        ..State::default()
    };
    store.commit(&store.stage(&state).unwrap()).unwrap();
    let before = store.current().unwrap();
    drop(store);
    let ca = Ca::new();
    let owner = Owner::new(root.clone(), network().await, ca.transport());
    let view = json!(owner.run(Action::Boot).await.unwrap());
    assert_eq!(view["running"], false);
    let monitor = Monitor::new(owner.entries(), ca.transport());
    assert_eq!(
        json!(monitor.snapshot()),
        json!([
            {"name":"west","host":"127.0.0.1","port":first.local_addr().unwrap().port(),"checking":false,"health":null,"protocol":"HTTPS","rx_bytes":0,"tx_bytes":0},
            {"name":"east","host":"127.0.0.1","port":second.local_addr().unwrap().port(),"checking":false,"health":null,"protocol":"HTTPS","rx_bytes":0,"tx_bytes":0}
        ])
    );
    let worker = tokio::spawn(monitor.clone().run());
    reply(receive(&ca, &first, true).await, 204).await;
    reply(receive(&ca, &second, true).await, 407).await;
    let initial = completed(&monitor).await;
    assert!(initial[0]["health"]["connect"].is_number());
    assert_eq!(initial[1]["health"]["connect"], "failed");
    assert!(initial[1]["health"]["tcp"].is_number());
    assert_eq!(initial[0]["health"].as_object().unwrap().len(), 3);
    assert!(initial[0]["health"].get("icmp").is_some());
    assert!(!initial.to_string().contains("fixture"));
    assert_eq!(
        monitor.request(Some("missing")),
        Err(Error::UnknownUpstream)
    );
    assert_eq!(json!(monitor.snapshot()), initial);

    advance(3570).await;
    monitor.request(Some("east")).unwrap();
    let pending = json!(monitor.snapshot());
    assert_eq!(pending[0], initial[0]);
    assert_eq!(pending[1]["checking"], true);
    assert_eq!(pending[1]["health"], initial[1]["health"]);
    reply(receive(&ca, &second, true).await, 200).await;
    let single = completed(&monitor).await;
    assert_eq!(single[0], initial[0]);
    assert!(single[1]["health"]["connect"].is_number());
    quiet(&first).await;

    monitor.request(None).unwrap();
    let all = json!(monitor.snapshot());
    assert_eq!(all[0]["checking"], true);
    assert_eq!(all[1]["checking"], true);
    reply(receive(&ca, &first, true).await, 407).await;
    reply(receive(&ca, &second, true).await, 407).await;
    let bulk = completed(&monitor).await;
    assert_eq!(bulk[0]["health"]["connect"], "failed");
    assert_eq!(bulk[1]["health"]["connect"], "failed");
    advance(30).await;
    reply(receive(&ca, &first, true).await, 200).await;
    reply(receive(&ca, &second, true).await, 200).await;
    within(async {
        while !json!(monitor.snapshot())[1]["health"]["connect"].is_number() {
            time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await;
    assert_eq!(view, json!(owner.run(Action::Status).await.unwrap()));
    assert_eq!(Store::open(&root).unwrap().current().unwrap(), before);
    assert!(!root.join("last-check").exists());
    worker.abort();
    owner.shutdown().await;
}

#[tokio::test]
async fn edits_and_removal_invalidate_outstanding_results_even_for_the_same_name() {
    let server = listener().await;
    let ca = Ca::new();
    let (catalog, entries) = watch::channel(Vec::new());
    let monitor = Monitor::new(entries, ca.transport());
    let worker = tokio::spawn(monitor.clone().run());
    tokio::task::yield_now().await;
    let initial = entry("west", &server);
    catalog
        .send(vec![Arc::new(initial.clone().into())])
        .unwrap();
    let first = receive(&ca, &server, true).await;
    let mut changed = initial.clone();
    changed.uri = changed.uri.replace("fixture-pass", "wrong");
    catalog.send(vec![Arc::new(changed.into())]).unwrap();
    reply(first, 200).await;
    let current = receive(&ca, &server, false).await;
    assert!(json!(monitor.snapshot())[0]["health"].is_null());
    reply(current, 407).await;
    assert_eq!(completed(&monitor).await[0]["health"]["connect"], "failed");

    catalog
        .send(vec![Arc::new(initial.clone().into())])
        .unwrap();
    assert!(json!(monitor.snapshot())[0]["health"].is_null());
    let old = receive(&ca, &server, true).await;
    catalog.send(vec![]).unwrap();
    assert!(monitor.snapshot().is_empty());
    assert_eq!(monitor.request(Some("west")), Err(Error::UnknownUpstream));
    catalog.send(vec![Arc::new(initial.into())]).unwrap();
    reply(old, 407).await;
    let fresh = receive(&ca, &server, true).await;
    assert!(json!(monitor.snapshot())[0]["health"].is_null());
    reply(fresh, 200).await;
    assert!(completed(&monitor).await[0]["health"]["connect"].is_number());
    drop(catalog);
    within(worker).await.unwrap();
}

#[tokio::test]
async fn connect_timeout_and_wrong_tls_identity_preserve_tcp() {
    let server = listener().await;
    let ca = Ca::new();
    let (_catalog, entries) = watch::channel(vec![Arc::new(entry("west", &server).into())]);
    let monitor = Monitor::new(entries, ca.transport());
    let worker = tokio::spawn(monitor.clone().run());
    let silent = receive(&ca, &server, true).await;
    advance(4).await;
    assert!(json!(monitor.snapshot())[0]["health"].is_null());
    advance(1).await;
    let timed_out = completed(&monitor).await;
    assert_eq!(timed_out[0]["health"]["connect"], "timeout");
    assert!(timed_out[0]["health"]["tcp"].is_number());
    drop(silent);

    monitor.request(None).unwrap();
    let (tcp, _) = within(server.accept()).await.unwrap();
    assert!(within(ca.server("localhost").accept(tcp)).await.is_err());
    let mismatch = completed(&monitor).await;
    assert_eq!(mismatch[0]["health"]["connect"], "failed");
    assert!(mismatch[0]["health"]["tcp"].is_number());
    worker.abort();
}

#[tokio::test]
async fn coalesced_readdition_invalidates_only_the_replaced_row() {
    let dir = tempfile::tempdir().unwrap();
    let ca = Ca::new();
    let owner = Owner::new(dir.path().join("catalog"), network().await, ca.transport());
    owner.run(Action::Boot).await.unwrap();
    let first = listener().await;
    let second = listener().await;
    owner.run(Action::Add(entry("west", &first))).await.unwrap();
    let monitor = Monitor::new(owner.entries(), ca.transport());
    let worker = tokio::spawn(monitor.clone().run());
    reply(receive(&ca, &first, true).await, 200).await;
    let original = completed(&monitor).await;

    advance(1800).await;
    owner
        .run(Action::Add(entry("east", &second)))
        .await
        .unwrap();
    reply(receive(&ca, &second, true).await, 407).await;
    let added = completed(&monitor).await;
    assert_eq!(added[0], original[0]);

    advance(1800).await;
    reply(receive(&ca, &first, true).await, 407).await;
    within(async {
        while json!(monitor.snapshot())[0]["health"]["connect"] != "failed" {
            time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await;
    quiet(&second).await;
    let before = completed(&monitor).await;
    assert_eq!(before[1], added[1]);
    worker.abort();
    assert!(worker.await.unwrap_err().is_cancelled());

    // The next reader sees only the latest watch value, with identical fields.
    owner.run(Action::Remove("east".into())).await.unwrap();
    owner
        .run(Action::Add(entry("east", &second)))
        .await
        .unwrap();
    let after = json!(monitor.snapshot());
    assert_eq!(after[0], before[0]);
    assert!(after[1]["health"].is_null());
    owner.shutdown().await;
}

#[tokio::test]
async fn repeated_bulk_requests_do_not_starve_later_rows() {
    let ca = Ca::new();
    let first = listener().await;
    let second = listener().await;
    let third = listener().await;
    let (_catalog, entries) = watch::channel(vec![
        Arc::new(entry("a", &first).into()),
        Arc::new(entry("b", &second).into()),
        Arc::new(entry("c", &third).into()),
    ]);
    let monitor = Monitor::new(entries, ca.transport());
    monitor.request(None).unwrap();
    let worker = tokio::spawn(monitor.clone().run());

    for server in [&first, &second] {
        let pending = receive(&ca, server, true).await;
        monitor.request(None).unwrap();
        reply(pending, 200).await;
    }
    let pending = tokio::select! {
        _ = first.accept() => panic!("a was checked again before c"),
        _ = second.accept() => panic!("b was checked again before c"),
        tls = receive(&ca, &third, true) => tls,
    };
    reply(pending, 204).await;
    reply(receive(&ca, &first, true).await, 407).await;
    let rows = completed(&monitor).await;
    assert_eq!(rows[0]["name"], "a");
    assert_eq!(rows[1]["name"], "b");
    assert_eq!(rows[2]["name"], "c");
    assert_eq!(rows[0]["health"]["connect"], "failed");
    assert!(rows[1]["health"]["connect"].is_number());
    assert!(rows[2]["health"]["connect"].is_number());
    worker.abort();
}

#[tokio::test]
async fn fixed_https_health_verifies_the_configured_tls_name() {
    let ca = Ca::new();
    let transport = ca.transport();
    let server = listener().await;
    let mut provider = entry("pinned", &server);
    provider.uri.push_str("?sni=Exit.Invalid");
    let accept = async {
        let socket = server.accept().await.unwrap().0;
        let mut tls = ca.server("exit.invalid").accept(socket).await.unwrap();
        assert_eq!(tls.get_ref().1.server_name(), Some("exit.invalid"));
        assert!(authenticated(&head(&mut tls).await));
        reply(tls, 200).await;
    };
    let measure = async {
        let tcp = TcpStream::connect(server.local_addr().unwrap())
            .await
            .unwrap();
        transport.measure_connect(&provider, tcp).await.unwrap();
    };
    within(async {
        tokio::join!(measure, accept);
    })
    .await;
}
