#[allow(dead_code)]
mod support;

use proxy::{
    catalog::{Entry, State},
    control::Service,
    health::Monitor,
    operations::{Action, Owner},
    panel::Panel,
    runtime::Network,
    store::{Effect, Pending, Store},
};
use serde_json::Value;
use std::{collections::HashMap, time::Duration};
use support::{listener, pair, within, Ca};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time,
};

const HOST: &str = "Host: 127.0.0.1:18890\r\n";
const ORIGIN: &str = "Origin: http://127.0.0.1:18890\r\n";
const CHECK: &str = r#"{"route_id":"7","revision":4}"#;
const CHANGE: &str = r#"{"revision":0,"action":{"kind":"gateway","enabled":true}}"#;
const LIMITS: &str = r#"{"revision":1,"action":{"kind":"limits","id":1,"limits":{"download_mbps":10000,"upload_mbps":0}}}"#;

fn post(path: &str, auth: &str, body: &str) -> String {
    format!("POST /api/{path} HTTP/1.1\r\n{HOST}{ORIGIN}{auth}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len())
}

async fn raw(panel: &Panel, request: &str, code: u16) -> (String, Value) {
    let (mut client, server) = pair().await;
    let read = async {
        client.write_all(request.as_bytes()).await.unwrap();
        client.shutdown().await.unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).await.unwrap();
        response
    };
    let ((), response) = within(async { tokio::join!(panel.serve(server), read) }).await;
    let (headers, body) = response.split_once("\r\n\r\n").unwrap();
    assert!(
        headers.starts_with(&format!("HTTP/1.1 {code} ")),
        "{}",
        headers.lines().next().unwrap()
    );
    assert!(headers.contains("Cache-Control: no-store"));
    assert!(headers.contains("Content-Security-Policy: default-src 'none'"));
    for private in ["fixture-password", "instance", "nonce", "private"] {
        assert!(!body.contains(private));
    }
    if request.contains(" /api/wireguard ") {
        assert!(!body.contains("upstreams"));
    }
    (headers.to_owned(), serde_json::from_str(body).unwrap())
}

struct Fixture {
    dir: tempfile::TempDir,
    owner: Owner,
    panel: Panel,
    auth: String,
}

impl Fixture {
    async fn new(installed: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut env = HashMap::from([
            ("OP_MANAGEMENT_IP".into(), "127.0.0.1".into()),
            ("OP_MANAGEMENT_SOURCES".into(), "127.0.0.1".into()),
            ("OP_FORWARD_IP".into(), "127.0.0.2".into()),
            ("OP_FORWARD_SOURCES".into(), "127.0.0.1".into()),
        ]);
        if installed {
            env.insert("OP_WG_ENDPOINT".into(), "192.0.2.1:51821".into());
            env.insert("OP_WG_EXCLUDED".into(), "192.0.2.1/32".into());
        }
        let network = Network::configured(&env)
            .unwrap()
            .loopback_only(listener().await.local_addr().unwrap().port(), 0)
            .unwrap();
        let root = dir.path().join("catalog");
        {
            let store = Store::open(&root).unwrap();
            let state = State {
                selected: Some("selected".into()),
                enabled: true,
                upstreams: vec![Entry {
                    dns: Default::default(),
                    name: "selected".into(),
                    uri: "https://fixture:fixture-password@127.0.0.1:29999".into(),
                }],
                ..State::default()
            };
            store.commit(&store.stage(&state).unwrap()).unwrap();
        }
        let transport = Ca::new().transport();
        let owner = Owner::new(root, network, transport.clone());
        owner.run(Action::Boot).await.unwrap();
        let monitor = Monitor::new(owner.entries(), transport);
        let worker = tokio::spawn(std::future::pending::<()>());
        let panel = Panel::new(
            Service::new(owner.clone(), None),
            monitor,
            worker.abort_handle(),
        );
        let (headers, body) = raw(&panel, &post("session", "", "{}"), 200).await;
        let cookie = headers
            .split_once("Set-Cookie: ")
            .unwrap()
            .1
            .split(';')
            .next()
            .unwrap();
        assert_eq!(body.as_object().unwrap().len(), 1);
        let csrf = body["csrf"].as_str().unwrap();
        let auth = format!("Cookie: {cookie}\r\nX-CSRF-Token: {csrf}\r\n");
        Self {
            dir,
            owner,
            panel,
            auth,
        }
    }

    async fn get(&self, code: u16) -> Value {
        raw(
            &self.panel,
            &format!("GET /api/wireguard HTTP/1.1\r\n{HOST}{}\r\n", self.auth),
            code,
        )
        .await
        .1
    }
}

#[tokio::test]
async fn absent_installation_is_distinct_from_a_missing_service() {
    let absent = Fixture::new(false).await;
    let state = absent.get(200).await;
    assert_eq!(state["installed"], false);
    assert_eq!(state["available"], false);
    assert!(state["status"].is_null());
    assert_eq!(state.get("route_id"), Some(&Value::Null));
    raw(&absent.panel, &post("wireguard", &absent.auth, CHANGE), 503).await;
    let f = Fixture::new(true).await;
    let state = f.get(503).await;
    assert_eq!(state["installed"], true);
    assert_eq!(state["available"], false);
    assert!(state["status"].is_null());
    assert_eq!(state.get("route_id"), Some(&Value::Null));
    assert!(f.owner.run(Action::Status).await.unwrap().running);
    assert_eq!(state["forwarding"], false);
    assert_eq!(state["selected"], "selected");
    assert!((1790..=1800).contains(&state["session_remaining_secs"].as_u64().unwrap()));
    raw(&f.panel, &post("wireguard", &f.auth, CHANGE), 409).await;
    let state = raw(
        &f.panel,
        &post("action", &f.auth, r#"{"action":"disable"}"#),
        200,
    )
    .await
    .1;
    assert_eq!(state["enabled"], false);
    assert!(state.get("route_id").is_none());
    assert!(state.get("vpn").is_none());
    assert_eq!(f.get(503).await["forwarding"], false);
    assert_eq!(f.get(503).await["selected"], "selected");
}

#[tokio::test]
async fn pending_recovery_is_not_available_forwarding() {
    let f = Fixture::new(true).await;
    {
        let store = Store::open(f.dir.path().join("catalog")).unwrap();
        store
            .write_pending(&Pending {
                previous: store.current().unwrap(),
                candidate: store.stage(&State::default()).unwrap(),
                effect: Effect::Forwarding,
            })
            .unwrap();
    }
    let state = f.get(503).await;
    assert_eq!(state["forwarding"], false);
    assert_eq!(state["selected"], "selected");
    assert_eq!(state.get("route_id"), Some(&Value::Null));
    assert!(f.owner.run(Action::Status).await.unwrap().running);
    let recovered = f.owner.run(Action::Recover).await.unwrap();
    assert!(recovered.running && !recovered.recovery_pending);
    assert_eq!(f.get(503).await["forwarding"], false);
}

#[tokio::test]
async fn reject_ambiguous_requests_before_any_unavailable_socket_error() {
    let f = Fixture::new(true).await;
    let good = post("wireguard", &f.auth, CHANGE);
    for wrong in [
        good.replace(HOST, "Host: localhost:18890\r\n"),
        good.replace(ORIGIN, "Origin: http://127.0.0.1:18890 \r\n"),
        good.replace(ORIGIN, ""),
        good.replace("X-CSRF-Token: ", "X-CSRF-Token: wrong-"),
        good.replace(HOST, &format!("{HOST}{HOST}")),
        good.replace(ORIGIN, &format!("{ORIGIN}{ORIGIN}")),
        format!("GET /api/wireguard HTTP/1.1\r\n{HOST}\r\n"),
    ] {
        raw(&f.panel, &wrong, 403).await;
    }
    for bad in [
        r#"{"revision":1,"revision":2,"action":{"kind":"delete","id":7}}"#,
        r#"{"revision":1,"action":{"kind":"delete","id":1,"id":7}}"#,
        r#"{"revision":1,"action":{"kind":"delete","kind":"delete","id":7}}"#,
        r#"{"revision":1,"action":{"kind":"gateway","enabled":true,"enabled":true}}"#,
        r#"{"revision":1,"action":{"kind":"delete","id":7,"extra":true}}"#,
        r#"{"revision":1,"action":{"kind":"delete","id":7},"extra":true}"#,
        r#"{"revision":1,"action":{"kind":"rekey","id":7,"public":"private"}}"#,
        r#"{"revision":1,"action":{"kind":"delete","id":0}}"#,
        r#"{"revision":1,"action":{"kind":"status","instance":null}}"#,
        r#"{"revision":1,"action":["delete",7]}"#,
        r#"[1,{"kind":"delete","id":7}]"#,
        r#"{"action":{"kind":"delete","id":7}}"#,
    ] {
        raw(&f.panel, &post("wireguard", &f.auth, bad), 400).await;
    }
    for invalid in [
        good.replace("application/json", "text/plain"),
        good.replace("Content-Length: ", "Content-Length: 1\r\nContent-Length: "),
        good.replace("Content-Length: ", "Content-Length: 16385"),
    ] {
        raw(&f.panel, &invalid, 400).await;
    }
    assert!(f.owner.run(Action::Status).await.unwrap().enabled);
}

#[tokio::test]
async fn device_limits_require_a_complete_authenticated_change() {
    let f = Fixture::new(true).await;
    let good = post("wireguard", &f.auth, LIMITS);
    raw(&f.panel, &good, 503).await;
    let unlimited = LIMITS.replace("10000", "0");
    raw(&f.panel, &post("wireguard", &f.auth, &unlimited), 503).await;
    for wrong in [
        good.replace(ORIGIN, ""),
        good.replace("X-CSRF-Token: ", "X-CSRF-Token: wrong-"),
        good.replace(HOST, "Host: localhost:18890\r\n"),
    ] {
        raw(&f.panel, &wrong, 403).await;
    }
    for bad in [
        LIMITS.replace(r#""id":1"#, r#""id":0"#),
        LIMITS.replace("10000", "10001"),
        LIMITS.replace("10000", "-1"),
        LIMITS.replace("10000", "1.5"),
        LIMITS.replace("10000", r#""10""#),
        LIMITS.replace("10000", "null"),
        LIMITS.replace(r#""upload_mbps":0"#, r#""upload_mbps":10001"#),
        LIMITS.replace(r#","upload_mbps":0"#, ""),
        LIMITS.replace(r#""download_mbps":10000,"#, ""),
        LIMITS.replace("10000", r#"10,"extra":true"#),
        LIMITS.replace("10000", r#"10,"download_mbps":20"#),
        LIMITS.replace(r#"{"download_mbps":10000,"upload_mbps":0}"#, "[10,0]"),
    ] {
        raw(&f.panel, &post("wireguard", &f.auth, &bad), 400).await;
    }
    assert!(f.owner.run(Action::Status).await.unwrap().enabled);
}

#[tokio::test]
async fn internet_check_requires_an_authenticated_exact_post_and_an_installed_gateway() {
    let f = Fixture::new(false).await;
    let good = post("wireguard/check", &f.auth, CHECK);
    let (_, unavailable) = raw(&f.panel, &good, 503).await;
    assert_eq!(unavailable.as_object().unwrap().len(), 1);
    assert!(unavailable["error"].is_string());
    raw(
        &f.panel,
        &format!("GET /api/wireguard/check HTTP/1.1\r\n{HOST}{}\r\n", f.auth),
        404,
    )
    .await;
    for wrong in [
        good.replace(HOST, "Host: localhost:18890\r\n"),
        good.replace(ORIGIN, "Origin: http://localhost:18890\r\n"),
        good.replace("outbound_proxy_18890=", "outbound_proxy_18890=wrong-"),
        good.replace("X-CSRF-Token: ", "X-CSRF-Token: wrong-"),
        good.replace(&f.auth, "").replace(CHECK, ""),
    ] {
        raw(&f.panel, &wrong, 403).await;
    }
    for bad in [
        "{}",
        "[]",
        r#"["7",4]"#,
        r#"{"route_id":"7","revision":4,"url":"file:///"}"#,
        r#"{"route_id":"7","revision":4,"revision":4}"#,
        r#"{"route_id":"7","route_id":"7","revision":4}"#,
        r#"{"route_id":7,"revision":4}"#,
        r#"{"route_id":"7","revision":"4"}"#,
        r#"{"route_id":"7","revision":-1}"#,
        r#"{"route_id":"","revision":4}"#,
    ] {
        raw(&f.panel, &post("wireguard/check", &f.auth, bad), 400).await;
    }
    for wrong in [
        good.replace("application/json", "text/plain"),
        good.replace("Content-Length: ", "Content-Length: 16385"),
    ] {
        raw(&f.panel, &wrong, 400).await;
    }
    let installed = Fixture::new(true).await;
    let health = format!("GET /api/health HTTP/1.1\r\n{HOST}{}\r\n", installed.auth);
    let (_, before) = raw(&installed.panel, &health, 200).await;
    raw(
        &installed.panel,
        &post("wireguard/check", &installed.auth, CHECK),
        503,
    )
    .await;
    assert_eq!(raw(&installed.panel, &health, 200).await.1, before);
}

#[tokio::test]
async fn slow_post_and_later_get_cannot_outlive_the_original_session() {
    for (path, body) in [("wireguard", CHANGE), ("wireguard/check", CHECK)] {
        slow_post(path, body).await;
    }
}

async fn slow_post(path: &str, body: &str) {
    let f = Fixture::new(true).await;
    time::pause();
    time::advance(Duration::from_secs(1797)).await;
    time::resume();
    assert!(f.get(503).await["session_remaining_secs"].as_u64().unwrap() <= 3);
    let (mut client, server) = pair().await;
    let send = async {
        let request = post(path, &f.auth, body);
        client
            .write_all(request.strip_suffix(body).unwrap().as_bytes())
            .await
            .unwrap();
        time::sleep(Duration::from_millis(10)).await;
        time::pause();
        time::advance(Duration::from_secs(4)).await;
        time::resume();
        client.write_all(body.as_bytes()).await.unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 403 "));
    };
    tokio::join!(f.panel.serve(server), send);
    f.get(403).await;
}

#[tokio::test]
async fn dns_settings_require_a_current_authenticated_catalog_and_preserve_legacy_defaults() {
    use serde_json::json;
    let f = Fixture::new(true).await;
    let original = f.get(503).await["dns_settings"][0].clone();
    assert_eq!(
        original["rules"],
        json!({"mode":"default","provider":null,"domains":[],"block_dot":false})
    );
    let mut edit = original.clone();
    edit["rules"] = json!({"mode":"split","provider":{"protocol":"dot","tls_name":"dns.example.org","addresses":["8.8.8.8"]},"domains":["example.org"],"block_dot":true});
    let save = |value: &Value| post("wireguard/dns", &f.auth, &value.to_string());
    raw(&f.panel, &post("wireguard/dns", "", &edit.to_string()), 403).await;
    for (field, bad) in [
        ("/upstream", json!("other")),
        ("/generation", json!("stale")),
        ("/rules/domains", json!([])),
        ("/rules/domains", json!(["*.example.org"])),
        ("/rules/domains", json!(["example.org", "example.org"])),
        ("/rules/provider/protocol", json!("udp")),
        ("/rules/provider/tls_name", json!("https://example.org/key")),
        ("/rules/provider/tls_name", json!("1.1.1.1")),
        ("/rules/provider/addresses", json!(["127.0.0.1"])),
        ("/rules/provider/addresses", json!(["8.8.8.8", "8.8.8.8"])),
        (
            "/rules/provider/addresses",
            json!(["8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1"]),
        ),
        ("/rules/provider", json!(null)),
    ] {
        let mut invalid = edit.clone();
        *invalid.pointer_mut(field).unwrap() = bad;
        raw(
            &f.panel,
            &save(&invalid),
            if field.starts_with("/rules") {
                400
            } else {
                409
            },
        )
        .await;
    }
    assert_eq!(f.get(503).await["dns_settings"][0], original);
    raw(&f.panel, &save(&edit), 200).await;
    raw(&f.panel, &save(&original), 409).await;
    let mut current = f.get(503).await["dns_settings"][0].clone();
    assert_ne!(current["generation"], original["generation"]);
    assert_eq!(current["rules"], edit["rules"]);
    let state = f.owner.run(Action::Status).await.unwrap();
    assert!(state.running);
    let public = serde_json::to_string(&state).unwrap();
    assert!(!public.contains("example.org") && !public.contains("generation-"));
    f.owner
        .run(Action::Update {
            new_name: None,
            name: "selected".into(),
            uri: None,
        })
        .await
        .unwrap();
    assert_eq!(f.get(503).await["dns_settings"][0], current);
    current["rules"] = original["rules"].clone();
    raw(&f.panel, &save(&current), 200).await;
    let stored = Store::open(f.dir.path().join("catalog"))
        .unwrap()
        .load()
        .unwrap();
    assert!(serde_json::to_value(stored).unwrap()["upstreams"][0]
        .get("dns")
        .is_none());
}

#[tokio::test]
async fn profile_dns_edits_are_private_generation_bound_and_independent() {
    use serde_json::json;
    let f = Fixture::new(true).await;
    let legacy = f.get(503).await["dns_settings"][0].clone();
    let mut routing = json!({"generation":legacy["generation"],"routing":{"enabled":true,"profiles":[
        {"name":"one","domains":["*.ru"],"upstreams":["selected"]},
        {"name":"two","domains":["*"],"upstreams":[]}
    ]}});
    let save_routing = |value: &Value| post("routing", &f.auth, &value.to_string());
    raw(&f.panel, &save_routing(&routing), 200).await;
    let snapshot = f.get(503).await;
    let mut first = snapshot["dns_settings"][0].clone();
    assert_eq!(first["profile"], "one");
    assert!(first.get("upstream").is_none());
    let mut wrong = legacy.clone();
    wrong["generation"] = first["generation"].clone();
    let save = |value: &Value| post("wireguard/dns", &f.auth, &value.to_string());
    raw(&f.panel, &save(&wrong), 409).await;
    first["rules"] = json!({"mode":"custom","provider":{"protocol":"dot","tls_name":"dns.example.org","addresses":["8.8.8.8"]},"domains":[],"block_dot":true});
    raw(&f.panel, &save(&first), 200).await;
    raw(&f.panel, &save(&first), 409).await;
    let updated = f.get(503).await;
    let current = &updated["dns_settings"];
    assert_eq!(current[0]["rules"], first["rules"]);
    assert_eq!(current[1]["rules"], legacy["rules"]);
    let public = f.owner.run(Action::Status).await.unwrap();
    assert!(public.running);
    assert!(!serde_json::to_string(&public)
        .unwrap()
        .contains("dns.example.org"));
    routing["generation"] = current[0]["generation"].clone();
    routing["routing"]["profiles"][0]["dns"] = first["rules"].clone();
    routing["routing"]["profiles"][0]["dns"]["provider"]["addresses"] = json!(["127.0.0.1"]);
    raw(&f.panel, &save_routing(&routing), 400).await;
    routing["routing"]["profiles"][0]["dns"] = first["rules"].clone();
    routing["routing"]["enabled"] = json!(false);
    // Loss of the final route must fail closed when gateway status is unknown.
    raw(&f.panel, &save_routing(&routing), 503).await;
    assert_eq!(f.get(503).await["dns_settings"][0]["rules"], first["rules"]);
    let state = Store::open(f.dir.path().join("catalog"))
        .unwrap()
        .load()
        .unwrap();
    assert!(state.upstreams[0].dns.is_default());
}

#[test]
fn legacy_profiles_keep_their_resolver_across_selection_changes() {
    use serde_json::json;
    let policy = json!({"mode":"smart","provider":{"protocol":"doh","tls_name":"resolver.test","addresses":["8.8.8.8"]},"domains":[],"block_dot":true});
    let old = json!({"port":18888,"enabled":true,"docker":false,"failover":false,"interval":60,
        "selected":"one","upstreams":[{"name":"one","uri":"https://user:pass@one.test:443","dns":policy},
                                   {"name":"two","uri":"https://user:pass@two.test:443"}],
        "routing":{"enabled":true,"profiles":[{"name":"local","upstreams":["one"],"domains":["ru"]},
            {"name":"other","upstreams":["two"],"domains":["*"]}]}});
    let mut state = proxy::catalog::decode(&serde_json::to_vec(&old).unwrap()).unwrap();
    state.selected = Some("two".into());
    let saved = proxy::catalog::decode(&serde_json::to_vec(&state).unwrap()).unwrap();
    for p in saved.routing.profiles {
        assert_eq!(serde_json::to_value(p.dns).unwrap(), policy);
    }
    assert!(saved.upstreams[1].dns.is_default());
}

#[tokio::test]
async fn cannot_start_gateway_until_a_profile_has_both_domains_and_members() {
    use serde_json::json;
    let f = Fixture::new(true).await;
    let enable = post("wireguard", &f.auth, CHANGE);
    for (enabled, domains, ready) in [
        (false, json!(["*"]), false),
        (true, json!([]), false),
        (true, json!(["*"]), true),
    ] {
        let view = f.get(503).await;
        let payload = json!({"generation":view["dns_settings"][0]["generation"],"routing":{
            "enabled":enabled,"profiles":[{"name":"profile","domains":domains,"upstreams":["selected"]}]}});
        raw(
            &f.panel,
            &post("routing", &f.auth, &payload.to_string()),
            200,
        )
        .await;
        assert_eq!(f.get(503).await["profile_ready"], ready);
        // Only a valid profile can reach this fixture's unavailable gateway socket.
        raw(&f.panel, &enable, if ready { 503 } else { 409 }).await;
    }
    let off = post("wireguard", &f.auth, &CHANGE.replace("true", "false"));
    raw(&f.panel, &off, 503).await;
}

#[tokio::test]
async fn profile_check_is_authenticated_and_uses_only_the_saved_profile_without_wireguard() {
    let f = Fixture::new(false).await;
    let target = listener().await;
    f.owner
        .run(Action::Add(Entry {
            name: "test".into(),
            uri: format!("https://test:synthetic@{}", target.local_addr().unwrap()),
            dns: Default::default(),
        }))
        .await
        .unwrap();
    let check = |body: &str| post("routing/check", &f.auth, body);
    let stale = r#"{"generation":"old","profile":"work"}"#;
    raw(&f.panel, &post("routing/check", "", stale), 403).await;
    let health = |body: &str| post("routing/health", &f.auth, body);
    raw(&f.panel, &post("routing/health", "", stale), 403).await;
    raw(&f.panel, &health(stale), 409).await;
    for invalid in [
        r#"{"generation":"old","profile":""}"#,
        r#"{"generation":"old","profile":"work","upstream":"selected"}"#,
        r#"{"generation":"old","profile":"work","profile":"another"}"#,
    ] {
        raw(&f.panel, &check(invalid), 400).await;
        raw(&f.panel, &health(invalid), 400).await;
    }
    raw(&f.panel, &check(stale), 409).await;
    let read = format!("GET /api/routing HTTP/1.1\r\n{HOST}{}\r\n", f.auth);
    let (_, settings) = raw(&f.panel, &read, 200).await;
    let command = |generation: &Value, profile: &str| {
        check(&serde_json::json!({"generation":generation,"profile":profile}).to_string())
    };
    raw(&f.panel, &command(&settings["generation"], "work"), 503).await;
    let rules = serde_json::json!({
        "generation":settings["generation"],"routing":{"enabled":true,"profiles":[
            {"name":"work","domains":["*"],"upstreams":["test"]},
            {"name":"global","domains":["org"],"upstreams":["selected"]},
            {"name":"empty","domains":["ru"],"upstreams":[]}
        ]}
    });
    raw(&f.panel, &post("routing", &f.auth, &rules.to_string()), 200).await;
    let (_, current) = raw(&f.panel, &read, 200).await;
    for name in ["empty", "missing"] {
        raw(&f.panel, &command(&current["generation"], name), 503).await;
    }
    let queue = serde_json::json!({"generation":current["generation"],"profile":"work"});
    raw(&f.panel, &health(&queue.to_string()), 202).await;
    let rows = format!("GET /api/health HTTP/1.1\r\n{HOST}{}\r\n", f.auth);
    let (_, snapshot) = raw(&f.panel, &rows, 200).await;
    assert_eq!(snapshot["generation"], current["generation"]);
    let rows = snapshot["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    for row in rows {
        assert_eq!(row["checking"], row["name"] == "test");
        assert_eq!(row["check_domain"], "example.com");
    }
    let body = command(&current["generation"], "work");
    let ((_, failed), ()) = within(async {
        tokio::join!(raw(&f.panel, &body, 200), async {
            drop(target.accept().await.unwrap())
        })
    })
    .await;
    assert_eq!(failed["result"], "dns");
    assert_eq!(failed["profile"], "work");
    assert_eq!(failed["upstream"], "test");
    assert_eq!(failed["generation"], current["generation"]);
    assert!(failed.get("exit_ip").is_none());
    assert_eq!(raw(&f.panel, &read, 200).await.1, current);
}
