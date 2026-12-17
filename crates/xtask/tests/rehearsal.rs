#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use serde_json::{json, Value};
use std::process::Command;

fn run(args: &[&str]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .env_clear()
        .args(args)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    String::from_utf8(output.stderr).unwrap()
}

#[test]
fn no_snapshot_without_a_trusted_utility() {
    assert!(run(&["snapshot", "offline", "/unused"]).contains("Missing trusted utility image"));
}

#[test]
fn no_guest_actions_without_the_independent_revision() {
    for command in ["smoke", "rehearse", "compare"] {
        assert!(run(&[command, "no-image"]).contains("OP_REVISION"));
    }
}

fn catalog(names: &[&str]) -> Value {
    let mut result: Value = serde_json::from_str(include_str!("../fixtures/status.json")).unwrap();
    result["upstreams"] = Value::Array(names.iter().map(|name| json!({"name":name})).collect());
    result
}

#[test]
fn rollback_preserves_edits_made_after_upgrade() {
    let stale_backup = catalog(&["first", "second"]);
    let expected = ["first", "second", "after-upgrade"];
    assert!(xtask::smoke::catalog_matches(
        &catalog(&expected),
        &expected
    ));
    assert!(!xtask::smoke::catalog_matches(&stale_backup, &expected));
    assert!(!xtask::smoke::catalog_matches(
        &catalog(&["second", "first", "after-upgrade"]),
        &expected
    ));
}

#[test]
fn rejects_another_image_or_architecture_after_loading() {
    let image = json!({"Id":"fixture", "Architecture":"amd64", "Os":"linux", "Config":{"Labels":{"org.opencontainers.image.revision":"approved"}}});
    assert!(xtask::smoke::matches_image(&image, "fixture", "approved"));
    for (field, other) in [
        ("/Id", "untrusted"),
        ("/Architecture", "arm64"),
        ("/Config/Labels/org.opencontainers.image.revision", "stale"),
    ] {
        let mut bad = image.clone();
        *bad.pointer_mut(field).unwrap() = json!(other);
        assert!(!xtask::smoke::matches_image(&bad, "fixture", "approved"));
    }
}

#[test]
fn rejects_nonempty_docker_even_with_a_guest_marker() {
    let defaults = "bridge\nhost\nnone";
    assert!(xtask::smoke::empty("", "", defaults));
    assert!(!xtask::smoke::empty("stopped", "", defaults));
    assert!(!xtask::smoke::empty("", "catalog", defaults));
    assert!(!xtask::smoke::empty("", "", "bridge\nhost\nnone\nsite"));
}

#[test]
fn committed_state_alone_cannot_validate_a_backup() {
    use flate2::{write::GzEncoder, Compression};
    use xtask::{oci::sha256, rehearsal::archive_content};
    let mut tar = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
    for (name, data) in [
        ("current", r#""generation""#),
        ("generation/state.json", r#"{"enabled":true}"#),
    ] {
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        tar.append_data(&mut header, name, data.as_bytes()).unwrap();
    }
    let mut bytes = tar.into_inner().unwrap().finish().unwrap();
    let digest = sha256(&bytes);
    let backup = archive_content(&bytes, Some(&digest)).unwrap();
    assert_eq!(backup.state, json!({"enabled":true}));
    assert_eq!(backup.sha256, digest);
    assert!(archive_content(&bytes[..bytes.len() - 3], None).is_err());
    let checksum = bytes.len() - 8;
    bytes[checksum] ^= 1;
    assert!(archive_content(&bytes, None).is_err());
    bytes[checksum] ^= 1;
    // A changed gzip timestamp preserves the catalog and the gzip checksum.
    bytes[4] ^= 1;
    assert!(archive_content(&bytes, None).is_ok());
    assert!(archive_content(&bytes, Some(&digest)).is_err());
}

#[test]
fn hour_requires_one_new_probe_on_each_unchanged_route() {
    use xtask::load::hourly_check;
    assert!(hourly_check([3601; 2], &[1, 1]));
    assert!(!hourly_check([100; 2], &[1, 1]));
    assert!(!hourly_check([3675; 2], &[1, 1]));
    assert!(!hourly_check([3601; 2], &[0, 2]));
    assert!(!hourly_check([3601; 2], &[1]));
}

#[test]
fn direct_or_duplicate_requests_are_failures() {
    use xtask::load::exactly_once;
    let a = (26443, "/a");
    let b = (26443, "/b");
    assert!(exactly_once(&["/a", "/b"], &[b, a], 0));
    assert!(!exactly_once(&["/a", "/b"], &[a, a], 0));
    assert!(!exactly_once(&["/a", "/b"], &[a, b, a], 0));
    assert!(!exactly_once(&["/a", "/b"], &[a, b], 1));
}

#[test]
fn each_http_and_connect_path_must_use_the_selected_upstream() {
    use xtask::load::exactly_once;
    let paths = ["/candidate-http", "/candidate-https"];
    let first = [(26443, paths[0]), (26443, paths[1])];
    assert!(exactly_once(&paths, &first, 0));
    for port in [26444, 26445] {
        for i in [0, 1] {
            let mut other = first;
            other[i].0 = port;
            assert!(!exactly_once(&paths, &other, 0));
        }
    }
}

#[test]
fn rejects_partial_invalid_or_unmatched_load_results() {
    use xtask::load::metrics_complete;
    let metrics = json!({"cpu":80.0, "memory":256,"latency":0.1,"throughput":20.0,"concurrent_connections":3,"errors":0,"requests":40,"process_sample":{"processes":1,"in_flight":3}});
    assert!(metrics_complete(&metrics, 40));
    for field in [
        "cpu",
        "memory",
        "latency",
        "throughput",
        "concurrent_connections",
    ] {
        let mut bad = metrics.clone();
        bad.as_object_mut().unwrap().remove(field);
        assert!(!metrics_complete(&bad, 40));
        bad[field] = json!("0");
        assert!(!metrics_complete(&bad, 40));
    }
    assert!(!metrics_complete(&metrics, 42));
    let mut idle = metrics.clone();
    idle["process_sample"]["in_flight"] = json!(0);
    assert!(!metrics_complete(&idle, 40));
    idle["process_sample"] = Value::Null;
    assert!(!metrics_complete(&idle, 40));
    let mut bad = metrics.clone();
    bad["errors"] = json!(1);
    assert!(!metrics_complete(&bad, 40));
}

#[test]
fn rejects_stale_health_wrong_order_and_wrong_measurement_scope() {
    use xtask::browser::health_ok;
    let rows = json!({"rows":[
        {"name":"first", "host":"qa-proxy.invalid","port":26443,"checking":false,"health":{"tcp":2.5,"connect":12.5,"icmp":0.1}},
        {"name":"second", "host":"qa-proxy.invalid","port":26444,"checking":false,"health":{"tcp":1.5,"connect":12.5,"icmp":0.2}}
    ]});
    assert!(health_ok(&rows));
    for (field, wrong) in [
        ("/rows/1/name", json!("first")),
        ("/rows/1/port", json!(26445)),
        ("/rows/0/checking", json!(true)),
        ("/rows/1/health/connect", json!("failed")),
        ("/rows/1/health/tcp", json!(null)),
        ("/rows/1/health/icmp", json!("timeout")),
    ] {
        let mut bad = rows.clone();
        *bad.pointer_mut(field).unwrap() = wrong;
        assert!(!health_ok(&bad));
    }
}

#[test]
fn rendered_inventory_rejects_wrong_ips_and_stale_or_hidden_rows() {
    use xtask::browser::displayed_members;
    let rows = json!([{"name":"qa-client","ip":"192.168.170.3"}]);
    let populated = json!({"count":"Attached containers (1)","visible":true,"rows":rows});
    let empty = json!({"count":"Attached containers (0)","visible":false,"rows":[]});
    assert!(displayed_members(&rows, &populated));
    assert!(displayed_members(&json!([]), &empty));
    for (field, wrong) in [
        ("/rows/0/ip", json!("192.168.170.4")),
        ("/visible", json!(false)),
        ("/count", json!("Attached containers (0)")),
    ] {
        let mut bad = populated.clone();
        *bad.pointer_mut(field).unwrap() = wrong;
        assert!(!displayed_members(&rows, &bad));
    }
    let mut stale = empty.clone();
    stale["rows"] = rows;
    assert!(!displayed_members(&json!([]), &stale));
}

#[test]
fn rendered_health_rejects_stale_incomplete_or_misplaced_measurements() {
    use xtask::browser::displayed_health;
    let rows = json!([
        ["first", "Available", "CONNECT 22 ms · ICMP — · TCP 7 ms"],
        [
            "second",
            "Unavailable",
            "CONNECT timeout · ICMP 9 ms · TCP 7 ms"
        ]
    ]);
    let expected = [
        ("Available", "CONNECT 22 ms · ICMP — · TCP 7 ms"),
        ("Unavailable", "CONNECT timeout · ICMP 9 ms · TCP 7 ms"),
    ];
    assert!(displayed_health(&rows, expected));
    for (field, wrong) in [
        ("/0/0", "second"),
        ("/1/1", "Available"),
        ("/0/2", "CONNECT 22 ms · ICMP 0 ms · TCP 7 ms"),
        ("/1/2", "CONNECT failed · ICMP 9 ms · TCP 7 ms"),
    ] {
        let mut bad = rows.clone();
        *bad.pointer_mut(field).unwrap() = json!(wrong);
        assert!(!displayed_health(&bad, expected));
    }
}

#[test]
fn rejects_missing_bridge_peer() {
    use xtask::rehearsal::client_present;
    let status = json!({"bridge":{"status":"present","members":[{"name":"qa-client","ip":"192.168.170.3"}]}});
    assert!(client_present(&status));
    for field in [
        "/bridge/status",
        "/bridge/members/0/name",
        "/bridge/members/0/ip",
    ] {
        let mut missing = status.clone();
        *missing.pointer_mut(field).unwrap() = Value::Null;
        assert!(!client_present(&missing));
    }
}

#[test]
fn rejects_unexpected_processes() {
    use xtask::rehearsal::process_layout;
    let table = "PID UID GID COMMAND\n234 10001 10001 proxy\n235 10002 989 inventory";
    assert!(process_layout(table, Some(989)));
    assert!(!process_layout(&table.replace("234 ", ""), Some(989)));
    assert!(!process_layout(&table.replace("234 ", "0 "), Some(989)));
    assert!(process_layout(
        "PID UID GID COMMAND\n234 10001 10001 proxy",
        None
    ));
    assert!(!process_layout(table, None));
    assert!(!process_layout(
        &table.replace("10001 10001", "0 0"),
        Some(989)
    ));
    assert!(!process_layout(
        &format!("{table}\n236 10001 10001 proxy"),
        Some(989)
    ));
}

#[test]
fn requires_reboot_on_the_same_engine_and_approved_images() {
    use xtask::rehearsal::resumable;
    let pending = json!({"phase":"site-resume","engine":"engine","boot":"before","old":"previous","new":"candidate","index":"approved"});
    assert!(resumable(
        &pending,
        "site-resume",
        "engine",
        "after",
        "previous",
        "candidate",
        "approved"
    ));
    for field in ["phase", "engine", "old", "new", "index"] {
        let mut wrong = pending.clone();
        wrong[field] = json!("other");
        assert!(!resumable(
            &wrong,
            "site-resume",
            "engine",
            "after",
            "previous",
            "candidate",
            "approved"
        ));
    }
    assert!(!resumable(
        &pending,
        "site-resume",
        "engine",
        "before",
        "previous",
        "candidate",
        "approved"
    ));
}

#[test]
fn rejects_partial_removal_and_missing_catalog() {
    use xtask::smoke::removed;
    let clean = json!({"settings":null,"recovery_required":false});
    assert!(removed(&clean, "", "outbound-proxy-catalog"));
    assert!(!removed(&clean, "", ""));
    assert!(!removed(&clean, "id", "outbound-proxy-catalog"));
    assert!(!removed(
        &json!({"recovery_required":false}),
        "",
        "outbound-proxy-catalog"
    ));
    assert!(!removed(
        &json!({"settings":{},"recovery_required":false}),
        "",
        "outbound-proxy-catalog"
    ));
}

#[test]
fn rejects_supplementary_socket_groups_and_capabilities() {
    use xtask::rehearsal::service_privileges;
    let clean="Uid:\t10001 10001 10001 10001\nGid:\t10001 10001 10001 10001\nGroups:\t\nCapEff:\t0000000000000000\n";
    assert!(service_privileges(clean));
    assert!(!service_privileges(
        &clean.replace("Groups:", "Groups: 998")
    ));
    assert!(!service_privileges(&clean.replace("0000", "0010")));
    assert!(!service_privileges(
        &clean.replace("10001 10001", "0 10001")
    ));
}

#[test]
fn live_inventory_must_have_only_the_probe_credentials() {
    use xtask::rehearsal::inventory_privileges;
    let clean="Uid:\t10002 10002 10002 10002\nGid:\t988 988 988 988\nGroups:\t\nCapEff:\t0000000000000000\n";
    assert!(inventory_privileges(clean, 988));
    assert!(!inventory_privileges(
        &clean.replace("Groups:", "Groups: 10001"),
        988
    ));
    assert!(!inventory_privileges(&clean.replace("0000", "0010"), 988));
    assert!(!inventory_privileges(
        &clean.replace("10002 10002", "10002 0"),
        988
    ));
    assert!(!inventory_privileges(clean, 987));
}

#[test]
fn distinguishes_network_denial_from_probe_failure() {
    use xtask::rehearsal::denied;
    assert!(denied(
        Some(1),
        "nc: connect to 192.0.2.10 port 18888 (tcp) timed out: Operation now in progress"
    ));
    assert!(denied(
        Some(1),
        "nc: connect to 192.0.2.10 port 18888 (tcp) failed: Connection refused"
    ));
    for err in [
        "No route to host",
        "Network is unreachable",
        "Permission denied",
        "ssh: connection timed out",
        "",
    ] {
        assert!(!denied(Some(1), err));
    }
    assert!(!denied(Some(255), "nc: timed out"));
    assert!(!denied(Some(0), "nc: Connection refused"));
}

#[test]
fn refuses_missing_or_late_boot_hold() {
    use xtask::rehearsal::boot_order;
    assert!(boot_order("100", "120"));
    assert!(!boot_order("100", "90"));
    assert!(!boot_order("0", "120"));
    assert!(!boot_order("", "120"));
}

#[test]
fn rejects_broad_publications_or_multiple_port_bindings() {
    use xtask::rehearsal::local_only;
    assert!(local_only("127.0.0.1:18988", 18988));
    assert!(!local_only("127.0.0.1:18888", 18988));
    assert!(!local_only("0.0.0.0:18988", 18988));
    assert!(!local_only("127.0.0.1:18988\n0.0.0.0:18988", 18988));
}

#[test]
fn rejects_stale_site_settings_and_keeps_other_lines() {
    use xtask::rehearsal::site_settings;
    let original = "HOST_PANEL_PORT=18890\nOP_IMAGE=previous\nHOST_PROXY_PORT=18888\n";
    let candidate = "HOST_PANEL_PORT=18890\nOP_IMAGE=candidate\nHOST_PROXY_PORT=18888\n";
    assert_eq!(
        site_settings(original, "previous", "candidate").unwrap(),
        candidate
    );
    assert_eq!(
        site_settings(candidate, "candidate", "previous").unwrap(),
        original
    );
    for invalid in [
        candidate,
        &format!("{original}OP_IMAGE=other\n"),
        &original.replace("18890", "18891"),
    ] {
        assert!(site_settings(invalid, "previous", "candidate").is_err());
    }
}

#[test]
fn site_rejects_lost_credentials_even_if_the_public_state_matches() {
    use xtask::rehearsal::site_backup;
    let state = json!({"upstreams":[{"name":"first","uri":"https://lab:fixture-only@qa-proxy.invalid:26443"},{"name":"second","uri":"https://lab:fixture-only@qa-proxy.invalid:26444"}],
        "enabled":true,"selected":"first","docker":true,"failover":false,"interval":60,"port":18888});
    assert!(site_backup(&state, false));
    assert!(!site_backup(&state, true));
    for field in [
        "/upstreams/1/uri",
        "/upstreams/0/uri",
        "/docker",
        "/selected",
    ] {
        let mut bad = state.clone();
        *bad.pointer_mut(field).unwrap() = json!("changed");
        assert!(!site_backup(&bad, false));
    }
}

#[test]
fn an_early_probe_cannot_hide_behind_a_later_service() {
    use xtask::load::hourly_check;
    assert!(hourly_check([3601, 3612], &[1, 1]));
    assert!(!hourly_check([65, 3600], &[1, 1]));
    assert!(!hourly_check([3600, 240], &[1, 1]));
    assert!(!hourly_check([3600, 3900], &[1, 1]));
}

#[test]
fn default_catalog_preserves_credentials_and_preferences_after_reinstall() {
    use xtask::rehearsal::default_backup;
    let state = json!({"upstreams":[
        {"name":"first","uri":"https://lab:fixture-only@127.0.0.1:29999"},
        {"name":"second","uri":"https://lab:fixture-only@127.0.0.1:29998"},
        {"name":"after-upgrade","uri":"https://lab:fixture-only@127.0.0.1:29997"}],
        "enabled":false,"selected":null,"docker":true,"failover":true,"interval":60,"port":18888});
    assert!(default_backup(&state));
    for field in [
        "/upstreams/2/uri",
        "/upstreams/0/uri",
        "/docker",
        "/selected",
        "/interval",
    ] {
        let mut bad = state.clone();
        *bad.pointer_mut(field).unwrap() = json!("changed");
        assert!(!default_backup(&bad));
    }
}

#[test]
fn disconnected_client_endpoint_needs_boot_policy_evidence_not_a_network_failure() {
    use xtask::rehearsal::{denied, stopped_with_hold};
    let ip = "table ip qa_rust_maintenance { chain maintenance { type filter hook prerouting priority -301; policy accept; ip daddr { 172.22.240.2, 192.0.2.10, 192.168.170.1, 192.168.170.14 } tcp dport 18888 counter drop } }";
    let bridge = "table bridge qa_rust_maintenance { chain maintenance { type filter hook prerouting priority -301; policy accept; ip daddr 192.168.170.14 tcp dport 18888 counter drop } }";
    let stopped = json!({"State":{"Running":false}});
    assert!(stopped_with_hold(&stopped, "", ip, bridge));
    assert!(!stopped_with_hold(&stopped, "", ip, ""));
    assert!(!stopped_with_hold(&stopped, "other", ip, bridge));
    for (before, after) in [
        ("18888", "12345"),
        ("192.168.170.14", "192.168.170.13"),
        ("prerouting", "output"),
        ("-301", "-201"),
        ("counter drop", "accept counter drop"),
    ] {
        assert!(!stopped_with_hold(
            &stopped,
            "",
            &ip.replace(before, after),
            bridge
        ));
        assert!(!stopped_with_hold(
            &stopped,
            "",
            ip,
            &bridge.replace(before, after)
        ));
    }
    assert!(!stopped_with_hold(
        &json!({"State":{"Running":true}}),
        "",
        ip,
        bridge
    ));
    assert!(!stopped_with_hold(
        &stopped,
        "",
        "tcp dport 25 drop",
        bridge
    ));
    assert!(!stopped_with_hold(&stopped, "", ip, "tcp dport 25 drop"));
    assert!(!denied(
        Some(1),
        "nc: connect to 192.168.170.14 port 18890 (tcp) failed: No route to host"
    ));
}

#[test]
fn rejects_bad_recovery_phase_before_touching_the_layout() {
    for (operation, phase) in [
        ("smoke", "site"),
        ("compare", "resume"),
        ("rehearse", "resuem"),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_xtask"))
            .env_clear()
            .env("OP_REHEARSAL_PHASE", phase)
            .args([operation, "no-image"])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&output.stderr).contains("OP_REHEARSAL_PHASE"));
    }
}

#[test]
fn active_site_measurements_must_keep_the_selected_route_and_peer() {
    use xtask::browser::stable_site;
    let active = json!({"enabled":true,"selected":"first","bridge":{"status":"present","members":[{"name":"qa-client","ip":"192.168.170.3"}]}});
    assert!(stable_site(&active, &active));
    let mut switched = active.clone();
    switched["selected"] = json!("second");
    assert!(!stable_site(&active, &switched));
    let mut missing = active.clone();
    missing["bridge"]["members"] = json!([]);
    assert!(!stable_site(&missing, &missing));
}
