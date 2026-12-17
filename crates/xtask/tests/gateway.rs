#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use serde_json::{json, Value};
use xtask::gateway::{accepted, dns_reply, guest};

#[test]
fn rejects_partial_stale_synthetic_or_leaking_evidence() {
    let report = json!({
        "revision":"rev", "index":"index", "image":"id", "phase":"connect",
        "platform":"linux/amd64", "client":"linux-kernel",
        "peers":[{"id":1,"handshake_age_secs":3,"tx_bytes":313,"rx_bytes":410,"kernel_handshake":12},
                 {"id":2,"handshake_age_secs":5,"tx_bytes":903,"rx_bytes":432,"kernel_handshake":13}],
        "probes":{
            "observer_controls":12,"active_checks":2,"protected_attempts":14,"revoked_attempts":3,"survivor_requests":4,
            "direct_tcp":0,"direct_dns":0,"direct_ipv6":0,"direct_udp":0,"protected_successes":0,
            "revoked_successes":0,"survivor_failures":0,"secret_matches":0,
            "ordinary_exit":26443,"first_exit":26443,"second_exit":26444,"questions":10,"refusals":1,"internet_check":1,
            "dns_routes":[26443,26443,26443,26443,26443,26443,26444,26443,26443,26443],
            "dns_outage_blocked":1,"dns_disabled_blocked":1,"quic_initial_bytes":1250,
            "ordinary_us":400,"tunnel_us":1500,"bytes":65536,
            "ordinary_bytes_per_second":163840000,"tunnel_bytes_per_second":43690666
        }
    });
    let valid = |data: &Value| accepted(data, "rev", "index", "id", "connect");
    assert!(valid(&report));
    assert!(!valid(&json!({})));
    for (path, bad) in [
        ("/revision", json!("old")),
        ("/phase", json!("resume")),
        ("/index", json!("another")),
        ("/image", json!("latest")),
        ("/probes", Value::Null),
        ("/peers/0/kernel_handshake", json!(0)),
        ("/peers/1/tx_bytes", json!(0)),
        ("/peers/0/id", json!(2)),
        ("/peers/1/handshake_age_secs", json!(181)),
        ("/probes/first_exit", json!(26444)),
        ("/probes/direct_tcp", json!(1)),
        ("/probes/direct_dns", json!(1)),
        ("/probes/direct_ipv6", json!(1)),
        ("/probes/revoked_successes", json!(1)),
        ("/probes/active_checks", json!(3)),
        ("/probes/internet_check", json!(0)),
        ("/probes/internet_check", json!(2)),
        ("/probes/questions", json!(11)),
        ("/probes/observer_controls", json!(0)),
        ("/probes/ordinary_bytes_per_second", json!(42)),
        ("/probes/bytes", json!(65537)),
        ("/probes/secret_matches", json!(1)),
        ("/probes/protected_attempts", json!(0)),
        ("/probes/protected_attempts", json!(13)),
        ("/probes/dns_routes/6", json!(26443)),
        ("/probes/dns_routes/7", json!(26444)),
        ("/probes/dns_outage_blocked", json!(0)),
        ("/probes/dns_disabled_blocked", json!(0)),
        ("/probes/quic_initial_bytes", json!(0)),
        ("/probes/survivor_requests", json!(0)),
    ] {
        let mut wrong = report.clone();
        *wrong.pointer_mut(path).unwrap() = bad;
        assert!(!valid(&wrong), "{path}");
    }
    let mut leaked = report.clone();
    leaked["probes"]["output"] = json!("PrivateKey = disposable-test-only");
    assert!(!valid(&leaked));
    let mut missing = report.clone();
    missing["probes"]
        .as_object_mut()
        .unwrap()
        .remove("internet_check");
    assert!(!valid(&missing));
    let mut partial = report;
    partial["probes"]
        .as_object_mut()
        .unwrap()
        .remove("revoked_attempts");
    assert!(!valid(&partial));
}

#[test]
fn requires_a_disposable_native_guest_and_known_phase() {
    for phase in ["connect", "recover", "resume", "site", "site-resume"] {
        assert!(guest(phase, "kvm", "192.0.2.10/24"));
        assert!(!guest(phase, "none", "192.0.2.10/24"));
        assert!(!guest(phase, "kvm", "198.51.100.10/24"));
    }
    assert!(!guest("other", "kvm", "192.0.2.10/24"));
    let result = std::process::Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["gateway", "missing", "other"])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&result.stderr).contains("Unknown gateway phase"));
}

#[test]
fn serves_only_lab_dns_and_forces_tcp_retry_for_large_answers() {
    let mut packet =
        b"\x00\x13\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x05small\x07invalid\0\0\x01\0\x01"
            .to_vec();
    let answer = dns_reply(&packet).unwrap();
    assert_eq!(&answer[..8], b"\x00\x13\x81\x80\0\x01\0\x01");
    assert_eq!(&answer[12..packet.len()], &packet[12..]);
    assert!(answer.ends_with(&[11, 22, 33, 44]));
    packet[13..18].copy_from_slice(b"large");
    assert!(dns_reply(&packet).unwrap().len() > 512);
    packet[13..18].copy_from_slice(b"other");
    assert!(dns_reply(&packet).is_none());
    assert!(dns_reply(&packet[..10]).is_none());
}

#[test]
fn diagnostic_dns_answers_only_the_expected_in_a_question() {
    let wire = b"\0\0\x01\0\0\x01\0\0\0\0\0\0\x03one\x03one\x03one\x03one\0\0\x01\0\x01";
    let answer = dns_reply(wire).unwrap();
    assert_eq!(&answer[..12], b"\0\0\x81\x80\0\x01\0\x01\0\0\0\0");
    assert_eq!(&answer[12..wire.len()], &wire[12..]);
    assert!(answer.ends_with(&[1, 1, 1, 1]));
    for (index, bad) in [
        (2, 0x81),
        (13, b'x'),
        (wire.len() - 3, 28),
        (wire.len() - 1, 3),
    ] {
        let mut wrong = *wire;
        wrong[index] = bad;
        assert!(dns_reply(&wrong).is_none());
    }
}

#[test]
fn rejects_broken_recovery_records_without_entering_the_guest() {
    for phase in ["recover", "resume", "site", "site-resume"] {
        let report = json!({
            "revision":"rev","index":"index","image":"id","phase":phase,"platform":"linux/amd64","client":"linux-kernel",
            "peers":[{"id":1,"handshake_age_secs":3,"tx_bytes":313,"rx_bytes":410,"kernel_handshake":12},
                     {"id":2,"handshake_age_secs":5,"tx_bytes":903,"rx_bytes":432,"kernel_handshake":13}],
            "probes":{"revoked_attempts":3,"revoked_successes":0,"secret_matches":0,"disabled":1,"deleted":1,
                      "identity_matches":1,"live_connections":2,"rollback":1,"backup_refusal":1,
                "observer_controls":8,"direct_tcp":0,"direct_dns":0,"direct_ipv6":0,"direct_udp":0}
        });
        let valid = |data: &Value| accepted(data, "rev", "index", "id", phase);
        assert!(valid(&report));
        let mut extra = report.clone();
        extra["probes"]["internet_check"] = json!(1);
        assert!(!valid(&extra));
        let mut missing = report.clone();
        missing["probes"]["live_connections"] = json!(0);
        assert!(!valid(&missing));
        missing = report.clone();
        missing["probes"]["direct_udp"] = json!(1);
        assert!(!valid(&missing));
        let mut wrong = report;
        wrong["probes"]["identity_matches"] = json!(0);
        assert!(!valid(&wrong));
    }
}

#[test]
fn demands_standard_config_fields_even_when_both_copies_match() {
    let public = format!("{}Q=", "B".repeat(42));
    let private = format!("{}Y=", "C".repeat(42));
    let valid = json!({"server_public":public,"dns":"10.83.0.1","endpoint":"11.22.33.55:51821"});
    let row = json!({"ipv4":"10.83.0.2","ipv6":"fd00::2"});
    let file=format!("[Interface]\nPrivateKey = {private}\nAddress = 10.83.0.2/32, fd00::2/128\nDNS = 10.83.0.1\n\n[Peer]\nPublicKey = {public}\nEndpoint = 11.22.33.55:51821\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n");
    let check = |file: &str, status: &Value| {
        xtask::browser::enrollment_matches(file.as_bytes(), file.as_bytes(), status, &row)
    };
    assert!(check(&file, &valid));
    for invalid in [
        file.replace("DNS = 10.83.0.1\n", ""),
        file.replace("25\n", "25\nPostUp = unknown\n"),
        file.replace(&private, &format!("{}=", "!".repeat(43))),
        file.replace("fd00::2/128", "fd00::2/64"),
    ] {
        assert!(!check(&invalid, &valid));
    }
    for (key, bad) in [
        ("server_public", "invalid"),
        ("dns", "192.0.2.10"),
        ("endpoint", "11.22.33.55:0"),
    ] {
        let mut changed = valid.clone();
        changed[key] = bad.into();
        assert!(!check(
            &file.replace(valid[key].as_str().unwrap(), bad),
            &changed
        ));
    }
}

#[test]
fn rejects_a_secret_in_an_archive_log_or_web_crypto_encoding() {
    let keys = [format!("+/{}A=", "B".repeat(40))];
    assert!(xtask::gateway::secret_free("private fixture", &keys));
    for encoded in [&keys[0], &format!("-_{}A", "B".repeat(40))] {
        assert!(!xtask::gateway::secret_free(
            &format!("before {encoded} after"),
            &keys
        ));
    }
}

#[test]
fn rejects_stale_client_server_and_upstream_secrets_in_the_full_browser_history() {
    let server = json!([15, 23, 1, 7]);
    let keys = vec![
        "old-device-key".into(),
        "new-device-key".into(),
        "server-base64".into(),
        server.to_string(),
    ];
    let data = json!({"api":[["/api/wireguard",null,"{}"]],"dismissed":["clean","clean"],"dom":"clean","terminal":{"enabled":true}});
    assert!(xtask::gateway::browser_clean(&data, &keys));
    for (path, bad) in [
        ("/api/0/1", "old-device-key"),
        ("/api/0/2", "fixture-only"),
        ("/dismissed/1", "server-base64"),
        ("/dom", "[15, 23, 1, 7]"),
        ("/terminal/enabled", "new-device-key"),
    ] {
        let mut leak = data.clone();
        *leak.pointer_mut(path).unwrap() = bad.into();
        assert!(!xtask::gateway::browser_clean(&leak, &keys), "{path}");
    }
}

#[test]
fn rejects_random_udp_without_the_quic_initial_header() {
    let mut packet = vec![0xc0; 1250];
    assert!(!xtask::gateway::initial_header(&packet));
    packet[1..6].copy_from_slice(&[0, 0, 0, 1, 8]);
    packet[14] = 0;
    assert!(xtask::gateway::initial_header(&packet));
    assert!(!xtask::gateway::initial_header(&packet[..1199]));
    packet[0] = 0xe0;
    assert!(!xtask::gateway::initial_header(&packet));
}
