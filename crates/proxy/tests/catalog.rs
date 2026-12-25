use proxy::catalog::{decode, parse_uri};
use proxy::store::{Effect, Pending, Store};
use serde_json::{json, Value};
use std::fs::{self, File, Permissions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;

const DISABLED: &[u8] = br#"{"upstreams":[],"selected":null,"port":18888,"enabled":false,"docker":false,"failover":false,"interval":60}"#;
const FIRST: &str = "HTTPS://us%65r:synthetic%21%2F@Proxy.Example";
const SECOND: &str = "https://other:p@proxy.example:443";

fn ordered() -> Value {
    json!({
        "upstreams": [{"name": "Z-first", "uri": FIRST}, {"name": "a.2_3", "uri": SECOND}],
        "selected": "a.2_3", "port": 65535, "enabled": true, "docker": true,
        "failover": true, "interval": 120
    })
}

#[test]
fn disabled_and_ordered_states_round_trip_without_rewriting_credentials() {
    let state = decode(DISABLED).unwrap();
    assert_eq!(state.interval, 60);
    assert!(!state.enabled && state.selected.is_none());
    let state = decode(ordered().to_string().as_bytes()).unwrap();
    assert!(serde_json::to_value(&state).unwrap() == ordered());
    let endpoint = parse_uri(&state.upstreams[0].uri).unwrap();
    assert_eq!(
        (endpoint.host.as_str(), endpoint.port),
        ("proxy.example", 443)
    );
    assert!(endpoint.username == "user" && endpoint.password == "synthetic!/");
    let endpoint = parse_uri("https://a:b@host:8118").unwrap();
    assert_eq!(endpoint.port, 8118);
}

#[test]
fn rejects_missing_unknown_duplicate_mistyped_and_positional_fields() {
    for invalid in [
        "{}",
        r#"[[],null,18888,false,false,false,60]"#,
        r#"{"upstreams":[],"port":18888,"enabled":false,"docker":false,"failover":false,"interval":60}"#,
        r#"{"upstreams":[],"selected":null,"port":18888,"enabled":false,"docker":false,"failover":false,"interval":60,"enabled":false}"#,
    ] {
        assert!(decode(invalid.as_bytes()).is_err());
    }
    for (field, invalid) in [
        ("extra", json!(false)),
        ("interval", json!(0)),
        ("interval", json!(true)),
        ("interval", json!(60.0)),
        ("enabled", json!(1)),
        ("docker", json!("yes")),
        ("failover", json!(0)),
        ("port", json!(true)),
        ("port", json!(1023)),
        ("port", json!(65536)),
        ("port", json!(18889)),
        ("port", json!(18890)),
        ("selected", json!("unknown")),
        ("selected", Value::Null),
        ("upstreams", json!([["Z-first", FIRST], ["a.2_3", SECOND]])),
    ] {
        let mut state = ordered();
        state[field] = invalid;
        assert!(decode(state.to_string().as_bytes()).is_err(), "{field}");
    }
    for invalid in [
        json!({"uri": FIRST, "name": "Z-first", "extra": null}),
        json!({"name": "Z-first"}),
        json!({"uri": FIRST}),
        json!({"uri": FIRST, "name": "_reserved"}),
        json!({"uri": FIRST, "name": "x".repeat(65)}),
        json!({"uri": FIRST, "name": "a.2_3"}),
        json!({"uri": FIRST, "name": "../bad"}),
    ] {
        let mut state = ordered();
        state["upstreams"][0] = invalid;
        assert!(decode(state.to_string().as_bytes()).is_err());
    }
}

#[test]
fn rejects_normalized_duplicates_but_allows_distinct_credentials_on_the_same_host() {
    let mut state = ordered();
    state["upstreams"][1]["uri"] = json!("https://user:synthetic!%2f@proxy.example:0443");
    assert!(decode(state.to_string().as_bytes()).is_err());
    state["upstreams"][1]["uri"] = json!("https://user:other@proxy.example:443");
    state["enabled"] = json!(false);
    state["selected"] = Value::Null;
    state["port"] = json!(1024);
    assert!(decode(state.to_string().as_bytes()).is_ok());
}

#[test]
fn rejects_invalid_uri_components_and_percent_encodings() {
    for invalid in [
        "http://u:p@h",
        "https://h",
        "https://:p@h",
        "https://u:@h",
        "https://u:p@h:",
        "https://u:p@h:+1",
        "https://u:p@h:0",
        "https://u:p@h:65536",
        "https://u:p@h/path",
        "https://u:p@h?q",
        "https://u:p@h#f",
        "https://u:p@h\n",
        "https://u:p@@h",
        "https://u:p@-h",
        "https://u:p@h_",
        "https://u:p@é",
        "https://u:p@h h",
        "https://u:p%40@h",
        "https://u%3a:p@h",
        "https://u:p%0a@h",
        "https://u:p%ff@h",
        "https://u:p%zz@h",
        "https://u:p/q@h",
    ] {
        assert!(parse_uri(invalid).is_err());
    }
}

#[test]
fn parser_failures_do_not_disclose_unknown_keys_or_credentials() {
    let mut state = ordered();
    for invalid in [
        json!({"synthetic": FIRST}),
        json!({"name": "first", "uri": "https://u:synthetic%40@h"}),
    ] {
        state["upstreams"][0] = invalid;
        let error = decode(state.to_string().as_bytes()).err().unwrap();
        assert!(!format!("{error} {error:?}").contains("synthetic"));
        assert!(std::error::Error::source(&error).is_none());
    }
}

#[test]
fn diagnostics_redact_private_values_even_before_validation() {
    let mut state = decode(ordered().to_string().as_bytes()).unwrap();
    let endpoint = parse_uri(FIRST).unwrap();
    state.selected = Some(FIRST.into());
    state.upstreams[0].name = FIRST.into();
    let diagnostic = format!("{state:?} {:?} {endpoint:?}", state.upstreams[0]);
    assert!(!diagnostic.contains("synthetic") && !diagnostic.contains("user"));
}

fn private_directory(path: &Path) {
    fs::create_dir(path).unwrap();
    fs::set_permissions(path, Permissions::from_mode(0o700)).unwrap();
}

fn private_file(path: &Path, contents: &[u8]) {
    fs::write(path, contents).unwrap();
    fs::set_permissions(path, Permissions::from_mode(0o600)).unwrap();
}

fn load(root: &Path) -> Result<proxy::catalog::State, proxy::Error> {
    Store::open(root)?.load()
}

#[test]
fn fresh_volume_has_private_legacy_files_and_a_stable_json_pointer() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("catalog");
    let store = Store::open(&root).unwrap();
    let id = store.current().unwrap();
    let suffix = id.strip_prefix("generation-").unwrap();
    assert_eq!(suffix.len(), 32);
    assert!(suffix.bytes().all(|c| b"0123456789abcdef".contains(&c)));
    assert_eq!(
        fs::read_to_string(root.join("current")).unwrap(),
        format!("\"{id}\"\n")
    );
    assert_eq!(store.load().unwrap(), decode(DISABLED).unwrap());
    for path in [&root, &root.join(&id)] {
        assert_eq!(
            path.metadata().unwrap().permissions().mode() & 0o7777,
            0o700
        );
    }
    for path in [
        root.join("operation.lock"),
        root.join("current"),
        root.join(&id).join("state.json"),
    ] {
        assert_eq!(
            path.metadata().unwrap().permissions().mode() & 0o7777,
            0o600
        );
    }
    drop(store);
    assert_eq!(Store::open(&root).unwrap().current().unwrap(), id);
}

#[test]
fn staged_generation_and_journal_survive_reopening_on_either_side_of_commit() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("catalog");
    private_directory(&root);
    private_file(&root.join("operation.lock"), b"");
    let store = Store::open(&root).unwrap();
    let previous = store.current().unwrap();
    let state = decode(ordered().to_string().as_bytes()).unwrap();
    let candidate = store.stage(&state).unwrap();
    assert_ne!(candidate, previous);
    let journal = Pending {
        previous: previous.clone(),
        candidate: candidate.clone(),
        effect: Effect::Forwarding,
    };
    store.write_pending(&journal).unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&fs::read(root.join("pending")).unwrap()).unwrap(),
        json!({"previous":previous,"candidate":candidate,"effect":"forwarding"})
    );
    drop(store);
    private_file(&root.join("last-check"), b"historical");
    let store = Store::open(&root).unwrap();
    assert_eq!(store.load().unwrap(), decode(DISABLED).unwrap());
    assert_eq!(store.pending().unwrap(), Some(journal.clone()));
    store.commit(&candidate).unwrap();
    drop(store);
    let store = Store::open(&root).unwrap();
    assert_eq!(store.pending().unwrap(), Some(journal));
    assert_eq!(store.load().unwrap(), state);
    assert!(
        serde_json::from_slice::<Value>(
            &fs::read(root.join(&candidate).join("state.json")).unwrap()
        )
        .unwrap()
            == ordered()
    );
    store.clear_pending().unwrap();
    assert!(store.pending().unwrap().is_none());
    assert_eq!(fs::read(root.join("last-check")).unwrap(), b"historical");
}

#[test]
fn refuses_to_initialize_over_missing_or_corrupt_pointers() {
    for name in [
        "pending",
        "generation-0123456789abcdef0123456789abcdef",
        "unknown",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("catalog");
        private_directory(&root);
        private_file(&root.join(name), b"synthetic");
        assert!(load(&root).is_err());
        assert!(!root.join("current").exists());
        assert_eq!(fs::read(root.join(name)).unwrap(), b"synthetic");
    }
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("catalog");
    let id = Store::open(&root).unwrap().current().unwrap();
    let pointer = root.join("current");
    let state = root.join(&id).join("state.json");
    for invalid in [
        "null",
        "{}",
        "[]",
        "synthetic",
        r#""../escape""#,
        r#""generation-ABCDEF0123456789ABCDEF0123456789""#,
        r#""generation-0123456789abcdef0123456789abcdef""#,
    ] {
        private_file(&pointer, invalid.as_bytes());
        let err = load(&root).unwrap_err();
        assert!(!format!("{err:?} {err}").contains("synthetic"));
        assert_eq!(fs::read_to_string(&pointer).unwrap(), invalid);
    }
    fs::remove_file(&pointer).unwrap();
    assert!(load(&root).is_err());
    assert!(!pointer.exists() && state.exists());
    private_file(&pointer, format!("\"{id}\"").as_bytes());
    private_file(&state, b"{}");
    assert!(load(&root).is_err());
    assert_eq!(fs::read(state).unwrap(), b"{}");
}

#[test]
fn validates_pending_shape_and_generation_references() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("catalog");
    let id = Store::open(&root).unwrap().current().unwrap();
    let other = "generation-11111111111111111111111111111111";
    for invalid in [
        Value::Null,
        json!([id, id, "schedule"]),
        json!({"previous":id,"candidate":id,"effect":"synthetic"}),
        json!({"previous":id,"candidate":id,"effect":"schedule","unexpected":true}),
        json!({"previous":id,"candidate":"../bogus","effect":"schedule"}),
        json!({"previous":other,"candidate":other,"effect":"forwarding"}),
    ] {
        private_file(&root.join("pending"), invalid.to_string().as_bytes());
        assert!(load(&root).is_err());
        assert!(root.join("pending").exists());
    }
    let boot = json!({"candidate":id, "previous":id,"effect":"schedule"});
    private_file(&root.join("pending"), boot.to_string().as_bytes());
    assert_eq!(
        Store::open(&root)
            .unwrap()
            .pending()
            .unwrap()
            .unwrap()
            .effect,
        Effect::Schedule
    );
}

#[test]
fn invalid_changes_leave_the_committed_catalog_untouched() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("catalog");
    let store = Store::open(&root).unwrap();
    let start = store.current().unwrap();
    let mut invalid = store.load().unwrap();
    invalid.enabled = true;
    assert!(store.stage(&invalid).is_err());
    assert!(store.commit("../injected").is_err());
    assert!(store
        .commit("generation-00000000000000000000000000000000")
        .is_err());
    assert_eq!(store.current().unwrap(), start);
    assert_eq!(root.read_dir().unwrap().count(), 3);
}

#[test]
fn rejects_symlinks_hardlinks_and_unsafe_permissions_at_every_level() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("catalog");
    let id = Store::open(&root).unwrap().current().unwrap();
    let backup = dir.path().join("original");
    let alias = dir.path().join("alias");
    symlink(dir.path(), &alias).unwrap();
    assert!(load(&alias.join("catalog")).is_err());
    let boot = json!({"candidate":id,"previous":id,"effect":"forwarding"});
    private_file(&root.join("pending"), boot.to_string().as_bytes());
    for path in [
        root.clone(),
        root.join(&id),
        root.join("current"),
        root.join("pending"),
        root.join("operation.lock"),
        root.join(&id).join("state.json"),
    ] {
        let private = path.metadata().unwrap().permissions();
        fs::set_permissions(&path, Permissions::from_mode(private.mode() | 0o004)).unwrap();
        assert!(load(&root).is_err());
        fs::set_permissions(&path, private).unwrap();
        if path.is_file() {
            fs::hard_link(&path, &backup).unwrap();
            assert!(load(&root).is_err());
            fs::remove_file(&backup).unwrap();
        }
        fs::rename(&path, &backup).unwrap();
        symlink(&backup, &path).unwrap();
        assert!(load(&root).is_err());
        fs::remove_file(&path).unwrap();
        fs::rename(&backup, &path).unwrap();
    }
    assert!(load(&root).is_ok());
}

#[test]
fn operation_lock_serializes_independent_writers() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("catalog");
    let store = Store::open(&root).unwrap();
    let observer = File::open(root.join("operation.lock")).unwrap();
    // SAFETY: observer owns a live, independent file descriptor.
    assert_eq!(
        unsafe { libc::flock(observer.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        -1
    );
    assert_eq!(
        std::io::Error::last_os_error().kind(),
        std::io::ErrorKind::WouldBlock
    );
    drop(store);
    let barrier = std::sync::Barrier::new(4);
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                barrier.wait();
                let store = Store::open(&root).unwrap();
                let mut state = store.load().unwrap();
                state.interval += 1;
                let id = store.stage(&state).unwrap();
                store.commit(&id).unwrap();
            });
        }
    });
    assert_eq!(load(&root).unwrap().interval, 64);
}

#[test]
fn removal_marker_blocks_operations_without_altering_existing_state() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("catalog");
    let id = Store::open(&root).unwrap().current().unwrap();
    let marker = root.join("removal");
    for contents in [r#""removing""#, r#""removed""#, "synthetic"] {
        private_file(&marker, contents.as_bytes());
        assert!(Store::open(&root).is_err());
        assert_eq!(fs::read_to_string(&marker).unwrap(), contents);
        assert!(root.join(&id).join("state.json").exists());
    }
}

#[test]
fn fixed_https_upstreams_keep_the_ip_and_compare_tls_names_case_insensitively() {
    let uri = "https://u:p@192.0.2.10:8443?sni=Proxy.Example";
    let endpoint = parse_uri(uri).unwrap();
    assert_eq!(endpoint.host, "192.0.2.10");
    assert_eq!(endpoint.port, 8443);
    let mut state = ordered();
    state["upstreams"][0]["uri"] = json!(uri);
    state["upstreams"][1]["uri"] = json!("https://u:p@192.0.2.10:8443?sni=proxy.example");
    assert!(decode(state.to_string().as_bytes()).is_err());
    state["upstreams"][1]["uri"] = json!("https://u:p@192.0.2.10:8443?sni=other.example");
    assert_eq!(
        decode(state.to_string().as_bytes()).unwrap().upstreams[0].uri,
        uri
    );
    for server in [
        "proxy.example?sni=other.example",
        "192.0.2.999?sni=proxy.example",
        "192.0.2.10?sni=",
        "192.0.2.10?sni=192.0.2.11",
        "192.0.2.10?sni=bad..example",
        "192.0.2.10?sni=proxy.example&sni=a.example",
        "192.0.2.10?sni=proxy.example?",
        "192.0.2.10?sni=proxy.example:443",
        "192.0.2.10?sni=proxy.example#name",
        "192.0.2.10?verify=false",
        "192.0.2.10?sni=a_b.example",
    ] {
        assert!(
            parse_uri(&format!("https://u:p@{server}")).is_err(),
            "{server}"
        );
    }
}
