use super::*;
use crate::store::activation_faults::{fail_next, Step};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use std::{fs, os::unix::fs::PermissionsExt, time::Duration};

fn private(path: &Path) {
    fs::create_dir(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

fn fixture() -> (tempfile::TempDir, Passwords) {
    let tmp = tempfile::tempdir().unwrap();
    let tls = tmp.path().join("tls");
    let dir = tmp.path().join("managed");
    private(&tls);
    private(&dir);
    for (path, contents) in [
        (tls.join("accounts.jsonl"), ""),
        (dir.join("accounts.json"), r#"{"revision":0,"accounts":[]}"#),
    ] {
        fs::write(&path, contents).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    (tmp, Passwords::managed(&tls, &dir).unwrap())
}

fn edit(name: &str, version: u64, change: Value) -> Edit {
    serde_json::from_value(json!({"login":name,"revision":version.to_string(),"change":change}))
        .unwrap()
}

fn create(name: &str, version: u64) -> Edit {
    edit(
        name,
        version,
        json!({"action":"create","label":"Tablet","limit":1,"expires":null}),
    )
}

fn until() -> Instant {
    Instant::now() + Duration::from_secs(30)
}

fn header(name: &str, password: &str) -> String {
    format!("Basic {}", STANDARD.encode(format!("{name}:{password}")))
}

#[tokio::test]
async fn client_labels_follow_the_current_grant_without_retaining_login_or_label() {
    let (_tmp, users) = fixture();
    let stats = Analytics::default();
    let create_user = |revision| {
        users
            .access(Some(create("alice", revision)), until())
            .unwrap()
            .1
            .unwrap()
    };
    let password = create_user(0);
    let grant = users
        .authenticate(
            "127.0.0.1".parse().unwrap(),
            header("alice", &password).as_bytes(),
        )
        .await
        .unwrap();
    let client = stats.account(grant.analytics_id());
    let attempt = crate::analytics::Attempt {
        source: "Secure",
        host: "site.test",
        client: Some(client),
        profile: None,
        upstream: Some("first"),
    };
    stats.record(&attempt, false);
    stats.record(&attempt, true);
    let read = || {
        let mut rows = stats.clients();
        let mut peer = rows[0].clone();
        peer.client = Some(stats.docker("172.29.241.8".parse().unwrap()));
        peer.label = Some("telegram-bot".into());
        rows.push(peer);
        users.label_clients(&stats, &mut rows);
        assert_eq!(rows.pop().unwrap().label.as_deref(), Some("telegram-bot"));
        assert_eq!(rows.len(), 1);
        assert!(rows[0].client == Some(client));
        rows.pop().unwrap().label
    };
    assert_eq!(read().as_deref(), Some("Tablet"));
    let rename = |version, label| {
        let op = json!({"action":"update","label":label,"expires":null,"limit":1});
        users
            .access(Some(edit("alice", version, op)), until())
            .unwrap();
    };
    rename(1, "Phone");
    assert_eq!(read().as_deref(), Some("Phone"));
    assert!(stats.clients()[0].label.is_none());
    rename(2, "Alice");
    assert_eq!(read(), None);
    rename(3, "");
    assert_eq!(read(), None);
    users
        .access(Some(edit("alice", 4, json!({"action":"delete"}))), until())
        .unwrap();
    assert_eq!(read(), None);
    let _replacement = create_user(5);
    assert_eq!(read(), None);
}

#[tokio::test]
async fn live_edits_preserve_unrelated_grants_and_replace_only_the_target() {
    let (_tmp, users) = fixture();
    let add = |name, revision| {
        let password = users
            .access(Some(create(name, revision)), until())
            .unwrap()
            .1
            .unwrap();
        header(name, &password)
    };
    let alice = add("alice", 0);
    let bob = add("bob", 1);
    let peer = "127.0.0.1".parse().unwrap();
    let login = |value: &String| {
        let value = value.clone();
        let users = users.clone();
        async move { users.authenticate(peer, value.as_bytes()).await }
    };
    let mut a = login(&alice).await.unwrap();
    let mut b = login(&bob).await.unwrap();
    let change = |version, op| {
        users
            .access(Some(edit("alice", version, op)), until())
            .unwrap()
    };
    let (view, password) = change(
        2,
        json!({"action":"update","label":"Phone","expires":null,"limit":1}),
    );
    assert!(password.is_none());
    assert_eq!(view.accounts[0].connections, 1);
    assert_eq!(login(&alice).await.err(), Some(Error::Timeout));
    change(3, json!({"action":"disconnect"}));
    tokio::time::timeout(Duration::from_secs(1), a.revoked())
        .await
        .unwrap();
    let mut a = login(&alice).await.unwrap();
    change(3, json!({"action":"suspend"}));
    change(4, json!({"action":"enable"}));
    tokio::time::timeout(Duration::from_secs(1), a.revoked())
        .await
        .unwrap();
    let mut a = login(&alice).await.unwrap();
    let (_, replacement) = change(5, json!({"action":"reset"}));
    tokio::time::timeout(Duration::from_secs(1), a.revoked())
        .await
        .unwrap();
    let renewed = header("alice", &replacement.unwrap());
    assert_eq!(login(&alice).await.err(), Some(Error::Refused));
    let mut a = login(&renewed).await.unwrap();
    let (view, _) = change(
        6,
        json!({"action":"update","label":"Phone","expires":1,"limit":2}),
    );
    assert!(view.accounts[0].expired);
    tokio::time::timeout(Duration::from_secs(1), a.revoked())
        .await
        .unwrap();
    assert_eq!(login(&renewed).await.err(), Some(Error::Refused));
    change(
        7,
        json!({"action":"update","label":"Phone","expires":null,"limit":2}),
    );
    let mut a = login(&renewed).await.unwrap();
    change(8, json!({"action":"delete"}));
    users.refresh().await;
    tokio::time::timeout(Duration::from_secs(1), a.revoked())
        .await
        .unwrap();
    assert_eq!(login(&renewed).await.err(), Some(Error::Refused));
    assert!(tokio::time::timeout(Duration::from_millis(50), b.revoked())
        .await
        .is_err());
    assert_eq!(login(&bob).await.err(), Some(Error::Timeout));
}

#[tokio::test(start_paused = true)]
async fn refresh_revokes_expired_grants_after_a_wall_clock_jump() {
    use std::time::{SystemTime, UNIX_EPOCH};

    let (_tmp, users) = fixture();
    let password = users
        .access(Some(create("alice", 0)), until())
        .unwrap()
        .1
        .unwrap();
    let now = || SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let end = now().as_secs() + 3;
    let update = json!({"action":"update","label":"Tablet","limit":1,"expires":end});
    users
        .access(Some(edit("alice", 1, update)), until())
        .unwrap();
    let mut session = users
        .authenticate(
            "127.0.0.1".parse().unwrap(),
            header("alice", &password).as_bytes(),
        )
        .await
        .unwrap();
    let revoked = session.revoked();
    tokio::pin!(revoked);
    let short = Duration::from_millis(50);
    assert!(tokio::time::timeout(short, &mut revoked).await.is_err());

    // Simulate host suspension. UTC passes the deadline while Tokio time stays paused.
    std::thread::sleep(Duration::from_secs(end).saturating_sub(now()));
    users.refresh_managed();
    tokio::time::timeout(short, revoked)
        .await
        .expect("refresh must withdraw a grant that has expired in UTC");
}

#[tokio::test]
async fn concurrent_writers_and_expired_sessions_cannot_overwrite_grants() {
    let (_tmp, users) = fixture();
    let add = |name| users.administer(Some(create(name, 0)), until());
    let (first, second, _) = tokio::join!(add("a"), add("b"), users.refresh());
    assert_ne!(first.is_ok(), second.is_ok());
    assert_eq!(first.err().or(second.err()), Some(Error::InvalidGeneration));
    let current = users.access(None, until()).unwrap().0;
    assert_eq!(current.accounts.len(), 1);
    let login = &current.accounts[0].login;
    let remove = edit(login, 1, json!({"action":"delete"}));
    assert_eq!(
        users.access(Some(remove), Instant::now()).err(),
        Some(Error::Refused)
    );
    assert!(users.accounts.borrow().contains_key(login));
}

#[test]
fn fail_closed_after_rename_and_preserve_the_old_state_before_rename() {
    let (tmp, users) = fixture();
    users.access(Some(create("a", 0)), until()).unwrap();
    let dir = tmp.path().join("managed");
    let path = dir.join("accounts.json");
    let original = fs::read(&path).unwrap();
    let remove = || users.access(Some(edit("a", 1, json!({"action":"delete"}))), until());
    for step in [Step::Write, Step::FileSync, Step::Rename] {
        fail_next(FILE, step);
        assert_eq!(remove().err(), Some(Error::Storage));
        assert_eq!(fs::read(&path).unwrap(), original);
        assert!(users.accounts.borrow().contains_key("a"));
        assert_eq!(dir.read_dir().unwrap().count(), 1);
    }
    fail_next(FILE, Step::DirectorySync);
    assert_eq!(remove().err(), Some(Error::Storage));
    assert!(users.accounts.borrow().is_empty());
    users.refresh_managed();
    assert!(users.accounts.borrow().is_empty());
    let reopened = Passwords::managed(&tmp.path().join("tls"), &dir).unwrap();
    assert!(reopened.accounts.borrow().is_empty());
    assert_eq!(reopened.access(None, until()).unwrap().0.revision, "2");
}

#[test]
fn refuse_mixed_mounts_unsafe_files_and_writes_during_another_commit() {
    let (tmp, users) = fixture();
    let dir = tmp.path().join("managed");
    let tls = tmp.path().join("tls");
    let file = dir.join("accounts.json");
    let guard = Directory::existing(&dir).unwrap();
    guard.lock().unwrap();
    assert_eq!(
        users.access(Some(create("a", 0)), until()).err(),
        Some(Error::Storage)
    );
    drop(guard);
    users.access(Some(create("a", 0)), until()).unwrap();
    fs::write(dir.join("server.key"), "unrelated").unwrap();
    assert!(Passwords::managed(&tls, &dir).is_err());
    users.refresh_managed();
    assert!(users.accounts.borrow().is_empty());
    fs::remove_file(dir.join("server.key")).unwrap();
    fs::write(
        dir.join(".write-00000000000000000000000000000000"),
        "partial",
    )
    .unwrap();
    users.refresh_managed();
    assert!(users.accounts.borrow().contains_key("a"));
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
    users.refresh_managed();
    assert!(users.accounts.borrow().is_empty());
    assert!(Passwords::managed(&tls, &dir).is_err());
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    let mut snapshot: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    let mut duplicate = snapshot["accounts"][0].clone();
    duplicate["suspended"] = json!(true);
    snapshot["accounts"].as_array_mut().unwrap().push(duplicate);
    fs::write(&file, snapshot.to_string()).unwrap();
    assert!(Passwords::managed(&tls, &dir).is_err());
}

#[test]
fn reject_ambiguous_authorities_and_external_replacement_without_rewriting() {
    let (tmp, users) = fixture();
    let dir = tmp.path().join("managed");
    let path = dir.join("accounts.json");
    let tls = tmp.path().join("tls");
    assert!(Passwords::managed(&tls, &tls).is_err());
    let old = fs::read(&path).unwrap();
    users.access(Some(create("a", 0)), until()).unwrap();
    let correct = fs::read(&path).unwrap();
    fs::write(&path, &old).unwrap();
    users.refresh_managed();
    assert!(users.accounts.borrow().is_empty());
    assert!(users.access(Some(create("b", 1)), until()).is_err());
    assert_eq!(fs::read(&path).unwrap(), old);
    fs::write(&path, correct).unwrap();
    users.refresh_managed();
    assert!(users.accounts.borrow().contains_key("a"));
    let (legacy, _) = super::super::password_record("old".into()).unwrap();
    fs::write(tls.join("accounts.jsonl"), legacy).unwrap();
    assert!(Passwords::managed(&tls, &dir).is_err());
    users.refresh_managed();
    assert!(users.accounts.borrow().is_empty());
}
