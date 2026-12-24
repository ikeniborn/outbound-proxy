use super::*;
use std::os::unix::fs::PermissionsExt;

#[test]
fn basic_preserves_password_bytes_and_rejects_bad_fields() {
    let encoded = |bytes: &[u8]| format!("bAsIc   {}", STANDARD.encode(bytes));
    let (login, password) = credentials(encoded(b"ann-1.example_2:a:b").as_bytes()).unwrap();
    assert_eq!(login, "ann-1.example_2");
    assert_eq!(password.as_slice(), b"a:b");
    for value in [
        "Basic",
        "Basic !!!",
        "Bearer dTpw",
        "Basic dTpw extra",
        "Basic\tdTpw",
    ] {
        assert!(credentials(value.as_bytes()).is_none());
    }
    for value in [
        b"missing".as_slice(),
        b":p",
        b"u:",
        b"u:p\0",
        b"u:p\r",
        b"a b:p",
        b"\xff:p",
    ] {
        assert!(credentials(encoded(value).as_bytes()).is_none());
    }
}

#[test]
fn private_file_rejects_unsafe_or_ambiguous_records() {
    let dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let file = dir.path().join("accounts.jsonl");
    let (line, secret) = password_record("alice".into()).unwrap();
    assert!(!line.contains(secret.as_str()));
    assert_eq!(secret.len(), 32);
    assert!(password_record("a:b".into()).is_err());
    std::fs::write(&file, &line).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(load(&file).is_err());
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(load(&file).unwrap().len(), 1);
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&file, &link).unwrap();
    assert!(load(&link).is_err());
    let missing = dir.path().join("missing");
    assert!(Passwords::new(&missing).is_err());
    assert!(!missing.exists());
    let alias = dir.path().join("alias");
    std::os::unix::fs::symlink(dir.path(), &alias).unwrap();
    assert!(Passwords::new(&alias).is_err());
    for bad in [
        "{".into(),
        line.replace("\"limit\":16", "\"limit\":0"),
        format!("{line}\n{line}"),
    ] {
        std::fs::write(&file, bad).unwrap();
        assert!(load(&file).is_err());
    }
}

#[tokio::test]
async fn expiry_and_closed_grants_do_not_reappear_on_reload() {
    let dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let file = tempfile::NamedTempFile::new_in(&dir).unwrap();
    let (line, secret) = password_record("alice".into()).unwrap();
    let mut record: Record = serde_json::from_str(&line).unwrap();
    let header = format!(
        "Basic {}",
        STANDARD.encode(format!("alice:{}", secret.as_str()))
    );
    let peer = "127.0.0.1".parse().unwrap();

    let path = dir.path().join("accounts.jsonl");
    file.persist(&path).unwrap();
    let users = Passwords::new(dir.path()).unwrap();
    record.expires = Some(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 3,
    );
    std::fs::write(&path, serde_json::to_vec(&record).unwrap()).unwrap();
    users.refresh().await;
    let mut lease = users.authenticate(peer, header.as_bytes()).await.unwrap();

    // A pending file read must not extend an already issued grant.
    tokio::time::timeout(Duration::from_secs(5), lease.revoked())
        .await
        .expect("expiry must wake a live session without another file refresh");
    assert!(!record.active());
    std::fs::write(&path, &line).unwrap();
    users.refresh().await;
    let mut other = users.authenticate(peer, header.as_bytes()).await.unwrap();
    std::fs::write(&path, "").unwrap();
    users.refresh().await;
    std::fs::write(&path, line).unwrap();
    users.refresh().await;
    tokio::time::timeout(Duration::from_secs(1), other.revoked())
        .await
        .unwrap();
}

#[tokio::test]
async fn burst_limits_and_recovers() {
    let dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let (line, secret) = password_record("user".into()).unwrap();
    let header = format!(
        "Basic {}",
        STANDARD.encode(format!("user:{}", secret.as_str()))
    );
    let mut file = tempfile::NamedTempFile::new_in(&dir).unwrap();
    std::io::Write::write_all(&mut file, line.as_bytes()).unwrap();
    file.persist(dir.path().join("accounts.jsonl")).unwrap();
    let users = Arc::new(Passwords::new(dir.path()).unwrap());
    users.refresh().await;
    let peer = "127.0.0.1".parse().unwrap();
    let other = "127.0.0.2".parse().unwrap();
    let slots = users.peer_slots(peer);
    let reserved = slots.acquire_many(2).await.unwrap();
    assert!(users.peer_slots(peer).try_acquire().is_err());
    assert!(users.peer_slots(other).try_acquire().is_ok());
    drop(reserved);
    let mut attempts = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let header = header.clone();
        let users = users.clone();
        attempts.spawn(async move { users.authenticate(peer, header.as_bytes()).await.unwrap() });
    }
    while let Some(result) = attempts.join_next().await {
        drop(result.unwrap());
    }
    assert_eq!(users.workers.available_permits(), 2);
    assert_eq!(slots.available_permits(), 2);
}
