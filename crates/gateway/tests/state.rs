#![cfg(target_os = "linux")]

use base64::{engine::general_purpose::STANDARD, Engine};
use gateway::Store;
use gateway_api::{Limits, Mutation, Rejection};
use gotatun::x25519::{PublicKey, StaticSecret};
use sha2::{Digest, Sha256};
use std::{
    fs,
    net::Ipv4Addr,
    os::unix::fs::{symlink, MetadataExt, PermissionsExt},
    path::Path,
};
use tempfile::TempDir;

fn private_dir() -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

fn key() -> String {
    STANDARD.encode(PublicKey::from(&StaticSecret::random()).to_bytes())
}

fn open(root: &Path) -> Store {
    Store::open(root, &Store::provision(root).unwrap()).unwrap()
}

#[test]
fn limits_follow_the_device_and_preserve_unlimited_state_compatibility() {
    let dir = private_dir();
    let root = dir.path();
    let path = root.join("state.json");
    let mut store = open(root);
    let server = store.status().server_public;
    let public = key();
    store.change(0, add("phone", &public)).unwrap();
    store.change(1, add("tablet", &key())).unwrap();
    let original = store.status();
    let legacy = fs::read_to_string(&path).unwrap();
    assert!(!legacy.contains("limits"));
    drop(store);
    let mut store = Store::open(root, &server).unwrap();
    let limits = |id, download_mbps, upload_mbps| Mutation::Limits {
        id,
        limits: Limits {
            download_mbps,
            upload_mbps,
        },
    };
    assert_eq!(store.change(1, limits(1, 5, 1)), Err(Rejection::Conflict));
    for bad in [limits(3, 10, 0), limits(1, 10001, 0), limits(1, 0, 10001)] {
        assert_eq!(store.change(2, bad), Err(Rejection::Invalid));
    }
    assert_eq!(fs::read_to_string(&path).unwrap(), legacy);
    store.change(2, limits(1, 5, 1)).unwrap();
    let changed = store.status();
    assert_eq!(changed.devices[0].ipv4, original.devices[0].ipv4);
    assert_eq!(changed.devices[0].ipv6, original.devices[0].ipv6);
    assert_eq!(changed.devices[1], original.devices[1]);
    let settings = Limits {
        download_mbps: 5,
        upload_mbps: 1,
    };
    assert_eq!(changed.devices[0].limits, settings);
    assert_eq!(
        changed.devices[0].key_fingerprint,
        STANDARD.encode(Sha256::digest(STANDARD.decode(&public).unwrap()))
    );
    assert!(fs::read_to_string(&path).unwrap().contains(&public));
    assert!(!serde_json::to_string(&changed).unwrap().contains(&public));
    drop(store);
    assert_eq!(Store::verify(root).unwrap(), server);
    let mut store = Store::open(root, &server).unwrap();
    assert_eq!(store.status(), changed);
    store.change(3, limits(1, 0, 0)).unwrap();
    assert_eq!(
        fs::read_to_string(&path).unwrap(),
        legacy.replacen("\"revision\":2", "\"revision\":4", 1)
    );
    store
        .change(
            4,
            Mutation::Enable {
                id: 1,
                enabled: false,
            },
        )
        .unwrap();
    store.change(5, limits(1, 5, 1)).unwrap();
    store
        .change(
            6,
            Mutation::Rekey {
                id: 1,
                public: key(),
            },
        )
        .unwrap();
    let row = &store.status().devices[0];
    assert_eq!(row.limits, settings);
    assert!(!row.enabled);
    assert_ne!(row.key_fingerprint, changed.devices[0].key_fingerprint);
    store.change(7, Mutation::Delete { id: 1 }).unwrap();
    store.change(8, add("phone", &key())).unwrap();
    assert!(!fs::read_to_string(&path).unwrap().contains("limits"));
}

#[test]
fn offline_verification_rejects_malformed_or_noncanonical_limits() {
    let dir = private_dir();
    let root = dir.path();
    let path = root.join("state.json");
    let mut store = open(root);
    store.change(0, add("phone", &key())).unwrap();
    store
        .change(
            1,
            Mutation::Limits {
                id: 1,
                limits: Limits {
                    download_mbps: 10000,
                    upload_mbps: 0,
                },
            },
        )
        .unwrap();
    drop(store);
    Store::verify(root).unwrap();
    let valid = fs::read_to_string(&path).unwrap();
    for bad in [
        valid.replace("10000", "10001"),
        valid.replace("10000", "0"),
        valid.replace(",\"upload_mbps\":0", ""),
        valid.replace("\"upload_mbps\":0", "\"upload_mbps\":0,\"upload_mbps\":1"),
    ] {
        fs::write(&path, bad).unwrap();
        assert!(Store::verify(root).is_err());
    }
}

#[test]
fn disabled_provisioning_is_explicit_private_and_exclusive() {
    let dir = private_dir();
    let root = dir.path();
    assert!(Store::provision(&root.join("missing")).is_err());
    assert!(Store::open(root, &key()).is_err());
    assert_eq!(root.read_dir().unwrap().count(), 0);
    let public = Store::provision(root).unwrap();
    assert_eq!(STANDARD.decode(&public).unwrap().len(), 32);
    assert!(Store::provision(root).is_err());
    assert!(Store::open(root, &key()).is_err());
    let store = Store::open(root, &public).unwrap();
    let status = store.status();
    assert_eq!(status.server_public, public);
    assert_eq!(status.revision, 0);
    assert!(!status.enabled);
    assert!(status.devices.is_empty());
    assert_eq!(status.dns, Ipv4Addr::new(10, 83, 0, 1));
    assert!(Store::open(root, &public).is_err());
    drop(store);
    assert_eq!(Store::open(root, &public).unwrap().status(), status);
    let path = root.join("state.json");
    assert_eq!(path.metadata().unwrap().mode() & 0o7777, 0o600);
    fs::remove_file(path).unwrap();
    assert!(Store::open(root, &public).is_err());
    assert_eq!(root.read_dir().unwrap().count(), 0);
}

#[test]
fn reject_unsafe_paths_and_permissions() {
    let dir = private_dir();
    let root = dir.path();
    fs::write(root.join("unrelated"), b"keep").unwrap();
    assert!(Store::provision(root).is_err());
    fs::remove_file(root.join("unrelated")).unwrap();
    fs::set_permissions(root, fs::Permissions::from_mode(0o750)).unwrap();
    assert!(Store::provision(root).is_err());
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
    let holder = private_dir();
    let link = holder.path().join("link");
    symlink(root, &link).unwrap();
    assert!(Store::provision(&link).is_err());
    fs::create_dir(root.join("child")).unwrap();
    fs::set_permissions(root.join("child"), fs::Permissions::from_mode(0o700)).unwrap();
    assert!(Store::provision(&link.join("child")).is_err());
    fs::remove_dir(root.join("child")).unwrap();

    let public = Store::provision(root).unwrap();
    let path = root.join("state.json");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o604)).unwrap();
    assert!(Store::open(root, &public).is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let backup = holder.path().join("backup");
    fs::hard_link(&path, &backup).unwrap();
    assert!(Store::open(root, &public).is_err());
    fs::remove_file(&path).unwrap();
    symlink(&backup, &path).unwrap();
    assert!(Store::open(root, &public).is_err());
}

#[test]
fn directory_swap_cannot_redirect_a_write() {
    let holder = private_dir();
    let dir = private_dir();
    let root = dir.path();
    let mut store = open(root);
    let public = store.status().server_public;
    let pinned = holder.path().join("pinned");
    fs::rename(root, &pinned).unwrap();
    symlink(holder.path(), root).unwrap();
    store
        .change(0, Mutation::Gateway { enabled: true })
        .unwrap();
    assert!(!holder.path().join("state.json").exists());
    drop(store);
    assert!(Store::open(&pinned, &public).unwrap().status().enabled);
}

#[test]
fn state_swap_cannot_overwrite_an_unverified_source() {
    let holder = private_dir();
    let dir = private_dir();
    let root = dir.path();
    let mut store = open(root);
    let path = root.join("state.json");
    let backup = holder.path().join("backup");
    fs::rename(&path, &backup).unwrap();
    symlink(&backup, &path).unwrap();
    assert_eq!(
        store.change(0, Mutation::Gateway { enabled: true }),
        Err(Rejection::Unavailable)
    );
    assert!(path.is_symlink());
    fs::remove_file(&path).unwrap();
    fs::rename(backup, path).unwrap();
    let public = store.status().server_public;
    drop(store);
    assert!(!Store::open(root, &public).unwrap().status().enabled);
}

fn add(name: &str, public: &str) -> Mutation {
    Mutation::Add {
        name: name.into(),
        public: public.into(),
    }
}

#[test]
fn reject_stale_edits_invalid_names_and_key_aliases_without_writes() {
    let dir = private_dir();
    let mut store = open(dir.path());
    let original = key();
    store.change(0, add("  Планшет ", &original)).unwrap();
    let status = store.status();
    assert_eq!(status.devices[0].name, "Планшет");
    assert_eq!(
        store.change(0, Mutation::Delete { id: 1 }),
        Err(Rejection::Conflict)
    );
    let path = dir.path().join("state.json");
    let inode = path.metadata().unwrap().ino();
    let mut alias = STANDARD.decode(&original).unwrap();
    alias[31] |= 0x80;
    let mut low = [0; 32];
    low[0] = 1;
    // The non-canonical X25519 coordinate p + 9 maps to the base point.
    let mut overflow = [0xff; 32];
    overflow[0] = 0xf6;
    overflow[31] = 0x7f;
    for public in [
        original.clone(),
        status.server_public.clone(),
        "invalid".into(),
        STANDARD.encode([0; 32]),
        STANDARD.encode(low),
        STANDARD.encode(alias),
        STANDARD.encode(overflow),
        STANDARD.encode([9; 31]),
        STANDARD.encode([9; 33]),
        original.trim_end_matches('=').to_owned(),
    ] {
        assert_eq!(
            store.change(1, add("second", &public)),
            Err(Rejection::Invalid)
        );
    }
    for name in [
        "",
        "  ",
        "tab\t",
        "\nline",
        "line\u{2028}break",
        "x\0x",
        " ПЛАНШЕТ",
        &"🚀".repeat(65),
    ] {
        assert_eq!(store.change(1, add(name, &key())), Err(Rejection::Invalid));
    }
    for action in [
        Mutation::Rekey {
            id: 1,
            public: original,
        },
        Mutation::Rekey {
            id: 2,
            public: key(),
        },
        Mutation::Delete { id: 0 },
        Mutation::Enable {
            id: 2,
            enabled: true,
        },
    ] {
        assert_eq!(store.change(1, action), Err(Rejection::Invalid));
    }
    assert_eq!(store.status(), status);
    assert_eq!(path.metadata().unwrap().ino(), inode);
    store.change(1, add(&"🚀".repeat(64), &key())).unwrap();
}

#[test]
fn revocation_preserves_other_peers_and_never_reuses_a_live_slot() {
    let dir = private_dir();
    let root = dir.path();
    let mut store = open(root);
    let public = store.status().server_public;
    let first = key();
    let second = key();
    let replacement = key();
    let endpoint = "192.0.2.1:51821".parse().unwrap();
    store.set_endpoint(endpoint);
    store.change(0, add("first", &first)).unwrap();
    store.change(1, add("second", &second)).unwrap();
    store
        .change(2, Mutation::Gateway { enabled: true })
        .unwrap();
    let initial = store.status();
    assert!(initial.enabled);
    assert_eq!(initial.endpoint, endpoint);
    let old = &initial.devices[0];
    assert_eq!(old.ipv4, Ipv4Addr::new(10, 83, 0, 2));
    assert!(old.enabled);
    assert_eq!(old.ipv6.octets()[0], 0xfd);
    assert_ne!(old.ipv6, initial.devices[1].ipv6);
    assert_eq!(old.handshake_age_secs, None);
    assert_eq!((old.tx_bytes, old.rx_bytes), (0, 0));

    store
        .change(
            3,
            Mutation::Enable {
                id: old.id,
                enabled: false,
            },
        )
        .unwrap();
    assert_eq!(
        store.change(4, add("other", &first)),
        Err(Rejection::Invalid)
    );
    drop(store);
    let mut store = Store::open(root, &public).unwrap();
    assert!(!store.status().devices[0].enabled);
    assert!(store.status().enabled);
    store
        .change(
            4,
            Mutation::Enable {
                id: old.id,
                enabled: true,
            },
        )
        .unwrap();
    assert_eq!(store.status().devices, initial.devices);
    assert_eq!(
        store.change(
            5,
            Mutation::Rekey {
                id: old.id,
                public: second.clone()
            }
        ),
        Err(Rejection::Invalid)
    );
    store
        .change(
            5,
            Mutation::Rekey {
                id: old.id,
                public: replacement.clone(),
            },
        )
        .unwrap();
    let next = store.status();
    assert_eq!(next.devices[0].id, old.id);
    assert_ne!(next.devices[0].ipv4, old.ipv4);
    assert_ne!(next.devices[0].ipv6, old.ipv6);
    assert_eq!(next.devices[1], initial.devices[1]);
    let saved = fs::read_to_string(root.join("state.json")).unwrap();
    assert!(!saved.contains(&first));
    assert!(saved.contains(&replacement));
    let visible = serde_json::to_string(&next).unwrap();
    assert!(!visible.contains("private"));
    assert!(!visible.contains(&second));
    assert!(!visible.contains(&replacement));

    store.change(6, Mutation::Delete { id: old.id }).unwrap();
    store.change(7, add("third", &key())).unwrap();
    let latest = store.status();
    assert_eq!(latest.devices[0], initial.devices[1]);
    assert_eq!(latest.devices[1].id, 3);
    assert_eq!(latest.devices[1].ipv4, Ipv4Addr::new(10, 83, 0, 5));
    assert_eq!(latest.revision, 8);
    drop(store);
    assert_eq!(Store::open(root, &public).unwrap().status(), latest);
    assert!(!fs::read_to_string(root.join("state.json"))
        .unwrap()
        .contains(&replacement));
}

#[test]
fn reject_corrupt_documents_and_never_surface_private_text() {
    let dir = private_dir();
    let root = dir.path();
    let mut store = open(root);
    let public = store.status().server_public;
    store.change(0, add("first", &key())).unwrap();
    store.change(1, add("second", &key())).unwrap();
    let address = store.status().devices[0].ipv6.to_string();
    drop(store);
    let path = root.join("state.json");
    let saved = fs::read_to_string(&path).unwrap();
    let document: serde_json::Value = serde_json::from_str(&saved).unwrap();
    let first = document["devices"][0]["public"].as_str().unwrap();
    let second = document["devices"][1]["public"].as_str().unwrap();
    // Keep the original field order so each case isolates a validation rule.
    for (from, to) in [
        (r#""version":1"#, r#""version":2"#),
        (r#""version":1"#, r#""version":1,"version":1"#),
        (r#""version":1"#, r#""version":1,"unknown":1"#),
        (r#""last_id":2"#, r#""last_id":1"#),
        (r#""revision":2"#, r#""revision":1"#),
        ("second", "First"),
        (second, public.as_str()),
        (second, first),
        (r#""id":2"#, r#""id":1"#),
        (r#""id":1"#, r#""id":0"#),
        ("10.83.0.2", "10.83.0.255"),
        ("10.83.0.3", "10.83.0.2"),
        (address.as_str(), "::2"),
    ] {
        let corrupt = saved.replacen(from, to, 1);
        assert!(corrupt != saved);
        fs::write(&path, corrupt).unwrap();
        assert!(Store::open(root, &public).is_err(), "{from}");
    }
    for malformed in [r#"{"private":"do-not-print"}"#, "[]", "{}", "{"] {
        fs::write(&path, malformed).unwrap();
        let error = Store::open(root, &public).err().unwrap();
        assert!(!format!("{error:?}").contains("do-not-print"));
        assert!(Store::provision(root).is_err());
    }
}

#[test]
fn exhaustion_preserves_the_last_profile_until_queues_drain() {
    let dir = private_dir();
    let mut store = open(dir.path());
    store.change(0, add("one", &key())).unwrap();
    for revision in 1..253 {
        store
            .change(
                revision,
                Mutation::Rekey {
                    id: 1,
                    public: key(),
                },
            )
            .unwrap();
    }
    let full = store.status();
    assert_eq!(full.devices[0].ipv4, Ipv4Addr::new(10, 83, 0, 254));
    assert_eq!(
        store.change(
            253,
            Mutation::Rekey {
                id: 1,
                public: key()
            }
        ),
        Err(Rejection::Unavailable)
    );
    assert_eq!(
        store.change(253, add("two", &key())),
        Err(Rejection::Unavailable)
    );
    assert_eq!(store.status(), full);
    drop(store);
    let mut store = Store::open(dir.path(), &full.server_public).unwrap();
    assert_eq!(store.status(), full);
    store.change(253, add("two", &key())).unwrap();
    assert_eq!(store.status().devices[1].ipv4, Ipv4Addr::new(10, 83, 0, 2));
}

#[test]
fn interrupted_private_file_is_never_promoted_or_followed() {
    let dir = private_dir();
    let root = dir.path();
    let store = open(root);
    let public = store.status().server_public;
    drop(store);
    let temp = root.join(".state.tmp");
    fs::write(&temp, b"incomplete").unwrap();
    fs::set_permissions(&temp, fs::Permissions::from_mode(0o600)).unwrap();
    let mut store = Store::open(root, &public).unwrap();
    assert!(!temp.exists());
    symlink(root.join("state.json"), &temp).unwrap();
    assert_eq!(
        store.change(0, Mutation::Gateway { enabled: true }),
        Err(Rejection::Unavailable)
    );
    drop(store);
    assert!(Store::open(root, &public).is_err());
    assert!(temp.is_symlink());
    fs::remove_file(temp).unwrap();
    assert_eq!(Store::open(root, &public).unwrap().status().revision, 0);
}
