use gateway_api::{Instance, Routing};
use serde_json::json;

fn profiles() -> Routing {
    serde_json::from_value(json!({
        "profiles":[
            {"name":"home","default":"proxy","domains":["example.org","ru"]},
            {"name":"travel","default":"direct","domains":["example.org"]}
        ],
        "published":"home","docker":null,
        "devices":[{"id":7,"key_fingerprint":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","profile":"travel"}]
    })).unwrap()
}

#[test]
fn suffixes_match_labels_and_unknown_names_follow_the_profile_default() {
    let rules = profiles();
    assert!(rules.valid());
    let local = rules.profile(rules.published.as_deref()).unwrap();
    assert!(local.direct(Some("www.example.ru")));
    assert!(!local.direct(Some("peru")));
    let peer = Instance {
        id: 7,
        nonce: [1; 16],
        key_fingerprint: [0; 32],
    };
    let vpn = rules.device(peer).unwrap();
    for name in ["example.org", "WWW.Example.ORG.", "a.b.example.org"] {
        assert!(local.direct(Some(name)));
        assert!(!vpn.direct(Some(name)));
    }
    for name in [
        None,
        Some("example.org.evil"),
        Some("badexample.org"),
        Some("1.2.3.4"),
    ] {
        assert!(!local.direct(name));
        assert!(vpn.direct(name));
    }
    assert!(rules.profile(rules.docker.as_deref()).is_none());
    assert!(rules.device(Instance { id: 8, ..peer }).is_none());
    assert!(rules
        .device(Instance {
            key_fingerprint: [3; 32],
            ..peer
        })
        .is_none());
    assert!(rules
        .device(Instance {
            nonce: [4; 16],
            ..peer
        })
        .is_some());
}

#[test]
fn invalid_domains_duplicates_and_dangling_assignments_are_rejected() {
    for domain in [
        "https://example.com",
        "127.0.0.1",
        "a..b",
        "example.org",
        "-bad.example",
    ] {
        let mut rules = profiles();
        rules.profiles[0].domains.push(domain.into());
        assert!(!rules.valid());
    }
    let mut rules = profiles();
    rules.profiles.push(rules.profiles[0].clone());
    assert!(!rules.valid());
    let mut rules = profiles();
    rules.devices.push(rules.devices[0].clone());
    assert!(!rules.valid());
    let mut rules = profiles();
    rules.docker = Some("missing".into());
    assert!(!rules.valid());
    let mut rules = profiles();
    rules.profiles.pop();
    assert!(!rules.valid());
}
