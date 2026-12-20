use gateway_api::Routing;
use serde_json::json;

fn profiles() -> Routing {
    serde_json::from_value(json!({
        "enabled":true,
        "profiles":[
            {"name":"home","upstreams":["first","second"],"domains":["*.ru"]},
            {"name":"travel","upstreams":["third"],"domains":["Example.ORG."]}
        ]
    }))
    .unwrap()
}

fn valid(rules: &Routing) -> bool {
    rules.valid(["first", "second", "third"])
}

#[test]
fn suffixes_match_whole_labels_for_all_inputs_only_after_opt_in() {
    let mut rules = profiles();
    assert!(valid(&rules));
    for name in ["example.org", "WWW.Example.ORG.", "a.b.example.org"] {
        assert_eq!(rules.matching(name).unwrap().upstreams, ["third"]);
    }
    assert_eq!(
        rules.matching("www.a.ru").unwrap().upstreams,
        ["first", "second"]
    );
    for name in ["", "peru", "example.org.evil", "badexample.org", "1.2.3.4"] {
        assert!(rules.matching(name).is_none());
    }
    rules.enabled = false;
    assert!(rules.matching("example.org").is_none());
}

#[test]
fn domains_are_globally_disjoint_in_both_orders() {
    for domain in [
        "https://example.com",
        "127.0.0.1",
        "a..b",
        "ru",
        "*.example.org",
        "-bad.example",
        "*.home.ru",
        "HOME.RU.",
        "org",
    ] {
        for index in 0..2 {
            let mut rules = profiles();
            rules.profiles[index].domains.push(domain.into());
            assert!(!valid(&rules), "{domain}");
            rules.profiles.reverse();
            assert!(!valid(&rules));
        }
    }
}

#[test]
fn every_upstream_belongs_to_exactly_one_profile_when_enabled() {
    let mut rules = profiles();
    rules.profiles[0].upstreams.push("third".into());
    assert!(!valid(&rules));
    rules.profiles[0].upstreams.pop();
    rules.profiles[1].upstreams.clear();
    assert!(!valid(&rules));
    rules.enabled = false;
    assert!(valid(&rules));
    rules.profiles[1].upstreams.push("missing".into());
    assert!(!valid(&rules));
    rules.profiles[1].upstreams.clear();
    rules.profiles[1].name = "home".into();
    assert!(!valid(&rules));
}
