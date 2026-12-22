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

#[test]
fn one_catch_all_accepts_ips_and_unknown_names_after_specific_rules_only() {
    let mut rules = profiles();
    rules.profiles[0].domains.push("*".into());
    for _ in 0..2 {
        assert!(valid(&rules));
        for host in ["", "1.2.3.4", "unlisted.test", "badexample.org", "home.ru"] {
            assert_eq!(rules.matching(host).unwrap().name, "home");
        }
        assert_eq!(rules.matching("Mail.Example.org.").unwrap().name, "travel");
        rules.profiles.reverse();
    }
    for index in 0..2 {
        for invalid in ["*", "*.*", "*.", "foo.*", "*foo.org"] {
            rules.profiles[index].domains.push(invalid.into());
            assert!(!valid(&rules), "{invalid}");
            rules.profiles[index].domains.pop();
        }
    }
    rules.enabled = false;
    assert!(rules.matching("unlisted.test").is_none());
}

#[test]
fn vpn_requires_domains_and_upstreams_in_the_same_enabled_profile() {
    let mut rules = profiles();
    assert!(rules.vpn_ready());
    rules.enabled = false;
    assert!(!rules.vpn_ready());
    rules.enabled = true;
    rules.profiles[0].domains.clear();
    rules.profiles[1].upstreams.clear();
    assert!(!rules.vpn_ready());
    rules.profiles[0].domains.push("*".into());
    assert!(rules.vpn_ready());
    rules.profiles.clear();
    assert!(!rules.vpn_ready());
}

#[test]
fn disabled_suffixes_are_direct_even_with_an_enabled_wildcard() {
    let mut rules = profiles();
    rules.profiles[1].domains.push("*".into());
    let original = rules.clone();
    assert!(!serde_json::to_string(&rules).unwrap().contains("disabled"));
    rules.profiles[0].disabled = true;
    assert!(!original.same_routes(&rules));
    rules = serde_json::from_slice(&serde_json::to_vec(&rules).unwrap()).unwrap();
    for _ in 0..2 {
        assert!(valid(&rules) && rules.vpn_ready());
        assert!(rules.matching("A.HOME.RU.").is_none());
        assert_eq!(rules.matching("other.com").unwrap().name, "travel");
        rules.profiles.reverse();
    }
    rules.profiles[1].domains.push("nested.ru".into());
    assert!(!valid(&rules));
    rules.profiles[1].domains.pop();
    rules.profiles[1].upstreams.push("first".into());
    assert!(!valid(&rules));
    rules.profiles[1].upstreams.pop();
    rules.profiles[1].disabled = true;
    assert!(valid(&rules) && !rules.vpn_ready());
    rules.profiles[0].disabled = false;
    assert!(rules.vpn_ready());
    for name in ["", "8.8.8.8", "example.org", "other.com"] {
        assert!(rules.matching(name).is_none());
    }
    assert_eq!(rules.matching("home.ru").unwrap().name, "home");
}

#[test]
fn only_owned_members_can_override_a_profile_resolver() {
    let mut rules = profiles();
    let provider: gateway_api::Provider = serde_json::from_value(json!({
        "protocol":"dot","tls_name":"resolver.example","addresses":["8.8.4.4"]
    }))
    .unwrap();
    rules.profiles[0]
        .member_dns
        .insert("second".into(), provider.clone());
    assert!(valid(&rules));
    assert!(rules.profiles[0].dns_for("first").is_default());
    assert!(rules.profiles[0].dns_for("second").provider == Some(provider.clone()));
    rules.profiles[0]
        .member_dns
        .insert("third".into(), provider);
    assert!(!valid(&rules));
    rules.profiles[0].member_dns.remove("third");
    rules.profiles[0]
        .member_dns
        .get_mut("second")
        .unwrap()
        .addresses[0] = "127.0.0.1".parse().unwrap();
    assert!(!valid(&rules));
}
