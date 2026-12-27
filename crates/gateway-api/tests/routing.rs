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
        assert_eq!(rules.matching_name(name).unwrap().upstreams, ["third"]);
    }
    assert_eq!(
        rules.matching_name("www.a.ru").unwrap().upstreams,
        ["first", "second"]
    );
    for name in ["", "peru", "example.org.evil", "badexample.org", "1.2.3.4"] {
        assert!(rules.matching_name(name).is_none());
    }
    rules.enabled = false;
    assert!(rules.matching_name("example.org").is_none());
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
            assert_eq!(rules.matching_name(host).unwrap().name, "home");
        }
        assert_eq!(
            rules.matching_name("Mail.Example.org.").unwrap().name,
            "travel"
        );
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
    assert!(rules.matching_name("unlisted.test").is_none());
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
        assert!(rules.matching_name("A.HOME.RU.").is_none());
        assert_eq!(rules.matching_name("other.com").unwrap().name, "travel");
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
        assert!(rules.matching_name(name).is_none());
    }
    assert_eq!(rules.matching_name("home.ru").unwrap().name, "home");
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

#[test]
fn profile_country_codes_are_valid_and_unique_including_paused_profiles() {
    let mut rules = profiles();
    rules.profiles[0].countries = vec!["RU".into(), "DE".into()];
    rules.profiles[1].countries = vec!["US".into()];
    assert!(valid(&rules));
    rules.profiles[0].countries.reverse();
    assert!(valid(&rules));
    for bad in ["", "RU ", "RUS", "ru", "00", "ZZ", "R1", "DE", "US"] {
        rules.profiles[0].countries = vec!["DE".into(), bad.into()];
        assert!(!valid(&rules), "accepted {bad:?}");
    }
    rules.profiles[1].disabled = true;
    assert!(!valid(&rules));
    rules.profiles.reverse();
    assert!(!valid(&rules));
}

#[test]
fn subnet_profiles_only_route_numeric_targets_and_preserve_legacy_catalogs() {
    let mut rules = profiles();
    rules.profiles[1].domains.push("*".into());
    let old = serde_json::to_value(&rules).unwrap();
    assert!(old["profiles"][0].get("subnets").is_none());
    assert!(old["profiles"][0].get("countries").is_none());
    let mut edited = rules.clone();
    edited.profiles[0].countries = vec!["RU".into(), "DE".into()];
    edited.profiles[1].countries.push("US".into());
    assert!(!rules.same_routes(&edited));
    edited.profiles[1]
        .subnets
        .push("77.88.55.55/32".parse().unwrap());
    assert!(valid(&edited));
    let ip = "77.88.55.54".parse().unwrap();
    for _ in 0..2 {
        assert_eq!(edited.matching_name("website.ru").unwrap().name, "home");
        assert_eq!(edited.matching_name("example.org").unwrap().name, "travel");
        for (pair, expected) in [
            ([Some("DE"), Some("US")], "home"),
            ([Some("US"), Some("RU")], "travel"),
            ([Some("GB"), Some("RU")], "home"),
            ([None, Some("DE")], "home"),
            ([Some("RU"), None], "home"),
            ([None, None], "travel"),
        ] {
            let profile = edited
                .matching_ip(ip, |_| Ok::<_, ()>(pair))
                .unwrap()
                .unwrap();
            assert_eq!(profile.name, expected);
        }
        let manual = edited
            .matching_ip("77.88.55.55".parse().unwrap(), |_| Err(()))
            .unwrap();
        assert_eq!(manual.unwrap().name, "travel");
        assert!(edited.matching_ip(ip, |_| Err(())).is_err());
        edited.profiles.reverse();
    }
    edited.profiles[0].disabled = true;
    assert!(edited
        .matching_ip(ip, |_| Ok::<_, ()>([Some("RU"), Some("US")]))
        .unwrap()
        .is_none());
    edited.enabled = false;
    assert!(edited.matching_ip(ip, |_| Err(())).unwrap().is_none());
}

#[test]
fn a_subnet_alone_can_activate_a_member_and_reserves_its_range_when_paused() {
    let mut rules: Routing = serde_json::from_value(json!({"enabled":true, "profiles":[
        {"name":"one","domains":[],"upstreams":["x"],"subnets":["8.8.8.0/24"]},
        {"name":"rest","domains":["*"],"upstreams":[]}
    ]}))
    .unwrap();
    assert!(rules.valid(["x"]));
    assert!(rules.vpn_ready() && rules.active_member("x"));
    let select = |rules: &Routing, addr: &str| {
        rules
            .matching_ip(addr.parse().unwrap(), |_| Err(()))
            .unwrap()
            .map(|p| p.name.clone())
    };
    for addr in ["8.8.8.0", "8.8.8.255"] {
        assert_eq!(select(&rules, addr).unwrap(), "one");
    }
    assert_eq!(select(&rules, "8.8.9.0").unwrap(), "rest");
    rules.profiles[0].disabled = true;
    assert!(!rules.vpn_ready() && !rules.active_member("x"));
    assert!(select(&rules, "8.8.8.1").is_none());
    let before = rules.clone();
    rules.profiles[0].subnets.clear();
    assert!(!before.same_routes(&rules));
    assert_eq!(select(&rules, "8.8.8.1").unwrap(), "rest");
}

#[test]
fn manual_subnets_must_be_public_canonical_and_disjoint_in_either_order() {
    for bad in [
        "8.8.8.0/24",
        "8.8.8.0/25",
        "8.8.0.0/16",
        "8.9.9.1/24",
        "127.0.0.0/8",
        "10.0.0.0/8",
        "96.0.0.0/4",
        "0.0.0.0/0",
        "8.8.8.8",
        "2001:db8::/32",
        "8.8.8.8/33",
    ] {
        let doc = json!({"enabled":true, "profiles":[
            {"name":"a","domains":[],"upstreams":["x"],"subnets":[bad]},
            {"name":"b","domains":["*"],"upstreams":[],"subnets":["8.8.8.0/24"]}
        ]});
        if let Ok(mut rules) = serde_json::from_value::<Routing>(doc) {
            assert!(!rules.valid(["x"]), "{bad}");
            rules.profiles.reverse();
            assert!(!rules.valid(["x"]), "{bad}");
        }
    }
}
