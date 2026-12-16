use gateway_api::Policy;
use std::net::{Ipv4Addr, SocketAddrV4};

#[test]
fn public_addresses_are_independent_of_deployment_exclusions() {
    assert!(Policy::is_public(Ipv4Addr::new(1, 1, 1, 1)));
    assert!(!Policy::is_public(Ipv4Addr::LOCALHOST));
    let policy = Policy::deployment("9.9.9.9:51821".parse().unwrap(), "9.9.9.9/32").unwrap();
    assert!(Policy::is_public(Ipv4Addr::new(9, 9, 9, 9)));
    assert!(!policy.allows_tcp("9.9.9.9:443".parse().unwrap()));
}

#[test]
fn allows_public_tcp_except_dns_zero_and_deployment_exclusions() {
    let policy = Policy {
        dns: "10.83.0.1".parse().unwrap(),
        excluded: vec!["9.9.9.9/32".parse().unwrap(), "8.8.4.0/24".parse().unwrap()],
    };
    assert!(policy.allows_tcp("1.1.1.1:443".parse().unwrap()));
    for denied in [
        "8.8.8.8:53",
        "8.8.8.8:0",
        "9.9.9.9:443",
        "8.8.4.1:443",
        "10.83.0.1:53",
        "127.0.0.1:18890",
        "169.254.169.254:80",
        "224.0.0.1:80",
        "8.8.4.0:80",
        "8.8.4.255:65535",
        "9.9.9.9:51821",
        "10.83.0.1:443",
    ] {
        assert!(!policy.allows_tcp(denied.parse().unwrap()), "{denied}");
    }
    for allowed in ["8.8.3.255:52", "8.8.5.0:54", "9.9.9.8:1", "9.9.9.10:65535"] {
        assert!(policy.allows_tcp(allowed.parse().unwrap()), "{allowed}");
    }
}

#[test]
fn never_forwards_virtual_dns_even_outside_special_ranges() {
    let policy = Policy {
        dns: "8.8.8.8".parse().unwrap(),
        excluded: vec![],
    };
    assert!(!policy.allows_tcp("8.8.8.8:443".parse().unwrap()));
    assert!(policy.allows_tcp("8.8.8.9:443".parse().unwrap()));
}

#[test]
fn rejects_both_ends_of_each_special_multicast_and_reserved_block() {
    let policy = Policy {
        dns: "10.83.0.1".parse().unwrap(),
        excluded: vec![],
    };
    for (first, last) in [
        ("0.0.0.0", "0.255.255.255"),
        ("10.0.0.0", "10.255.255.255"),
        ("100.64.0.0", "100.127.255.255"),
        ("127.0.0.0", "127.255.255.255"),
        ("169.254.0.0", "169.254.255.255"),
        ("172.16.0.0", "172.31.255.255"),
        ("192.0.0.0", "192.0.0.255"),
        ("192.0.0.9", "192.0.0.10"),
        ("192.0.2.0", "192.0.2.255"),
        ("192.31.196.0", "192.31.196.255"),
        ("192.52.193.0", "192.52.193.255"),
        ("192.88.99.0", "192.88.99.255"),
        ("192.168.0.0", "192.168.255.255"),
        ("192.175.48.0", "192.175.48.255"),
        ("198.18.0.0", "198.19.255.255"),
        ("198.51.100.0", "198.51.100.255"),
        ("203.0.113.0", "203.0.113.255"),
        ("224.0.0.0", "239.255.255.255"),
        ("240.0.0.0", "255.255.255.255"),
    ] {
        for ip in [first, last] {
            let dst = SocketAddrV4::new(ip.parse().unwrap(), 80);
            assert!(!policy.allows_tcp(dst), "{dst}");
        }
    }
    for ip in [
        "1.0.0.0",
        "9.255.255.255",
        "11.0.0.0",
        "100.63.255.255",
        "100.128.0.0",
        "126.255.255.255",
        "128.0.0.0",
        "169.253.255.255",
        "169.255.0.0",
        "172.15.255.255",
        "172.32.0.0",
        "191.255.255.255",
        "192.0.1.0",
        "192.0.1.255",
        "192.0.3.0",
        "192.31.195.255",
        "192.31.197.0",
        "192.52.192.255",
        "192.52.194.0",
        "192.88.98.255",
        "192.88.100.0",
        "192.167.255.255",
        "192.169.0.0",
        "192.175.47.255",
        "192.175.49.0",
        "198.17.255.255",
        "198.20.0.0",
        "198.51.99.255",
        "198.51.101.0",
        "203.0.112.255",
        "203.0.114.0",
        "223.255.255.255",
    ] {
        let dst = SocketAddrV4::new(ip.parse().unwrap(), 80);
        assert!(policy.allows_tcp(dst), "{dst}");
    }
}

#[test]
fn deployment_requires_an_exact_endpoint_exclusion_and_network_cidrs() {
    let endpoint = "9.9.9.9:51821".parse().unwrap();
    let policy = Policy::deployment(endpoint, "9.9.9.9/32,8.8.4.0/24").unwrap();
    assert_eq!(policy.dns.to_string(), "10.83.0.1");
    assert!(!policy.allows_tcp("9.9.9.9:443".parse().unwrap()));
    assert!(!policy.allows_tcp("8.8.4.1:443".parse().unwrap()));
    assert!(policy.allows_tcp("8.8.8.8:443".parse().unwrap()));
    for invalid in [
        "",
        "9.9.9.0/24",
        "9.9.9.9",
        "9.9.9.9/32,",
        "9.9.9.9/32,8.8.4.1/24",
        "9.9.9.9/32,::1/128",
        "9.9.9.9/32,0.0.0.0/0",
    ] {
        assert!(Policy::deployment(endpoint, invalid).is_none(), "{invalid}");
    }
    for endpoint in [
        "9.9.9.9:0",
        "0.0.0.0:51821",
        "224.1.2.3:51821",
        "255.255.255.255:51821",
    ] {
        let endpoint: SocketAddrV4 = endpoint.parse().unwrap();
        assert!(Policy::deployment(endpoint, &format!("{}/32", endpoint.ip())).is_none());
    }
}
