use installer::{options::Options, preflight, Config};
use serde_json::{json, Value};

const IMAGE: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const NEW: &str = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const BIND: &str = "192.0.2.10";
const ENDPOINT: &str = "93.184.216.34";
const PUBLIC: &str = "CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

fn proxy() -> Config {
    serde_json::from_value(json!({"image":IMAGE,"port":18888,"clients":false,"inventory":false}))
        .unwrap()
}

fn first() -> Config {
    Options::parse(&[
        "install",
        "--image",
        IMAGE,
        "--wireguard",
        "--wg-bind",
        BIND,
        "--wg-endpoint",
        ENDPOINT,
    ])
    .unwrap()
    .candidate(None, Some(IMAGE))
    .unwrap()
}

fn verified() -> Config {
    let mut config = serde_json::to_value(first()).unwrap();
    config["gateway"]["public_key"] = PUBLIC.into();
    config["gateway"]["excluded"] = json!([
        "10.83.0.0/24",
        "172.29.240.0/28",
        "172.29.242.0/28",
        "93.184.216.34/32",
        "192.0.2.10/32"
    ]);
    serde_json::from_value(config).unwrap()
}

#[test]
fn old_records_and_both_wrapper_syntaxes_keep_the_original_model() {
    for args in [&["install"][..], &["-Action", "Install"]] {
        let cfg = Options::parse(args)
            .unwrap()
            .candidate(Some(&proxy()), None)
            .unwrap();
        assert_eq!(cfg, proxy());
        assert!(serde_json::to_value(&cfg).unwrap().get("gateway").is_none());
    }
}

#[test]
fn first_request_has_no_active_identity_and_requires_both_addresses() {
    let pending = first();
    assert!(preflight::check(&pending).is_err());
    let request = serde_json::to_value(&pending).unwrap();
    assert_eq!(
        request["gateway"],
        json!({"bind":BIND, "endpoint":ENDPOINT, "port":51821,
        "tunnel":"10.83.0.0/24", "transport":"172.29.242.0/28","excluded":[]})
    );
    for args in [
        &["reconfigure", "--wireguard"][..],
        &["reconfigure", "--wireguard", "--wg-bind", BIND],
        &["reconfigure", "--wireguard", "--wg-endpoint", ENDPOINT],
    ] {
        assert!(Options::parse(args)
            .unwrap()
            .candidate(Some(&proxy()), None)
            .is_err());
    }
}

#[test]
fn upgrades_keep_identity_no_image_reconfiguration_and_removal_are_explicit() {
    let old = verified();
    preflight::check(&old).unwrap();
    let mut expected = old.clone();
    expected.image = NEW.into();
    assert_eq!(
        Options::parse(&["install", "--image", NEW])
            .unwrap()
            .candidate(Some(&old), Some(NEW))
            .unwrap(),
        expected
    );
    let update = Options::parse(&[
        "reconfigure",
        "--wireguard",
        "--wg-port=50001",
        "--wg-endpoint=93.184.216.35",
    ])
    .unwrap()
    .candidate(Some(&old), None)
    .unwrap();
    let settings = serde_json::to_value(update).unwrap();
    assert_eq!(settings["image"], IMAGE);
    let wg = &settings["gateway"];
    assert_eq!(wg["public_key"], PUBLIC);
    assert_eq!(wg["bind"], BIND);
    assert_eq!(wg["endpoint"], "93.184.216.35");
    assert_eq!(wg["port"], 50001);
    let removed = Options::parse(&["reconfigure", "--no-wireguard"])
        .unwrap()
        .candidate(Some(&old), None)
        .unwrap();
    assert_eq!(removed, proxy());
    assert_eq!(old, verified());
}

#[test]
fn conflicts_duplicates_and_invalid_endpoints_are_refused() {
    let invalid: &[&[&str]] = &[
        &["install", "--wireguard", "--no-wireguard"],
        &["install", "--wireguard", "--wireguard"],
        &["install", "--wg-bind", BIND],
        &["install", "--wg-endpoint", ENDPOINT],
        &["install", "--no-wireguard", "--wg-port", "20000"],
        &["rollback", "--wireguard"],
        &["remove", "--no-wireguard"],
        &[
            "install",
            "--wireguard",
            "--wg-bind",
            BIND,
            "--wg-bind",
            BIND,
        ],
        &["install", "--wireguard", "--wg-port", "0"],
        &["install", "--wireguard", "--wg-port", "65536"],
        &["install", "--wireguard", "--wg-bind", "::1"],
        &["install", "--wireguard", "--wg-bind", "0.0.0.0"],
        &["install", "--wireguard", "--wg-bind", "127.0.0.1"],
        &["install", "--wireguard", "--wg-endpoint", "192.168.0.12"],
        &["install", "--wireguard", "--wg-endpoint", "192.0.2.9"],
        &["install", "--wireguard", "--wg-endpoint", "127.0.0.1"],
        &["install", "--wireguard", "--wg-endpoint", "224.0.1.2"],
        &["install", "--wireguard", "--wg-endpoint", "example.com"],
    ];
    for args in invalid {
        assert!(Options::parse(args).is_err(), "{args:?}");
    }
    assert!(Options::parse(&[
        "reconfigure",
        "--wireguard",
        "--wg-bind",
        BIND,
        "--wg-endpoint",
        ENDPOINT,
        "--wg-port",
        "51821"
    ])
    .is_ok());
}

#[test]
fn active_settings_reject_unverified_identity_or_policy() {
    let saved = serde_json::to_value(verified()).unwrap();
    for (key, value) in [
        ("public_key", Value::Null),
        ("public_key", json!("not-a-key")),
        (
            "public_key",
            json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
        ),
        ("excluded", json!(["192.0.2.10/32"])),
        ("tunnel", json!("10.83.0.0/26")),
        ("transport", json!("10.83.0.0/28")),
        ("endpoint", json!("192.168.0.5")),
    ] {
        let mut bad = saved.clone();
        bad["gateway"][key] = value;
        assert!(
            preflight::check(&serde_json::from_value(bad).unwrap()).is_err(),
            "{key}"
        );
    }
}

use installer::{compose::OWNER, gateway::overlay, DeployError, Host, Platform, Result, Runner};
use std::net::Ipv4Addr;

const OWNER_ID: &str = "1a613759-07d3-45ad-a65d-bb73b64c6b2b";
const CID: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const NETWORK: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
const BRIDGE: &str = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
const PROBE_FAILED: DeployError = DeployError("Probe failed.");

struct Fixture {
    desktop: bool,
    addresses: Value,
    routes: Value,
    pool: Value,
    occupied: bool,
    publisher: Option<Value>,
}

impl Fixture {
    fn new() -> Self {
        Self {
            desktop: false,
            addresses: json!([
                {"ifname":"eth0","flags":["UP"],"addr_info":[{"family":"inet","local":BIND,"prefixlen":24}]},
                {"ifname":"lo","flags":["UP"],"addr_info":[{"family":"inet","local":"9.9.9.9","prefixlen":32}]}
            ]),
            routes: json!([
                {"dst":"default","gateway":"192.0.2.1","dev":"eth0"},
                {"dst":"192.0.2.0/24","scope":"link","dev":"eth0"},
                {"dst":"93.184.216.80/28","scope":"link","dev":"eth1"},
                {"dst":"10.82.0.0/24","dev":"wg0"}
            ]),
            pool: json!([{"Subnet":"93.184.216.96/28","Gateway":"93.184.216.97"}]),
            occupied: false,
            publisher: None,
        }
    }

    fn host(&self) -> Host<'_> {
        Host::connect(self, Platform::Linux, OWNER_ID, IMAGE).unwrap()
    }

    fn published(&mut self) {
        self.publisher = Some(json!({
            "Id":CID, "State":{"Running":true}, "Image":IMAGE,
            "Config":{"Image":IMAGE,"Labels":{(OWNER):OWNER_ID,
                "com.docker.compose.project":"outbound-proxy","com.docker.compose.service":"gateway"}},
            "NetworkSettings":{"Networks":{"outbound-proxy-transport":{"IPAddress":"172.29.242.2"}},
                "Ports":{"51821/udp":[{"HostIp":BIND,"HostPort":"51821"}]}}
        }));
        self.occupied = true;
        self.addresses
            .as_array_mut()
            .unwrap()
            .push(json!({"ifname":"br-eeeeeeeeeeee","flags":["UP"],
            "addr_info":[{"family":"inet","local":"172.29.242.1","prefixlen":28}]}));
        self.routes.as_array_mut().unwrap().extend([
            json!({"dst":"172.29.242.0/28","dev":"br-eeeeeeeeeeee","scope":"link","protocol":"kernel"}),
            json!({"dst":"172.29.242.1","dev":"br-eeeeeeeeeeee","scope":"host","protocol":"kernel","type":"local","table":"local"}),
            json!({"dst":"172.29.242.15","dev":"br-eeeeeeeeeeee","scope":"link","protocol":"kernel","type":"broadcast","table":"local"}),
        ]);
    }
}

impl Runner for Fixture {
    fn run(&self, args: &[&str], input: &str, _env: &[(&str, &str)]) -> Result<String> {
        let response = match args {
            ["docker", "context", "show"] => return Ok("default".into()),
            ["docker", "context", "inspect", "default"] => {
                json!([{"Endpoints":{"docker":{"Host":"unix:///run/docker.sock"}}}])
            }
            ["docker", "info", "--format", "{{json .}}"] => {
                json!({"OperatingSystem":if self.desktop {"Docker Desktop"} else {"Linux"},
                "ServerVersion":"28.5","OSType":"linux","SecurityOptions":[]})
            }
            ["docker", "compose", "version", "--short"] => return Ok("2.33.1".into()),
            ["docker", "image", "inspect", IMAGE] => json!([{"Id":IMAGE}]),
            ["docker", "compose", "--project-name", "outbound-proxy", "-f", _, "-f", "-", "config", "--format", "json"] => {
                return Ok(input.into())
            }
            ["ip", "-j", "-4", "address", "show"] => self.addresses.clone(),
            ["ip", "-j", "-4", "route", "show", "table", "all"] => self.routes.clone(),
            ["docker", "network", "ls", "--no-trunc", "--format", "{{.ID}}"] => {
                return Ok(if self.publisher.is_some() {
                    format!("{NETWORK}\n{BRIDGE}")
                } else {
                    NETWORK.into()
                })
            }
            ["docker", "network", "inspect", NETWORK] => {
                json!([{"Id":NETWORK,"Name":"other","Driver":"bridge","IPAM":{"Config":self.pool}}])
            }
            ["docker", "network", "inspect", BRIDGE] => {
                json!([{"Id":BRIDGE,"Name":"outbound-proxy-transport","Driver":"bridge",
                "Labels":{(OWNER):OWNER_ID,"com.docker.compose.project":"outbound-proxy","com.docker.compose.network":"transport"},
                "Internal":false, "EnableIPv6":false,"IPAM":{"Config":[{"Subnet":"172.29.242.0/28","Gateway":"172.29.242.1"}]},
                "Containers":{(CID):{}}}])
            }
            ["docker", "ps", "-q", "--no-trunc"] => {
                return Ok(if self.publisher.is_some() {
                    CID.into()
                } else {
                    String::new()
                })
            }
            ["docker", "inspect", "--format", "{{json .NetworkSettings.Ports}}", CID] => {
                self.publisher.as_ref().unwrap()["NetworkSettings"]["Ports"].clone()
            }
            ["docker", "inspect", CID] => json!([self.publisher]),
            _ => panic!("Unexpected host operation {args:?}"),
        };
        Ok(response.to_string())
    }
    fn var(&self, _: &str) -> Option<String> {
        None
    }
    fn udp_available(&self, ip: Ipv4Addr, port: u16) -> Result<()> {
        assert_eq!(ip.to_string(), BIND);
        assert_eq!(port, 51821);
        if self.occupied {
            Err(PROBE_FAILED)
        } else {
            Ok(())
        }
    }
    fn available(&self, _: Ipv4Addr, _: u16) -> Result<()> {
        panic!("unexpected TCP probe")
    }
    fn http(&self, _: Ipv4Addr, _: u16, _: &str) -> Result<()> {
        panic!("unexpected HTTP probe")
    }
    fn socket_path(&self, path: &str) -> Result<String> {
        Ok(path.into())
    }
    fn system_file(&self, _: &str) -> Result<Option<String>> {
        panic!("unexpected file read")
    }
    fn write_unit(&self, _: Option<&str>) -> Result<()> {
        panic!("unexpected mutation")
    }
}

#[test]
fn host_and_docker_networks_and_public_addresses_feed_both_services() {
    let f = Fixture::new();
    let host = f.host();
    let mut cfg = first();
    cfg.clients = true;
    cfg.inventory = true;
    host.gateway_preflight(&mut cfg, None).unwrap();
    assert!(overlay(&cfg, OWNER_ID).is_err());
    let wg = cfg.gateway.as_mut().unwrap();
    for excluded in [
        "192.0.2.10/32",
        "192.0.2.0/24",
        "9.9.9.9/32",
        "93.184.216.80/28",
        "93.184.216.96/28",
        "93.184.216.34/32",
        "10.83.0.0/24",
        "172.29.242.0/28",
        "172.29.240.0/28",
        "172.29.241.0/28",
    ] {
        assert!(wg.excluded.iter().any(|s| s == excluded), "{excluded}");
    }
    wg.public_key = Some(PUBLIC.into());
    let model = overlay(&cfg, OWNER_ID).unwrap();
    let rendered: Value =
        serde_json::from_str(&host.compose(&cfg, &["config", "--format", "json"]).unwrap())
            .unwrap();
    assert_eq!(rendered, model);
    let gateway = &model["services"]["gateway"];
    let proxy = &model["services"]["proxy"];
    assert_eq!(gateway["entrypoint"], json!(["/usr/local/bin/gateway"]));
    assert_eq!(gateway["image"], IMAGE);
    assert_eq!(gateway["labels"][OWNER], OWNER_ID);
    assert_eq!(gateway["user"], "10003:10003");
    assert_eq!(gateway["cap_drop"], json!(["ALL"]));
    assert_eq!(gateway["security_opt"], json!(["no-new-privileges:true"]));
    assert_eq!(gateway["restart"], "unless-stopped");
    assert_eq!(gateway["read_only"], true);
    assert_eq!(gateway["tmpfs"].as_array().unwrap().len(), 1);
    for forbidden in ["cap_add", "network_mode", "devices", "privileged"] {
        assert!(gateway.get(forbidden).is_none());
    }
    assert_eq!(
        gateway["networks"],
        json!({"transport":{"ipv4_address":"172.29.242.2"}})
    );
    assert_eq!(
        model["networks"]["transport"]["ipam"]["config"][0]["subnet"],
        "172.29.242.0/28"
    );
    assert_eq!(
        gateway["ports"],
        json!([{"host_ip":BIND,"target":51821,"published":"51821","protocol":"udp"}])
    );
    assert!(proxy["networks"].get("transport").is_none());
    assert_eq!(proxy["environment"]["OP_INVENTORY"], "1");
    assert_eq!(proxy["environment"]["OP_CLIENT_IP"], "172.29.241.2");
    assert_eq!(proxy["volumes"][0]["source"], "/var/run/docker.sock");
    assert_eq!(proxy["volumes"][0]["read_only"], true);
    for service in [gateway, proxy] {
        assert_eq!(
            service["environment"]["OP_WG_ENDPOINT"],
            "93.184.216.34:51821"
        );
        assert_eq!(
            service["environment"]["OP_WG_EXCLUDED"],
            cfg.gateway.as_ref().unwrap().excluded.join(",")
        );
        assert_eq!(service["volumes"].as_array().unwrap().len(), 3);
    }
    assert_eq!(gateway["environment"]["OP_WG_PUBLIC_KEY"], PUBLIC);
    assert!(proxy["environment"].get("OP_WG_PUBLIC_KEY").is_none());
    for (service, source, target, readonly) in [
        (gateway, "gateway", "/var/lib/outbound-gateway", false),
        (gateway, "control", "/run/op-control", false),
        (gateway, "data", "/run/op-data", true),
        (proxy, "control", "/run/op-control", true),
        (proxy, "data", "/run/op-data", false),
    ] {
        let mounted = service["volumes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["source"] == source)
            .unwrap();
        assert_eq!(mounted["target"], target);
        assert_eq!(mounted["type"], "volume");
        assert_eq!(mounted["read_only"], readonly);
        assert_eq!(
            model["volumes"][source]["name"],
            format!("outbound-proxy-{source}")
        );
    }
}

#[test]
fn proxy_only_model_has_no_extra_settings_or_host_probes() {
    let f = Fixture::new();
    let host = f.host();
    host.gateway_preflight(&mut proxy(), None).unwrap();
    let labels = json!({(OWNER):OWNER_ID});
    assert_eq!(
        overlay(&proxy(), OWNER_ID).unwrap(),
        json!({"services":{"proxy":{"environment":{},"labels":labels}},
        "networks":{"ingress":{"labels":labels}},"volumes":{"catalog":{"labels":labels}}})
    );
}

#[test]
fn unsupported_or_incomplete_host_and_conflicting_networks_fail_without_mutation() {
    for fault in [
        "desktop",
        "not-local",
        "down",
        "missing-route",
        "missing-pool",
        "docker-tunnel",
        "docker-bridge",
        "vpn",
        "host",
        "udp",
    ] {
        let mut f = Fixture::new();
        match fault {
            "desktop" => f.desktop = true,
            "not-local" => f.addresses[0]["addr_info"][0]["local"] = json!("192.0.2.20"),
            "down" => f.addresses[0]["flags"] = json!([]),
            "missing-route" => f.routes[1] = json!({"scope":"link"}),
            "missing-pool" => f.pool = json!([]),
            "docker-tunnel" => f.pool[0]["Subnet"] = json!("10.83.0.128/25"),
            "docker-bridge" => f.pool[0]["Subnet"] = json!("172.29.242.0/24"),
            "vpn" => f.routes[3]["dst"] = json!("10.83.0.4"),
            "host" => f.addresses[1]["addr_info"][0]["local"] = json!("172.29.242.1"),
            "udp" => f.occupied = true,
            _ => unreachable!(),
        }
        let mut cfg = first();
        assert!(
            f.host().gateway_preflight(&mut cfg, None).is_err(),
            "{fault}"
        );
        assert_eq!(cfg, first());
        if fault == "desktop" {
            assert!(f
                .host()
                .compose(&verified(), &["config", "--format", "json"])
                .is_err());
        }
    }
}

#[test]
fn owned_bridge_rejects_colliding_host_addresses() {
    let old = verified();
    for (ip, prefix) in [
        ("172.29.242.2", 32),
        ("172.29.242.1", 32),
        ("172.29.242.9", 28),
    ] {
        let mut f = Fixture::new();
        f.published();
        f.addresses[2]["addr_info"]
            .as_array_mut()
            .unwrap()
            .push(json!({"family":"inet","local":ip,"prefixlen":prefix}));
        assert!(
            f.host()
                .gateway_preflight(&mut old.clone(), Some(&old))
                .is_err(),
            "{ip}/{prefix}"
        );
    }
}

#[test]
fn owned_bridge_rejects_nonstandard_routes() {
    let old = verified();
    for (index, key, value) in [
        (4, "dst", "172.29.242.2"),
        (4, "dst", "172.29.242.8/29"),
        (4, "protocol", "static"),
        (4, "table", "120"),
        (4, "gateway", "172.29.242.3"),
        (5, "dst", "172.29.242.2"),
        (5, "scope", "link"),
        (6, "type", "local"),
        (6, "dev", "other"),
    ] {
        let mut f = Fixture::new();
        f.published();
        let mut route = f.routes[index].clone();
        route[key] = json!(value);
        f.routes.as_array_mut().unwrap().push(route);
        assert!(
            f.host()
                .gateway_preflight(&mut old.clone(), Some(&old))
                .is_err(),
            "{index} {key} {value}"
        );
    }
}

#[test]
fn only_the_verified_current_gateway_may_occupy_the_requested_udp_binding() {
    let old = verified();
    let mut f = Fixture::new();
    f.published();
    f.host()
        .gateway_preflight(&mut old.clone(), Some(&old))
        .unwrap();
    assert!(f.host().gateway_preflight(&mut old.clone(), None).is_err());
    for key in ["owner", "image", "wildcard", "extra", "proxy"] {
        let mut f = Fixture::new();
        f.published();
        f.occupied = false;
        let current = f.publisher.as_mut().unwrap();
        match key {
            "owner" => current["Config"]["Labels"][OWNER] = json!("other"),
            "image" => current["Image"] = json!(NEW),
            "wildcard" => {
                current["NetworkSettings"]["Ports"]["51821/udp"][0]["HostIp"] = json!("0.0.0.0")
            }
            "extra" => {
                current["NetworkSettings"]["Ports"]["51822/udp"] =
                    json!([{"HostIp":BIND,"HostPort":"51822"}])
            }
            "proxy" => current["Config"]["Labels"]["com.docker.compose.service"] = json!("proxy"),
            _ => unreachable!(),
        }
        assert!(
            f.host()
                .gateway_preflight(&mut old.clone(), Some(&old))
                .is_err(),
            "{key}"
        );
    }
}

#[test]
#[cfg(target_os = "linux")]
#[ignore = "Requires the isolated native Linux Engine guest and an immutable local image."]
fn guest_gateway_model() {
    use std::env::var;
    let image = var("OP_TEST_IMAGE").unwrap();
    let bind = var("OP_TEST_WG_BIND").unwrap();
    let endpoint = var("OP_TEST_WG_ENDPOINT").unwrap();
    let port = var("OP_TEST_WG_PORT").unwrap_or_else(|_| "51821".into());
    let host = Host::connect(&installer::System, Platform::Linux, OWNER_ID, &image).unwrap();
    let mut cfg = Options::parse(&[
        "install",
        "--image",
        &image,
        "--wireguard",
        "--wg-bind",
        &bind,
        "--wg-endpoint",
        &endpoint,
        "--wg-port",
        &port,
    ])
    .unwrap()
    .candidate(None, Some(&image))
    .unwrap();
    host.gateway_preflight(&mut cfg, None).unwrap();
    cfg.gateway.as_mut().unwrap().public_key = Some(PUBLIC.into());
    let model: Value =
        serde_json::from_str(&host.compose(&cfg, &["config", "--format", "json"]).unwrap())
            .unwrap();
    let gateway = &model["services"]["gateway"];
    let proxy = &model["services"]["proxy"];
    assert_eq!(gateway["image"], image);
    assert_eq!(gateway["image"], proxy["image"]);
    assert_eq!(gateway["ports"].as_array().unwrap().len(), 1);
    assert_eq!(gateway["ports"][0]["host_ip"], bind);
    assert_eq!(gateway["ports"][0]["published"], port);
    assert_eq!(gateway["ports"][0]["protocol"], "udp");
    assert_eq!(gateway["networks"].as_object().unwrap().len(), 1);
    assert!(gateway["networks"].get("transport").is_some());
    assert_eq!(proxy["networks"].as_object().unwrap().len(), 1);
    assert!(proxy["networks"].get("ingress").is_some());
    assert_eq!(
        gateway["environment"]["OP_WG_EXCLUDED"],
        proxy["environment"]["OP_WG_EXCLUDED"]
    );
    assert_eq!(
        gateway["environment"]["OP_WG_ENDPOINT"],
        format!("{endpoint}:{port}")
    );
    assert!(proxy["volumes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v["target"] == "/var/lib/outbound-proxy"));
}

#[test]
#[cfg(unix)]
fn journal_only_accepts_the_unpinned_key_for_initial_pending_provision() {
    use installer::{journal::Journal, Deployment};
    let temp = tempfile::tempdir().unwrap();
    let journal = Journal::open(&temp.path().join("private")).unwrap();
    let mut record: Deployment = serde_json::from_value(json!({
        "owner":OWNER_ID,"active":verified(),"previous":null,
        "gateway_volume":{"id":"3a258c81-e335-4ccc-a0f6-59b37e969815","public_key":PUBLIC}
    }))
    .unwrap();
    journal.write(&record).unwrap();
    record.gateway_volume.as_mut().unwrap().public_key =
        Some("DQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into());
    assert!(journal.write(&record).is_err());
    record.gateway_volume.as_mut().unwrap().public_key = None;
    record
        .active
        .as_mut()
        .unwrap()
        .gateway
        .as_mut()
        .unwrap()
        .public_key = None;
    assert!(journal.write(&record).is_err());
    record.pending = record.active.take();
    journal.write(&record).unwrap();
    record.pending = None;
    assert!(journal.write(&record).is_err());
}
