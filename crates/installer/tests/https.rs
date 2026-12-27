use installer::{gateway::overlay, options::Options, preflight, Config};
use serde_json::{json, Value};

const OWNER: &str = "1a613759-07d3-45ad-a65d-bb73b64c6b2b";

fn config(ingress: Value) -> Value {
    json!({
        "image": format!("sha256:{}", "a".repeat(64)),
        "port":18888, "inventory":false, "clients":false,
        "https":{"password_dir":"/srv/password","device_dir":"/srv/device","ingress":ingress}
    })
}

fn standalone() -> Value {
    config(json!({"mode":"standalone","bind":"192.0.2.10","password_port":443,"device_port":8443}))
}

fn traefik() -> Value {
    config(
        json!({"mode":"traefik","container":"traefik","resolver":"letsencrypt",
        "password_host":"proxy.test","device_host":"mtls.test","dynamic_dir":"/etc/traefik/dynamic"}),
    )
}

fn render(value: Value) -> Value {
    overlay(&serde_json::from_value(value).unwrap(), OWNER).unwrap()
}

#[test]
fn managed_accounts_are_the_only_writable_https_mount() {
    for mut data in [standalone(), traefik()] {
        assert!(render(data.clone())["services"]["proxy"]["environment"]
            ["OP_PASSWORD_ACCOUNTS_DIR"]
            .is_null());
        data["https"]["accounts_dir"] = json!("/srv/accounts");
        let config: Config = serde_json::from_value(data.clone()).unwrap();
        preflight::check(&config).unwrap();
        let preserved = Options::parse(&["reconfigure", "--clients"])
            .unwrap()
            .candidate(Some(&config), None)
            .unwrap();
        assert_eq!(preserved.https, config.https);
        let model = render(data);
        let service = &model["services"]["proxy"];
        assert_eq!(
            service["environment"]["OP_PASSWORD_ACCOUNTS_DIR"],
            "/run/op-accounts"
        );
        let mounts = service["volumes"].as_array().unwrap();
        assert_eq!(mounts.len(), 3);
        for (src, dst, read_only) in [
            ("/srv/password", "/run/op-password", true),
            ("/srv/device", "/run/op-device", true),
            ("/srv/accounts", "/run/op-accounts", false),
        ] {
            assert!(
                mounts.contains(&json!({"type":"bind", "source":src, "target":dst,
                "read_only":read_only, "bind":{"create_host_path":false}}))
            );
        }
    }
}

#[test]
fn managed_account_storage_must_be_separate() {
    for dir in [
        "/srv/password",
        "/srv/device",
        "/srv/password/nested",
        "/srv",
        "/etc/traefik/dynamic",
        "/etc/traefik",
        "relative",
        "/srv/../accounts",
    ] {
        let mut data = traefik();
        data["https"]["accounts_dir"] = json!(dir);
        assert!(
            preflight::check(&serde_json::from_value(data).unwrap()).is_err(),
            "{dir}"
        );
    }
}

#[test]
fn standalone_is_opt_in_and_survives_reconfiguration() {
    let source = standalone();
    let config: Config = serde_json::from_value(source.clone()).unwrap();
    let preserved = Options::parse(&["reconfigure", "--clients"])
        .unwrap()
        .candidate(Some(&config), None)
        .unwrap();
    let model = overlay(&preserved, OWNER).unwrap();
    let service = &model["services"]["proxy"];
    assert_eq!(
        service["ports"],
        json!([
            {"host_ip":"192.0.2.10","target":18444,"published":"443","protocol":"tcp"},
            {"host_ip":"192.0.2.10","target":18443,"published":"8443","protocol":"tcp"}
        ])
    );
    assert_eq!(service["labels"]["traefik.enable"], "false");
    assert_eq!(
        service["environment"]["OP_PASSWORD_DIR"],
        "/run/op-password"
    );
    assert_eq!(service["environment"]["OP_SECURE_DIR"], "/run/op-device");
    assert!(service["environment"]["OP_HTTPS_PEER_IP"].is_null());
    assert_eq!(
        service["environment"]["OP_HTTPS_PASSWORD_ADDRESS"],
        "192.0.2.10:443"
    );
    assert_eq!(
        service["environment"]["OP_HTTPS_DEVICE_ADDRESS"],
        "192.0.2.10:8443"
    );
    assert_eq!(service["volumes"].as_array().unwrap().len(), 2);
    for mount in service["volumes"].as_array().unwrap() {
        assert_eq!(mount["read_only"], true);
        assert_eq!(mount["bind"]["create_host_path"], false);
    }
    let off = Options::parse(&["reconfigure", "--no-https"])
        .unwrap()
        .candidate(Some(&config), None)
        .unwrap();
    assert!(serde_json::to_value(&off).unwrap().get("https").is_none());
    assert!(overlay(&off, OWNER).unwrap()["services"]["proxy"]["ports"].is_null());
    assert!(Options::parse(&["rollback", "--no-https"]).is_err());
    let mut single = source;
    single["https"]["device_dir"] = Value::Null;
    single["https"]["ingress"]["device_port"] = Value::Null;
    assert_eq!(
        render(single)["services"]["proxy"]["ports"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn traefik_uses_a_private_backend_and_no_host_publication() {
    for provider in ["file", "docker", "manual"] {
        let mut data = traefik();
        data["https"]["ingress"]["provider"] = json!(provider);
        if provider == "manual" {
            data["https"]["ingress"]["dynamic_dir"] = Value::Null;
        }
        let model = render(data.clone());
        assert_eq!(model, render(data));
        let p = &model["services"]["proxy"];
        assert!(p["ports"].is_null());
        assert_eq!(p["networks"]["https"]["ipv4_address"], "172.29.243.2");
        assert_eq!(
            model["networks"]["https"],
            json!({"external":true,"name":"outbound-proxy-https"})
        );
        assert_eq!(p["environment"]["OP_HTTPS_BACKEND_IP"], "172.29.243.2");
        assert_eq!(p["environment"]["OP_HTTPS_PEER_IP"], "172.29.243.3");
        assert_eq!(
            p["environment"]["OP_HTTPS_PASSWORD_ADDRESS"],
            "proxy.test:443"
        );
        assert_eq!(p["environment"]["OP_HTTPS_DEVICE_ADDRESS"], "mtls.test:443");
        assert!(!model.to_string().contains("docker.sock"));
        let labels = &p["labels"];
        assert_eq!(
            labels["traefik.enable"],
            if provider == "docker" {
                "true"
            } else {
                "false"
            }
        );
        if provider == "docker" {
            assert_eq!(labels["traefik.docker.network"], "outbound-proxy-https");
            assert_eq!(
                labels["traefik.tcp.routers.op-password.rule"],
                "HostSNI(`proxy.test`)"
            );
            assert_eq!(
                labels["traefik.tcp.services.op-password.loadbalancer.server.tls"],
                "true"
            );
            assert_eq!(
                labels["traefik.tcp.services.op-password.loadbalancer.serverstransport"],
                "op-mtls@file"
            );
            assert_eq!(
                labels["traefik.tcp.routers.op-devices.tls.passthrough"],
                "true"
            );
        }
    }
}

#[test]
fn reject_ambiguous_routes_ports_and_mounts() {
    for (mut data, field, value) in [
        (standalone(), "password_port", json!(0)),
        (standalone(), "device_port", json!(443)),
        (standalone(), "password_port", json!(18890)),
        (standalone(), "password_port", json!(18888)),
        (standalone(), "bind", json!("0.0.0.0")),
        (standalone(), "device_port", Value::Null),
        (traefik(), "password_host", json!("mtls.test")),
        (traefik(), "device_host", json!("*.test")),
        (traefik(), "password_host", json!("1.2.3.4")),
        (
            traefik(),
            "password_host",
            json!("proxy.test`) || HostSNI(`*"),
        ),
        (traefik(), "resolver", json!("a@file")),
        (traefik(), "container", json!("--help")),
        (traefik(), "dynamic_dir", json!("/tmp/../etc")),
        (traefik(), "dynamic_dir", Value::Null),
        (traefik(), "password_port", json!(443)),
    ] {
        data["https"]["ingress"][field] = value;
        assert!(
            !serde_json::from_value::<Config>(data).is_ok_and(|c| preflight::check(&c).is_ok()),
            "{field}"
        );
    }
    for dir in [
        "/srv/device",
        "/srv/device/nested",
        "relative",
        "/",
        "/srv/$PATH",
        "/a:/b",
        "/srv/../secret",
    ] {
        let mut data = traefik();
        data["https"]["password_dir"] = json!(dir);
        assert!(
            preflight::check(&serde_json::from_value(data).unwrap()).is_err(),
            "{dir}"
        );
    }
}
