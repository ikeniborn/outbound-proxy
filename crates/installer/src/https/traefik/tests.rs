use super::*;

fn settings() -> Traefik {
    Traefik {
        container: "edge".into(),
        password_host: "proxy.test".into(),
        device_host: Some("mtls.test".into()),
        resolver: "letsencrypt".into(),
        provider: Provider::File,
        dynamic_dir: Some("/srv/dynamic".into()),
    }
}

#[test]
fn exact_sni_and_independent_transport_trust() {
    let mut edge = settings();
    let doc = edge.dynamic();
    let tcp = &doc["tcp"];
    let routes = &tcp["routers"];
    assert_eq!(
        routes["op-password"],
        json!({
            "entryPoints":["websecure"],"rule":"HostSNI(`proxy.test`)","service":"op-password",
            "tls":{"certResolver":"letsencrypt","options":"op-http1@file"}
        })
    );
    assert_eq!(
        doc["tls"]["options"]["op-http1"]["alpnProtocols"],
        json!(["http/1.1"])
    );
    assert_eq!(routes["op-devices"]["rule"], "HostSNI(`mtls.test`)");
    assert_eq!(routes["op-devices"]["tls"], json!({"passthrough":true}));
    let services = &tcp["services"];
    assert_eq!(
        services["op-password"]["loadBalancer"],
        json!({
            "serversTransport":"op-mtls@file","servers":[{"address":"172.29.243.2:18444","tls":true}]
        })
    );
    assert_eq!(
        services["op-devices"]["loadBalancer"],
        json!({"servers":[{"address":"172.29.243.2:18443"}]})
    );
    let tls = &tcp["serversTransports"]["op-mtls"]["tls"];
    assert_eq!(tls["serverName"], "proxy.test");
    assert_eq!(
        tls["rootCAs"],
        json!(["/etc/outbound-proxy/edge/backend-ca.pem"])
    );
    assert_eq!(
        tls["certificates"][0]["keyFile"],
        "/etc/outbound-proxy/edge/client.key"
    );
    assert!(tls.get("insecureSkipVerify").is_none());
    assert!(edge.manual_routes().is_none());
    edge.provider = Provider::Manual;
    edge.dynamic_dir = None;
    assert_eq!(edge.manual_routes(), Some(doc));
    edge.device_host = None;
    assert!(!edge.dynamic().to_string().contains("op-devices"));
    edge.provider = Provider::Docker;
    assert!(edge.dynamic()["tcp"].get("routers").is_none());
    assert!(edge.dynamic()["tcp"]["serversTransports"].is_object());
}

#[test]
fn interrupted_replacement_recognizes_only_recorded_bytes_in_the_recorded_directory() {
    let previous = settings();
    let mut next = previous.clone();
    next.provider = Provider::Docker;
    let known = [&previous, &next];
    for current in known {
        let text = current.content("one");
        assert_eq!(previous.match_owner("one", &known, &text), Ok(()));
        assert_eq!(next.match_owner("two", &known, &text), Err(CHANGED));
        assert_eq!(
            next.match_owner("one", &known, &format!("{text}# edit")),
            Err(CHANGED)
        );
        assert_eq!(next.match_owner("one", &[], &text), Err(CHANGED));
    }
    let mut foreign = previous.clone();
    foreign.dynamic_dir = Some("/other".into());
    assert_eq!(
        foreign.match_owner("one", &known, &previous.content("one")),
        Err(CHANGED)
    );
}

#[test]
fn detect_provider_and_reject_unverifiable_routes() {
    let mut settings = settings();
    let mut edge = json!({"Args":[
        "--entryPoints.websecure.address=:443","--providers.file.directory=/dynamic",
        "--certificatesResolvers.letsencrypt.acme.httpChallenge.entryPoint=web"
    ],"Mounts":[{"Type":"bind","Source":"/srv/dynamic","Destination":"/dynamic","RW":false}]});
    let dir = "/srv/dynamic";
    assert_eq!(settings.providers(&edge, dir), Ok(false));
    assert!(!settings.conflicts("rule: Host(`site.test`)"));
    for rule in [
        "Host(`PROXY.TEST`)",
        "HostSNI(`mtls.test`)",
        "HostSNI(`*`)",
        "HostSNIRegexp(`pattern`)",
        "op-http1",
        "op-mtls",
        "op-devices",
        "{{ env \"HOST\" }}",
        r"\u0070roxy.test",
    ] {
        assert!(settings.conflicts(rule), "{rule}");
    }
    settings.provider = Provider::Docker;
    assert_eq!(settings.providers(&edge, dir), Err(CONFLICT));
    edge["Args"].as_array_mut().unwrap().extend([
        json!("--providers.docker=true"),
        json!("--providers.docker.exposedByDefault=false"),
    ]);
    assert_eq!(settings.providers(&edge, dir), Ok(true));
    assert_eq!(settings.providers(&edge, "/other"), Err(CONFLICT));
    for option in [
        "--providers.file.watch=false",
        "--providers.etcd=true",
        "--providers.docker=false",
        "--providers.docker.useBindPortIP=true",
        "--providers.docker.constraints=Tag(foo)",
    ] {
        let mut bad = edge.clone();
        bad["Args"].as_array_mut().unwrap().push(json!(option));
        assert_eq!(settings.providers(&bad, dir), Err(CONFLICT));
    }
    edge["Mounts"][0]["RW"] = json!(true);
    assert_eq!(settings.providers(&edge, dir), Err(CONFLICT));
}

#[test]
fn labels_require_api_negotiation() {
    for version in ["3.3.7", "3.6.0", "3.6.1-rc1", "unknown", "4.0.0"] {
        assert!(!negotiates_docker_api(&format!("Version:      {version}")));
    }
    for version in ["3.6.1", "3.8.3"] {
        assert!(negotiates_docker_api(&format!(
            "Version:      {version}\nOS/Arch: linux/amd64"
        )));
    }
}
