#[allow(dead_code)]
mod support;

use proxy::{
    bootstrap,
    control::{self, Service},
    health::Monitor,
    network::{self, Inventory},
    operations::{Action, Owner},
    panel::{body_size, Panel},
};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    fs::{self, File},
    io::{Seek, Write},
    net::SocketAddr,
    os::unix::fs::{symlink, PermissionsExt},
    path::PathBuf,
    process::Command,
    time::Duration,
};
use support::{listener, within, Ca};
use tempfile::TempDir;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpStream, UnixStream},
    task::JoinHandle,
    time,
};

const STATUS: &str = include_str!("../../xtask/fixtures/status.json");
const HOST: &str = "Host: 127.0.0.1:18890\r\n";
const ORIGIN: &str = "Origin: http://127.0.0.1:18890\r\n";
const MIME: &str = "Content-Type: application/json\r\n";
const SECRET: &str = "test-private-value";
const USAGE: &str = "usage: outbound-proxy [-h]
                      {status,list,enable,disable,recover,tick,ui,add,update,priority,use,remove,check,port,docker,failover}
                      ...";

#[test]
fn only_bounded_ascii_content_lengths_are_accepted() {
    for raw in ["0", "-1", "+1", "1.5", "16385", " 1", "1 ", "000001", "１"] {
        assert_eq!(body_size(raw), None);
    }
    assert_eq!(body_size("00001"), Some(1));
    assert_eq!(body_size("16384"), Some(16384));
}

fn private_dir() -> TempDir {
    tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap()
}

fn piped_input(value: &str) -> File {
    let (mut send, receive) = std::os::unix::net::UnixStream::pair().unwrap();
    send.write_all(value.as_bytes()).unwrap();
    File::from(std::os::fd::OwnedFd::from(receive))
}

fn environment() -> HashMap<String, String> {
    [
        ("OP_MANAGEMENT_IP", "127.0.0.1"),
        ("OP_MANAGEMENT_SOURCES", "127.0.0.1/32"),
        ("OP_FORWARD_IP", "127.0.0.2"),
        ("OP_FORWARD_SOURCES", "127.0.0.1/32"),
        (
            "OP_IMAGE",
            "sha256:e7ab6d831f315aa4ecada95739d562aaf48e48c7142f9b34662b98b8d7d85f3a",
        ),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value.to_owned()))
    .collect()
}

#[test]
fn public_addresses_exclude_credentials_and_paths() {
    let mut env = environment();
    for invalid in [
        "user:secret@proxy.test:443",
        "https://proxy.test:443",
        "proxy.test:0",
        "proxy.test:443/path",
        "proxy.test:443?key",
        "0.0.0.0:443",
        "proxy.test:443\r\n",
    ] {
        env.insert("OP_HTTPS_PASSWORD_ADDRESS".into(), invalid.into());
        assert!(network::configured(&env).is_err(), "{invalid}");
    }
}

#[test]
fn inventory_requires_both_options_and_validates_the_fixed_name() {
    let mut env = environment();
    assert!(!network::configured(&env).unwrap().inventory);
    env.insert("OP_INVENTORY".into(), "1".into());
    assert!(network::configured(&env).is_err());
    env.insert("OP_CLIENT_IP".into(), "127.0.0.17".into());
    env.insert("OP_CLIENT_SUBNET".into(), "127.0.0.16/28".into());
    assert!(network::configured(&env).unwrap().inventory);
    env.remove("OP_INVENTORY");
    assert!(!network::configured(&env).unwrap().inventory);
    env.insert("OP_INVENTORY_NETWORK".into(), "../containers/json".into());
    assert!(network::configured(&env).is_err());
}

#[tokio::test]
async fn control_requires_private_storage_and_never_replaces_unrelated_files() {
    let dir = private_dir();
    let socket = dir.path().join("private/control.sock");
    let listener = bootstrap::bind_control(&socket).unwrap();
    assert_eq!(
        socket
            .parent()
            .unwrap()
            .metadata()
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        socket.metadata().unwrap().permissions().mode() & 0o777,
        0o600
    );
    drop(listener);
    let listener = bootstrap::bind_control(&socket).unwrap();
    drop(listener);
    fs::remove_file(&socket).unwrap();
    fs::write(&socket, b"preserve").unwrap();
    assert!(bootstrap::bind_control(&socket).is_err());
    assert_eq!(fs::read(&socket).unwrap(), b"preserve");
    symlink(socket.parent().unwrap(), dir.path().join("link")).unwrap();
    assert!(bootstrap::bind_control(&dir.path().join("link/other.sock")).is_err());
    fs::set_permissions(socket.parent().unwrap(), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(bootstrap::bind_control(&socket.with_file_name("other.sock")).is_err());
}

struct Fixture {
    _dir: TempDir,
    socket: PathBuf,
    address: SocketAddr,
    panel: JoinHandle<()>,
    commands: JoinHandle<()>,
    worker: JoinHandle<()>,
}

impl Fixture {
    async fn new(inventory: Option<Inventory>) -> Self {
        Self::with_accounts(inventory, None).await
    }

    async fn with_accounts(
        inventory: Option<Inventory>,
        accounts: Option<&std::path::Path>,
    ) -> Self {
        let dir = private_dir();
        let socket = dir.path().join("cli/control.sock");
        let cli = bootstrap::bind_control(&socket).unwrap();
        let mut env = environment();
        if inventory.is_some() {
            env.insert("OP_CLIENT_IP".into(), "127.0.0.17".into());
            env.insert("OP_CLIENT_SUBNET".into(), "127.0.0.16/28".into());
            env.insert("OP_INVENTORY_NETWORK".into(), "op-iv-clients".into());
        }
        if accounts.is_some() {
            env.insert(
                "OP_HTTPS_PASSWORD_ADDRESS".into(),
                "proxy.example.test:443".into(),
            );
        }
        let mut network = network::configured(&env)
            .unwrap()
            .network
            .loopback_only(listener().await.local_addr().unwrap().port(), 0)
            .unwrap();
        if let Some(accounts) = accounts {
            use base64::{engine::general_purpose::STANDARD, Engine};
            let (cert, key) = Ca::new().issue("127.0.0.1");
            let root = dir.path();
            let pem = |kind, data: &[u8]| {
                format!(
                    "-----BEGIN {kind}-----\n{}\n-----END {kind}-----\n",
                    STANDARD.encode(data)
                )
            };
            fs::write(root.join("server.pem"), pem("CERTIFICATE", cert.der())).unwrap();
            fs::write(
                root.join("server.key"),
                pem("PRIVATE KEY", &key.serialize_der()),
            )
            .unwrap();
            fs::write(root.join("accounts.jsonl"), "").unwrap();
            for name in ["server.key", "accounts.jsonl"] {
                fs::set_permissions(root.join(name), fs::Permissions::from_mode(0o600)).unwrap();
            }
            network.enable_managed_password(root, accounts).unwrap();
        }
        let management = network.bind_management().unwrap();
        let address = management.local_addr().unwrap();
        let transport = Ca::new().transport();
        let owner = Owner::new(dir.path().join("catalog"), network, transport.clone());
        owner.run(Action::Boot).await.unwrap();
        let monitor = Monitor::new(owner.entries(), transport);
        // Keep measurements queued. No real ping or DNS is needed to test admission.
        let worker = tokio::spawn(std::future::pending());
        let service = Service::new(owner, inventory);
        let browser = Panel::new(service.clone(), monitor, worker.abort_handle());
        let panel = tokio::spawn(async move {
            loop {
                let stream = management.accept().await.unwrap();
                browser.serve(stream).await;
            }
        });
        let commands = tokio::spawn(async move {
            loop {
                let (stream, _) = cli.accept().await.unwrap();
                service.serve(stream).await;
            }
        });
        Self {
            _dir: dir,
            socket,
            address,
            panel,
            commands,
            worker,
        }
    }

    async fn call(&self, args: &str, input: &str) -> (i32, String, String) {
        self.cli(args, piped_input(input)).await
    }

    async fn cli(&self, args: &str, file: File) -> (i32, String, String) {
        let args = args
            .split_whitespace()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        let socket = self.socket.clone();
        let result = within(tokio::task::spawn_blocking(move || {
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let code = control::cli(args, &socket, file, &mut out, &mut err);
            (
                code,
                String::from_utf8(out).unwrap(),
                String::from_utf8(err).unwrap(),
            )
        }))
        .await
        .unwrap();
        assert!(!result.1.contains(SECRET) && !result.2.contains(SECRET));
        result
    }

    async fn command(&self, json: &str) -> Value {
        let mut channel = UnixStream::connect(&self.socket).await.unwrap();
        channel
            .write_all(format!("{json}\n").as_bytes())
            .await
            .unwrap();
        let mut line = Vec::new();
        within(channel.read_to_end(&mut line)).await.unwrap();
        assert!(line.ends_with(b"\n"));
        serde_json::from_slice(&line).unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.panel.abort();
        self.commands.abort();
        self.worker.abort();
    }
}

#[test]
fn binary_help_ui_and_invalid_arguments_are_local_and_redacted() {
    for (args, exit) in [
        ("-h", 0),
        ("--help", 0),
        ("ui", 0),
        ("ui pair", 2),
        ("add x test-private-value", 2),
        ("badcommand", 2),
        ("docker invalid", 2),
        ("port abc", 2),
        ("add", 2),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_outbound-proxy"))
            .args(args.split_whitespace())
            .env_clear()
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(exit), "{args}");
        let text = String::from_utf8(output.stdout).unwrap();
        let err = String::from_utf8(output.stderr).unwrap();
        assert!(!text.contains(SECRET) && !err.contains(SECRET));
        if exit == 2 {
            assert!(err.starts_with("usage: outbound-proxy "));
            assert!(err.ends_with(
                "Invalid arguments. See --help. Supply credentials on standard input.\n"
            ));
            assert!(text.is_empty());
        } else if args == "ui" {
            assert_eq!(text, "http://127.0.0.1:18890/\n");
        } else {
            assert!(text.starts_with(USAGE));
        }
    }
}

#[tokio::test]
async fn cli_checks_stdin_permissions_and_bounds_before_contacting_the_owner() {
    let server = Fixture::new(None).await;
    let mut file = tempfile::tempfile().unwrap();
    file.write_all(format!("https://test:{SECRET}@127.0.0.1").as_bytes())
        .unwrap();
    file.rewind().unwrap();
    file.set_permissions(fs::Permissions::from_mode(0o644))
        .unwrap();
    for result in [
        server.cli("add demo", file).await,
        server.call("add demo", &"x".repeat(65537)).await,
    ] {
        assert_eq!(
            result,
            (
                1,
                String::new(),
                "Container command failed. Check the local supervisor and input.\n".into()
            )
        );
    }
    assert_eq!(
        server.command(r#"{"action":"status"}"#).await["upstreams"],
        json!([])
    );
}

#[tokio::test]
async fn unix_commands_accept_only_the_original_shapes_and_no_browser_jobs() {
    let server = Fixture::new(None).await;
    for raw in [
        r#"{"action":"boot"}"#,
        r#"{"action":"check-all"}"#,
        r#"{"action":"status","name":"x"}"#,
        r#"{"action":"disable","action":"enable"}"#,
        r#"{"action":"failover","value":1}"#,
        r#"{"action":"port","value":80}"#,
        r#"{"action":"update","name":"x","uri":null}"#,
    ] {
        assert_eq!(
            server.command(raw).await,
            json!({"error":"Invalid proxy command"})
        );
    }
    assert_eq!(
        server.command(r#"{"action":"status"}"#).await,
        serde_json::from_str::<Value>(STATUS).unwrap()
    );
}

#[tokio::test]
async fn cli_replays_the_docker_sequence_including_synchronous_failed_checks() {
    let server = Fixture::new(None).await;
    let mut expected = serde_json::from_str::<Value>(STATUS).unwrap();
    // An unlistened bound address guarantees refusal without reaching another program.
    let reserved =
        socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
    reserved
        .bind(&"127.0.0.1:0".parse::<SocketAddr>().unwrap().into())
        .unwrap();
    let port = reserved.local_addr().unwrap().as_socket().unwrap().port();
    let first = format!("https://test:{SECRET}@127.0.0.1:29999\n");
    let second = format!("https://test:{SECRET}@127.0.0.1:{port}\n");
    for (args, input, error) in [
        ("status", "", ""),
        ("list", "", ""),
        ("ui", "", ""),
        (
            "enable",
            "",
            "Select an upstream before enabling forwarding",
        ),
        (
            "port 19880",
            "",
            "Change the published port with the deployment script",
        ),
        (
            "docker on",
            "",
            "Docker access is unavailable on this platform",
        ),
        ("add demo", "", "Invalid proxy command"),
        ("add demo", first.as_str(), ""),
        (
            "add other",
            first.as_str(),
            "Duplicate upstream name or endpoint",
        ),
        ("update demo", "\n", ""),
        ("update demo", second.as_str(), ""),
        ("use demo", "", "Proxy candidate verification failed"),
        ("check demo", "", "Proxy candidate verification failed"),
        ("use absent", "", "Unknown upstream name"),
        ("failover on", "", ""),
        ("tick", "", ""),
        ("disable", "", ""),
        ("failover off", "", ""),
        ("recover", "", ""),
        ("remove demo", "", ""),
        ("remove demo", "", "Unknown upstream name"),
        (
            "docker invalid",
            "",
            "usage: outbound-proxy docker [-h] {on,off}",
        ),
        ("port abc", "", "usage: outbound-proxy port [-h] value"),
        ("add", "", "usage: outbound-proxy add [-h] name"),
        ("badcommand", "", USAGE),
        ("status", "", ""),
    ] {
        let (code, out, err) = server.call(args, input).await;
        if error.starts_with("usage:") {
            assert_eq!(code, 2, "{args}");
            assert!(out.is_empty());
            assert_eq!(err,format!("{error}\nInvalid arguments. See --help. Supply credentials on standard input.\n"));
        } else if !error.is_empty() {
            assert_eq!(code, 1, "{args}");
            assert!(out.is_empty());
            assert_eq!(err, format!("{error}\n"), "{args}");
        } else {
            assert_eq!(code, 0, "{args}: {err}");
            assert!(err.is_empty());
            match args {
                "ui" => {
                    assert_eq!(out, "http://127.0.0.1:18890/\n");
                    continue;
                }
                "add demo" => {
                    expected["upstreams"] = json!([{"name":"demo","host":"127.0.0.1","port":29999}])
                }
                "update demo" if input != "\n" => expected["upstreams"][0]["port"] = json!(port),
                "failover on" => expected["failover"] = json!(true),
                "failover off" => expected["failover"] = json!(false),
                "remove demo" => expected["upstreams"] = json!([]),
                _ => {}
            }
            assert_eq!(
                serde_json::from_str::<Value>(&out).unwrap(),
                expected,
                "{args}"
            );
        }
    }
}

struct Reply {
    headers: String,
    body: String,
}

#[tokio::test]
async fn access_is_private_versioned_and_only_discloses_new_passwords() {
    let url = "/api/access";
    let disabled = Fixture::new(None).await;
    let auth = disabled.session().await;
    disabled.get(url, "", 403).await;
    assert_eq!(
        disabled.get(url, &auth, 200).await.json(),
        json!({"mode":"off"})
    );

    let dir = private_dir();
    let file = dir.path().join("accounts.json");
    let initial = r#"{"revision":0,"accounts":[]}"#;
    fs::write(&file, initial).unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    let server = Fixture::with_accounts(None, Some(dir.path())).await;
    let auth = server.session().await;
    let create = json!({"login":"alice","revision":"0","change":{"action":"create","label":"Home","limit":2,"expires":null}}).to_string();
    disabled
        .post(url, &create, &disabled.session().await, 409)
        .await;
    server.post(url, &create, "", 403).await;
    server
        .post(url, &create, &format!("{auth}{ORIGIN}"), 403)
        .await;
    for bad in [
        create.replace("alice", "bad:login"),
        create.replace("Home", &"а".repeat(81)),
        create.replace("null", "253402300800"),
        create.replace("\"limit\":2", "\"limit\":0"),
        create.replace("\"limit\":2", "\"limit\":2,\"limit\":3"),
        create.replace("\"limit\":2", "\"limit\":2,\"password\":\"custom\""),
        create.replace("\"expires\":null,", ""),
    ] {
        server.post(url, &bad, &auth, 400).await;
    }
    assert_eq!(fs::read_to_string(&file).unwrap(), initial);
    let created = server.post(url, &create, &auth, 200).await.json();
    let password = created["password"].as_str().unwrap();
    assert_eq!(password.len(), 32);
    let view = server.get(url, &auth, 200).await.json();
    assert_eq!(
        view,
        json!({"mode":"managed","revision":"1","accounts":[
            {"login":"alice","label":"Home","suspended":false,"expired":false,"limit":2,"expires":null,"connections":0}
        ]})
    );
    for reply in [&view, &created] {
        assert!(!reply.to_string().contains("salt") && !reply.to_string().contains("hash"));
    }
    assert!(!fs::read_to_string(&file).unwrap().contains(password));
    assert!(!server
        .get("/api/state", &auth, 200)
        .await
        .body
        .contains("alice"));
    server.post(url, &create, &auth, 409).await;
    let duplicate = create.replace("\"revision\":\"0\"", "\"revision\":\"1\"");
    let denial = server.post(url, &duplicate, &auth, 409).await.json();
    assert_eq!(denial, json!({"error":"That login is already in use."}));
    let reset = r#"{"revision":"1","login":"alice","change":{"action":"reset"}}"#;
    server
        .post(url, &reset.replace("alice", "missing"), &auth, 409)
        .await;
    server
        .post(
            url,
            &reset.replace("\"reset\"", "\"delete\",\"password\":null"),
            &auth,
            400,
        )
        .await;
    let secret = server.post(url, reset, &auth, 200).await.json();
    assert_ne!(secret["password"].as_str().unwrap(), password);
    drop(server);
    let server = Fixture::with_accounts(None, Some(dir.path())).await;
    let auth = server.session().await;
    let latest = server.get(url, &auth, 200).await.json();
    assert_eq!(latest["revision"], "2");
    assert_eq!(latest["accounts"], view["accounts"]);
    assert!(latest.get("password").is_none());
    server.post(url, reset, &auth, 409).await;
}

#[tokio::test]
async fn oversized_private_store_is_unavailable_even_for_valid_requests() {
    let dir = private_dir();
    let file = dir.path().join("accounts.json");
    let empty = r#"{"revision":0,"accounts":[]}"#;
    fs::write(&file, empty).unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    let server = Fixture::with_accounts(None, Some(dir.path())).await;
    let auth = server.session().await;
    File::options()
        .write(true)
        .open(&file)
        .unwrap()
        .set_len(1024 * 1024 + 1)
        .unwrap();

    let create = r#"{"login":"alice","revision":"0","change":{"action":"create","label":"","limit":1,"expires":null}}"#;
    for reply in [
        server.get("/api/access", &auth, 503).await,
        server.post("/api/access", create, &auth, 503).await,
    ] {
        assert_eq!(
            reply.json(),
            json!({"error":"Check the private account file before retrying."})
        );
    }
    assert_eq!(fs::metadata(&file).unwrap().len(), 1024 * 1024 + 1);
    fs::write(&file, empty).unwrap();
    assert_eq!(
        server.get("/api/access", &auth, 200).await.json()["revision"],
        "0"
    );
}

impl Reply {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap()
    }
}

impl Fixture {
    async fn raw(&self, message: &str, status: u16) -> Reply {
        let mut client = TcpStream::connect(self.address).await.unwrap();
        client.write_all(message.as_bytes()).await.unwrap();
        client.shutdown().await.unwrap();
        let mut reply = String::new();
        within(client.read_to_string(&mut reply)).await.unwrap();
        assert!(!reply.contains(SECRET) && !reply.contains("last_check"));
        let (head, body) = reply.split_once("\r\n\r\n").unwrap();
        let actual = head
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse::<u16>()
            .unwrap();
        assert_eq!(actual, status);
        let headers = head.to_ascii_lowercase();
        for header in [
            "cache-control: no-store",
            "referrer-policy: no-referrer",
            "x-content-type-options: nosniff",
            "content-security-policy: default-src 'none'",
            "frame-ancestors 'none'",
            "base-uri 'none'",
        ] {
            assert!(headers.contains(header));
        }
        if status == 400 && message.starts_with("POST /api/routing ") {
            assert_eq!(
                serde_json::from_str::<Value>(body).unwrap(),
                json!({"error":"Check profile names, domains, countries, public subnets and upstream membership. Manual subnets must not overlap."})
            );
        } else if [400, 403, 404].contains(&status) {
            assert_eq!(
                serde_json::from_str::<Value>(body).unwrap(),
                json!({"error":"Request rejected."})
            );
        }
        Reply {
            headers: head.to_owned(),
            body: body.to_owned(),
        }
    }

    async fn get(&self, path: &str, auth: &str, status: u16) -> Reply {
        self.raw(&format!("GET {path} HTTP/1.1\r\n{HOST}{auth}\r\n"), status)
            .await
    }

    async fn post(&self, path: &str, body: &str, auth: &str, status: u16) -> Reply {
        self.raw(&format!("POST {path} HTTP/1.1\r\n{HOST}{ORIGIN}{MIME}{auth}Content-Length: {}\r\n\r\n{body}",body.len()),status).await
    }

    async fn session(&self) -> String {
        let reply = self.post("/api/session", "{}", "", 200).await;
        let cookie = reply
            .headers
            .lines()
            .find(|line| line.starts_with("Set-Cookie: "))
            .unwrap();
        assert!(cookie.ends_with("; Path=/api/; HttpOnly; SameSite=Strict; Max-Age=1800"));
        let session = cookie
            .split(';')
            .next()
            .unwrap()
            .strip_prefix("Set-Cookie: outbound_proxy_18890=")
            .unwrap();
        let value = reply.json();
        let token = value["csrf"].as_str().unwrap();
        assert_ne!(token, session);
        for id in [session, token] {
            assert_eq!(id.len(), 43);
            assert!(id
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c)));
        }
        format!("Cookie: outbound_proxy_18890={session}\r\nX-CSRF-Token: {token}\r\n")
    }

    async fn action(&self, body: &str, auth: &str, status: u16) -> Value {
        self.post("/api/action", body, auth, status).await.json()
    }
}

#[tokio::test]
async fn local_assets_and_session_do_not_expose_pairing_or_private_state() {
    let server = Fixture::new(None).await;
    let html = server.get("/", "", 200).await;
    assert!(html.body.contains(r#"<body data-local-session="true">"#));
    assert!(html.body.contains(r#"id="login" hidden"#));
    assert_eq!(
        server.get("/style.css", "", 200).await.body,
        include_str!("../../../scripts/outbound_proxy/web/style.css")
    );
    assert_eq!(
        server.get("/language.js", "", 200).await.body,
        include_str!("../../../scripts/outbound_proxy/web/language.js")
    );
    assert_eq!(
        server.get("/app.js", "", 200).await.body,
        include_str!("../../../scripts/outbound_proxy/web/app.js")
    );
    server.get("/api/state", "", 403).await;
    server.get("/api/health", "", 403).await;
    server.get("/app.js?extra", "", 404).await;
    server.post("/api/pair", "{}", "", 404).await;
    server
        .post("/api/session", r#"{"key":"test-private-value"}"#, "", 403)
        .await;
    server
        .raw("GET / HTTP/1.1\r\nHost: local.invalid\r\n\r\n", 403)
        .await;
    server.raw("GET / HTTP/1.1\r\n\r\n", 403).await;
    server
        .raw(
            &format!("POST /api/session HTTP/1.1\r\n{HOST}{MIME}Content-Length: 2\r\n\r\n{{}}"),
            403,
        )
        .await;
    for duplicate in [HOST, ORIGIN, "Origin: null\r\n"] {
        server.post("/api/session", "{}", duplicate, 403).await;
    }
}

#[tokio::test]
async fn duplicate_headers_invalid_lengths_and_json_never_mutate_state() {
    let server = Fixture::new(None).await;
    let auth = server.session().await;
    let data = r#"{"action":"failover","value":true}"#;
    let length = format!("Content-Length: {}\r\n", data.len());
    for more in [
        &*length,
        MIME,
        "Transfer-Encoding: chunked\r\n",
        "Transfer-Encoding: identity\r\n",
        "Transfer-Encoding:\r\n",
    ] {
        server.action(data, &format!("{auth}{more}"), 400).await;
    }
    for value in ["+34", "0", "16385", "000034", "invalid", "300"] {
        server.raw(&format!("POST /api/action HTTP/1.1\r\n{HOST}{ORIGIN}{MIME}{auth}Content-Length: {value}\r\n\r\n{data}"),400).await;
    }
    for mime in [
        "",
        "Content-Type: text/plain\r\n",
        "Content-Type: application/json; charset=utf-8\r\n",
    ] {
        server
            .raw(
                &format!(
                    "POST /api/action HTTP/1.1\r\n{HOST}{ORIGIN}{mime}{auth}{length}\r\n{data}"
                ),
                400,
            )
            .await;
    }
    for invalid in [
        "[]",
        "{}",
        "{",
        "null",
        r#"{"action":"disable","action":"enable"}"#,
        r#"{"action":"status"}"#,
        r#"{"action":"tick"}"#,
        r#"{"action":"recover"}"#,
        r#"{"action":"list"}"#,
        r#"{"action":"check-all","name":"x"}"#,
        r#"{"action":"check","name":""}"#,
        r#"{"action":"add","name":"x"}"#,
        r#"{"action":"update","name":"x","uri":""}"#,
        r#"{"action":"failover","value":true,"value":false}"#,
        r#"{"action":"docker","value":"false"}"#,
        r#"{"action":"use","name":["x"]}"#,
        r#"{"action":"enable","name":"test-private-value"}"#,
        r#"{"action":"port","value":false}"#,
        r#"{"action":"port","value":65536}"#,
        r#"{"action":"failover","value":true,"extra":null}"#,
    ] {
        server.action(invalid, &auth, 400).await;
    }
    assert_eq!(
        server.get("/api/state", &auth, 200).await.json()["failover"],
        false
    );
}

#[tokio::test]
async fn authentication_requires_one_matching_pair_and_expires_and_evicts_old_sessions() {
    let server = Fixture::new(None).await;
    let first = server.session().await;
    let second = server.session().await;
    let (cookie, token) = first.split_once("X-CSRF-Token: ").unwrap();
    let token = format!("X-CSRF-Token: {token}");
    let other = second.split_once("X-CSRF-Token: ").unwrap().1;
    let data = r#"{"action":"failover","value":true}"#;
    for wrong in [
        "",
        cookie,
        &token,
        &format!("{cookie}X-CSRF-Token: {other}"),
        &format!("{cookie}{first}"),
        &format!("{first}{token}"),
        &format!("{first}{HOST}"),
        &format!("{first}Cookie: x=1; outbound_proxy_18890=other\r\n"),
    ] {
        server.action(data, wrong, 403).await;
        server.get("/api/state", wrong, 403).await;
    }
    for _ in 2..256 {
        server.session().await;
    }
    assert_eq!(
        server.get("/api/state", &first, 200).await.json()["failover"],
        false
    );
    server.session().await;
    server.get("/api/state", &first, 403).await;
    server.get("/api/state", &second, 200).await;
    time::pause();
    time::advance(Duration::from_secs(1800)).await;
    time::resume();
    server.action(data, &second, 403).await;
    server.get("/api/health", &second, 403).await;
}

#[tokio::test]
async fn panel_and_cli_share_views_but_browser_checks_are_queued() {
    let server = Fixture::new(None).await;
    let auth = server.session().await;
    assert_eq!(
        server.get("/api/state", &auth, 200).await.json(),
        serde_json::from_str::<Value>(STATUS).unwrap()
    );
    assert_eq!(
        server.get("/api/health", &auth, 200).await.json(),
        json!({"rows":[]})
    );
    for (body, error) in [
        (
            r#"{"action":"port","value":12345}"#,
            "Change the published port with the deployment script",
        ),
        (
            r#"{"action":"enable"}"#,
            "Select an upstream before enabling forwarding",
        ),
        (
            r#"{"action":"check","name":"missing"}"#,
            "Unknown upstream name",
        ),
        (
            r#"{"action":"use","name":"missing"}"#,
            "Unknown upstream name",
        ),
        (
            r#"{"action":"add","name":"x","uri":"test-private-value"}"#,
            "Invalid HTTPS or VLESS URI",
        ),
    ] {
        assert_eq!(
            server.action(body, &auth, 409).await,
            json!({"error":error})
        );
    }
    assert_eq!(
        server
            .call(
                "add demo",
                "https://test:test-private-value@127.0.0.1:29999\n"
            )
            .await
            .0,
        0
    );
    let status = server.get("/api/state", &auth, 200).await.json();
    assert_eq!(
        status["upstreams"],
        json!([{"name":"demo","host":"127.0.0.1","port":29999}])
    );
    for data in [
        r#"{"action":"check","name":"demo"}"#,
        r#"{"action":"check-all"}"#,
    ] {
        assert_eq!(
            server.action(data, &auth, 202).await,
            json!({"checking":true})
        );
    }
    let health = server.get("/api/health", &auth, 200).await.json();
    assert_eq!(
        health,
        json!({"rows":[{"name":"demo","host":"127.0.0.1","port":29999,"health":null,"checking":true,"protocol":"HTTPS","rx_bytes":0,"tx_bytes":0}]})
    );
    assert_eq!(server.get("/api/state", &auth, 200).await.json(), status);
    let changed = server.action(r#"{"action":"update","name":"demo","uri":"https://test:test-private-value@127.0.0.1:29998"}"#,&auth,200).await;
    assert_eq!(changed["upstreams"][0]["port"], 29998);
    assert_eq!(server.command(r#"{"action":"list"}"#).await, changed);
    server.worker.abort();
    tokio::task::yield_now().await;
    assert_eq!(
        server.get("/api/health", &auth, 503).await.json(),
        json!({"error":"Upstream measurements unavailable."})
    );
    server.action(r#"{"action":"check-all"}"#, &auth, 503).await;
    server.get("/api/state", &auth, 200).await;
}

#[tokio::test]
async fn inventory_failure_or_unrecognized_projection_changes_only_the_bridge() {
    let (channel, mut remote) = UnixStream::pair().unwrap();
    let server = Fixture::new(Some(Inventory::new(channel))).await;
    let response = json!({"name":"op-iv-clients","status":"present","link":"Unknown","interface":"op-iv-clients","members":[],"subnet":"192.168.170.0/28","gateway":"192.168.170.1"});
    let mut invalid = response.clone();
    invalid["uri"] = json!(SECRET);
    let answer = response.clone();
    let fake = tokio::spawn(async move {
        for value in [answer, invalid] {
            let mut line = [0; 10];
            remote.read_exact(&mut line).await.unwrap();
            assert_eq!(&line, b"inventory\n");
            remote
                .write_all(format!("{value}\n").as_bytes())
                .await
                .unwrap();
        }
    });
    let auth = server.session().await;
    let mut view = server.get("/api/state", &auth, 200).await.json();
    assert_eq!(view["bridge"], response);
    assert_eq!(view["docker_supported"], true);
    view["bridge"] = json!({"name":"op-iv-clients","status":"unavailable"});
    assert_eq!(server.get("/api/state", &auth, 200).await.json(), view);
    assert_eq!(server.command(r#"{"action":"status"}"#).await, view);
    fake.await.unwrap();
}

#[test]
fn rejects_partial_inventory_bootstrap_without_disclosing_settings() {
    let output = Command::new(env!("CARGO_BIN_EXE_proxy"))
        .env_clear()
        .envs(environment())
        .env("OP_INVENTORY", "1")
        .env("OP_IMAGE", SECRET)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_eq!(
        output.stderr,
        b"Container startup failed. Check the deployment settings and permissions.\n"
    );
}

#[tokio::test]
async fn session_requires_an_object_without_repeated_keys() {
    let server = Fixture::new(None).await;
    for body in [
        "null",
        r#"{"x":1,"x":2}"#,
        r#"{"x":[{"y":true,"y":false}]}"#,
    ] {
        server.post("/api/session", body, "", 400).await;
    }
    server
        .post("/api/session", r#"{"x":[{"y":true}]}"#, "", 403)
        .await;
}

#[tokio::test]
async fn a_request_cannot_finish_an_action_after_session_expiry() {
    let server = Fixture::new(None).await;
    let auth = server.session().await;
    time::pause();
    time::advance(Duration::from_secs(1799)).await;
    time::resume();
    let data = r#"{"action":"failover","value":true}"#;
    let mut client = TcpStream::connect(server.address).await.unwrap();
    client
        .write_all(
            format!(
                "POST /api/action HTTP/1.1\r\n{HOST}{ORIGIN}{MIME}{auth}Content-Length: {}\r\n\r\n",
                data.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    time::sleep(Duration::from_millis(10)).await;
    time::pause();
    time::advance(Duration::from_secs(2)).await;
    time::resume();
    client.write_all(data.as_bytes()).await.unwrap();
    let mut reply = String::new();
    within(client.read_to_string(&mut reply)).await.unwrap();
    assert!(reply.starts_with("HTTP/1.1 403 "));
    assert_eq!(
        server.command(r#"{"action":"status"}"#).await["failover"],
        false
    );
}

#[tokio::test]
async fn missing_switch_values_never_modify_preferences() {
    let server = Fixture::new(None).await;
    server.call("failover on", "").await;
    for action in ["docker", "failover"] {
        let (code, out, err) = server.call(action, "").await;
        assert_eq!(code, 2);
        assert!(out.is_empty());
        assert_eq!(err,format!("usage: outbound-proxy {action} [-h] {{on,off}}\nInvalid arguments. See --help. Supply credentials on standard input.\n"));
    }
    assert_eq!(
        server.command(r#"{"action":"status"}"#).await["failover"],
        true
    );
}

#[test]
fn startup_failures_never_echo_invalid_environment_values() {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};
    let output = Command::new(env!("CARGO_BIN_EXE_proxy"))
        .env_clear()
        .env("OP_IMAGE", OsStr::from_bytes(b"test-private-value\xff"))
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_eq!(
        output.stderr,
        b"Container startup failed. Check the deployment settings and permissions.\n"
    );
}

#[tokio::test]
async fn cli_sends_the_original_unix_fields_without_the_uri_on_a_blank_update() {
    let dir = private_dir();
    let socket = dir.path().join("control.sock");
    let listener = bootstrap::bind_control(&socket).unwrap();
    let uri = format!("https://test:{SECRET}@127.0.0.1:29999");
    for (args, input, expected) in [
        ("status", "", json!({"action":"status"})),
        (
            "add demo",
            uri.as_str(),
            json!({"action":"add","name":"demo","uri":uri}),
        ),
        (
            "update demo",
            "\n",
            json!({"action":"update","name":"demo"}),
        ),
        ("check demo", "", json!({"action":"check","name":"demo"})),
        ("docker off", "", json!({"action":"docker","value":false})),
        ("port 19999", "", json!({"action":"port","value":19999})),
    ] {
        let path = socket.clone();
        let input_stream = piped_input(input);
        let client = tokio::task::spawn_blocking(move || {
            let code = control::cli(
                args.split_whitespace().map(str::to_owned).collect(),
                &path,
                input_stream,
                &mut Vec::new(),
                &mut Vec::new(),
            );
            assert_eq!(code, 0);
        });
        let (mut stream, _) = within(listener.accept()).await.unwrap();
        let mut line = Vec::new();
        within(BufReader::new(&mut stream).read_until(b'\n', &mut line))
            .await
            .unwrap();
        assert!(line.ends_with(b"\n"));
        let request: Value = serde_json::from_slice(&line).unwrap();
        assert!(request == expected);
        stream.write_all(STATUS.as_bytes()).await.unwrap();
        drop(stream);
        within(client).await.unwrap();
    }
}

#[tokio::test]
async fn wire_headers_keep_trailing_spaces_and_tabs_for_strict_checks() {
    let server = Fixture::new(None).await;
    let auth = server.session().await;
    for suffix in [" ", "\t"] {
        for (field, code) in [
            ("content-length: 2", 400),
            ("Content-Type: application/json", 400),
            ("Host: 127.0.0.1:18890", 403),
            ("Origin: http://127.0.0.1:18890", 403),
        ] {
            let post = format!(
                "POST /api/session HTTP/1.1\r\n{HOST}{ORIGIN}{MIME}content-length: 2\r\n\r\n{{}}"
            );
            server
                .raw(&post.replace(field, &format!("{field}{suffix}")), code)
                .await;
        }
        let wrong = format!("{}{suffix}\r\n", auth.trim_end());
        server.get("/api/state", &wrong, 403).await;
    }
    let post = format!(
        "POST /api/session HTTP/1.1\r\n{HOST}{ORIGIN}{MIME}Content-Length:\t 2\r\n\r\n{{}}"
    );
    server.raw(&post, 200).await;
}

#[tokio::test]
async fn concurrent_inventory_reads_get_full_exchange_deadlines_and_reuse_the_channel() {
    let (channel, mut remote) = UnixStream::pair().unwrap();
    let server = Fixture::new(Some(Inventory::new(channel))).await;
    let auth = server.session().await;
    let fake = tokio::spawn(async move {
        for delay in [1800, 1800, 0] {
            let mut request = [0; 10];
            within(remote.read_exact(&mut request)).await.unwrap();
            assert_eq!(&request, b"inventory\n");
            time::sleep(Duration::from_millis(delay)).await;
            remote
                .write_all(b"{\"name\":\"op-iv-clients\",\"status\":\"missing\"}\n")
                .await
                .unwrap();
        }
    });
    let (panel, cli) = tokio::join!(
        server.get("/api/state", &auth, 200),
        server.command(r#"{"action":"status"}"#)
    );
    let again = server.command(r#"{"action":"status"}"#).await;
    for view in [panel.json(), cli, again] {
        assert_eq!(
            view["bridge"],
            json!({"name":"op-iv-clients","status":"missing"})
        );
    }
    fake.await.unwrap();
}

#[tokio::test]
async fn edit_priority_and_vless_never_require_or_return_the_saved_uri() {
    let server = Fixture::new(None).await;
    let auth = server.session().await;
    server
        .action(
            r#"{"action":"add","name":"a","uri":"https://test:private@localhost"}"#,
            &auth,
            200,
        )
        .await;
    let view=server.action(r#"{"action":"add","name":"b","uri":"vless://12345678-1234-1234-1234-123456789abc@proxy.test:443?security=tls&sni=hidden.test"}"#,&auth,200).await;
    assert!(!view.to_string().contains("12345678"));
    assert!(!view.to_string().contains("hidden.test"));
    let view = server
        .action(
            r#"{"action":"update","name":"b","new_name":"fast"}"#,
            &auth,
            200,
        )
        .await;
    assert_eq!(view["upstreams"][1]["name"], "fast");
    assert_eq!(server.call("priority fast 1", "").await.0, 0);
    let view = server.get("/api/state", &auth, 200).await.json();
    assert_eq!(view["upstreams"][0]["name"], "fast");
    let health = server.get("/api/health", &auth, 200).await.json();
    assert_eq!(health["rows"][0]["protocol"], "VLESS");
    assert!(!health.to_string().contains("hidden.test"));
}

#[tokio::test]
async fn routing_edits_require_auth_and_a_current_generation_and_stay_private() {
    let server = Fixture::new(None).await;
    let path = "/api/routing";
    server.get(path, "", 403).await;
    let auth = server.session().await;
    let mut edit = server.get(path, &auth, 200).await.json();
    assert_eq!(edit["routing"]["profiles"], json!([]));
    edit["routing"] = json!({
        "enabled":true,
        "profiles":[{"name":"home","upstreams":[],"domains":["private.example"],"subnets":["8.8.8.0/24"],"countries":["RU","DE"]},
                    {"name":"office","upstreams":[],"domains":["work.example"]}]
    });
    assert_eq!(edit["errors"], json!([]));
    assert_eq!(edit["upstreams"], json!([]));
    let payload = |value: &Value| {
        json!({"routing":value["routing"], "generation":value["generation"]}).to_string()
    };
    assert_eq!(edit.get("geoip_bytes"), Some(&Value::Null));
    assert_eq!(edit["geoip_epoch"], Value::Null);
    assert_eq!(edit.get("geoip_source"), Some(&Value::Null));
    assert_eq!(edit.get("geoip_update"), Some(&Value::Null));
    assert_eq!(edit["geoip_reload_failed"], false);
    assert_eq!(edit["country_codes"].as_array().unwrap().len(), 249);
    server.post(path, &payload(&edit), "", 403).await;
    let mut invalid = edit.clone();
    invalid["routing"]["profiles"][1]["countries"] = json!(["RU"]);
    server.post(path, &payload(&invalid), &auth, 400).await;
    server.post(path, &payload(&edit), &auth, 503).await;
    // Preparing a catalog with routing off requires no database.
    edit["routing"]["enabled"] = json!(false);
    let body = payload(&edit);
    let mut invalid = edit.clone();
    invalid["routing"]["profiles"][1]["subnets"] = json!(["8.8.8.128/25"]);
    server.post(path, &payload(&invalid), &auth, 400).await;
    server.post(path, &body, &auth, 200).await;
    server.post(path, &body, &auth, 409).await;
    let current = server.get(path, &auth, 200).await.json();
    assert_eq!(current["routing"], edit["routing"]);
    assert!(!server
        .get("/api/state", &auth, 200)
        .await
        .body
        .contains("private.example"));
    server.post(path, &payload(&current), &auth, 200).await;
    assert_eq!(server.get(path, &auth, 200).await.json(), current);
}

#[tokio::test]
async fn routing_edits_bind_new_upstreams_atomically_and_track_catalog_changes() {
    let server = Fixture::new(None).await;
    let path = "/api/routing";
    let auth = server.session().await;
    let current = server.get(path, &auth, 200).await.json();
    let mut edit = json!({"generation":current["generation"],"routing":{"enabled":true,"profiles":[
        {"name":"work","domains":["*.ru"],"upstreams":[]},
        {"name":"other","domains":["home.ru"],"upstreams":[]}
    ]}});
    server.post(path, &edit.to_string(), &auth, 400).await;
    edit["routing"]["profiles"][1]["domains"] = json!([]);
    server.post(path, &edit.to_string(), &auth, 200).await;
    let mut action =
        json!({"action":"add","name":"a","uri":"https://test:private@127.0.0.1:29999"});
    server.action(&action.to_string(), &auth, 409).await;
    action["profile"] = json!("missing");
    server.action(&action.to_string(), &auth, 409).await;
    assert_eq!(
        server.get(path, &auth, 200).await.json()["upstreams"],
        json!([])
    );
    action["profile"] = json!("work");
    server.action(&action.to_string(), &auth, 200).await;
    assert_eq!(
        server
            .call(
                "add b --profile work",
                "https://test:private@127.0.0.1:29998\n"
            )
            .await
            .0,
        0
    );
    server
        .action(
            r#"{"action":"update","name":"a","new_name":"office"}"#,
            &auth,
            200,
        )
        .await;
    let current = server.get(path, &auth, 200).await.json();
    assert_eq!(
        current["routing"]["profiles"][0]["upstreams"],
        json!(["office", "b"])
    );
    server
        .action(r#"{"action":"remove","name":"office"}"#, &auth, 200)
        .await;
    let current = server.get(path, &auth, 200).await.json();
    assert_eq!(current["routing"]["profiles"][0]["upstreams"], json!(["b"]));
}

#[tokio::test]
async fn proxy_traffic_is_private_and_the_header_tracks_live_listeners() {
    let dir = private_dir();
    let file = dir.path().join("accounts.json");
    fs::write(&file, r#"{"revision":0,"accounts":[]}"#).unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    let server = Fixture::with_accounts(None, Some(dir.path())).await;
    let auth = server.session().await;
    let url = "/api/proxy/traffic";
    server.get(url, "", 403).await;
    server.get("/api/docker/traffic", "", 403).await;
    let connections = "/api/proxy/connections";
    server.get(connections, "", 403).await;
    assert_eq!(
        server.get(connections, &auth, 200).await.json(),
        json!({"password":"proxy.example.test:443","device":null,"docker":null})
    );
    assert_eq!(
        server.get("/api/docker/traffic", &auth, 200).await.json(),
        json!({"listener":null,"clients":[]})
    );
    assert_eq!(
        server.get(url, &auth, 200).await.json(),
        json!({"rx_bytes":0,"tx_bytes":0})
    );
    let state = server.get("/api/state", &auth, 200).await;
    assert!(!state.headers.contains("X-Proxy-Listeners"));
    // Restore forwarding from disk without probing an external upstream.
    server
        .action(
            r#"{"action":"add","name":"one","uri":"https://test:fixture@one.test"}"#,
            &auth,
            200,
        )
        .await;
    for (rules, expected) in [(false, "HTTP"), (true, "HTTP + HTTPS")] {
        {
            let store = proxy::store::Store::open(server._dir.path().join("catalog")).unwrap();
            let mut state = store.load().unwrap();
            state.selected = Some("one".into());
            state.enabled = true;
            state.routing = serde_json::from_value(json!({"enabled":rules,
                "profiles":[{"name":"all","domains":["*"],"upstreams":["one"]}]}))
            .unwrap();
            store.commit(&store.stage(&state).unwrap()).unwrap();
        }
        let cli = server.command(r#"{"action":"recover"}"#).await;
        assert_eq!(cli["running"], true);
        let state = server.get("/api/state", &auth, 200).await;
        assert_eq!(state.json(), cli);
        assert!(state
            .headers
            .lines()
            .any(|line| line == format!("X-Proxy-Listeners: {expected}")));
        let stopped = server
            .post("/api/action", r#"{"action":"disable"}"#, &auth, 200)
            .await;
        assert!(!stopped.headers.contains("X-Proxy-Listeners"));
    }
}

#[tokio::test]
async fn panel_catalog_responses_identify_the_displayed_generation() {
    let server = Fixture::new(None).await;
    let auth = server.session().await;
    let generation = |reply: &Reply| {
        reply
            .headers
            .lines()
            .find_map(|line| line.strip_prefix("X-Catalog-Generation: "))
            .map(str::to_owned)
    };
    assert!(generation(&server.get("/api/state", "", 403).await).is_none());
    let before = server.get("/api/state", &auth, 200).await;
    let initial = server.get("/api/routing", &auth, 200).await.json();
    assert_eq!(json!(generation(&before)), initial["generation"]);
    assert!(before.json().get("generation").is_none());
    let add = r#"{"action":"add","name":"old","uri":"https://test:fixture@old.test"}"#;
    let after = server.post("/api/action", add, &auth, 200).await;
    let current = server.get("/api/routing", &auth, 200).await.json();
    assert_ne!(initial["generation"], current["generation"]);
    assert_eq!(json!(generation(&after)), current["generation"]);
    assert!(after.json().get("generation").is_none());
    let remove = json!({"action":"remove","name":"old","generation":generation(&before)});
    server.action(&remove.to_string(), &auth, 409).await;
    assert_eq!(server.get("/api/routing", &auth, 200).await.json(), current);
}

#[tokio::test]
async fn panel_removes_the_saved_upstream_only_under_current_profile_rules() {
    let server = Fixture::new(None).await;
    let auth = server.session().await;
    for name in ["old", "draft", "other", "keep"] {
        let add =
            json!({"action":"add","name":name,"uri":format!("https://test:fixture@{name}.test")});
        server.action(&add.to_string(), &auth, 200).await;
    }
    // Seed a verified legacy selection without contacting an upstream.
    {
        let store = proxy::store::Store::open(server._dir.path().join("catalog")).unwrap();
        let mut state = store.load().unwrap();
        state.selected = Some("old".into());
        store.commit(&store.stage(&state).unwrap()).unwrap();
    }
    let path = "/api/routing";
    let before = server.get(path, &auth, 200).await.json();
    let mut remove = json!({"action":"remove","name":"old","generation":before["generation"]});
    server.action(&remove.to_string(), &auth, 409).await;
    let enable = json!({"generation":before["generation"],"routing":{"enabled":true,
        "profiles":[{"name":"all","domains":["*"],"upstreams":["old","keep"]},
                    {"name":"work","domains":["work.test"],"upstreams":["other"]},
                    {"name":"draft","domains":[],"upstreams":["draft"]}]}});
    server.post(path, &enable.to_string(), &auth, 200).await;
    server.action(&remove.to_string(), &auth, 409).await;
    let active = server.get(path, &auth, 200).await.json();
    assert_eq!(active["selected"], "old");
    remove["generation"] = active["generation"].clone();
    server.action(&remove.to_string(), "", 403).await;
    let result = server.action(&remove.to_string(), &auth, 200).await;
    assert_eq!(result["enabled"], false);
    // Keep the same profile when possible, even if a different one has higher priority.
    assert_eq!(result["selected"], "keep");
    let current = server.get(path, &auth, 200).await.json();
    assert_eq!(current["selected"], "keep");
    assert_eq!(current["upstreams"], json!(["draft", "other", "keep"]));
    assert_eq!(
        current["routing"]["profiles"][0]["upstreams"],
        json!(["keep"])
    );
    let mut off = json!({"generation":current["generation"],"routing":current["routing"]});
    off["routing"]["enabled"] = false.into();
    remove["name"] = "keep".into();
    remove["generation"] = current["generation"].clone();
    let next = server.action(&remove.to_string(), &auth, 200).await;
    assert_eq!(next["selected"], "other");
    // A previous confirmation named "keep". It must not activate "other".
    server.post(path, &off.to_string(), &auth, 409).await;
    let latest = server.get(path, &auth, 200).await.json();
    assert_eq!(latest["routing"]["enabled"], true);
    assert_eq!(latest["selected"], "other");
    let mut off = json!({"generation":latest["generation"],"routing":latest["routing"]});
    off["routing"]["enabled"] = false.into();
    server.post(path, &off.to_string(), &auth, 200).await;
    remove["name"] = "other".into();
    remove["generation"] = server.get(path, &auth, 200).await.json()["generation"].clone();
    server.action(&remove.to_string(), &auth, 409).await;
}

#[tokio::test]
async fn a_delayed_remove_cannot_delete_a_replacement_with_the_same_name() {
    let server = Fixture::new(None).await;
    let auth = server.session().await;
    let add = json!({"action":"add","name":"work","uri":"https://test:fixture@first.test"});
    server.action(&add.to_string(), &auth, 200).await;
    let old = server.get("/api/routing", &auth, 200).await.json();
    let mut remove = json!({"action":"remove","name":"work","generation":old["generation"]});
    let update = json!({"action":"update","name":"work","uri":"https://test:fixture@second.test"});
    server.action(&update.to_string(), &auth, 200).await;
    server.action(&remove.to_string(), &auth, 409).await;
    let current = server.get("/api/routing", &auth, 200).await.json();
    assert_eq!(current["upstreams"], json!(["work"]));
    remove["generation"] = current["generation"].clone();
    server.action(&remove.to_string(), &auth, 200).await;
}

#[tokio::test]
async fn reveal_only_one_saved_uri_in_a_current_local_session() {
    let server = Fixture::new(None).await;
    let auth = server.session().await;
    let https = "https://test:private@localhost";
    let vless =
        "vless://12345678-1234-1234-1234-123456789abc@proxy.test:443?security=tls&sni=hidden.test";
    let path = "/api/upstream/uri";
    for (name, uri) in [("web", https), ("vpn", vless)] {
        let action = json!({"action":"add","name":name,"uri":uri});
        let view = server.action(&action.to_string(), &auth, 200).await;
        assert!(!view.to_string().contains(uri));
    }
    let routing = server.get("/api/routing", &auth, 200).await.json();
    let body = |name| json!({"generation":routing["generation"],"name":name}).to_string();
    let web = body("web");
    for url in ["/api/state", "/api/health", "/api/routing"] {
        let reply = server.get(url, &auth, 200).await;
        assert!(!reply.body.contains("private") && !reply.body.contains("12345678"));
    }
    server.get(path, &auth, 404).await;
    server.post(path, &web, "", 403).await;
    server
        .post(path, &web, auth.split_once("X-CSRF").unwrap().0, 403)
        .await;
    server
        .raw(
            &format!(
                "POST {path} HTTP/1.1\r\n{HOST}{MIME}{auth}Content-Length: {}\r\n\r\n{web}",
                web.len()
            ),
            403,
        )
        .await;
    for invalid in [
        r#"{"name":"web"}"#,
        r#"{"name":"web","name":"vpn","generation":"x"}"#,
        r#"{"generation":"x","name":"web","uri":null}"#,
    ] {
        server.post(path, invalid, &auth, 400).await;
    }
    for (name, uri) in [("web", https), ("vpn", vless)] {
        let reply = server.post(path, &body(name), &auth, 200).await;
        assert_eq!(reply.json(), uri);
    }
    server.post(path, &body("absent"), &auth, 409).await;
    server
        .action(
            r#"{"action":"update","name":"web","uri":"https://test:test-private-value@localhost"}"#,
            &auth,
            200,
        )
        .await;
    server.post(path, &web, &auth, 409).await;
    time::pause();
    time::advance(Duration::from_secs(1801)).await;
    server.post(path, &web, &auth, 403).await;
}

#[tokio::test]
async fn analytics_requires_a_session_and_an_explicit_clear() {
    let server = Fixture::new(None).await;
    let auth = server.session().await;
    let path = "/api/analytics";
    let clients = "/api/analytics/clients";
    let cookie = auth.split_once("X-CSRF-Token: ").unwrap().0;
    server.get(clients, "", 403).await;
    server.get(clients, cookie, 403).await;
    assert_eq!(server.get(clients, &auth, 200).await.json(), json!([]));
    server.post(clients, "{}", &auth, 404).await;
    for report in ["/api/quality", "/api/quality/details"] {
        server.get(report, "", 403).await;
        server.get(report, cookie, 403).await;
        assert_eq!(server.get(report, &auth, 200).await.json(), json!([]));
        server.post(report, "{}", &auth, 404).await;
    }
    server.get(path, "", 403).await;
    server.post(path, r#"{"clear":true}"#, "", 403).await;
    server.post(path, "{}", &auth, 400).await;
    server.post(path, r#"{"clear":false}"#, &auth, 400).await;
    server
        .post(path, r#"{"clear":true,"other":0}"#, &auth, 400)
        .await;
    assert_eq!(server.get(path, &auth, 200).await.json(), json!([]));
    server.post(path, r#"{"clear":true}"#, &auth, 200).await;
    time::pause();
    time::advance(Duration::from_secs(1801)).await;
    server.get(path, &auth, 403).await;
    server.get("/api/quality", &auth, 403).await;
    server.get("/api/quality/details", &auth, 403).await;
    server.get(clients, &auth, 403).await;
}

#[tokio::test]
async fn resolver_comparison_is_local_authenticated_and_bound_to_a_saved_member() {
    let server = Fixture::new(None).await;
    let auth = server.session().await;
    let path = "/api/routing/dns";
    server.get(path, &auth, 404).await;
    server.post(path, "{}", "", 403).await;
    let generation = server.get("/api/routing", &auth, 200).await.json()["generation"].clone();
    for input in [
        json!({"generation":generation,"name":"missing","uri":"https://untrusted.test"}),
        json!({"generation":generation,"name":"missing","addresses":["127.0.0.1"]}),
    ] {
        server.post(path, &input.to_string(), &auth, 400).await;
    }
    let missing = json!({"generation":generation,"name":"missing"});
    server.post(path, &missing.to_string(), &auth, 409).await;
    let action = json!({"action":"add","name":"stub","uri":"https://test:private@127.0.0.1:1"});
    server.action(&action.to_string(), &auth, 200).await;
    let stale = json!({"generation":generation,"name":"stub"});
    server.post(path, &stale.to_string(), &auth, 409).await;
    let before = server.get("/api/routing", &auth, 200).await.json();
    let query = json!({"generation":before["generation"],"name":"stub"});
    let response = server
        .post(path, &query.to_string(), &auth, 200)
        .await
        .json();
    assert_eq!(response["name"], "stub");
    assert_eq!(response["generation"], before["generation"]);
    assert!(!response.to_string().contains("private"));
    let rows = response["results"].as_array().unwrap();
    assert_eq!(rows.len(), 6);
    assert!(rows.iter().all(|r| r["elapsed_ms"].is_null()));
    assert_eq!(server.get("/api/routing", &auth, 200).await.json(), before);
}
