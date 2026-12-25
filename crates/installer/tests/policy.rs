use installer::{
    deploy,
    journal::Journal,
    options::{local_id, Action, Options},
    preflight, Config, Deployment,
};
use serde_json::json;

const OWNER: &str = "1a613759-07d3-45ad-a65d-bb73b64c6b2b";
const IMAGE: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const TAG: &str = "ghcr.io/ikeniborn/outbound-proxy:test";
const DIGEST: &str = "ghcr.io/ikeniborn/outbound-proxy@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn local() -> Config {
    Config {
        image: IMAGE.into(),
        port: 18888,
        clients: false,
        inventory: false,
        lan: None,
        subnet: None,
        interface: None,
        gateway: None,
        https: None,
    }
}

fn lan(name: &str) -> Config {
    Config {
        lan: Some("192.0.2.10".into()),
        subnet: Some("192.0.2.64/26".into()),
        interface: Some(name.into()),
        ..local()
    }
}

#[cfg(unix)]
#[test]
fn journal_rejects_a_symlink_above_the_state_directory() {
    let dir = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let state = dir.path().join("state");
    drop(Journal::open(&state).unwrap());
    let alias = dir.path().join("alias");
    std::os::unix::fs::symlink(dir.path(), &alias).unwrap();
    assert!(Journal::open(&alias.join("state")).is_err());
    Journal::open(&state).unwrap();
}

#[test]
fn full_lowercase_local_ids_and_reviewed_references_only() {
    assert!(local_id(IMAGE));
    for id in [
        "sha256:ab",
        &IMAGE.to_uppercase(),
        &format!("{IMAGE}a"),
        &IMAGE[7..],
        TAG,
        DIGEST,
    ] {
        assert!(!local_id(id), "{id}");
    }
    for image in [
        "other/proxy:stable",
        "sha256:ab",
        "ghcr.io/ikeniborn/outbound-proxy:-test",
        "ghcr.io/ikeniborn/outbound-proxy:tag/x",
    ] {
        assert!(Options::parse(&["install", "--image", image]).is_err());
    }
    let opts = Options::parse(&["install", "--image", TAG]).unwrap();
    assert!(opts.candidate(None, None).is_err());
    assert!(opts.candidate(None, Some(IMAGE)).is_err());
    assert_eq!(opts.candidate(None, Some(DIGEST)).unwrap().image, DIGEST);
    let explicit = Options::parse(&["install", "--image", IMAGE]).unwrap();
    assert_eq!(explicit.candidate(None, Some(IMAGE)).unwrap(), local());
    assert!(explicit
        .candidate(None, Some(&format!("sha256:{}", "b".repeat(64))))
        .is_err());
    let pinned = Options::parse(&["install", "--image", DIGEST]).unwrap();
    assert!(pinned.candidate(None, Some(IMAGE)).is_err());
}

#[test]
fn wrapper_syntax_inheritance_and_disabled_settings() {
    for (name, action) in [
        ("install", Action::Install),
        ("reconfigure", Action::Reconfigure),
        ("rollback", Action::Rollback),
        ("status", Action::Status),
        ("remove", Action::Remove),
    ] {
        assert_eq!(Options::parse(&[name]).unwrap().action, action);
    }
    let options = Options::parse(&[
        "Reconfigure",
        "-StateDir",
        r"C:\Private Data",
        "-Clients",
        "-Inventory",
        "-Lan",
        "192.0.2.10",
        "-Subnet",
        "192.0.2.64/26",
        "-Port",
        "19999",
    ])
    .unwrap();
    assert_eq!(
        options.state_dir.unwrap().to_str().unwrap(),
        r"C:\Private Data"
    );
    let config = Options::parse(&[
        "reconfigure",
        "--clients",
        "--inventory",
        "--lan",
        "192.0.2.10",
        "--subnet",
        "192.0.2.64/26",
        "--port=19999",
    ])
    .unwrap()
    .candidate(Some(&local()), None)
    .unwrap();
    let mut desired = lan("eth0");
    desired.interface = None;
    desired.clients = true;
    desired.inventory = true;
    desired.port = 19999;
    assert_eq!(config, desired);
    for args in [
        [
            "reconfigure",
            "-NoInventory",
            "-NoClients",
            "-LocalOnly",
            "-Port",
            "18888",
        ],
        [
            "reconfigure",
            "--no-inventory",
            "--no-clients",
            "--local-only",
            "--port",
            "18888",
        ],
    ] {
        assert_eq!(
            Options::parse(&args)
                .unwrap()
                .candidate(Some(&config), None)
                .unwrap(),
            local()
        );
    }
    assert!(Options::parse(&["reconfigure"])
        .unwrap()
        .candidate(None, None)
        .is_err());
    assert!(Options::parse(&["install"])
        .unwrap()
        .candidate(None, None)
        .is_err());
    assert!(Options::parse(&["install"])
        .unwrap()
        .candidate(Some(&local()), Some(IMAGE))
        .is_err());
    for args in [
        vec!["rollback", "-Image", IMAGE],
        vec!["remove", "--inventory"],
        vec!["status", "-Port", "19000"],
        vec!["install", "-NoClients", "-Clients"],
        vec!["reconfigure", "--lan", "192.0.2.10"],
        vec!["install", "--subnet", "192.0.2.0/26", "--local-only"],
        vec!["reconfigure", "-Inventory", "-NoInventory"],
        vec!["install", "--port", "18889"],
        vec!["install", "--port", "18890"],
        vec!["install", "--port", "80"],
        vec!["install", "--port", "65536"],
    ] {
        assert!(Options::parse(&args).is_err(), "{args:?}");
    }
}

#[test]
fn old_records_preserve_nulls_and_invalid_scope_never_reaches_a_command() {
    let record: Deployment = serde_json::from_value(json!({"owner":OWNER, "active":{"image":IMAGE, "port":18888,"clients":false,"inventory":false},"previous":null,"pending":null})).unwrap();
    assert_eq!(record.active.unwrap(), local());
    assert!(record.pending.is_none());
    assert!(preflight::check(&local()).is_ok());
    assert!(preflight::check(&lan("eth0")).is_ok());
    assert!(preflight::check(&Config {
        inventory: true,
        ..local()
    })
    .is_err());
    for cidr in [
        "0.0.0.0/0",
        "172.29.240.0/24",
        "172.29.241.0/28",
        "127.0.0.0/8",
        "169.254.1.1/32",
        "224.0.0.0/4",
        "192.0.2.1/24",
        "192.0.2.1/32\n",
    ] {
        assert!(
            preflight::check(&Config {
                subnet: Some(cidr.into()),
                ..lan("eth0")
            })
            .is_err(),
            "{cidr}"
        );
    }
    assert!(preflight::check(&Config {
        lan: Some("172.29.240.2".into()),
        ..lan("eth0")
    })
    .is_err());
    assert!(preflight::check(&Config {
        image: TAG.into(),
        ..local()
    })
    .is_err());
}

use installer::{DeployError, Host, Platform, Result, Runner};
use serde_json::Value;
use std::{cell::RefCell, collections::HashMap, fs, net::Ipv4Addr};

#[derive(Debug)]
struct Call {
    command: String,
    input: String,
    env: HashMap<String, String>,
}

#[derive(Default)]
struct Fixture {
    files: RefCell<HashMap<String, String>>,
    calls: RefCell<Vec<Call>>,
    replies: RefCell<HashMap<String, Result<String>>>,
    queued: RefCell<HashMap<String, std::collections::VecDeque<Result<String>>>>,
    env: HashMap<String, String>,
}

impl Fixture {
    fn queue(&self, command: &str, values: impl IntoIterator<Item = Result<String>>) {
        self.queued
            .borrow_mut()
            .insert(command.into(), values.into_iter().collect());
    }

    fn file(&self, path: &str, value: &str) {
        self.files.borrow_mut().insert(path.into(), value.into());
    }
    fn new(platform: Platform) -> Self {
        let f = Self::default();
        let desktop = platform != Platform::Linux;
        let endpoint = if platform == Platform::Windows {
            "npipe:////./pipe/docker_engine"
        } else {
            "unix:///var/run/docker.sock"
        };
        f.reply("/usr/bin/id -u", "501");
        f.reply("docker context show", "default");
        f.reply(
            "docker context inspect default",
            json!([{"Endpoints":{"docker":{"Host":endpoint}}}]),
        );
        f.reply("docker info --format {{json .}}", json!({"OSType":"linux","OperatingSystem":if desktop {"Docker Desktop"} else {"Linux"},"ServerVersion":"28.1.1","SecurityOptions":[]}));
        f.reply("docker compose version --short", "v2.33.1");
        f.reply(
            &format!("docker image inspect {IMAGE}"),
            json!([{"Id":IMAGE}]),
        );
        f.reply(
            "docker ps -aq --no-trunc --filter label=com.docker.compose.project=outbound-proxy",
            "",
        );
        f.reply("docker volume ls --format {{.Name}}", "");
        f.reply("docker network ls --format {{.Name}}", "");
        f.reply(
            "ip -j -4 route show table all",
            json!([{"dst":"default","dev":"eth0"}]),
        );
        f
    }
    fn reply(&self, command: &str, result: impl ToString) {
        self.replies
            .borrow_mut()
            .insert(command.into(), Ok(result.to_string()));
    }
    fn host(&self, platform: Platform) -> Result<Host<'_>> {
        Host::connect(self, platform, OWNER, IMAGE)
    }
    fn commands(&self) -> Vec<String> {
        self.calls
            .borrow()
            .iter()
            .map(|call| call.command.clone())
            .collect()
    }
}
impl Runner for Fixture {
    fn run(&self, args: &[&str], input: &str, env: &[(&str, &str)]) -> Result<String> {
        let command =
            if let ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script] = args {
                let role = env
                    .iter()
                    .find(|(k, _)| *k == "OP_RULE")
                    .and_then(|(_, v)| v.rsplit('-').next())
                    .unwrap_or_default();
                if script.contains("Remove-NetFirewallRule") {
                    if role == "guard" {
                        self.reply("ps effective", effective(false));
                    }
                    format!("ps delete {role}")
                } else if script.contains("New-NetFirewallRule") {
                    assert!(script.contains("PersistentStore"));
                    format!("ps create {role}")
                } else {
                    let key = [
                        ("Get-NetRoute", "routes"),
                        ("Get-NetIPAddress", "adapters"),
                        ("Get-NetFirewallProfile", "profiles"),
                        ("Get-NetTCPConnection", "publisher"),
                        ("WindowsPrincipal", "admin"),
                        ("-TracePolicyStore", "effective"),
                        ("PersistentStore", "owned"),
                    ]
                    .iter()
                    .find(|(needle, _)| script.contains(needle))
                    .unwrap()
                    .1;
                    format!("ps {key}")
                }
            } else {
                args.join(" ")
            };
        if command == format!("{PF} -a outbound-proxy/{OWNER} -N -f -") {
            self.reply(
                &format!("{PF} -a outbound-proxy/{OWNER} -s nat"),
                input.trim().replace("port 18888 ->", "port = 18888 ->"),
            );
        }
        match args {
            ["docker", "stop", id] => {
                let inspect = format!("docker inspect {id}");
                let mut container: Value =
                    serde_json::from_str(self.replies.borrow()[&inspect].as_ref().unwrap())
                        .unwrap();
                container[0]["State"]["Running"] = false.into();
                self.reply(&inspect, container);
                self.reply(&command, id);
            }
            ["/usr/bin/sudo", "--", "/usr/bin/tee", stage] => {
                self.file(stage, input);
                self.reply(&command, "");
            }
            ["/usr/bin/sudo", "--", "/bin/chmod", "0644", _] => self.reply(&command, ""),
            ["/usr/bin/sudo", "--", "/bin/mv", "-f", stage, file] => {
                let data = self.files.borrow_mut().remove(*stage).unwrap();
                self.file(file, &data);
                self.reply(&command, "");
            }
            _ => {}
        }
        if command.starts_with("docker network create --driver bridge --label io.github.ikeniborn.outbound-proxy.owner=1a613759-07d3-45ad-a65d-bb73b64c6b2b outbound-proxy-probe-") {self.reply(&command,"b".repeat(64));}
        if command.starts_with("docker run ")
            && !self.replies.borrow().contains_key(&command)
            && command.contains("--entrypoint /usr/local/bin/access-probe ")
        {
            self.reply(
                &command,
                if command.contains(" listen ") {
                    "c".repeat(64)
                } else {
                    String::new()
                },
            );
        }
        if command.starts_with("docker compose --project-name ")
            || command.starts_with("docker-compose --project-name ")
        {
            self.reply(
                &command,
                if command.ends_with(" ps -q proxy") {
                    "d".repeat(64)
                } else {
                    String::new()
                },
            );
        }
        self.calls.borrow_mut().push(Call {
            command: command.clone(),
            input: input.into(),
            env: env
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        });
        if let Some(reply) = self
            .queued
            .borrow_mut()
            .get_mut(&command)
            .and_then(|q| q.pop_front())
        {
            return reply;
        }
        self.replies
            .borrow()
            .get(&command)
            .cloned()
            .unwrap_or_else(|| {
                eprintln!("Unhandled synthetic command {command}");
                Err(DeployError("Unexpected command"))
            })
    }
    fn socket_path(&self, path: &str) -> Result<String> {
        Ok(path.into())
    }
    fn system_file(&self, path: &str) -> Result<Option<String>> {
        Ok(self.files.borrow().get(path).cloned())
    }
    fn write_unit(&self, content: Option<&str>) -> Result<()> {
        if let Some(s) = content {
            self.file(UNIT, s)
        } else {
            self.files.borrow_mut().remove(UNIT);
        }
        Ok(())
    }
    fn var(&self, key: &str) -> Option<String> {
        self.env.get(key).cloned()
    }
    fn available(&self, ip: Ipv4Addr, port: u16) -> Result<()> {
        self.run(&["bind", &format!("{ip}:{port}")], "", &[])
            .map(drop)
    }
    fn http(&self, ip: Ipv4Addr, port: u16, marker: &str) -> Result<()> {
        self.run(&["GET", &format!("{ip}:{port}"), marker], "", &[])
            .map(drop)
    }
}

#[test]
fn rejects_remote_or_unsupported_engines_before_pulling_or_creating_anything() {
    for p in [Platform::Linux, Platform::Macos, Platform::Windows] {
        let mut f = Fixture::new(p);
        f.host(p).unwrap();
        f.env.insert("DOCKER_HOST".into(), "ssh://remote".into());
        assert!(f.host(p).is_err());
        f.env.insert("DOCKER_CONTEXT".into(), "default".into());
        f.host(p).unwrap();
        f.reply(
            "docker context inspect default",
            json!([{"Endpoints":{"docker":{"Host":"npipe:////remote/pipe/docker"}}}]),
        );
        assert!(f.host(p).is_err());
        let f = Fixture::new(p);
        for (engine, os, version, security) in [
            ("Docker Desktop", "windows", "29.0.0", ""),
            ("Docker Desktop", "linux", "27.0.0", ""),
            ("Docker Desktop", "linux", "29.0.0", "name=rootless"),
        ] {
            f.reply("docker info --format {{json .}}", json!({"OSType":os,"OperatingSystem":engine,"ServerVersion":version,"SecurityOptions":[security]}));
            assert!(f.host(p).is_err());
        }
        let f = Fixture::new(p);
        f.reply("docker compose version --short", "2.33.0");
        assert!(f.host(p).is_err());
        assert!(Host::connect(&f, p, "invalid", IMAGE).is_err());
    }
}

#[test]
fn inspect_only_immutable_selection_and_never_resolve_a_moved_tag_again() {
    let f = Fixture::new(Platform::Linux);
    let host = f.host(Platform::Linux).unwrap();
    let command = format!("docker image inspect {DIGEST}");
    f.reply(&command, json!([{"Id":IMAGE,"RepoDigests":[DIGEST]}]));
    host.image(DIGEST, true).unwrap();
    let second = DIGEST.replace(&"a".repeat(64), &"b".repeat(64));
    f.reply(
        &command,
        json!([{"Id":IMAGE,"RepoDigests":[DIGEST,second]}]),
    );
    assert!(host.image(DIGEST, true).is_err());
    host.image(DIGEST, false).unwrap();
    let other = format!("sha256:{}", "b".repeat(64));
    f.reply(
        &format!("docker image inspect {IMAGE}"),
        json!([{"Id":other}]),
    );
    assert!(host.image(IMAGE, false).is_err());
    f.reply(
        &format!("docker image inspect {IMAGE}"),
        json!([{"Id":other,"Descriptor":{"digest":IMAGE}}]),
    );
    let identity = host.image(IMAGE, false).unwrap();
    assert!(identity.matches(IMAGE) && identity.matches(&other));
    assert!(!identity.matches(&format!("sha256:{}", "c".repeat(64))));
    assert!(host.image(TAG, true).is_err());
    assert!(f
        .commands()
        .iter()
        .all(|c| !c.contains("pull") && !c.contains(TAG)));
}

#[test]
fn reject_foreign_project_volume_bridge_route_or_occupied_port() {
    let f = Fixture::new(Platform::Linux);
    let host = f.host(Platform::Linux).unwrap();
    host.ownership().unwrap();
    f.reply(
        "docker volume ls --format {{.Name}}",
        "outbound-proxy-catalog",
    );
    f.reply(
        "docker volume inspect outbound-proxy-catalog",
        json!([{"Labels":{}}]),
    );
    assert!(host.ownership().is_err());
    f.reply(
        "docker volume inspect outbound-proxy-catalog",
        json!([{"Name":"outbound-proxy-catalog","Driver":"local","Labels":{"io.github.ikeniborn.outbound-proxy.owner":OWNER}}]),
    );
    f.reply(
        "docker ps -q --no-trunc --filter volume=outbound-proxy-catalog",
        "",
    );
    host.ownership().unwrap();
    f.reply(
        "docker network ls --format {{.Name}}",
        "outbound-proxy-ingress",
    );
    f.reply(
        "docker network inspect outbound-proxy-ingress",
        json!([{"Labels":{"io.github.ikeniborn.outbound-proxy.owner":"someone else"}}]),
    );
    assert!(host.ownership().is_err());
    f.reply("docker network ls --format {{.Name}}", "");
    let id = "b".repeat(64);
    f.reply(
        "docker ps -aq --no-trunc --filter label=com.docker.compose.project=outbound-proxy",
        &id,
    );
    f.reply(
        &format!("docker inspect {id}"),
        json!([{"Config":{"Labels":{}}}]),
    );
    assert!(host.ownership().is_err());
    host.routes(false).unwrap();
    f.reply(
        "ip -j -4 route show table all",
        json!([{"dst":"172.29.241.3","dev":"tun0"}]),
    );
    host.routes(false).unwrap();
    assert!(host.routes(true).is_err());
    f.reply(
        "ip -j -4 route show table all",
        json!([{"dst":"172.29.0.0/16","dev":"tun0"}]),
    );
    assert!(host.routes(false).is_err());
    f.reply("bind 127.0.0.1:18890", "");
    assert!(host.mapping(&mut local(), None).is_err());
    host.mapping(&mut local(), Some(&local())).unwrap();
    assert!(f
        .commands()
        .iter()
        .all(|c| !c.contains("create") && !c.contains("pull") && !c.contains(" down")));
}

#[test]
fn compose_overlays_never_grant_socket_or_lan_by_default_and_retain_clients() {
    for p in [Platform::Linux, Platform::Macos, Platform::Windows] {
        let f = Fixture::new(p);
        let host = f.host(p).unwrap();
        let render = |config: &Config| {
            host.compose(config, &["config", "--quiet"]).unwrap();
            let calls = f.calls.borrow();
            let call = calls.last().unwrap();
            assert!(call
                .command
                .starts_with("docker compose --project-name outbound-proxy -f "));
            assert!(call.command.ends_with("-f - config --quiet"));
            assert_eq!(call.env["OP_IMAGE"], IMAGE);
            assert_eq!(call.env["COMPOSE_DISABLE_ENV_FILE"], "1");
            serde_json::from_str::<Value>(&call.input).unwrap()
        };
        let base = render(&local());
        assert!(base["services"]["proxy"].get("ports").is_none());
        assert!(base["services"]["proxy"].get("volumes").is_none());
        assert!(base["networks"].get("clients").is_none());
        assert_eq!(
            base["volumes"]["catalog"]["labels"]["io.github.ikeniborn.outbound-proxy.owner"],
            OWNER
        );
        let overlay = render(&Config {
            port: 19999,
            clients: true,
            inventory: true,
            ..lan("eth0")
        });
        let proxy = &overlay["services"]["proxy"];
        assert_eq!(proxy["environment"]["OP_CLIENT_IP"], "172.29.241.2");
        assert_eq!(proxy["cap_add"], json!(["SETUID", "SETGID"]));
        assert_eq!(proxy["volumes"][0]["read_only"], true);
        assert_eq!(proxy["volumes"][0]["bind"]["create_host_path"], false);
        assert_eq!(overlay["networks"]["clients"]["external"], true);
        assert_eq!(proxy.get("ports").is_some(), p == Platform::Windows);
        let calls = f.calls.borrow();
        let env = &calls.last().unwrap().env;
        assert_eq!(env["OP_LAN_IP"], "192.0.2.10");
        assert_eq!(env["OP_HOST_PORT"], "19999");
        assert_eq!(
            env["OP_FORWARD_SOURCES"],
            "172.29.240.1/32,127.0.0.1/32,192.0.2.64/26"
        );
    }
}

fn probes(f: &Fixture) {
    let net = "b".repeat(64);
    let id = "c".repeat(64);
    f.reply(&format!("docker network rm {net}"), "");
    f.reply(&format!("docker port {id} 18890/tcp"), "127.0.0.1:49155");
    f.reply(
        &format!("docker inspect {id}"),
        json!([{"NetworkSettings":{"Networks":{"test":{"IPAddress":"172.17.55.2"}}}}]),
    );
    f.reply("GET 127.0.0.1:49155 loopback probe", "");
    f.reply(&format!("docker rm -f {id}"), "");
}

#[test]
fn disposable_listener_checks_gateway_and_direct_paths_before_catalog_access() {
    let f = Fixture::new(Platform::Windows);
    let host = f.host(Platform::Windows).unwrap();
    probes(&f);
    let cfg = Config {
        clients: true,
        inventory: true,
        image: DIGEST.into(),
        ..local()
    };
    host.isolation(&cfg).unwrap();
    let commands = f.commands();
    for network in ["bridge", "outbound-proxy-clients"] {
        for target in [
            "closed 49155 engine-gateway host.docker.internal",
            "closed 18890 172.17.55.2",
            "closed 18888 172.17.55.2",
        ] {
            assert!(
                commands
                    .iter()
                    .any(|cmd| cmd.contains(&format!("--network {network} "))
                        && cmd.ends_with(target))
            );
        }
    }
    for cmd in commands.iter().filter(|cmd| cmd.starts_with("docker run")) {
        assert!(cmd.contains("--pull=never") && cmd.contains("--read-only") && cmd.contains(IMAGE));
        assert!(cmd.contains("--user 10001:10001") && cmd.contains("--cap-drop ALL"));
        assert!(!cmd.contains("catalog") && !cmd.contains("docker.sock") && !cmd.contains(DIGEST));
    }
    assert!(commands[commands.len() - 2].starts_with("docker rm -f "));
    assert!(commands.last().unwrap().starts_with("docker network rm "));
    let denied = commands
        .iter()
        .find(|c| c.ends_with("closed 18890 172.17.55.2"))
        .unwrap();
    f.replies
        .borrow_mut()
        .insert(denied.clone(), Err(DeployError("exposed")));
    assert!(host.isolation(&cfg).is_err());
    let after = f.commands();
    assert!(after[after.len() - 2].starts_with("docker rm -f "));
    assert!(after.last().unwrap().starts_with("docker network rm "));
    host.live_denial(&cfg).unwrap();
    assert!(f
        .commands()
        .iter()
        .any(|cmd| cmd.contains("--network outbound-proxy-clients ")
            && cmd.contains("deny 18890")
            && cmd.contains("172.29.240.2")
            && cmd.contains("172.29.241.2")));
}

#[test]
fn clients_require_the_owned_internal_bridge_and_preserve_external_attachments() {
    let f = Fixture::new(Platform::Linux);
    let host = f.host(Platform::Linux).unwrap();
    let mut net = json!([{"Labels":{"io.github.ikeniborn.outbound-proxy.owner":"clients-v1"},"Internal":true,"Driver":"bridge","EnableIPv6":false,
        "IPAM":{"Config":[{"Subnet":"172.29.241.0/28","Gateway":"172.29.241.1","IPRange":"172.29.241.8/29"}]},
        "Containers":{"client":{"IPv4Address":"172.29.241.8/28"}}}]);
    f.reply(
        "docker network ls --format {{.Name}}",
        "outbound-proxy-clients",
    );
    f.reply("docker network inspect outbound-proxy-clients", &net);
    host.prepare_clients().unwrap();
    net[0]["Internal"] = json!(false);
    f.reply("docker network inspect outbound-proxy-clients", &net);
    assert!(host.prepare_clients().is_err());
    assert!(!f
        .commands()
        .iter()
        .any(|cmd| cmd.contains("create") || cmd.contains("disconnect") || cmd.contains(" rm ")));
}

const UNIT: &str = "/etc/systemd/system/outbound-proxy-lan.service";
const STATE: &str = "/var/lib/outbound-proxy-deployment";
const TABLE: &str = "outbound_proxy_deploy";
fn linux_fixture() -> Fixture {
    let mut f = Fixture::new(Platform::Linux);
    let pin = "a".repeat(64);
    f.env.insert("OP_INSTALLER_SHA256".into(), pin.clone());
    let cache = format!("{STATE}/installer-{pin}");
    f.reply(
        "ip -j -4 address show up",
        json!([{"ifname":"eth0","addr_info":[{"local":"192.0.2.10","prefixlen":24}]}]),
    );
    f.file("/proc/sys/net/ipv4/ip_forward", "1\n");
    f.reply("bind 192.0.2.10:18888", "");
    f.reply("nft -j list tables", json!({"nftables":[]}));
    f.reply("nft -c -f -", "");
    f.reply("nft -f -", "");
    f.reply(
        "systemctl show --property=LoadState --value outbound-proxy-lan.service",
        "not-found",
    );
    f.reply(
        "systemctl show --property=DropInPaths --value outbound-proxy-lan.service",
        "",
    );
    f.reply(
        "systemctl show --property=FragmentPath --value outbound-proxy-lan.service",
        UNIT,
    );
    f.reply("systemctl daemon-reload", "");
    f.reply("systemctl enable outbound-proxy-lan.service", "");
    f.reply(
        "systemctl is-enabled --quiet outbound-proxy-lan.service",
        "",
    );
    f.reply("systemctl disable outbound-proxy-lan.service", "");
    f.file(
        &format!("{cache}/installer.sha256"),
        &format!("{pin}  {cache}/installer\n"),
    );
    f.reply(
        &format!("/usr/bin/sha256sum --strict --check --status {cache}/installer.sha256"),
        "",
    );
    f
}

#[test]
fn linux_scopes_dnat_and_verifies_guard_and_foreign_table_before_writing() {
    let f = linux_fixture();
    let host = f.host(Platform::Linux).unwrap();
    let config = lan("eth0");
    host.mapping(&mut config.clone(), Some(&config)).unwrap();
    assert!(host.mapping(&mut lan("eth7"), Some(&config)).is_err());
    assert!(host
        .mapping(
            &mut Config {
                subnet: Some("192.0.0.0/16".into()),
                ..config.clone()
            },
            Some(&config)
        )
        .is_err());
    let live = format!(
        r#"table ip outbound_proxy_deploy {{
 comment "{OWNER}"
 chain ingress_guard {{
 type filter hook prerouting priority -300; policy accept;
 ip daddr 172.29.240.2 tcp dport {{ 18888, 18890 }} drop
 ip daddr 192.0.2.10 tcp dport 18888 iifname != "eth0" drop
 ip daddr 192.0.2.10 tcp dport 18888 ip saddr != 192.0.2.64/26 drop
 }}
 chain publish {{
 type nat hook prerouting priority -101; policy accept;
 iifname "eth0" ip saddr 192.0.2.64/26 ip daddr 192.0.2.10 tcp dport 18888 dnat to 172.29.240.2:18888
 }}
}}"#
    );
    f.reply("nft -n -y list table ip outbound_proxy_deploy", &live);
    host.linux_policy(Some(&config)).unwrap();
    let calls = f.calls.borrow();
    let writes: Vec<_> = calls
        .iter()
        .filter(|c| c.command.contains("-f -"))
        .collect();
    assert_eq!(writes.len(), 2);
    assert_eq!(writes[0].command, "nft -c -f -");
    assert_eq!(writes[1].command, "nft -f -");
    assert_eq!(writes[0].input, writes[1].input);
    assert!(writes[1]
        .input
        .contains("ip daddr 172.29.240.2 tcp dport { 18888, 18890 } drop"));
    assert!(writes[1].input.contains("iifname \"eth0\" ip saddr 192.0.2.64/26 ip daddr 192.0.2.10 tcp dport 18888 dnat to 172.29.240.2:18888"));
    drop(calls);
    f.reply(
        "nft -n -y list table ip outbound_proxy_deploy",
        live.replace("drop", "accept"),
    );
    assert!(host.linux_policy(Some(&config)).is_err());
    f.calls.borrow_mut().clear();
    let foreign = json!({"nftables":[{"table":{"family":"ip","name":TABLE,"comment":"foreign"}}]});
    f.reply("nft -j list tables", &foreign);
    f.reply("nft -j list table ip outbound_proxy_deploy", &foreign);
    assert!(host.linux_policy(None).is_err());
    assert!(host.linux_policy(Some(&config)).is_err());
    assert!(f.commands().iter().all(|c| !c.contains("-f")));
}

#[test]
fn systemd_checks_binary_before_installing_and_removes_only_marker_owned_files() {
    let f = linux_fixture();
    let host = f.host(Platform::Linux).unwrap();
    let config = lan("eth0");
    f.file(UNIT, "# foreign\n");
    assert!(host.linux_boot(Some(&config)).is_err());
    assert!(host.linux_boot(None).is_err());
    assert!(f
        .commands()
        .iter()
        .all(|c| !c.starts_with("systemctl disable")));
    f.files.borrow_mut().remove(UNIT);
    let helper = format!("{STATE}/restore-lan.py");
    f.file(&helper, "# foreign\n");
    assert!(host.linux_boot(Some(&config)).is_err());
    f.file(&helper, &format!("# outbound-proxy deployment {OWNER}\n"));
    f.reply(&format!("/bin/rm -- {helper}"), "");
    host.linux_boot(Some(&config)).unwrap();
    let unit = f.files.borrow()[UNIT].clone();
    assert!(unit.starts_with(&format!("# outbound-proxy deployment {OWNER}\n")));
    let cache = format!("{STATE}/installer-{}", "a".repeat(64));
    assert!(unit.contains(&format!(
        "ExecStartPre=/usr/bin/sha256sum --strict --check --status {cache}/installer.sha256"
    )));
    assert!(unit.contains(&format!("ExecStart={cache}/installer restore-lan")));
    assert!(unit.contains("Environment=HOME=/var/lib/outbound-proxy-deployment\n"));
    assert!(unit.contains("Environment=DOCKER_CONFIG=/var/lib/outbound-proxy-deployment/.docker\n"));
    assert!(
        unit.contains("CapabilityBoundingSet=CAP_NET_ADMIN")
            && unit.contains("NoNewPrivileges=yes")
    );
    assert!(f
        .commands()
        .iter()
        .any(|c| c == &format!("/bin/rm -- {helper}")));
    f.files.borrow_mut().remove(&helper);
    host.linux_boot(Some(&config)).unwrap();
    host.linux_boot(None).unwrap();
    host.linux_boot(None).unwrap();
    assert!(!f.files.borrow().contains_key(UNIT));
    assert_eq!(
        f.commands()
            .iter()
            .filter(|c| c.starts_with("systemctl disable"))
            .count(),
        1
    );
    f.file(
        &format!("{cache}/installer.sha256"),
        &format!("{}  {cache}/installer\n", "b".repeat(64)),
    );
    assert!(host.linux_boot(Some(&config)).is_err());
    assert!(!f.files.borrow().contains_key(UNIT));
}

#[test]
fn boot_rejects_an_unpinned_or_traversing_installer_cache() {
    let mut f = linux_fixture();
    for pin in ["", "../installer", &"A".repeat(64)] {
        f.env.insert("OP_INSTALLER_SHA256".into(), pin.into());
        assert!(f
            .host(Platform::Linux)
            .unwrap()
            .linux_boot(Some(&lan("eth0")))
            .is_err());
        assert!(!f.files.borrow().contains_key(UNIT));
    }
}

#[test]
fn pending_moved_and_unverified_restorations_leave_lan_closed() {
    let f = linux_fixture();
    let host = f.host(Platform::Linux).unwrap();
    let mut record = Deployment {
        removing: false,
        gateway_volume: None,
        owner: OWNER.into(),
        active: Some(lan("eth0")),
        previous: None,
        pending: Some(local()),
    };
    assert!(host
        .restore_boot(&record, |_, _| panic!("pending"))
        .is_err());
    record.pending = None;
    record.active = Some(lan("eth5"));
    assert!(host.restore_boot(&record, |_, _| panic!("moved")).is_err());
    record.active = Some(lan("eth0"));
    service(&f, &lan("eth0"));
    let error = host
        .restore_boot(&record, |_, _| Err(DeployError("unverified HTTPS")))
        .unwrap_err();
    assert_eq!(error.0, "unverified HTTPS");
    assert!(f.commands().iter().all(|c| c != "nft -f -"));
}

const PF: &str = "/usr/bin/sudo -- /sbin/pfctl";
const REDIRECT: &str =
    "rdr on en0 inet proto tcp from 192.0.2.64/26 to 192.0.2.10 port 18888 -> 127.0.0.1 port 18888";
const MAC_ADDR: &str = "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
    inet 127.0.0.1 netmask 0xff000000
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
    inet 192.0.2.10 netmask 0xffffff00 broadcast 192.0.2.255
    status: active";

fn mac_fixture() -> Fixture {
    let f = Fixture::new(Platform::Macos);
    f.reply("/sbin/ifconfig -a", MAC_ADDR);
    f.reply("/usr/sbin/netstat -nr -f inet","Routing tables\n\nInternet:\nDestination Gateway Flags Netif Expire\ndefault 192.0.2.1 UGScg en0\n127 localhost UCS lo0");
    f.reply(&format!("{PF} -s info"), "Status: Enabled");
    f.reply(&format!("{PF} -i en0 -v -s Interfaces"), "en0");
    f.reply(
        &format!("{PF} -s nat"),
        "rdr-anchor \"outbound-proxy/*\" all",
    );
    f.reply(&format!("{PF} -v -s Anchors"), "com.apple");
    f.reply(&format!("{PF} -a outbound-proxy/{OWNER} -N -n -f -"), "");
    f.reply(&format!("{PF} -a outbound-proxy/{OWNER} -N -f -"), "");
    f.reply("bind 192.0.2.10:18888", "");
    f
}
#[test]
fn desktop_requires_signed_in_mac_active_lan_and_effective_pf_hook() {
    let f = mac_fixture();
    let host = f.host(Platform::Macos).unwrap();
    let config = lan("en0");
    host.routes(false).unwrap();
    f.reply(
        "/usr/sbin/netstat -nr -f inet",
        "Destination Gateway Flags Netif\n172.29/16 link#13 UCS utun2",
    );
    assert!(host.routes(false).is_err());
    host.mapping(&mut config.clone(), Some(&config)).unwrap();
    f.reply(
        "/sbin/ifconfig -a",
        MAC_ADDR.replace("status: active", "status: inactive"),
    );
    assert!(host.mapping(&mut config.clone(), Some(&config)).is_err());
    f.reply("/sbin/ifconfig -a", MAC_ADDR);
    for (command, value) in [
        ("-s info", "Status: Disabled"),
        ("-i en0 -v -s Interfaces", "en0 (skip)"),
        ("-s nat", "rdr-anchor \"com.apple/*\" all"),
    ] {
        let f = mac_fixture();
        f.reply(&format!("{PF} {command}"), value);
        assert!(f
            .host(Platform::Macos)
            .unwrap()
            .mapping(&mut config.clone(), Some(&config))
            .is_err());
        assert!(!f.commands().iter().any(|c| c.contains(" -f -")));
    }
    f.reply("/usr/bin/id -u", "0");
    assert!(f.host(Platform::Macos).is_err());
}

#[test]
fn macos_only_loads_its_private_nat_anchor_and_owned_opt_in_fragment() {
    let f = mac_fixture();
    let host = f.host(Platform::Macos).unwrap();
    let config = lan("en0");
    host.mac_policy(None, &[]).unwrap();
    assert!(f.commands().iter().all(|c| !c.starts_with("/usr/bin/sudo")));
    let name = format!("outbound-proxy/{OWNER}");
    f.reply(&format!("{PF} -v -s Anchors"), &name);
    f.reply(&format!("{PF} -a {name} -s nat"), "foreign rules");
    assert!(host.mac_policy(None, &[&config]).is_err());
    assert!(f.commands().iter().all(|c| !c.contains(" -f -")));
    f.reply(&format!("{PF} -a {name} -s nat"), "");
    host.mac_policy(Some(&config), &[]).unwrap();
    let writes: Vec<_> = f
        .calls
        .borrow()
        .iter()
        .filter(|c| c.command.contains(" -f -"))
        .map(|c| (c.command.clone(), c.input.clone()))
        .collect();
    assert_eq!(
        writes,
        vec![
            (
                format!("{PF} -a {name} -N -n -f -"),
                format!("{REDIRECT}\n")
            ),
            (format!("{PF} -a {name} -N -f -"), format!("{REDIRECT}\n"))
        ]
    );
    host.mac_policy(None, &[&config]).unwrap();
    host.mac_boot(Some(&config), &[]).unwrap();
    let file = format!("/etc/pf.anchors/outbound-proxy-{OWNER}");
    f.file(&file, "# foreign\n");
    assert!(host.mac_boot(Some(&config), &[]).is_err());
    f.file(&file, &format!("# {name}\n"));
    assert!(host.mac_boot(Some(&config), &[]).is_err());
    f.file(
        "/etc/pf.conf",
        &format!("load anchor \"{name}\" from \"{file}\"\n"),
    );
    host.mac_boot(Some(&config), &[]).unwrap();
    assert_eq!(f.files.borrow()[&file], format!("# {name}\n{REDIRECT}\n"));
    host.mac_boot(None, &[&config]).unwrap();
    assert_eq!(f.files.borrow()[&file], format!("# {name}\n"));
}
#[test]
fn boot_closes_stale_lan_even_when_docker_is_not_available_and_rejects_context_drift() {
    let mut f = linux_fixture();
    installer::linux::withdraw_boot(&f, OWNER).unwrap();
    assert_eq!(f.commands(), vec!["nft -j list tables"]);
    assert!(installer::linux::withdraw_boot(&f, "foreign").is_err());
    f.env
        .insert("DOCKER_HOST".into(), "unix:///tmp/other.sock".into());
    let host = f.host(Platform::Linux).unwrap();
    assert!(host.linux_boot(Some(&lan("eth0"))).is_err());
    assert!(host.mapping(&mut lan("eth0"), Some(&local())).is_err());
}

#[test]
fn nftables_reports_singletons_without_an_explicit_prefix() {
    let f = linux_fixture();
    let host = f.host(Platform::Linux).unwrap();
    let config = Config {
        subnet: Some("192.0.2.20/32".into()),
        ..lan("eth0")
    };
    f.reply(
        "nft -n -y list table ip outbound_proxy_deploy",
        format!(
            r#"table ip outbound_proxy_deploy {{
 comment "{OWNER}"
 chain ingress_guard {{
 type filter hook prerouting priority -300; policy accept;
 ip daddr 172.29.240.2 tcp dport {{ 18888, 18890 }} drop
 ip daddr 192.0.2.10 tcp dport 18888 iifname != "eth0" drop
 ip daddr 192.0.2.10 tcp dport 18888 ip saddr != 192.0.2.20 drop
 }}
 chain publish {{
 type nat hook prerouting priority -101; policy accept;
 iifname "eth0" ip saddr 192.0.2.20 ip daddr 192.0.2.10 tcp dport 18888 dnat to 172.29.240.2:18888
 }}
}}"#
        ),
    );
    host.linux_policy(Some(&config)).unwrap();
}

fn windows_fixture() -> Fixture {
    let f = Fixture::new(Platform::Windows);
    f.reply(
        "ps routes",
        json!([{"dst":"0.0.0.0/0"},{"dst":"192.0.2.0/24"}]),
    );
    f.reply("ps admin", true);
    f.reply(
        "ps adapters",
        json!([{"name":"Ethernet","preferred":true,"physical":true,"up":true,"prefix":24}]),
    );
    f.reply(
        "ps profiles",
        json!({
            "services":["BFE","MpsSvc"],"profiles":["Domain","Private","Public"],"bypass":[]
        }),
    );
    f.reply("ps owned", json!([]));
    f.reply(
        "ps publisher",
        json!([{"name":"com.docker.backend","address":"192.0.2.10"}]),
    );
    for name in ["guard", "block", "allow"] {
        f.reply(&format!("ps create {name}"), "");
        f.reply(&format!("ps delete {name}"), "");
    }
    f.reply("ps effective", effective(true));
    f.reply("bind 192.0.2.10:18888", "");
    f.reply("GET 192.0.2.10:18888 loopback probe", "");
    let id = "c".repeat(64);
    f.reply(&format!("docker port {id} 18888/tcp"), "192.0.2.10:18888");
    f.reply(&format!("docker rm -f {id}"), "");
    f
}

fn windows_deployment(
    active: Config,
    pending: Option<Config>,
    previous: Option<Config>,
) -> (Fixture, tempfile::TempDir) {
    let mut f = windows_fixture();
    f.env.insert("OP_UTILITY_IMAGE".into(), IMAGE.into());
    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    }
    Journal::open(dir.path())
        .unwrap()
        .write(&Deployment {
            removing: false,
            gateway_volume: None,
            owner: OWNER.into(),
            active: Some(active),
            pending,
            previous,
        })
        .unwrap();
    (f, dir)
}

fn assert_windows_lan_denied(
    args: &[&str],
    active: Config,
    pending: Option<Config>,
    previous: Option<Config>,
) {
    let (f, dir) = windows_deployment(active, pending, previous);
    f.reply("ps admin", false);
    let path = dir.path().join("deployment.json");
    let before = fs::read(&path).unwrap();
    let marker = dir.path().join("restore-docker.json");
    tempfile::NamedTempFile::new_in(dir.path())
        .unwrap()
        .persist(&marker)
        .unwrap();
    fs::write(&marker, b"private preference").unwrap();
    let opts = Options::parse(args).unwrap();
    assert!(deploy::execute(&opts, &f, Platform::Windows, dir.path()).is_err());
    assert_eq!(fs::read(path).unwrap(), before);
    assert_eq!(fs::read(marker).unwrap(), b"private preference");
    let commands = f.commands();
    assert!(commands.iter().any(|c| c == "ps admin"), "{commands:?}");
    assert!(
        commands.iter().all(|c| {
            c == "ps admin"
                || c.starts_with("docker context ")
                || c.starts_with("docker info ")
                || c.starts_with("docker compose version ")
                || c.starts_with("docker image inspect ")
                || c.starts_with("docker ps ")
                || c.starts_with("docker volume ls ")
                || c.starts_with("docker network ls ")
        }),
        "{commands:?}"
    );
}

#[test]
fn windows_lan_denial_preserves_the_record_and_preference_on_remove() {
    assert_windows_lan_denied(&["remove"], lan("Ethernet"), None, None);
    assert_windows_lan_denied(&["remove"], local(), Some(lan("Ethernet")), None);
}

#[test]
fn windows_lan_denial_never_stops_a_pending_service() {
    assert_windows_lan_denied(&["reconfigure"], local(), Some(lan("Ethernet")), None);
    assert_windows_lan_denied(&["install"], lan("Ethernet"), Some(local()), None);
}

#[test]
fn windows_lan_denial_precedes_local_recovery_on_lan_entry() {
    assert_windows_lan_denied(
        &["install", "-Lan", "192.0.2.10", "-Subnet", "192.0.2.64/26"],
        local(),
        Some(local()),
        None,
    );
}

#[test]
fn windows_lan_denial_precedes_local_recovery_on_rollback() {
    assert_windows_lan_denied(&["rollback"], local(), Some(local()), Some(lan("Ethernet")));
}

#[test]
fn windows_lan_pending_status_works_without_elevation() {
    let (f, dir) = windows_deployment(local(), Some(lan("Ethernet")), None);
    f.reply("ps admin", false);
    let run = |action: Action| deploy::execute(&action.into(), &f, Platform::Windows, dir.path());
    let status = run(Action::Status).unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&status).unwrap()["recovery_required"],
        true
    );
    assert!(f
        .commands()
        .iter()
        .all(|c| c != "ps admin" && !c.ends_with(" down")));
}

#[test]
fn windows_lan_policy_failure_after_authorization_still_stops_the_publisher() {
    let (f, dir) = windows_deployment(local(), Some(lan("Ethernet")), None);
    service(&f, &lan("Ethernet"));
    f.queue("ps owned", [Err(DeployError("Policy read failed"))]);
    assert!(deploy::execute(
        &Action::Reconfigure.into(),
        &f,
        Platform::Windows,
        dir.path()
    )
    .is_err());
    let commands = f.commands();
    assert!(commands.iter().any(|c| c == "ps owned"));
    assert!(commands
        .iter()
        .any(|c| c == &format!("docker stop {}", "d".repeat(64))));
    assert!(commands.iter().all(|c| !c.starts_with("ps delete")));
    assert!(Journal::open(dir.path())
        .unwrap()
        .read()
        .unwrap()
        .pending
        .is_some());
}

#[test]
fn windows_local_removal_does_not_require_elevation_for_a_previous_lan_only() {
    let (f, dir) = windows_deployment(local(), None, Some(lan("Ethernet")));
    f.reply("ps admin", false);
    deploy::execute(&Action::Remove.into(), &f, Platform::Windows, dir.path()).unwrap();
    assert!(f.commands().iter().all(|c| c != "ps admin"));
    assert!(Journal::open(dir.path())
        .unwrap()
        .read()
        .unwrap()
        .active
        .is_none());
}

fn effective(guard: bool) -> Value {
    let mut rules = vec![];
    for suffix in ["block", "allow", "guard"] {
        if suffix == "guard" && !guard {
            continue;
        }
        let allow = suffix == "allow";
        rules.push(json!({
            "name":format!("outbound-proxy-{OWNER}-{suffix}"),"group":format!("outbound-proxy-{OWNER}"),
            "action":if allow{"Allow"}else{"Block"},"enabled":true,"primary":"OK","enforcement":"Full",
            "source":"Local","direction":"Inbound","profile":"Any","local":["192.0.2.10"],
            "remote":match suffix {"allow"=>json!(["192.0.2.64/255.255.255.192"]),"guard"=>json!(["Any"]),_=>json!(["192.0.2.128-255.255.255.255","0.0.0.0-192.0.2.63"])},
            "localPort":["18888"],"remotePort":["Any"],"protocol":"TCP",
            "alias":[if allow {"Ethernet"}else{"Any"}],"program":"Any","service":"Any"
        }));
    }
    Value::Array(rules)
}

#[test]
fn windows_requires_one_physical_adapter_and_enforcing_profiles_without_bypass() {
    let f = windows_fixture();
    let host = f.host(Platform::Windows).unwrap();
    host.routes(false).unwrap();
    f.reply("ps routes", json!([{"dst":"172.29.240.0/28"}]));
    assert!(host.routes(false).is_err());
    let cfg = lan("Ethernet");
    host.mapping(&mut cfg.clone(), None).unwrap_err();
    host.mapping(&mut cfg.clone(), Some(&cfg)).unwrap();
    for field in ["up", "physical", "preferred"] {
        let mut adapter =
            json!({"name":"Ethernet","preferred":true,"physical":true,"up":true,"prefix":24});
        adapter[field] = json!(false);
        f.reply("ps adapters", json!([adapter]));
        assert!(host.mapping(&mut cfg.clone(), Some(&cfg)).is_err());
    }
    let f = windows_fixture();
    let host = f.host(Platform::Windows).unwrap();
    let bypass = json!({"protocol":"TCP","local":["192.0.2.0/24"],"localPort":["18000-19000"]});
    f.reply("ps profiles",json!({"services":["BFE","MpsSvc"],"profiles":["Domain","Private","Public"],"bypass":[bypass]}));
    assert!(host.mapping(&mut cfg.clone(), Some(&cfg)).is_err());
    f.reply(
        "ps profiles",
        json!({"services":["BFE","MpsSvc"],"profiles":["Domain","Private"],"bypass":[]}),
    );
    assert!(host.mapping(&mut cfg.clone(), Some(&cfg)).is_err());
    assert!(!f.commands().iter().any(|c| c.starts_with("ps create")));
}

#[test]
fn windows_blocks_before_lan_binding_and_releases_only_after_effective_verification() {
    let f = windows_fixture();
    let host = f.host(Platform::Windows).unwrap();
    let cfg = lan("Ethernet");
    host.windows_stage(&cfg).unwrap();
    let cmds = f.commands();
    let find = |prefix: &str| cmds.iter().position(|c| c.starts_with(prefix)).unwrap();
    assert!(find("ps create guard") < find("ps create block"));
    assert!(find("ps create block") < find("ps create allow"));
    assert!(find("ps effective") < find("docker run"));
    assert!(find("docker run") < find("ps publisher"));
    assert!(find("ps publisher") < find("docker rm"));
    assert!(!cmds.iter().any(|c| c.starts_with("ps delete")));
    let calls = f.calls.borrow();
    let block = calls
        .iter()
        .find(|call| call.command == "ps create block")
        .unwrap();
    assert_eq!(
        block.env["OP_REMOTE"],
        "0.0.0.0-192.0.2.63,192.0.2.128-255.255.255.255"
    );
    drop(calls);
    f.reply("ps publisher", json!(["unknown"]));
    assert!(host.windows_release(&cfg).is_err());
    f.reply(
        "ps publisher",
        json!([{"name":"com.docker.backend","address":"192.0.2.10"}]),
    );
    for (field, wrong) in [
        ("enforcement", json!("LocalFirewallRulesDisallowed")),
        ("remote", json!(["0.0.0.0/0"])),
        ("alias", json!(["Any"])),
        ("service", json!("restricted")),
        ("localPort", json!(["Any"])),
        ("program", json!("app")),
    ] {
        let mut rules = effective(true);
        rules[1][field] = wrong;
        f.reply("ps effective", &rules);
        assert!(host.windows_release(&cfg).is_err(), "{field}");
    }
    assert!(f.commands().iter().all(|c| !c.starts_with("ps delete")));
    f.reply("ps effective", effective(true));
    f.reply("ps owned", effective(true));
    host.windows_release(&cfg).unwrap();
    assert!(f.commands().iter().any(|c| c == "ps delete guard"));
    host.windows_verify(&cfg, false).unwrap();
}

#[test]
fn windows_never_deletes_foreign_rules_or_unprotects_a_running_publisher() {
    let f = windows_fixture();
    let host = f.host(Platform::Windows).unwrap();
    let cfg = lan("Ethernet");
    let mut foreign = effective(true);
    foreign[1]["group"] = json!("foreign");
    f.reply("ps owned", &foreign);
    assert!(host.stop(&cfg, &[]).is_err());
    assert!(f
        .commands()
        .iter()
        .all(|c| !c.starts_with("ps delete") && !c.ends_with(" down")));
    f.reply("ps owned", effective(true));
    assert!(host.stop(&cfg, &[]).is_err());
    assert!(f.commands().iter().all(|c| !c.starts_with("ps delete")));
    f.reply("ps publisher", json!([]));
    host.stop(&cfg, &[]).unwrap();
    let commands = f.commands();
    let stopped = commands.iter().position(|c| c.ends_with(" down")).unwrap();
    let first = commands
        .iter()
        .position(|c| c.starts_with("ps delete"))
        .unwrap();
    assert!(stopped < first);
    assert_eq!(
        commands
            .iter()
            .filter(|c| c.starts_with("ps delete"))
            .count(),
        3
    );
}

#[test]
fn linux_boot_preserves_the_local_daemon_and_refuses_unsafe_or_inaccessible_paths() {
    let mut f = linux_fixture();
    f.env.insert(
        "DOCKER_HOST".into(),
        "unix:///run/private/docker.sock".into(),
    );
    let host = f.host(Platform::Linux).unwrap();
    host.mapping(&mut lan("eth0"), Some(&local())).unwrap();
    host.linux_boot(Some(&lan("eth0"))).unwrap();
    assert!(f.files.borrow()[UNIT]
        .contains("Environment=DOCKER_HOST=unix:///run/private/docker.sock\n"));
    assert!(host
        .mapping(
            &mut Config {
                inventory: true,
                clients: true,
                ..local()
            },
            Some(&local())
        )
        .is_err());
    for path in [
        "/tmp/docker.sock",
        "/home/op/socket",
        "/root/.docker/socket",
        "/run/user/1000/docker.sock",
        "/var/tmp/s",
        "/run/../home/d",
        "/run/%i",
        "/run/docker.sock\nExecStart=/bin/bad",
        "/run/bad socket",
        "/run/a\\b",
    ] {
        f.env.insert("DOCKER_HOST".into(), format!("unix://{path}"));
        let result = f
            .host(Platform::Linux)
            .and_then(|host| host.linux_boot(Some(&lan("eth0"))));
        assert!(result.is_err(), "{path}");
    }
}

fn service(f: &Fixture, config: &Config) -> Value {
    let id = "d".repeat(64);
    let mut sources = String::from("172.29.240.1/32,127.0.0.1/32");
    if let Some(subnet) = &config.subnet {
        sources.push(',');
        sources.push_str(subnet);
    }
    let container = json!([{
        "Id":id,
        "HostConfig":{"Privileged":false,"ReadonlyRootfs":true,"CapDrop":["ALL"],"SecurityOpt":["no-new-privileges:true"]},
        "Config":{"User":"10001:10001","Entrypoint":["/usr/local/bin/proxy"],"Labels":{"com.docker.compose.project":"outbound-proxy","com.docker.compose.service":"proxy","io.github.ikeniborn.outbound-proxy.owner":OWNER},
            "Env":[format!("OP_IMAGE={IMAGE}"),"OP_HOST_PORT=18888",format!("OP_LAN_IP={}",config.lan.clone().unwrap_or_default()),
            "OP_MANAGEMENT_IP=172.29.240.2","OP_FORWARD_IP=172.29.240.2","OP_MANAGEMENT_SOURCES=172.29.240.1/32,127.0.0.1/32",
            format!("OP_FORWARD_SOURCES={sources}")]},
        "Image":IMAGE,"State":{"Running":true},
        "Mounts":[{"Type":"volume","Name":"outbound-proxy-catalog","Destination":"/var/lib/outbound-proxy","RW":true}],
        "NetworkSettings":{"Networks":{"outbound-proxy-ingress":{"IPAddress":"172.29.240.2"}},
            "Ports":{"18888/tcp":[{"HostIp":"127.0.0.1","HostPort":"18888"}],"18890/tcp":[{"HostIp":"127.0.0.1","HostPort":"18890"}]}}
    }]);
    let network = json!([{"Id":"f".repeat(64),"Driver":"bridge","Internal":false,"EnableIPv6":false,
        "IPAM":{"Config":[{"Subnet":"172.29.240.0/28","Gateway":"172.29.240.1"}]},
        "Labels":{"com.docker.compose.project":"outbound-proxy","com.docker.compose.network":"ingress","io.github.ikeniborn.outbound-proxy.owner":OWNER},
        "Containers":{(id.clone()):{"IPv4Address":"172.29.240.2/28"}}}]);
    f.reply(
        "docker ps -aq --no-trunc --filter label=com.docker.compose.project=outbound-proxy",
        &id,
    );
    f.reply(
        "docker network ls --format {{.Name}}",
        "outbound-proxy-ingress",
    );
    f.reply("docker network inspect outbound-proxy-ingress", network);
    f.reply(&format!("docker inspect {id}"), &container);
    f.reply("GET 127.0.0.1:18890 outbound proxy", "");
    container
}

#[test]
fn only_the_selected_password_account_mount_can_be_writable() {
    let f = linux_fixture();
    let host = f.host(Platform::Linux).unwrap();
    let mut config = local();
    config.https = Some(
        serde_json::from_value(json!({
            "password_dir":"/srv/password","accounts_dir":"/srv/users",
            "ingress":{"mode":"standalone","bind":"192.0.2.10","password_port":8443}
        }))
        .unwrap(),
    );
    let mut live = service(&f, &config);
    live[0]["Config"]["Labels"]["traefik.enable"] = json!("false");
    live[0]["Config"]["Env"].as_array_mut().unwrap().extend([
        json!("OP_PASSWORD_DIR=/run/op-password"),
        json!("OP_PASSWORD_ACCOUNTS_DIR=/run/op-accounts"),
    ]);
    live[0]["Mounts"].as_array_mut().unwrap().extend([
        json!({"Type":"bind","Source":"/srv/password","Destination":"/run/op-password","RW":false}),
        json!({"Type":"bind","Source":"/srv/users","Destination":"/run/op-accounts","RW":true}),
    ]);
    live[0]["NetworkSettings"]["Ports"]["18444/tcp"] =
        json!([{"HostIp":"192.0.2.10","HostPort":"8443"}]);
    let inspect = format!("docker inspect {}", "d".repeat(64));
    f.reply(&inspect, &live);
    assert!(host.verify_endpoints(&config).is_ok());
    for (field, value) in [
        ("/0/Mounts/1/RW", json!(true)),
        ("/0/Mounts/2/RW", json!(false)),
        ("/0/Mounts/2/Source", json!("/srv/password")),
        ("/0/Mounts/2/Destination", json!("/run/op-password")),
        (
            "/0/Config/Env/8",
            json!("OP_PASSWORD_ACCOUNTS_DIR=/run/op-password"),
        ),
    ] {
        let mut bad = live.clone();
        *bad.pointer_mut(field).unwrap() = value;
        f.reply(&inspect, bad);
        assert!(host.verify_endpoints(&config).is_err(), "{field}");
    }
}

#[test]
fn live_identity_ports_environment_mounts_and_ingress_are_verified_before_boot_lan() {
    let f = linux_fixture();
    let host = f.host(Platform::Linux).unwrap();
    let config = lan("eth0");
    let running = service(&f, &config);
    assert_eq!(host.verify_endpoints(&config).unwrap(), "d".repeat(64));
    let record = Deployment {
        removing: false,
        gateway_volume: None,
        owner: OWNER.into(),
        active: Some(config.clone()),
        previous: None,
        pending: None,
    };
    for (field, value) in [
        ("/0/Image", json!("sha256:different")),
        ("/0/State/Running", json!(false)),
        ("/0/Mounts/0/Name", json!("foreign")),
        ("/0/Config/Env/6", json!("OP_FORWARD_SOURCES=0.0.0.0/0")),
        (
            "/0/NetworkSettings/Ports/18890~1tcp/0/HostIp",
            json!("0.0.0.0"),
        ),
        (
            "/0/NetworkSettings/Networks/outbound-proxy-ingress/IPAddress",
            json!("172.29.240.7"),
        ),
    ] {
        let mut bad = running.clone();
        *bad.pointer_mut(field).unwrap() = value;
        f.reply(&format!("docker inspect {}", "d".repeat(64)), bad);
        assert!(host
            .restore_boot(&record, |_, _| panic!("unsafe service"))
            .is_err());
    }
    assert!(f.commands().iter().all(|c| c != "nft -f -"));
}

#[test]
fn preflight_rejects_bad_canary_without_touching_the_previous_service_or_lan() {
    let f = linux_fixture();
    let host = f.host(Platform::Linux).unwrap();
    probes(&f);
    f.reply(
        &format!("docker port {} 18890/tcp", "c".repeat(64)),
        "0.0.0.0:12345",
    );
    assert!(host.preflight(&mut local(), Some(&local()), false).is_err());
    assert!(f.commands().iter().any(|c| c.ends_with(" config --quiet")));
    assert!(f
        .commands()
        .iter()
        .all(|c| c != "nft -f -" && !c.ends_with(" down") && !c.contains(" up ")));
    probes(&f);
    host.preflight(&mut local(), Some(&local()), false).unwrap();
    host.stage(&local()).unwrap();
    host.publish(&local()).unwrap();
    host.stop(&local(), &[]).unwrap();
    assert!(f.commands().iter().any(|c| c.ends_with(" down")));
    assert!(f.commands().iter().all(|c| !c.contains(" down -v")));
}

#[test]
fn bootstrap_rejects_stale_or_missing_image_selection_without_issuing_commands() {
    let mut f = Fixture::default();
    let status = Options::parse(&["status"]).unwrap();
    assert!(status.images(&f).is_err());
    f.env.insert("OP_UTILITY_IMAGE".into(), IMAGE.into());
    assert_eq!(status.images(&f).unwrap().utility, IMAGE);
    let explicit = Options::parse(&["install", "-Image", TAG]).unwrap();
    assert!(explicit.images(&f).is_err());
    f.env.insert("OP_SELECTED_IMAGE".into(), DIGEST.into());
    assert!(status.images(&f).is_err());
    let resolved = explicit.images(&f).unwrap();
    assert_eq!(resolved.selected.as_deref(), Some(DIGEST));
    assert!(resolved.from_tag);
    f.env.insert("OP_UTILITY_IMAGE".into(), TAG.into());
    assert!(explicit.images(&f).is_err());
    assert!(f.commands().is_empty());
    assert_eq!(
        Options::parse(&["-Action", "status"]).unwrap().action,
        Action::Status
    );
}

#[test]
fn desktop_compose_build_suffix_preserves_minimum_version_check() {
    let f = windows_fixture();
    f.reply("docker compose version --short", "v2.33.1-desktop.1");
    f.host(Platform::Windows).unwrap();
    f.reply("docker compose version --short", "v2.32.7-desktop.1");
    assert!(f.host(Platform::Windows).is_err());
}
#[test]
fn malformed_action_and_boot_arguments_are_rejected() {
    assert!(Options::parse(&["status", "-Action"]).is_err());
    assert!(Options::parse(&["-Action", "-Action", "status"]).is_err());
    assert!(Options::parse(&["restore-lan", "-StateDir", "other"]).is_err());
}
#[test]
fn desktop_backend_must_own_the_exact_lan_address_and_no_wildcard() {
    let f = windows_fixture();
    let host = f.host(Platform::Windows).unwrap();
    let cfg = lan("Ethernet");
    for ip in ["0.0.0.0", "::", "192.0.2.10"] {
        f.reply(
            "ps publisher",
            json!([{"name":"com.docker.backend","address":ip}]),
        );
        assert_eq!(host.publisher(&cfg).is_ok(), ip == "192.0.2.10");
    }
}

#[test]
fn pinned_endpoint_survives_context_switch_between_ownership_and_down() {
    for (platform, endpoint, standalone) in [
        (
            Platform::Macos,
            "unix:///Users/operator/.docker/run/docker.sock",
            false,
        ),
        (Platform::Macos, "unix:///var/run/docker.sock", true),
        (
            Platform::Windows,
            "npipe:////./pipe/dockerDesktopLinuxEngine",
            false,
        ),
    ] {
        let mut f = Fixture::new(platform);
        f.env.insert("DOCKER_CONTEXT".into(), "default".into());
        f.env.insert("DOCKER_HOST".into(), "ssh://untrusted".into());
        f.reply(
            "docker context inspect default",
            json!([{"Endpoints":{"docker":{"Host":endpoint}}}]),
        );
        if standalone {
            f.replies.borrow_mut().insert(
                "docker compose version --short".into(),
                Err(DeployError("Plugin absent")),
            );
            f.reply("docker-compose version --short", "2.44.0");
        }
        let host = f.host(platform).unwrap();
        host.ownership().unwrap();
        f.reply("docker context show", "other");
        f.reply(
            "docker context inspect default",
            json!([{"Endpoints":{"docker":{"Host":"ssh://untrusted"}}}]),
        );
        host.stop(&local(), &[]).unwrap();
        let calls = f.calls.borrow();
        assert!(calls[calls.len() - 2].command.ends_with(" down"));
        assert!(calls
            .last()
            .unwrap()
            .command
            .starts_with("docker ps -aq --no-trunc"));
        for call in calls.iter().filter(|c| {
            c.command.starts_with("docker") && !c.command.starts_with("docker context ")
        }) {
            assert_eq!(
                call.env.get("DOCKER_HOST").map(String::as_str),
                Some(endpoint),
                "{}",
                call.command
            );
            assert_eq!(
                call.env.get("DOCKER_CONTEXT").map(String::as_str),
                Some(""),
                "{}",
                call.command
            );
        }
    }
}

#[test]
fn windows_probes_final_rules_from_all_peers_and_verifies_guard_after_failure() {
    let cfg = Config {
        clients: true,
        ..lan("Ethernet")
    };
    let f = windows_fixture();
    f.reply("ps owned", effective(true));
    let host = f.host(Platform::Windows).unwrap();
    host.windows_release(&cfg).unwrap();
    let commands = f.commands();
    let released = commands
        .iter()
        .position(|c| c == "ps delete guard")
        .unwrap();
    let mut peers = commands[released + 1..]
        .iter()
        .filter(|c| c.ends_with("closed 18888 engine-gateway host.docker.internal 192.0.2.10"));
    assert!(peers
        .next()
        .is_some_and(|c| c.contains("--network bridge ")));
    let denied = peers
        .next()
        .filter(|c| c.contains("--network outbound-proxy-clients "))
        .unwrap();
    for restored in [true, false] {
        let f = windows_fixture();
        service(&f, &cfg);
        f.reply("ps owned", effective(true));
        f.queue(
            "ps effective",
            [true, false, restored].map(|guard| Ok(effective(guard).to_string())),
        );
        f.queue(denied, [Err(DeployError("LAN exposed"))]);
        let host = f.host(Platform::Windows).unwrap();
        assert!(host.windows_release(&cfg).is_err());
        let commands = f.commands();
        let failed = commands.iter().position(|c| c == denied).unwrap();
        let fixed = commands
            .iter()
            .position(|c| c == "ps create guard")
            .unwrap();
        assert!(fixed > failed);
        assert!(commands[fixed + 1..].iter().any(|c| c == "ps effective"));
        assert_eq!(
            commands
                .iter()
                .any(|c| c == &format!("docker stop {}", "d".repeat(64))),
            !restored
        );
        assert!(!commands[fixed..].iter().any(|c| c.starts_with("ps delete")));
    }
}

#[test]
fn windows_keeps_defender_rules_and_stops_if_guard_creation_fails_on_recovery() {
    let f = windows_fixture();
    service(&f, &lan("Ethernet"));
    f.reply("ps owned", effective(true));
    f.queue(
        "ps effective",
        [
            Ok(effective(true).to_string()),
            Err(DeployError("ActiveStore failed")),
        ],
    );
    f.queue(
        "ps create guard",
        [Err(DeployError("Failed to restore block"))],
    );
    let host = f.host(Platform::Windows).unwrap();
    assert!(host.windows_release(&lan("Ethernet")).is_err());
    let commands = f.commands();
    assert!(commands
        .iter()
        .any(|c| c == &format!("docker stop {}", "d".repeat(64))));
    assert!(!commands
        .iter()
        .any(|c| c == "ps delete allow" || c == "ps delete block"));
}

#[test]
fn macos_recovers_transient_read_failure_by_removing_only_the_confirmed_translation() {
    let f = mac_fixture();
    let host = f.host(Platform::Macos).unwrap();
    let name = format!("outbound-proxy/{OWNER}");
    let query = format!("{PF} -a {name} -s nat");
    f.reply(&format!("{PF} -v -s Anchors"), &name);
    f.queue(
        &query,
        [Ok(String::new()), Err(DeployError("Readback unavailable"))],
    );
    assert!(host.publish(&lan("en0")).is_err());
    let calls = f.calls.borrow();
    let writes: Vec<_> = calls
        .iter()
        .filter(|c| c.command == format!("{PF} -a {name} -N -f -"))
        .map(|c| c.input.clone())
        .collect();
    assert_eq!(writes, [format!("{REDIRECT}\n"), "\n".into()]);
    assert_eq!(calls.last().unwrap().command, query);
    assert!(!calls
        .iter()
        .any(|c| c.command.ends_with(" down") || c.command.starts_with("docker stop ")));
}

#[test]
fn macos_stops_its_service_on_unreadable_or_foreign_post_write_anchor_and_on_retry() {
    for unsafe_read in [
        Err(DeployError("PF read failed")),
        Ok("rdr-anchor \"foreign/*\" all".into()),
    ] {
        let f = mac_fixture();
        let host = f.host(Platform::Macos).unwrap();
        let name = format!("outbound-proxy/{OWNER}");
        let query = format!("{PF} -a {name} -s nat");
        f.reply(&format!("{PF} -v -s Anchors"), &name);
        f.queue(
            &query,
            [
                Ok(String::new()),
                unsafe_read.clone(),
                unsafe_read.clone(),
                unsafe_read,
            ],
        );
        let config = lan("en0");
        service(&f, &config);
        assert!(host.publish(&config).is_err());
        let stop = format!("docker stop {}", "d".repeat(64));
        assert_eq!(f.commands().iter().filter(|c| **c == stop).count(), 1);
        service(&f, &config);
        assert!(host.stop(&config, &[]).is_err());
        assert_eq!(f.commands().iter().filter(|c| **c == stop).count(), 2);
        let calls = f.calls.borrow();
        let writes: Vec<_> = calls
            .iter()
            .filter(|c| c.command == format!("{PF} -a {name} -N -f -"))
            .collect();
        assert_eq!(writes.len(), 1);
        assert_eq!(writes[0].input, format!("{REDIRECT}\n"));
        assert!(!calls.iter().any(|c| c.command.contains(" -F ")));
    }
}

#[test]
fn macos_does_not_stop_a_foreign_service_during_emergency_withdrawal() {
    let f = mac_fixture();
    let host = f.host(Platform::Macos).unwrap();
    let name = format!("outbound-proxy/{OWNER}");
    f.reply(&format!("{PF} -v -s Anchors"), &name);
    f.reply(&format!("{PF} -a {name} -s nat"), "other");
    let id = "e".repeat(64);
    f.reply(
        "docker ps -aq --no-trunc --filter label=com.docker.compose.project=outbound-proxy",
        &id,
    );
    f.reply(
        &format!("docker inspect {id}"),
        json!([{"Config":{"Labels":{"io.github.ikeniborn.outbound-proxy.owner":"foreign"}}}]),
    );
    assert!(host.publish(&lan("en0")).is_err());
    assert!(f
        .commands()
        .iter()
        .all(|c| !c.ends_with(" down") && !c.starts_with("docker stop ") && !c.contains(" -f -")));
}
