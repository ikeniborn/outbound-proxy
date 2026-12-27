use flate2::{write::GzEncoder, Compression};
use installer::{
    backup::{self, member_allowed},
    compose::{CATALOG, CLIENTS, INGRESS, OWNER},
    deploy,
    gateway::{CONTROL, DATA, NETWORK, RECEIPT, STATE},
    journal::Journal,
    options::Options,
    Config, DeployError, Deployment, Host, Platform, Result, Runner,
};
use serde_json::{json, Value};
use std::{
    cell::{Cell, RefCell},
    fs,
    io::Write,
    net::Ipv4Addr,
    path::Path,
};
use tempfile::TempDir;

const ID: &str = "1a613759-07d3-45ad-a65d-bb73b64c6b2b";
const OLD: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const NEW: &str = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const CID: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const PROBE_ID: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
const GENERATION: &str = "generation-0123456789abcdef0123456789abcdef";
const SECRET: &str = "private-test-value";

fn config(image: &str) -> Config {
    Config {
        image: image.into(),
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

fn state() -> Value {
    json!({
        "selected": "one","enabled":true,
        "upstreams":[{"name":"one","uri":format!("https://test:{SECRET}@proxy.invalid")}],
        "port":18888,"docker":false,"failover":false,"interval":60
    })
}

fn generation(fault: &str) -> &'static str {
    match fault {
        "normalized" => "generation-cccccccccccccccccccccccccccccccc",
        "edited" => "generation-dddddddddddddddddddddddddddddddd",
        "rotate" => "generation-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        _ => GENERATION,
    }
}

fn archive(catalog: &Value, fault: &str) -> Vec<u8> {
    use tar::EntryType::{Directory, Link, Regular, Symlink};
    let mut tar = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
    let mut member = |name: &str, kind: tar::EntryType, body: &[u8]| {
        let mut h = tar::Header::new_gnu();
        h.set_uid(if fault == "owner" { 0 } else { 10001 });
        h.set_gid(10001);
        h.set_size(body.len() as u64);
        h.set_mode(if fault == "mode" {
            0o777
        } else if kind == Directory {
            0o700
        } else {
            0o600
        });
        h.set_entry_type(kind);
        h.as_mut_bytes()[..name.len()].copy_from_slice(name.as_bytes());
        h.set_cksum();
        tar.append(&h, body).unwrap();
    };
    member("./", Directory, b"");
    let generation = generation(fault);
    let pointer = if fault == "pointer" {
        "generation-ffffffffffffffffffffffffffffffff"
    } else {
        generation
    };
    member("./current", Regular, json!(pointer).to_string().as_bytes());
    member(&format!("./{generation}/"), Directory, b"");
    if fault != "missing" {
        member(
            &format!("./{generation}/state.json"),
            Regular,
            catalog.to_string().as_bytes(),
        );
    }
    member("./operation.lock", Regular, b"");
    match fault {
        "link" => member("./extra", Symlink, b""),
        "hardlink" => member("./extra", Link, b""),
        "traversal" => member("./../unsafe", Regular, b""),
        "duplicate" => member("current", Regular, b""),
        "pending" => member("./pending", Regular, b"{}"),
        _ => {}
    }
    let mut bytes = tar.into_inner().unwrap().finish().unwrap();
    if fault == "truncated" {
        bytes.pop();
    }
    if fault == "extra" {
        bytes.push(1);
    }
    bytes
}

#[test]
fn rejects_ambiguous_or_unsafe_paths() {
    for name in [
        "",
        "..",
        "../state.json",
        "/current",
        "foo/../x",
        "a//b",
        r"a\b",
        r"C:\secret",
        "foo/./x",
    ] {
        assert!(!member_allowed(Path::new(name)), "{name}");
    }
    assert!(member_allowed(Path::new("current")));
    assert!(member_allowed(Path::new("./current")));
}

fn private_dir() -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    }
    dir
}

#[test]
fn journal_is_exclusive_and_keeps_platform_shapes() {
    let dir = private_dir();
    let journal = Journal::open(dir.path()).unwrap();
    assert!(Journal::open(dir.path()).is_err());
    let mut record = journal.read().unwrap();
    record.active = Some(config(OLD));
    journal.write(&record).unwrap();
    let path = dir.path().join("deployment.json");
    let raw: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(raw["previous"], Value::Null);
    assert_eq!(raw.get("pending").is_some(), cfg!(windows));
    assert_ne!(raw["active"].get("interface").is_some(), cfg!(windows));
    drop(journal);
    let reopened = Journal::open(dir.path()).unwrap().read().unwrap();
    assert_eq!(reopened.owner, record.owner);
    assert_eq!(reopened.active, record.active);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        for file in [path, dir.path().join("lock")] {
            assert_eq!(file.metadata().unwrap().mode() & 0o777, 0o600);
        }
    }
}

#[cfg(unix)]
#[test]
fn rejects_linked_or_broad_state_without_writing_through_it() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let dir = private_dir();
    let protected = dir.path().join("other");
    fs::write(&protected, b"unchanged").unwrap();
    let lock = dir.path().join("lock");
    symlink(&protected, &lock).unwrap();
    assert!(Journal::open(dir.path()).is_err());
    fs::remove_file(lock).unwrap();
    let journal = Journal::open(dir.path()).unwrap();
    let record = journal.read().unwrap();
    fs::hard_link(&protected, dir.path().join("deployment.json")).unwrap();
    assert!(journal.write(&record).is_err());
    assert_eq!(fs::read(protected).unwrap(), b"unchanged");
    drop(journal);
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(Journal::open(dir.path()).is_err());
}

const GID: &str = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
const BRIDGE_ID: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

struct Fixture {
    gateway_receipt: RefCell<Option<String>>,
    gateway_written: Cell<bool>,
    gateway_stopped: Cell<bool>,
    restart: Cell<bool>,
    events: RefCell<Vec<&'static str>>,
    gateway_copies: Cell<usize>,
    gateway_state: RefCell<Value>,
    dir: TempDir,
    selected: Cell<Option<&'static str>>,
    volume: Cell<bool>,
    running: RefCell<Option<Config>>,
    live: RefCell<Value>,
    failure: Cell<&'static str>,
    snapshots: Cell<usize>,
    started: RefCell<Vec<String>>,
    stops: Cell<usize>,
    emergency_stops: Cell<usize>,
    route: Cell<bool>,
    unsafe_panel: Cell<bool>,
    unit: RefCell<Option<String>>,
    table: RefCell<String>,
    hold: RefCell<String>,
    generation: Cell<&'static str>,
    docker_on: Cell<usize>,
    probed: Cell<bool>,
}
impl Fixture {
    fn new() -> Self {
        Self {
            gateway_receipt: RefCell::new(None),
            gateway_written: Cell::new(false),
            gateway_stopped: Cell::new(false),
            restart: Cell::new(false),
            events: RefCell::new(Vec::new()),
            gateway_copies: Cell::new(0),
            gateway_state: RefCell::new(gateway_state()),
            dir: private_dir(),
            selected: Cell::new(Some(NEW)),
            volume: Cell::new(true),
            running: RefCell::new(None),
            live: RefCell::new(state()),
            failure: Cell::new(""),
            snapshots: Cell::new(0),
            started: RefCell::new(Vec::new()),
            stops: Cell::new(0),
            emergency_stops: Cell::new(0),
            route: Cell::new(true),
            unsafe_panel: Cell::new(false),
            unit: RefCell::new(None),
            table: RefCell::new(String::new()),
            hold: RefCell::new(String::new()),
            generation: Cell::new(""),
            docker_on: Cell::new(0),
            probed: Cell::new(false),
        }
    }
    fn event(&self, event: &'static str) {
        self.events.borrow_mut().push(event);
        if self.failure.get() == event && (event != "gateway-status" || !self.restart.get()) {
            panic!("simulated {event} interruption");
        }
    }

    fn save(&self, active: Option<Config>, pending: Option<Config>) {
        *self.running.borrow_mut() = active.clone();
        let record = Deployment {
            removing: false,
            gateway_volume: None,
            owner: ID.into(),
            active,
            previous: None,
            pending,
        };
        Journal::open(self.dir.path())
            .unwrap()
            .write(&record)
            .unwrap();
    }
    fn record(&self) -> Deployment {
        Journal::open(self.dir.path()).unwrap().read().unwrap()
    }
    fn action(&self, args: &[&str]) -> Result<String> {
        self.selected.set(
            args.windows(2)
                .any(|p| p == ["--image", NEW])
                .then_some(NEW),
        );
        deploy::execute(
            &Options::parse(args)?,
            self,
            Platform::Linux,
            self.dir.path(),
        )
    }
    fn upgrade(&self) -> Result<String> {
        self.action(&["reconfigure", "--image", NEW, "--port", "19999"])
    }
    fn backup(&self) -> Result<()> {
        let host = Host::connect(self, Platform::Linux, ID, NEW)?;
        backup::snapshot_with(&host, "site-data", self.dir.path())
    }
    fn file(&self) -> std::path::PathBuf {
        self.dir.path().join("catalog.tar.gz")
    }
    fn cli(&self, c: &Config) -> Value {
        let mut view = self.live.borrow().clone();
        view.as_object_mut().unwrap().remove("routing");
        for entry in view["upstreams"].as_array_mut().unwrap() {
            *entry = json!({"name":entry["name"],"host":"proxy.invalid","port":443});
        }
        let mut endpoints = vec![format!("127.0.0.1:{}", c.port)];
        if let Some(ip) = &c.lan {
            endpoints.push(format!("{ip}:{}", c.port));
        }
        view["boot_enabled"] = view["enabled"].clone();
        view["running"] = view["enabled"].clone();
        view["recovery_pending"] = false.into();
        view["docker_supported"] = c.clients.into();
        view["deployment"] = json!({"image":c.image,"endpoints":endpoints});
        view["bridge"] = json!({"name":"outbound-proxy-clients","status":"unavailable"});
        if c.image == NEW {
            match self.failure.get() {
                "secret" => view["upstreams"][0]["uri"] = SECRET.into(),
                "endpoint" => view["deployment"]["endpoints"] = json!(["127.0.0.1:4040"]),
                "interval" => view["interval"] = 42.into(),
                "changed" => view["upstreams"] = json!([]),
                "pending-cli" => view["recovery_pending"] = true.into(),
                "missing-running" => {
                    view.as_object_mut().unwrap().remove("running");
                }
                "stopped" => view["running"] = false.into(),
                _ => {}
            }
        }
        view
    }
}
const FAIL: DeployError = DeployError("Synthetic host failure.");
fn var<'a>(env: &[(&str, &'a str)], key: &str) -> &'a str {
    env.iter().find(|(k, _)| *k == key).unwrap().1
}
impl Runner for Fixture {
    fn var(&self, key: &str) -> Option<String> {
        match key {
            "OP_UTILITY_IMAGE" if self.failure.get() != "no-utility" => Some(NEW.into()),
            "OP_SELECTED_IMAGE" => self.selected.get().map(str::to_string),
            "OP_INSTALLER_SHA256" => Some(CID.into()),
            _ => None,
        }
    }
    fn udp_available(&self, ip: Ipv4Addr, port: u16) -> Result<()> {
        assert_eq!(ip.to_string(), "192.0.2.10");
        assert_eq!(port, 51821);
        Ok(())
    }
    fn listener(&self, port: u16) -> Result<()> {
        assert_eq!(self.running.borrow().as_ref().unwrap().port, port);
        if self.failure.get() == "listener" {
            return Err(FAIL);
        }
        Ok(())
    }
    fn capture(
        &self,
        args: &[&str],
        env: &[(&str, &str)],
        out: &mut dyn Write,
        _limit: u64,
    ) -> Result<()> {
        assert_eq!(var(env, "DOCKER_HOST"), "unix:///var/run/docker.sock");
        let fault = self.failure.get();
        assert!(args.contains(&"--check-links"));
        if args.contains(&"10003:10003") {
            let mut state = self.gateway_state.borrow().clone();
            if args[1] == "run" {
                assert!(args.join(" ").contains("--network none"));
                assert!(args.join(" ").contains("--log-driver none"));
                assert!(args.join(" ").contains("readonly,volume-nocopy"));
                assert!(self
                    .running
                    .borrow()
                    .as_ref()
                    .is_none_or(|c| c.gateway.is_none() || self.gateway_stopped.get()));
                self.event("gateway-backup");
                self.gateway_copies.set(self.gateway_copies.get() + 1);
                if fault == "wg-digest" && self.gateway_copies.get().is_multiple_of(2) {
                    state["revision"] = 10.into();
                }
            }
            let fault = if args.join(" ").contains(STATE)
                && !self.gateway_written.get()
                && fault.is_empty()
            {
                "wg-fresh"
            } else {
                fault
            };
            out.write_all(&gateway_archive(&state, fault))?;
            return Ok(());
        }
        let mut data = self.live.borrow().clone();
        if args[1] == "run" {
            assert!(self.running.borrow().is_none());
            assert!(self.volume.get());
            assert_eq!(var(env, "DOCKER_CONTEXT"), "");
            let command = args.join(" ");
            let image = args.iter().position(|arg| *arg == NEW).unwrap();
            assert!(args[..image]
                .windows(2)
                .any(|s| s == ["--log-driver", "none"]));
            for arg in [
                "--pull=never",
                "--read-only",
                "--network none",
                "--user 10001:10001",
                "--cap-drop ALL",
                "no-new-privileges",
                "volume-nocopy",
                "readonly",
                "--numeric-owner --sort=name -czf - .",
                NEW,
            ] {
                assert!(command.contains(arg), "{arg}");
            }
            assert!(
                command.contains("src=site-data,") || command.contains(&format!("src={CATALOG},"))
            );
            self.event("catalog-backup");
            self.snapshots.set(self.snapshots.get() + 1);
            if fault == "copy" {
                return Err(FAIL);
            }
            if fault == "digest" && self.snapshots.get().is_multiple_of(2) {
                data["interval"] = 47.into();
            }
            let version = if !self.generation.get().is_empty() {
                self.generation.get()
            } else if fault == "rotate" {
                ""
            } else {
                fault
            };
            out.write_all(&archive(&data, version))?;
        } else {
            assert_eq!(args[1], "exec");
            let rotated = data["selected"] == "two" && fault != "stale-generation";
            let active_generation = if rotated {
                "rotate"
            } else {
                self.generation.get()
            };
            if args.last() == Some(&"current") {
                assert!(args.contains(&"-cf"));
                assert!(args.contains(&"10001:10001"));
                let mut tar = tar::Builder::new(out);
                let body = json!(generation(active_generation)).to_string();
                let mut h = tar::Header::new_gnu();
                h.set_uid(10001);
                h.set_gid(10001);
                h.set_size(body.len() as u64);
                h.set_mode(0o600);
                tar.append_data(&mut h, "current", body.as_bytes())?;
                tar.finish()?;
                return Ok(());
            }
            if fault == "credentials" && self.running.borrow().as_ref().unwrap().image == NEW {
                data["upstreams"][0]["uri"] = "https://test:other@proxy.invalid".into();
            }
            out.write_all(&archive(&data, active_generation))?;
            if self.started.borrow().len() >= 2
                && fault == "late-toggle"
                && (data["enabled"] == false || self.probed.get())
            {
                // A manual on/off cycle can leave identical preferences with a newer pointer.
                self.generation.set("edited");
            }
        }
        Ok(())
    }
    fn run(&self, args: &[&str], input: &str, env: &[(&str, &str)]) -> Result<String> {
        let failure = self.failure.get();
        let current = self.running.borrow().clone();
        let service = current.as_ref();
        let wg = service.and_then(|c| c.gateway.as_ref());
        let gateway_ports = json!({"51821/udp":[{"HostIp":"192.0.2.10","HostPort":"51821"}]});
        let answer = match args {
            ["docker", "context", "show"] => "default".into(),
            ["docker", "context", "inspect", "default"] => json!([{"Endpoints":{"docker":{"Host":"unix:///var/run/docker.sock"}}}]).to_string(),
            ["docker", "info", ..] => json!({"OperatingSystem":"Linux","OSType":"linux","ServerVersion":"28.3.1"}).to_string(),
            ["docker", "compose", "version", "--short"] | ["docker-compose", "version", "--short"] if failure == "no-compose" => return Err(FAIL),
            ["docker", "compose", "version", "--short"] => "2.33.1".into(),
            ["docker", "image", "inspect", id] => {
                if *id == OLD && failure == "uncached" {
                    return Err(FAIL);
                }
                if *id == NEW && failure != "legacy-rotate" {
                    json!([{"Id":id,"Config":{"Labels":{"io.github.ikeniborn.outbound-proxy.standalone-failover":"automatic"}}}]).to_string()
                } else {
                    json!([{"Id":id}]).to_string()
                }
            }
            ["docker","ps","-q","--no-trunc"] if self.gateway_stopped.get() => CID.into(),
            ["docker", "ps", "-aq", ..] | ["docker","ps","-q","--no-trunc"] => {
                if wg.is_some() {format!("{GID}\n{CID}")} else {service.map_or("", |_| CID).into()}
            }
            ["docker", "inspect","--format","{{json .NetworkSettings.Ports}}",id] => {
                if *id==GID {gateway_ports.to_string()} else {"{}".into()}
            }
            ["docker", "volume","create",..] => {
                assert_eq!(args.last(),Some(&STATE));
                let receipt=args.iter().find_map(|s|s.strip_prefix(&format!("{RECEIPT}="))).unwrap();
                assert!(self.gateway_receipt.replace(Some(receipt.into())).is_none());
                self.event("gateway-volume");
                STATE.into()
            }
            ["docker", "ps", ..] => {
                assert!(args.iter().any(|a| a.starts_with("volume=")));
                if failure == "writer" {
                    PROBE_ID.into()
                } else if args.last()==Some(&"volume=outbound-proxy-catalog") {
                    service.map_or("", |_| CID).into()
                } else if wg.is_some() {
                    if args.last()==Some(&"volume=outbound-proxy-gateway") {
                        if self.gateway_stopped.get() {String::new()} else if failure=="gateway-writer" {format!("{GID}\n{PROBE_ID}")} else {GID.into()}
                    } else {format!("{CID}\n{GID}")}
                } else {String::new()}
            }
            ["docker", "volume", "ls", ..] => {
                let mut volumes=if self.volume.get() {format!("{CATALOG}\nsite-data")} else {String::new()};
                if self.gateway_receipt.borrow().is_some() {
                    volumes.push_str(&format!("\n{STATE}\n{DATA}\n{CONTROL}"));
                }
                volumes
            }
            ["docker", "volume", "inspect", STATE | DATA | CONTROL] => {
                let receipt=self.gateway_receipt.borrow();
                json!([{"Name":args[3],"Driver":"local","Labels":{(OWNER):ID,(RECEIPT):receipt.as_ref().ok_or(FAIL)?}}]).to_string()
            }
            ["docker", "volume", "inspect", name] => {
                if !self.volume.get() {
                    return Err(FAIL);
                }
                json!([{"Name":name, "Driver":if failure == "remote" {"nfs"} else {"local"},
                    "Options":if failure == "alias" {json!({"type":"none","device":"/host","o":"bind"})} else {Value::Null},
                    "Labels":{(OWNER):ID}}]).to_string()
            }
            ["docker", "network", "ls","--no-trunc",..] => {
                if wg.is_some(){format!("{CID}\n{BRIDGE_ID}")}else{CID.into()}
            }
            ["docker","network","inspect",CID] => json!([{"Id":CID,"Name":"bridge","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.17.0.0/16"}]}}]).to_string(),
            ["docker","network","inspect",NETWORK | BRIDGE_ID] => {
                let mut members=if self.gateway_stopped.get() {json!({})} else {json!({(GID):{}})};
                if failure=="gateway-peer" {members[PROBE_ID]=json!({});}
                json!([{"Id":BRIDGE_ID,"Name":NETWORK,"Driver":"bridge","EnableIPv6":false,"Internal":false,
                  "Labels":{(OWNER):ID,"com.docker.compose.project":"outbound-proxy","com.docker.compose.network":"transport"},
                  "IPAM":{"Config":[{"Subnet":"172.29.242.0/28","Gateway":"172.29.242.1"}]},
                  "Containers":members}]).to_string()
            }
            ["docker", "network", "ls", ..] => {
                if wg.is_some() {format!("{INGRESS}\n{CLIENTS}\n{NETWORK}")}
                else if service.is_some() {
                    format!("{INGRESS}\n{CLIENTS}")
                } else {
                    CLIENTS.into()
                }
            }
            ["docker", "network", "inspect", CLIENTS] => json!([{
                "Name":CLIENTS,"Id":CID,"Driver":"bridge","EnableIPv6":false,"Internal":true,
                "Labels":{ (OWNER):"clients-v1" },
                "IPAM":{"Config":[{"Subnet":"172.29.241.0/28","Gateway":"172.29.241.1","IPRange":"172.29.241.8/29"}]}
            }])
            .to_string(),
            ["docker", "network", "inspect", INGRESS] => {
                let mut members = json!({(CID):{}});
                if matches!(failure, "peer" | "ignored-stop")
                    || (failure == "peer-after-launch" && service.is_some_and(|s| s.image == NEW)) {
                    members[PROBE_ID] = json!({});
                }
                json!([{
                "Name":INGRESS,"Id":CID,"Driver":"bridge","EnableIPv6":false,"Internal":false,
                "Labels":{
                    (OWNER):ID,
                    "com.docker.compose.project":"outbound-proxy",
                    "com.docker.compose.network":"ingress"
                },
                "IPAM":{"Config":[{"Subnet":"172.29.240.0/28","Gateway":"172.29.240.1"}]},
                "Containers":members
            }])
            .to_string()
            },
            ["docker", "network", "create", ..] => CID.into(),
            ["docker", "network", "rm", ..] | ["docker", "rm", ..] => String::new(),
            ["docker","run",..,"--entrypoint","/bin/sh",image,"-c","test -x /usr/local/bin/gateway"] => {
                let cmd=args.join(" ");
                for part in ["--network none","--user 10003:10003","--read-only","--cap-drop ALL","--log-driver none","--pull=never","no-new-privileges"] {
                    assert!(cmd.contains(part),"{part}");
                }
                assert!(!args.contains(&"--mount"));
                if *image == OLD {return Err(FAIL);}
                String::new()
            }
            ["docker","run",..] if args.last()==Some(&"provision") => {
                if args.contains(&OLD) || failure=="gateway-launch-failed" {return Err(FAIL);}
                if failure=="gateway-before-start" {panic!("interruption before gateway launch");}
                let cmd=args.join(" ");
                for part in ["--network none","--user 10003:10003","--read-only","--cap-drop ALL","--log-driver none","--entrypoint /usr/local/bin/gateway",NEW] {
                    assert!(cmd.contains(part),"{part}");
                }
                assert!(self.gateway_receipt.borrow().is_some());
                assert!(!self.gateway_written.replace(true));
                self.event("gateway-provision");
                WG_PUBLIC.into()
            }
            ["docker", "run", ..] if args.last()==Some(&"verify") => {
                let cmd=args.join(" ");
                for part in ["--network none","--user 10003:10003","--read-only","--cap-drop ALL","--log-driver none","readonly,volume-nocopy","--entrypoint /usr/local/bin/gateway"] {
                    assert!(cmd.contains(part),"{part}");
                }
                self.event("gateway-verify");
                if args.join(" ").contains(STATE) && !self.gateway_written.get() {return Err(FAIL);}
                if failure=="wg-incompatible" {return Err(FAIL);}
                if failure=="other-key" {"CwAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into()} else {WG_PUBLIC.into()}
            }
            ["docker", "run", ..] => {
                assert!(!args.contains(&"--mount"));
                if args.contains(&"listen") {
                    PROBE_ID.into()
                } else {
                    String::new()
                }
            }
            ["docker", "port", ..] => "127.0.0.1:4567".into(),
            ["docker", "inspect", PROBE_ID] => json!([{
                "NetworkSettings":{"Networks":{"probe":{"IPAddress":"172.17.10.2"}}}
            }])
            .to_string(),
            ["docker","update","--restart","unless-stopped",GID] => {
                self.restart.set(true);
                self.event("gateway-finish");
                GID.into()
            }
            ["docker", "inspect", GID] => {
                let wg=wg.unwrap();
                let mut item=json!({"Id":GID,"Image":service.unwrap().image,"State":{"Running":!self.gateway_stopped.get()},
                  "Config":{"User":"10003:10003","Entrypoint":["/usr/local/bin/gateway"],
                  "Labels":{(OWNER):ID,"com.docker.compose.project":"outbound-proxy","com.docker.compose.service":"gateway"},
                  "Env":[format!("OP_WG_ENDPOINT={}:{}",wg.endpoint,wg.port),format!("OP_WG_EXCLUDED={}",wg.excluded.join(",")),format!("OP_WG_PUBLIC_KEY={WG_PUBLIC}")]},
                  "HostConfig":{"Privileged":false,"CapDrop":["ALL"],"SecurityOpt":["no-new-privileges:true"],"ReadonlyRootfs":true,
                  "RestartPolicy":{"Name":if self.restart.get() {"unless-stopped"} else {"no"}}},
                  "NetworkSettings":{"Networks":{(NETWORK):{"IPAddress":"172.29.242.2"}},"Ports":gateway_ports},
                  "Mounts":[{"Type":"volume","Name":STATE,"Destination":"/var/lib/outbound-gateway","RW":true},
                    {"Type":"volume","Name":CONTROL,"Destination":"/run/op-control","RW":true},
                    {"Type":"volume","Name":DATA,"Destination":"/run/op-data","RW":false}]});
                if self.gateway_stopped.get() {
                    item["State"]["Status"]="exited".into();
                    item["NetworkSettings"]["Ports"]=json!({});
                    item["NetworkSettings"]["Networks"][NETWORK]=json!({"IPAddress":"","IPAMConfig":{"IPv4Address":"172.29.242.2"}});
                    item["HostConfig"]["NetworkMode"]=NETWORK.into();
                    item["HostConfig"]["PortBindings"]=gateway_ports;
                }
                match failure {
                    "stopped-binding"=>item["HostConfig"]["PortBindings"]["51821/udp"][0]["HostIp"]="0.0.0.0".into(),
                    "gateway-uid"=>item["Config"]["User"]="0:0".into(),
                    "gateway-image"=>item["Image"]=OLD.into(),
                    "gateway-role"=>item["Config"]["Labels"]["com.docker.compose.service"]="intruder".into(),
                    "gateway-alias"=>item["Mounts"][0]["Name"]=CATALOG.into(),
                    "gateway-privileged"=>item["HostConfig"]["Privileged"]=true.into(),
                    "gateway-extra"=>item["NetworkSettings"]["Ports"]["51822/udp"]=json!([{"HostIp":"0.0.0.0","HostPort":"51822"}]),
                    _=>{}
                }
                json!([item]).to_string()
            }
            ["docker", "inspect", CID] => {
                let c = service.cloned().unwrap_or_else(|| config(OLD));
                let sources = match &c.subnet {
                    Some(net) => format!("172.29.240.1/32,127.0.0.1/32,{net}"),
                    None => "172.29.240.1/32,127.0.0.1/32".to_string(),
                };
                let mut inspection = json!([{
                    "Id":CID,"Image":c.image,"State":{"Running":service.is_some()},
                    "HostConfig":{"Privileged":false,"ReadonlyRootfs":true,"CapDrop":["ALL"],"SecurityOpt":["no-new-privileges:true"]},
                    "Config":{
                        "User":"10001:10001","Entrypoint":["/usr/local/bin/proxy"],
                        "Labels":{(OWNER):ID,"com.docker.compose.project":"outbound-proxy","com.docker.compose.service":"proxy"},
                        "Env":[
                            format!("OP_IMAGE={}",c.image),
                            format!("OP_HOST_PORT={}",c.port),
                            format!("OP_LAN_IP={}",c.lan.unwrap_or_default()),
                            "OP_MANAGEMENT_IP=172.29.240.2","OP_FORWARD_IP=172.29.240.2",
                            "OP_MANAGEMENT_SOURCES=172.29.240.1/32,127.0.0.1/32",
                            format!("OP_FORWARD_SOURCES={sources}")
                        ]
                    },
                    "NetworkSettings":{
                        "Networks":{(INGRESS):{"IPAddress":"172.29.240.2"}},
                        "Ports":{
                            "18890/tcp":[{"HostIp":"127.0.0.1","HostPort":"18890"}],
                            "18888/tcp":[{"HostIp":"127.0.0.1","HostPort":c.port.to_string()}]
                        }
                    },
                    "Mounts":[{"Type":"volume","Name":CATALOG,
                        "Destination":"/var/lib/outbound-proxy","RW":true}]
                }]);
                if c.clients {
                    inspection[0]["NetworkSettings"]["Networks"][CLIENTS] = json!({"IPAddress":"172.29.241.2"});
                    inspection[0]["Config"]["Env"]
                        .as_array_mut()
                        .unwrap()
                        .extend([json!("OP_CLIENT_IP=172.29.241.2"), json!("OP_CLIENT_SUBNET=172.29.241.0/28")]);
                }
                if let Some(wg)=wg {
                    inspection[0]["Mounts"].as_array_mut().unwrap().extend([
                        json!({"Type":"volume","Name":CONTROL,"Destination":"/run/op-control","RW":false}),
                        json!({"Type":"volume","Name":DATA,"Destination":"/run/op-data","RW":true})]);
                    inspection[0]["Config"]["Env"].as_array_mut().unwrap().extend([
                        json!(format!("OP_WG_ENDPOINT={}:{}",wg.endpoint,wg.port)),
                        json!(format!("OP_WG_EXCLUDED={}",wg.excluded.join(",")))]);
                }
                let labels = &mut inspection[0]["Config"]["Labels"];
                match failure {
                    "wrong-owner" => labels[OWNER] = "foreign".into(),
                    "wrong-project" => labels["com.docker.compose.project"] = "other".into(),
                    "wrong-service" => labels["com.docker.compose.service"] = "other".into(),
                    "wrong-id" => inspection[0]["Id"] = PROBE_ID.into(),
                    _ => {}
                }
                inspection.to_string()
            }
            ["docker","stop",GID] => {
                self.gateway_stopped.set(true);
                GID.into()
            }
            ["docker", "stop", CID] => {
                assert_eq!(var(env, "DOCKER_HOST"), "unix:///var/run/docker.sock");
                self.emergency_stops.set(self.emergency_stops.get() + 1);
                if failure != "ignored-stop" {
                    self.running.borrow_mut().take();
                }
                CID.into()
            }
            ["docker", "compose", "--project-name", "outbound-proxy", "-f", _, "-f", "-", action, rest @ ..] => {
                assert!(!rest.contains(&"-v"));
                if failure == "compose-after-launch" && service.is_some_and(|s| s.image == NEW) {
                    return Err(FAIL);
                }
                match *action {
                    "config" if failure == "preflight" => return Err(FAIL),
                    "config" => String::new(),
                    "down" => {
                        if (failure == "commit" && service.is_some_and(|s| s.image == NEW))
                            || (failure=="wg-commit" && self.dir.path().join("linked-record").exists()) {
                            fs::remove_file(self.dir.path().join("linked-record")).unwrap();
                        }
                        if wg.is_some() {assert!(input.contains("OP_WG_PUBLIC_KEY"));}
                        self.stops.set(self.stops.get() + 1);
                        self.running.borrow_mut().take();
                        self.event("stop");
                        String::new()
                    }
                    "ps" if rest==["-q","gateway"] && self.gateway_stopped.get()=>String::new(),
                    "ps" if rest==["-q","gateway"]=> wg.map_or("", |_| GID).into(),
                    "ps" => service.map_or("", |_| CID).into(),
                    "up" => {
                        assert_eq!(rest, &["-d", "--pull", "never"]);
                        let mut next = config(var(env, "OP_IMAGE"));
                        if input.contains("OP_WG_PUBLIC_KEY") {
                            let overlay:Value=serde_json::from_str(input)?;
                            let g=&overlay["services"]["gateway"];
                            assert_eq!(g["restart"],"no");
                            self.restart.set(false);
                            self.gateway_stopped.set(false);
                            let mut candidate=Options::parse(&WG_REQUEST)?.candidate(None,Some(NEW))?.gateway.unwrap();
                            candidate.public_key=Some(g["environment"]["OP_WG_PUBLIC_KEY"].as_str().unwrap().into());
                            candidate.excluded=g["environment"]["OP_WG_EXCLUDED"].as_str().unwrap().split(',').map(String::from).collect();
                            next.gateway=Some(candidate);
                        }
                        next.clients = input.contains("OP_CLIENT_IP");
                        next.port = var(env, "OP_HOST_PORT").parse().unwrap();
                        let lan = var(env, "OP_LAN_IP");
                        if !lan.is_empty() {
                            next.lan = Some(lan.into());
                            next.subnet = Some("192.0.2.0/26".into());
                            next.interface = Some("eth0".into());
                        }
                        self.started.borrow_mut().push(next.image.clone());
                        if failure == "marker-cleanup" || (failure == "recovered-cleanup" && next.image == OLD) {
                            fs::create_dir(self.dir.path().join("restore-docker.json")).unwrap();
                        }
                        if failure == "start" && next.image == NEW {
                            return Err(FAIL);
                        }
                        if matches!(failure, "commit" | "recovery-commit") && next.image == NEW || failure=="wg-commit" && next.image==OLD {
                            fs::hard_link(self.dir.path().join("deployment.json"), self.dir.path().join("linked-record")).unwrap();
                        }
                        if matches!(failure, "rotate" | "legacy-rotate" | "rotate-route" | "stale-generation" | "healthy-prior" | "bad-alternate") && next.image == NEW {
                            self.live.borrow_mut()["selected"] = "two".into();
                        }
                        if !next.clients && self.live.borrow()["docker"] == true {
                            self.live.borrow_mut()["docker"] = false.into();
                            self.generation.set("normalized");
                        }
                        if failure.starts_with("profile-upgrade") && (next.port == 19999 || !next.clients && failure == "profile-upgrade-interruption") {
                            let mut live = self.live.borrow_mut();
                            live["routing"] = json!({"enabled":true,"profiles":[
                                {"name":"Default","domains":["*"],"upstreams":["one"]}
                            ]});
                            if failure == "profile-upgrade-rules" {
                                live["routing"]["profiles"][0]["domains"] = json!(["other.example"]);
                            }
                            if failure == "profile-upgrade-dns" {
                                live["routing"]["profiles"][0]["dns"] = json!({
                                    "mode":"default","provider":null,"domains":[],"block_dot":true
                                });
                            }
                            if failure == "profile-upgrade-secret" {
                                live["upstreams"][0]["uri"] = json!("https://test:changed@proxy.invalid");
                            }
                            if failure != "profile-upgrade-stale" {
                                self.generation.set("normalized");
                            }
                        }
                        *self.running.borrow_mut() = Some(next);
                        if failure == "interrupt-clients" || failure == "profile-upgrade-interruption" {
                            panic!("simulated interruption after normalization");
                        }
                        self.volume.set(true);
                        self.event("launch");
                        String::new()
                    }
                    _ => panic!("Unexpected Compose operation"),
                }
            }
            ["docker", "exec", CID, "outbound-proxy", "status"] => {
                let config = service.unwrap();
                if failure == "dead-cli" && config.image == NEW {
                    return Err(DeployError(SECRET));
                }
                self.cli(config).to_string()
            }
            ["docker", "exec", CID, "outbound-proxy", "docker", "on"] => {
                assert!(service.unwrap().clients);
                self.docker_on.set(self.docker_on.get() + 1);
                if failure == "reject-docker" {
                    return Err(FAIL);
                }
                if failure != "ignore-docker" {
                    self.live.borrow_mut()["docker"] = true.into();
                    self.generation.set("edited");
                }
                self.cli(service.unwrap()).to_string()
            }
            ["docker", "exec", CID, "outbound-proxy", "check", name] => {
                if (*name == "one" && failure != "healthy-prior" && !failure.starts_with("profile-upgrade")) || (*name == "two" && failure == "bad-alternate") {
                    return Err(FAIL);
                }
                self.cli(service.unwrap()).to_string()
            }
            ["curl", ..] if args.contains(&"https://example.com/") => {
                let c = service.unwrap();
                assert_eq!(self.live.borrow()["enabled"], true);
                if self.started.borrow().len() >= 2 {
                    self.probed.set(true);
                }
                if failure == "edit-during-probe" && self.started.borrow().len() >= 2 {
                    self.live.borrow_mut()["interval"] = 777.into();
                    self.generation.set("edited");
                }
                assert!(args.contains(&format!("http://127.0.0.1:{}", c.port).as_str()));
                assert!(args.windows(2).any(|p| p == ["--max-time", "15"]));
                if !self.route.get() || (matches!(failure, "route" | "rotate-route") && c.image == NEW) {
                    "200 502".into()
                } else {
                    "200 200".into()
                }
            }
            ["curl", ..] if args.contains(&"http://127.0.0.1:18890/api/wireguard") => {
                assert!(input.contains(&"a".repeat(43)));
                assert!(input.contains(&format!("X-CSRF-Token: {}", "b".repeat(43))));
                assert!(!args.join(" ").contains(&"b".repeat(43)));
                assert!(!args.join(" ").contains(&"a".repeat(43)));
                assert!(!self.gateway_stopped.get());
                self.event("gateway-status");
                if failure=="gateway-api" {return Err(FAIL);}
                let state=self.gateway_state.borrow();
                let mut devices=state["devices"].clone();
                for d in devices.as_array_mut().unwrap() {
                    d.as_object_mut().unwrap().remove("public");
                    d["handshake_age_secs"]=Value::Null;
                    d["tx_bytes"]=0.into();
                    d["rx_bytes"]=0.into();
                    if failure=="stale-device" {d["enabled"]=true.into();}
                    if failure=="stale-limits" {d.as_object_mut().unwrap().remove("limits");}
                }
                let forwarding = match failure {
                    "gateway-no-data" => json!(false),
                    "gateway-extra-data" => json!(true),
                    "gateway-missing-data" => Value::Null,
                    "gateway-after-restore" if self.live.borrow()["docker"] != true => json!(false),
                    "gateway-late-data" if self.events.borrow().iter().filter(|e| **e=="gateway-status").count()==1 => json!(false),
                    _ => self.live.borrow()["enabled"].clone(),
                };
                let ready = if failure.starts_with("profile-upgrade") {
                    json!(self.live.borrow()["routing"]["enabled"] == true)
                } else {
                    Value::Null
                };
                json!({"installed":true,"available":true,"forwarding":forwarding,"profile_ready":ready,"status":{"server_public":WG_PUBLIC,
                    "enabled":state["enabled"],"revision":state["revision"],"devices":devices,
                    "dns":"10.83.0.1","endpoint":"93.184.216.34:51821"}}).to_string()
            }
            ["curl", ..] if args.contains(&"http://127.0.0.1:18890/api/session") => {
                if failure == "session" && service.unwrap().image == NEW {
                    return Err(FAIL);
                }
                format!(
                    "HTTP/1.1 200 OK\r\nSet-Cookie: outbound_proxy_18890={}; \
                    Path=/api/; HttpOnly; SameSite=Strict; Max-Age=1800\r\n\r\n{}",
                    "a".repeat(43),
                    json!({"csrf":"b".repeat(43)})
                )
            }
            ["ip","-j","-4","route",..] if failure=="gateway-overlap" =>json!([{"dst":"10.83.0.4","dev":"wg0"}]).to_string(),
            ["ip","-j","-4","route",..] if failure=="gateway-contained" =>json!([{"dst":"172.29.242.1","dev":"br-ffffffffffff","scope":"host","protocol":"kernel","type":"local","table":"local"},{"dst":"192.0.2.128/25","dev":"eth0"}]).to_string(),
            ["ip","-j","-4","route",..] if failure=="gateway-wider" =>json!([{"dst":"192.0.2.0/23","dev":"eth0"}]).to_string(),
            ["ip","-j","-4","address",..] if failure=="gateway-host" =>json!([{"ifname":"eth0","flags":["UP"],"addr_info":[{"family":"inet","local":"192.0.2.10","prefixlen":24},{"family":"inet","local":"9.9.9.9","prefixlen":32}]}]).to_string(),
            ["ip", "-j", "-4", "route", ..] => json!([{"dst":"default","dev":"eth0"}]).to_string(),
            ["ip", "-j", "-4", "address", ..] => json!([{
                "ifname":"eth0","flags":["UP"],"addr_info":[{"family":"inet","local":"192.0.2.10","prefixlen":24}]
            }])
            .to_string(),
            ["nft","-j","list","tables"] if !self.hold.borrow().is_empty() => {
                let mut entries=vec![json!({"table":{"name":"outbound_proxy_gateway","family":"ip"}})];
                if !self.table.borrow().is_empty() { entries.push(json!({"table":{"name":"outbound_proxy_deploy","family":"ip"}})); }
                json!({"nftables":entries}).to_string()
            }
            ["nft","-j","list","table","ip","outbound_proxy_gateway"] => {
                let owner=if failure=="foreign-hold" {"foreign"}else{ID};
                json!({"nftables":[{"table":{"name":"outbound_proxy_gateway","family":"ip","comment":owner}}]}).to_string()
            }
            ["nft","-f","-"] if input.contains("outbound_proxy_gateway") => {
                if input.starts_with("delete table") {
                    assert_ne!(failure,"foreign-hold");
                    if wg.is_some(){assert!(self.restart.get());}
                    self.hold.borrow_mut().clear();
                } else {
                    *self.hold.borrow_mut()=input.into();
                }
                String::new()
            }
            ["nft","-n","-y","list","table","ip","outbound_proxy_gateway"] => {
                if failure=="hold-drift" {String::new()}else{self.hold.borrow().clone()}
            }
            ["nft", "-j", "list", ..] => if self.table.borrow().is_empty() {
                if failure == "unsafe-withdrawal" && service.is_some_and(|s| s.image == NEW) {
                    return Err(FAIL);
                }
                json!({"nftables":[]})
            } else {
                let owner = if failure == "foreign-table" { "foreign" } else { ID };
                json!({"nftables":[{"table":{"name":"outbound_proxy_deploy","family":"ip","comment":owner}}]})
            }
            .to_string(),
            ["nft", "-c", "-f", "-"] => String::new(),
            ["nft", "-f", "-"] => {
                if input.starts_with("delete table") {
                    assert_ne!(failure, "foreign-table");
                    if failure == "cannot-withdraw" {
                        return Err(FAIL);
                    }
                    self.table.borrow_mut().clear();
                } else {
                    if failure == "lan" && service.unwrap().image == NEW {
                        return Err(FAIL);
                    }
                    *self.table.borrow_mut() = input.into();
                }
                String::new()
            }
            ["nft", "-n", ..] if matches!(failure, "cannot-withdraw" | "foreign-table") => return Err(FAIL),
            ["nft", "-n", ..] => self.table.borrow().clone(),
            ["systemctl", "show", "--property=LoadState", ..] => "not-found".into(),
            ["systemctl", "show", "--property=FragmentPath", ..] => "/etc/systemd/system/outbound-proxy-lan.service".into(),
            ["systemctl", ..] | ["/usr/bin/sha256sum", ..] => String::new(),
            _ => panic!("Unexpected synthetic command {}", args[0]),
        };
        Ok(answer)
    }
    fn available(&self, _: Ipv4Addr, port: u16) -> Result<()> {
        if self.failure.get() == "occupied" && port == 19999 {
            return Err(FAIL);
        }
        Ok(())
    }
    fn http(&self, _: Ipv4Addr, port: u16, _: &str) -> Result<()> {
        if port == 18890
            && (self.unsafe_panel.get()
                || (matches!(
                    self.failure.get(),
                    "health"
                        | "unsafe-withdrawal"
                        | "reject-docker"
                        | "ignore-docker"
                        | "edit-during-probe"
                        | "late-toggle"
                        | "recovered-cleanup"
                ) && self.running.borrow().as_ref().unwrap().image == NEW))
        {
            return Err(FAIL);
        }
        Ok(())
    }
    fn socket_path(&self, s: &str) -> Result<String> {
        Ok(s.into())
    }
    fn system_file(&self, path: &str) -> Result<Option<String>> {
        Ok(if path.ends_with(".service") {
            self.unit.borrow().clone()
        } else if path.ends_with("installer.sha256") {
            Some(format!(
                "{CID}  /var/lib/outbound-proxy-deployment/installer-{CID}/installer\n"
            ))
        } else if path.ends_with("/ip_forward") {
            Some("1".into())
        } else {
            None
        })
    }
    fn write_unit(&self, data: Option<&str>) -> Result<()> {
        *self.unit.borrow_mut() = data.map(str::to_owned);
        Ok(())
    }
}

#[test]
fn independent_snapshots_preserve_last_good_on_corruption_or_partial_write() {
    let f = Fixture::new();
    f.backup().unwrap();
    assert_eq!(f.snapshots.get(), 2);
    let good = fs::read(f.file()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(f.file().metadata().unwrap().mode() & 0o777, 0o600);
    }
    for fault in [
        "writer",
        "copy",
        "mode",
        "owner",
        "pointer",
        "missing",
        "link",
        "hardlink",
        "traversal",
        "duplicate",
        "pending",
        "truncated",
        "extra",
        "digest",
    ] {
        f.snapshots.set(0);
        f.failure.set(fault);
        let err = f.backup().expect_err(fault);
        assert!(!format!("{err:?}").contains(SECRET));
        assert!(fs::read(f.file()).unwrap() == good);
        assert_eq!(fs::read_dir(f.dir.path()).unwrap().count(), 1);
    }
    f.failure.set("");
    f.volume.set(false);
    assert!(f.backup().is_err());
}

#[test]
fn backup_checks_the_profile_test_domain_before_replacing_the_archive() {
    let f = Fixture::new();
    f.live.borrow_mut()["routing"] = json!({"enabled":true,"profiles":[
        {"name":"work","domains":["*"],"upstreams":["one"],"check_domain":"probe.test"}
    ]});
    f.backup().unwrap();
    let good = fs::read(f.file()).unwrap();
    f.live.borrow_mut()["routing"]["profiles"][0]["check_domain"] = "https://invalid.test/".into();
    assert!(f.backup().is_err());
    assert!(fs::read(f.file()).unwrap() == good);
}

#[test]
fn invalid_committed_generation_is_rejected_without_replacing_backup() {
    let f = Fixture::new();
    f.backup().unwrap();
    let good = fs::read(f.file()).unwrap();
    for (key, value) in [
        ("selected", json!(null)),
        ("interval", json!(0)),
        ("upstreams", json!([{"name":"one","uri":"http://wrong"}])),
        ("extra", json!(1)),
    ] {
        let mut bad = state();
        bad[key] = value;
        *f.live.borrow_mut() = bad;
        assert!(f.backup().is_err(), "{key}");
        assert!(fs::read(f.file()).unwrap() == good);
    }
}

#[test]
fn failed_preflight_keeps_active_and_never_takes_backup() {
    for fault in ["uncached", "preflight", "active-route"] {
        let f = Fixture::new();
        f.save(Some(config(OLD)), None);
        f.failure.set(fault);
        f.route.set(fault != "active-route");
        assert!(f.upgrade().is_err());
        assert_eq!(f.stops.get(), 0);
        assert_eq!(f.snapshots.get(), 0);
        assert!(f.record().pending.is_none());
        assert_eq!(*f.running.borrow(), Some(config(OLD)));
    }
}

#[test]
fn cli_failure_after_panel_success_rejects_replacement() {
    for fault in ["dead-cli", "missing-running"] {
        let f = Fixture::new();
        f.save(Some(config(OLD)), None);
        f.failure.set(fault);
        let reason = f.upgrade().expect_err(fault);
        assert!(reason.0.contains("service status"));
        assert!(!reason.0.contains(SECRET));
        assert_eq!(*f.started.borrow(), [NEW, OLD]);
        assert_eq!(*f.running.borrow(), Some(config(OLD)));
        assert!(f.record().pending.is_none());
    }
}

#[test]
fn disabled_service_skips_forwarding_and_missing_listener_stops_recovery() {
    let f = Fixture::new();
    f.live.borrow_mut()["enabled"] = false.into();
    f.save(Some(config(OLD)), None);
    f.route.set(false);
    f.upgrade().unwrap();

    f.live.borrow_mut()["enabled"] = true.into();
    f.save(Some(config(OLD)), Some(config(NEW)));
    let reason = f.upgrade().unwrap_err();
    assert!(reason.0.contains("local panel restored"));
    assert_eq!(*f.running.borrow(), Some(config(OLD)));
    f.failure.set("listener");
    assert_eq!(f.upgrade().unwrap_err(), FAIL);
    assert!(f.running.borrow().is_none());
    assert_eq!(f.record().pending, Some(config(NEW)));
}

#[test]
fn rollback_preflight_preserves_the_active_service() {
    for fault in ["stale-lan", "occupied", "active-route"] {
        let f = Fixture::new();
        f.save(Some(config(NEW)), None);
        let mut prior = lan_config();
        prior.port = 19999;
        if fault == "stale-lan" {
            prior.interface = Some("eth7".into());
        }
        let mut record = f.record();
        record.previous = Some(prior);
        Journal::open(f.dir.path()).unwrap().write(&record).unwrap();
        f.route.set(fault != "active-route");
        f.failure.set(fault);
        let reason = f.action(&["rollback"]).expect_err(fault);
        if fault == "active-route" {
            assert!(reason.0.contains("before replacement"));
        }
        assert_eq!(f.stops.get(), 0);
        assert_eq!(f.snapshots.get(), 0);
        assert_eq!(*f.running.borrow(), Some(config(NEW)));
        assert!(f.record().pending.is_none());
        assert_eq!(f.record().previous, record.previous);
        assert!(f.table.borrow().is_empty());
    }
}

fn managed_rollback(target_image: &str) -> Fixture {
    let f = Fixture::new();
    let mut active = config(NEW);
    active.https = Some(
        serde_json::from_value(json!({
            "password_dir":"/srv/password", "accounts_dir":"/srv/accounts",
            "ingress":{"mode":"standalone","bind":"192.0.2.10","password_port":443}
        }))
        .unwrap(),
    );
    f.save(Some(active), None);
    let mut record = f.record();
    record.previous = Some(config(target_image));
    Journal::open(f.dir.path()).unwrap().write(&record).unwrap();
    f
}

#[test]
fn rollback_keeps_managed_settings_if_the_target_image_is_missing() {
    let f = managed_rollback(OLD);
    let active = f.record().active;
    let path = f.dir.path().join("deployment.json");
    let before = fs::read(&path).unwrap();
    f.failure.set("uncached");
    assert_eq!(f.action(&["rollback"]).unwrap_err(), FAIL);
    assert_eq!(f.stops.get(), 0);
    assert_eq!(*f.running.borrow(), active);
    assert_eq!(fs::read(path).unwrap(), before);
}

#[test]
fn rollback_to_an_image_without_https_leaves_a_readable_journal() {
    let f = managed_rollback(OLD);
    // The managed service is down. Only the original image needs to start.
    f.running.take();
    let message = f.action(&["rollback"]).unwrap();
    let restored = f.record();
    assert_eq!(restored.active, Some(config(OLD)));
    assert!(restored.pending.is_none());
    assert!(restored.previous.is_none());
    assert!(message.contains("Reinstall the newer image"));
    assert_eq!(
        f.action(&["rollback"]).unwrap_err(),
        DeployError("No previous deployment settings are recorded.")
    );
    assert_eq!(*f.running.borrow(), Some(config(OLD)));
}

#[test]
fn rollback_on_the_same_image_preserves_the_managed_configuration() {
    let f = managed_rollback(NEW);
    let managed = f.record().active;
    f.running.take();
    let message = f.action(&["rollback"]).unwrap();
    let restored = f.record();
    assert_eq!(restored.active, Some(config(NEW)));
    assert_eq!(restored.previous, managed);
    assert!(!message.contains("Reinstall the newer image"));
}

#[test]
fn failed_replacement_recovers_original_mapping_and_catalog() {
    for fault in [
        "copy",
        "digest",
        "start",
        "health",
        "session",
        "route",
        "secret",
        "pending-cli",
        "stopped",
        "endpoint",
        "changed",
        "interval",
        "credentials",
    ] {
        let f = Fixture::new();
        f.save(Some(config(OLD)), None);
        f.failure.set(fault);
        assert!(!format!("{:?}", f.upgrade().expect_err(fault)).contains(SECRET));
        assert_eq!(*f.running.borrow(), Some(config(OLD)), "{fault}");
        assert!(f.record().pending.is_none(), "{fault}");
        assert_eq!(f.record().active, Some(config(OLD)));
        assert_eq!(f.started.borrow().last().unwrap(), OLD);
        if matches!(fault, "copy" | "digest") {
            assert_eq!(f.started.borrow().len(), 1);
        }
        assert!(*f.live.borrow() == state());
    }
}

#[test]
fn rollback_uses_newer_live_edits_and_never_restores_the_archive() {
    let f = Fixture::new();
    f.save(Some(config(OLD)), None);
    f.upgrade().unwrap();
    assert_eq!(f.record().previous, Some(config(OLD)));
    assert_eq!(f.record().active.unwrap().port, 19999);
    f.live.borrow_mut()["interval"] = 777.into();
    f.action(&["rollback"]).unwrap();
    assert_eq!(f.record().active, Some(config(OLD)));
    assert_eq!(f.live.borrow()["interval"], 777);
    assert_eq!(f.running.borrow().as_ref().unwrap().image, OLD);
    assert_eq!(f.record().previous.unwrap().image, NEW);
    assert_eq!(f.snapshots.get(), 4);
}

#[test]
fn remove_when_interrupted_never_restarts_service_or_deletes_catalog() {
    let f = Fixture::new();
    f.save(Some(config(OLD)), Some(config(NEW)));
    let status = f.action(&["status"]).unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&status).unwrap()["recovery_required"],
        true
    );
    for _ in 0..2 {
        f.action(&["remove"]).unwrap();
    }
    assert!(f.started.borrow().is_empty());
    assert_eq!(f.stops.get(), 1);
    assert!(f.volume.get());
    assert!(f.record().active.is_none() && f.record().pending.is_none());
    f.action(&["install", "--image", NEW]).unwrap();
    assert_eq!(f.record().owner, ID);
}

#[test]
fn interrupted_recovery_keeps_local_panel_only_on_route_failure() {
    let f = Fixture::new();
    f.save(Some(config(OLD)), Some(config(NEW)));
    f.route.set(false);
    assert!(f.upgrade().is_err());
    assert!(f.record().pending.is_some());
    assert_eq!(*f.running.borrow(), Some(config(OLD)));
    assert!(f.table.borrow().is_empty());
    f.unsafe_panel.set(true);
    assert!(f.upgrade().is_err());
    assert!(f.running.borrow().is_none());
    assert!(f.record().pending.is_some());
    f.unsafe_panel.set(false);
    f.route.set(true);
    f.upgrade().unwrap();
    assert!(f.record().pending.is_none());
    assert_eq!(f.record().active.unwrap().image, NEW);
}

#[test]
fn failed_publication_restores_the_previous_boot_service() {
    let f = Fixture::new();
    let mut old = config(OLD);
    old.lan = Some("192.0.2.10".into());
    old.subnet = Some("192.0.2.0/26".into());
    old.interface = Some("eth0".into());
    f.save(Some(old.clone()), None);
    f.failure.set("lan");
    assert!(f.upgrade().is_err());
    assert_eq!(f.record().active, Some(old));
    assert!(f.record().pending.is_none());
    assert!(f.table.borrow().contains("192.0.2.10"));
    assert!(f
        .unit
        .borrow()
        .as_ref()
        .unwrap()
        .contains(&format!("installer-{CID}/installer restore-lan")));
}

#[test]
fn rejects_partial_records_and_invalid_configs() {
    let dir = private_dir();
    let journal = Journal::open(dir.path()).unwrap();
    journal
        .write(&Deployment {
            removing: false,
            gateway_volume: None,
            owner: ID.into(),
            active: Some(config(OLD)),
            previous: None,
            pending: None,
        })
        .unwrap();
    for data in [
        json!({"owner":ID}),
        json!({"owner":"wrong","active":null,"previous":null}),
        json!({"owner":ID,"active":{"image":"untrusted","port":18888,"clients":false,"inventory":false},"previous":null}),
    ] {
        fs::write(dir.path().join("deployment.json"), data.to_string()).unwrap();
        assert!(journal.read().is_err());
    }
}

fn lan_config() -> Config {
    let mut old = config(OLD);
    old.lan = Some("192.0.2.10".into());
    old.subnet = Some("192.0.2.0/26".into());
    old.interface = Some("eth0".into());
    old
}

#[test]
fn emergency_stop_survives_ingress_drift_and_compose_failure_after_launch() {
    for fault in ["peer-after-launch", "compose-after-launch"] {
        let f = Fixture::new();
        f.save(Some(config(OLD)), None);
        f.failure.set(fault);
        assert!(f.upgrade().is_err());
        assert!(f.running.borrow().is_none(), "{fault}");
        assert_eq!(f.emergency_stops.get(), 1);
        assert_eq!(*f.started.borrow(), [NEW]);
        assert_eq!(f.record().active, Some(config(OLD)));
        assert_eq!(f.record().pending.unwrap().image, NEW);
        assert!(f.volume.get());
    }
}

#[test]
fn boot_stops_the_owned_publisher_on_ingress_drift_or_missing_compose() {
    for fault in ["peer", "no-compose"] {
        let f = Fixture::new();
        f.save(Some(lan_config()), None);
        f.failure.set(fault);
        *f.table.borrow_mut() = "old publication".into();
        assert!(f.action(&["restore-lan"]).is_err());
        assert!(f.table.borrow().is_empty());
        assert!(f.running.borrow().is_none(), "{fault}");
        assert_eq!(f.emergency_stops.get(), 1);
        assert_eq!(f.stops.get(), 0);
    }
}

#[test]
fn boot_requires_a_verified_stop_and_never_targets_a_different_container() {
    for fault in [
        "wrong-owner",
        "wrong-project",
        "wrong-service",
        "wrong-id",
        "ignored-stop",
    ] {
        let f = Fixture::new();
        f.save(Some(lan_config()), None);
        f.failure.set(fault);
        let error = f.action(&["restore-lan"]).expect_err(fault);
        assert_eq!(*f.running.borrow(), Some(lan_config()), "{fault}");
        assert_eq!(
            f.emergency_stops.get(),
            usize::from(fault == "ignored-stop")
        );
        assert_eq!(f.stops.get(), 0);
        if fault == "ignored-stop" {
            assert!(error.0.contains("stop"));
        }
    }
}

#[test]
fn boot_stops_on_failed_nftables_readback_and_withdrawal_without_deleting_foreign_state() {
    for fault in ["cannot-withdraw", "foreign-table"] {
        let f = Fixture::new();
        f.save(Some(lan_config()), None);
        f.failure.set(fault);
        assert!(f.action(&["restore-lan"]).is_err());
        assert!(!f.table.borrow().is_empty());
        assert!(f.running.borrow().is_none(), "{fault}");
        assert_eq!(f.emergency_stops.get(), 1);
    }
}

#[test]
fn normal_status_and_preflight_refuse_ingress_drift_without_stopping_the_service() {
    let f = Fixture::new();
    f.save(Some(lan_config()), None);
    f.failure.set("peer");
    assert!(f.action(&["status"]).is_err());
    assert!(f.upgrade().is_err());
    assert_eq!(f.emergency_stops.get(), 0);
    assert_eq!(f.stops.get(), 0);
    assert_eq!(*f.running.borrow(), Some(lan_config()));
    assert!(f.record().pending.is_none());
}

#[test]
fn failed_commit_rechecks_the_prior_image_before_publication() {
    let f = Fixture::new();
    f.save(Some(lan_config()), None);
    f.failure.set("commit");
    assert!(f.upgrade().is_err());
    assert_eq!(*f.started.borrow(), [NEW, OLD]);
    assert_eq!(f.record().active, Some(lan_config()));
    assert!(f.record().pending.is_none());
    assert!(f.table.borrow().contains("18888"));
    assert!(!f.table.borrow().contains("19999"));
}

#[test]
fn recovery_commit_failure_keeps_lan_closed_and_pending_recoverable() {
    let f = Fixture::new();
    f.save(Some(lan_config()), None);
    f.failure.set("recovery-commit");
    assert!(f.upgrade().is_err());
    fs::remove_file(f.dir.path().join("linked-record")).unwrap();
    assert!(f.record().pending.is_some());
    assert!(f.table.borrow().is_empty());
    assert!(f.unit.borrow().is_none());
    f.failure.set("");
    f.upgrade().unwrap();
    assert_eq!(f.record().active.unwrap().image, NEW);
}

#[test]
fn boot_withdraws_before_docker_and_honors_pending() {
    for fault in ["no-utility", "pending", "ok"] {
        let f = Fixture::new();
        f.save(
            Some(lan_config()),
            (fault == "pending").then_some(config(NEW)),
        );
        f.failure.set(fault);
        *f.table.borrow_mut() = "old publication".into();
        assert_eq!(f.action(&["restore-lan"]).is_ok(), fault == "ok");
        assert_eq!(f.table.borrow().is_empty(), fault != "ok");
        assert!(f.started.borrow().is_empty());
    }
}

#[test]
fn only_a_verified_new_failover_generation_can_change_selection() {
    for (enabled, fault, pass) in [
        (true, "rotate", true),
        (false, "rotate", true),
        (false, "legacy-rotate", false),
        (false, "healthy-prior", false),
        (false, "bad-alternate", false),
        (false, "stale-generation", false),
        (true, "healthy-prior", false),
        (true, "bad-alternate", false),
        (true, "stale-generation", false),
    ] {
        let f = Fixture::new();
        f.save(Some(config(OLD)), None);
        f.live.borrow_mut()["failover"] = enabled.into();
        f.live.borrow_mut()["upstreams"]
            .as_array_mut()
            .unwrap()
            .push(json!({"name":"two","uri":"https://other:secret@proxy.invalid"}));
        f.failure.set(fault);
        assert_eq!(f.upgrade().is_ok(), pass, "{fault}");
        assert_eq!(
            f.record().active.unwrap().image,
            if pass { NEW } else { OLD }
        );
        if pass {
            assert!(f.record().pending.is_none());
            assert_eq!(f.running.borrow().as_ref().unwrap().image, NEW);
            assert_eq!(f.live.borrow()["failover"], enabled);
        } else {
            assert!(f.table.borrow().is_empty());
        }
    }
}

#[test]
fn automatic_rotation_survives_recovery_but_never_overrides_profiles_or_disabled_forwarding() {
    for case in ["recovery", "profile", "disabled"] {
        let f = Fixture::new();
        f.save(Some(config(OLD)), None);
        f.live.borrow_mut()["upstreams"]
            .as_array_mut()
            .unwrap()
            .push(json!({"name":"two","uri":"https://other:secret@proxy.invalid"}));
        match case {
            "profile" => {
                f.live.borrow_mut()["routing"] = json!({"enabled":true,"profiles":[
                    {"name":"office","upstreams":["one","two"],"domains":["*"]}
                ]})
            }
            "disabled" => f.live.borrow_mut()["enabled"] = false.into(),
            _ => {}
        }
        f.failure.set(if case == "recovery" {
            "rotate-route"
        } else {
            "rotate"
        });
        assert!(f.upgrade().is_err(), "{case}");
        assert_eq!(f.live.borrow()["selected"], "two");
        assert_eq!(f.live.borrow()["failover"], false);
        assert_eq!(f.record().active.unwrap().image, OLD);
        if case == "recovery" {
            assert!(f.record().pending.is_none());
            assert_eq!(f.running.borrow().as_ref().unwrap().image, OLD);
        } else {
            assert!(f.record().pending.is_some());
            assert!(f.running.borrow().is_none());
        }
    }
}

#[test]
fn cached_install_inherits_active_image_and_settings_with_or_without_overrides() {
    let f = client_fixture();
    let summary = f.action(&["install", "--port", "18988"]).unwrap();
    assert!(summary.contains("127.0.0.1:18988"));
    let expected = Config {
        port: 18988,
        ..with_clients()
    };
    assert_eq!(f.record().previous, Some(with_clients()));
    assert_eq!(f.record().active.as_ref(), Some(&expected));
    f.action(&["-Action", "install"]).unwrap();
    assert_eq!(*f.running.borrow(), Some(expected));
    assert_eq!(f.record().previous, Some(with_clients()));
    assert_eq!(f.live.borrow()["docker"], true);
    assert_eq!(f.snapshots.get(), 4);
}

#[test]
fn cached_install_recovers_pending_before_resolving_the_image() {
    let f = Fixture::new();
    f.save(None, Some(config(NEW)));
    assert!(f.action(&["install"]).is_err());
    assert!(f.record().pending.is_none());
    assert_eq!(f.stops.get(), 1);
    assert!(f.started.borrow().is_empty());

    f.save(Some(config(OLD)), Some(config(NEW)));
    f.action(&["install"]).unwrap();
    assert_eq!(*f.started.borrow(), [OLD, OLD]);
    assert_eq!(f.record().active, Some(config(OLD)));
    assert!(f.record().pending.is_none());
}

#[test]
fn fresh_install_requires_an_image_and_never_takes_an_empty_backup() {
    let f = Fixture::new();
    f.volume.set(false);
    f.save(None, None);
    assert!(f.action(&["install"]).is_err());
    assert!(f.action(&["reconfigure", "--image", NEW]).is_err());
    f.live.borrow_mut()["enabled"] = false.into();
    f.route.set(false);
    let summary = f.action(&["install", "--image", NEW]).unwrap();
    assert!(!summary.contains(SECRET));
    assert!(summary.contains("127.0.0.1:18888"));
    assert_eq!(f.snapshots.get(), 0);
    assert!(f.record().previous.is_none());
    assert_eq!(f.record().active, Some(config(NEW)));
}

#[cfg(unix)]
#[test]
fn only_locked_operations_remove_private_owned_staging_after_an_interruption() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let f = Fixture::new();
    let interrupted = f.dir.path().join(format!(".outbound-proxy-stage-{ID}"));
    let other = f.dir.path().join(".outbound-proxy-stage-unrelated");
    let link = f
        .dir
        .path()
        .join(".outbound-proxy-stage-bbbbbbbb-bbbb-4bbb-bbbb-bbbbbbbbbbbb");
    let broad = f
        .dir
        .path()
        .join(".outbound-proxy-stage-cccccccc-cccc-4ccc-cccc-cccccccccccc");
    fs::write(&interrupted, b"interrupted").unwrap();
    fs::set_permissions(&interrupted, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&other, b"other").unwrap();
    fs::set_permissions(&other, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&broad, b"broad").unwrap();
    fs::set_permissions(&broad, fs::Permissions::from_mode(0o644)).unwrap();
    symlink(&other, &link).unwrap();
    f.backup().unwrap();
    assert!(interrupted.exists());
    let _locked = Journal::open(f.dir.path()).unwrap();
    assert!(!interrupted.exists());
    assert!(other.exists() && broad.exists() && link.is_symlink() && f.file().exists());
}

#[cfg(unix)]
#[test]
fn untrusted_saved_interface_is_rejected_before_rendering_status() {
    let dir = private_dir();
    let mut invalid = lan_config();
    invalid.interface = Some("https://user:secret@invalid".into());
    let record = Deployment {
        removing: false,
        gateway_volume: None,
        owner: ID.into(),
        active: Some(invalid),
        previous: None,
        pending: None,
    };
    let journal = Journal::open(dir.path()).unwrap();
    assert!(journal.write(&record).is_err());
}

#[test]
fn unsafe_panel_stops_even_when_policy_withdrawal_fails() {
    let f = Fixture::new();
    f.save(Some(config(OLD)), None);
    f.failure.set("unsafe-withdrawal");
    assert!(f.upgrade().is_err());
    assert_eq!(*f.started.borrow(), [NEW]);
    assert!(f.running.borrow().is_none());
    assert!(f.record().pending.is_some());
}

#[test]
fn boot_stops_unsafe_management_but_keeps_verified_local_access_when_route_fails() {
    for fault in ["pending", "route", "panel", "session"] {
        let f = Fixture::new();
        let mut active = lan_config();
        active.image = NEW.into();
        f.save(Some(active), (fault == "pending").then_some(config(OLD)));
        f.failure.set(fault);
        f.unsafe_panel.set(fault == "panel");
        assert!(f.action(&["restore-lan"]).is_err());
        assert_eq!(
            f.running.borrow().is_none(),
            matches!(fault, "panel" | "session"),
            "{fault}"
        );
        assert!(f.table.borrow().is_empty());
    }
}

fn with_clients() -> Config {
    Config {
        clients: true,
        ..config(OLD)
    }
}
fn client_fixture() -> Fixture {
    let f = Fixture::new();
    f.save(Some(with_clients()), None);
    f.live.borrow_mut()["docker"] = true.into();
    f
}
const DISCONNECT: [&str; 4] = ["reconfigure", "--image", NEW, "--no-clients"];

#[test]
fn committed_rollback_and_completed_recovery_report_cleanup_separately() {
    for fault in ["marker-cleanup", "recovered-cleanup"] {
        let f = Fixture::new();
        f.save(Some(config(OLD)), None);
        f.upgrade().unwrap();
        f.failure.set(fault);
        let error = if fault == "marker-cleanup" {
            f.action(&["rollback"]).unwrap_err()
        } else {
            f.save(Some(config(OLD)), None);
            f.upgrade().unwrap_err()
        };
        assert!(error.0.contains("applied"), "{error}");
        assert!(error.0.contains("status"));
        assert_eq!(f.record().active.unwrap().image, OLD);
        assert_eq!(f.running.borrow().as_ref().unwrap().image, OLD);
        assert!(f.record().pending.is_none());
    }
}

#[test]
fn late_docker_toggle_blocks_repair_even_when_forwarding_is_disabled() {
    for enabled in [true, false] {
        let f = client_fixture();
        f.live.borrow_mut()["enabled"] = enabled.into();
        f.failure.set("late-toggle");
        assert!(f.action(&DISCONNECT).is_err());
        assert_eq!(f.docker_on.get(), 0, "enabled={enabled}");
        assert_eq!(f.live.borrow()["docker"], false);
        assert!(f.record().pending.is_some());
        f.failure.set("");
        f.action(&["reconfigure"]).unwrap();
        assert_eq!(f.docker_on.get(), 0);
        assert_eq!(f.live.borrow()["docker"], false);
    }
}

#[test]
fn failed_client_removal_restores_docker_via_the_verified_old_service() {
    let f = client_fixture();
    f.failure.set("health");
    assert!(f.action(&DISCONNECT).is_err());
    assert_eq!(*f.started.borrow(), [NEW, OLD]);
    assert_eq!(f.docker_on.get(), 1);
    assert_eq!(f.live.borrow()["docker"], true);
    assert_eq!(*f.running.borrow(), Some(with_clients()));
    assert!(f.record().pending.is_none());
}

#[test]
fn interrupted_client_removal_preserves_subsequent_edits_and_rejects_stale_backups() {
    for newer in [false, true] {
        let f = client_fixture();
        f.failure.set("interrupt-clients");
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f.action(&DISCONNECT)))
                .is_err()
        );
        assert_eq!(f.live.borrow()["docker"], false);
        assert!(f.record().pending.is_some());
        if newer {
            f.generation.set("edited");
            f.live.borrow_mut()["interval"] = 777.into();
        }
        f.failure.set("");
        f.action(&["reconfigure"]).unwrap();
        assert_eq!(f.live.borrow()["docker"], !newer);
        assert_eq!(f.live.borrow()["interval"], if newer { 777 } else { 60 });
        assert_eq!(f.docker_on.get(), usize::from(!newer));
        assert!(f.record().pending.is_none());
    }
    let f = client_fixture();
    f.action(&DISCONNECT).unwrap();
    assert!(f.file().exists());
    f.save(Some(with_clients()), Some(config(NEW)));
    f.action(&["reconfigure"]).unwrap();
    assert_eq!(f.live.borrow()["docker"], false);
    assert_eq!(f.docker_on.get(), 0);
}

#[test]
fn failed_cli_repair_stays_pending_and_never_undoes_a_later_manual_off() {
    for failure in ["reject-docker", "ignore-docker"] {
        let f = client_fixture();
        f.failure.set(failure);
        assert!(f.action(&DISCONNECT).is_err());
        assert_eq!(f.docker_on.get(), 1);
        assert!(f.record().pending.is_some());
        assert!(f.running.borrow().is_none());
        f.failure.set("");
        f.generation.set("edited");
        f.action(&["reconfigure"]).unwrap();
        assert_eq!(f.docker_on.get(), 1);
        assert_eq!(f.live.borrow()["docker"], false);
    }
}

#[test]
fn edit_racing_the_route_probe_blocks_automatic_docker_repair() {
    let f = client_fixture();
    f.failure.set("edit-during-probe");
    assert!(f.action(&DISCONNECT).is_err());
    assert_eq!(f.docker_on.get(), 0);
    assert_eq!(f.live.borrow()["docker"], false);
    assert_eq!(f.live.borrow()["interval"], 777);
    assert!(f.record().pending.is_some());
    f.failure.set("");
    f.action(&["reconfigure"]).unwrap();
    assert_eq!(f.docker_on.get(), 0);
    assert_eq!(f.live.borrow()["interval"], 777);
}

#[test]
fn pending_remove_discards_private_client_recovery_before_reinstall() {
    let f = client_fixture();
    f.failure.set("reject-docker");
    assert!(f.action(&DISCONNECT).is_err());
    let marker = f.dir.path().join("restore-docker.json");
    assert!(marker.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(marker.metadata().unwrap().mode() & 0o777, 0o600);
    }
    assert!(!fs::read_to_string(&marker).unwrap().contains(SECRET));
    f.failure.set("");
    f.action(&["remove"]).unwrap();
    assert!(!marker.exists());
    f.action(&["install", "--image", NEW, "--clients"]).unwrap();
    assert_eq!(f.docker_on.get(), 1);
    assert_eq!(f.live.borrow()["docker"], false);
}

const WG_PUBLIC: &str = "CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const WG_REQUEST: [&str; 8] = [
    "install",
    "--image",
    NEW,
    "--wireguard",
    "--wg-bind",
    "192.0.2.10",
    "--wg-endpoint",
    "93.184.216.34",
];

#[test]
fn gateway_rolls_back_to_proxy_only_and_reattaches_the_retained_identity() {
    let f = Fixture::new();
    f.save(Some(config(OLD)), None);
    f.action(&WG_REQUEST).unwrap();
    let gateway = f.record().active.unwrap().gateway.unwrap();
    assert_eq!(gateway.public_key.as_deref(), Some(WG_PUBLIC));
    f.action(&["rollback"]).unwrap();
    assert_eq!(*f.running.borrow(), Some(config(OLD)));
    f.action(&["rollback"]).unwrap();
    f.action(&["reconfigure", "--no-wireguard"]).unwrap();
    assert!(f.record().active.unwrap().gateway.is_none());
    f.action(&WG_REQUEST).unwrap();
    f.action(&["remove"]).unwrap();
    assert!(f.record().active.is_none());
    f.action(&WG_REQUEST).unwrap();
    assert_eq!(f.record().active.unwrap().gateway.unwrap(), gateway);
}

#[test]
fn catalog_aliases_and_foreign_writers_are_refused_before_interruption() {
    for fault in ["alias", "writer", "remote"] {
        let f = Fixture::new();
        f.save(Some(config(OLD)), None);
        f.failure.set(fault);
        assert!(f.upgrade().is_err(), "{fault}");
        assert_eq!(f.stops.get(), 0, "{fault}");
        assert!(f.record().pending.is_none());
    }
}

fn gateway_state() -> Value {
    json!({"version":1,"private":vec![11;32],"revision":0,"enabled":false,"last_id":0,"devices":[]})
}

fn gateway_archive(state: &Value, fault: &str) -> Vec<u8> {
    use tar::EntryType::{Directory, Link, Regular, Symlink};
    let mut tar = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
    let mut member = |path: &str, ty: tar::EntryType, body: &[u8]| {
        let mut h = tar::Header::new_gnu();
        h.set_uid(match fault {
            "wg-owner" => 10001,
            "wg-fresh" => 0,
            _ => 10003,
        });
        h.set_gid(if fault == "wg-fresh" { 0 } else { 10003 });
        h.set_size(body.len() as u64);
        h.set_mode(if fault == "wg-fresh" {
            0o755
        } else if fault == "wg-mode" {
            0o644
        } else if ty == Directory {
            0o700
        } else {
            0o600
        });
        h.set_entry_type(ty);
        h.as_mut_bytes()[..path.len()].copy_from_slice(path.as_bytes());
        h.set_cksum();
        tar.append(&h, body).unwrap();
    };
    member("./", Directory, b"");
    if fault == "wg-dotfile" {
        member("./.state.tmp", Regular, b"partial");
    } else if !matches!(fault, "wg-empty" | "wg-fresh") {
        member(
            "./state.json",
            match fault {
                "wg-link" => Symlink,
                "wg-hardlink" => Link,
                _ => Regular,
            },
            state.to_string().as_bytes(),
        );
    }
    match fault {
        "wg-extra" => member("./other", Regular, b""),
        "wg-dup" => member("./state.json", Regular, b""),
        _ => {}
    }
    let mut bytes = tar.into_inner().unwrap().finish().unwrap();
    if fault == "wg-truncated" {
        bytes.pop();
    }
    if fault == "wg-trailing" {
        bytes.push(1);
    }
    bytes
}

#[test]
fn gateway_snapshots_validate_stopped_private_state_before_replacing_the_backup() {
    let f = Fixture::new();
    let host = Host::connect(&f, Platform::Linux, ID, NEW).unwrap();
    let snapshot = || installer::gateway_backup::snapshot_with(&host, "site-gateway", f.dir.path());
    snapshot().unwrap();
    let path = f.dir.path().join("gateway.tar.gz");
    let good = fs::read(&path).unwrap();
    for failure in [
        "writer",
        "remote",
        "alias",
        "wg-owner",
        "wg-mode",
        "wg-empty",
        "wg-link",
        "wg-hardlink",
        "wg-extra",
        "wg-dup",
        "wg-truncated",
        "wg-trailing",
        "wg-digest",
        "wg-incompatible",
    ] {
        f.failure.set(failure);
        f.gateway_copies.set(0);
        snapshot().expect_err(failure);
        assert!(fs::read(&path).unwrap() == good);
        assert_eq!(fs::read_dir(f.dir.path()).unwrap().count(), 1);
    }
}

fn deployed_gateway() -> Fixture {
    let f = Fixture::new();
    f.save(Some(config(OLD)), None);
    f.action(&WG_REQUEST).unwrap();
    assert_eq!(
        *f.events.borrow(),
        [
            "gateway-volume",
            "gateway-provision",
            "gateway-backup",
            "stop",
            "catalog-backup",
            "catalog-backup",
            "gateway-backup",
            "gateway-verify",
            "gateway-backup",
            "launch",
            "gateway-status",
            "gateway-finish"
        ]
    );
    f.events.borrow_mut().clear();
    f
}

fn revoke(f: &Fixture) {
    let mut state = f.gateway_state.borrow_mut();
    state["revision"] = 9.into();
    state["enabled"] = true.into();
    state["last_id"] = 2.into();
    state["devices"] = json!([{"id":2,"name":"blocked","enabled":false,
       "public":"DAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","ipv4":"10.83.0.3","ipv6":"fd09::3"}]);
}

#[test]
fn gateway_refuses_foreign_layout_before_changing_a_verified_service() {
    let f = deployed_gateway();
    revoke(&f);
    f.gateway_state.borrow_mut()["devices"][0]["limits"] =
        json!({"download_mbps":20,"upload_mbps":5});
    f.action(&["status"]).unwrap();
    for failure in [
        "gateway-writer",
        "gateway-uid",
        "gateway-image",
        "gateway-role",
        "gateway-alias",
        "gateway-privileged",
        "gateway-extra",
        "gateway-peer",
        "stale-device",
        "stale-limits",
    ] {
        f.failure.set(failure);
        f.action(&["status"]).expect_err(failure);
        f.action(&["reconfigure", "--no-wireguard"])
            .expect_err(failure);
        assert!(f.record().pending.is_none(), "{failure}");
        assert!(!f.events.borrow().contains(&"stop"));
    }
}

#[test]
fn boot_recovery_checks_the_latest_state_without_resurrecting_a_retired_key() {
    for stage in [
        "catalog-backup",
        "gateway-backup",
        "launch",
        "gateway-status",
        "gateway-finish",
    ] {
        let f = deployed_gateway();
        let revoked = "DQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        *f.gateway_state.borrow_mut() = json!({"version":1,"private":vec![11;32],"revision":1,"enabled":true,"last_id":1,
            "devices":[{"id":1,"name":"removed","enabled":true,"public":revoked,"ipv4":"10.83.0.2","ipv6":"fd09::2"}]});
        f.action(&["reconfigure"]).unwrap();
        revoke(&f);
        f.events.borrow_mut().clear();
        f.failure.set(stage);
        let interrupted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f.upgrade()));
        assert!(interrupted.is_err(), "{stage}");
        let record = f.record();
        assert!(record.pending.is_some(), "{stage}");
        if matches!(stage, "launch" | "gateway-status") {
            assert!(!f.restart.get());
            let hold = f.hold.borrow();
            for hook in ["prerouting", "output"] {
                let chain = hold
                    .split_once(&format!("hook {hook} priority -300"))
                    .expect("unprotected gateway")
                    .1
                    .split('}')
                    .next()
                    .unwrap();
                for ip in ["192.0.2.10", "172.29.242.2"] {
                    assert!(chain.contains(&format!("ip daddr {ip} udp dport 51821 drop")));
                }
            }
        }
        f.failure.set("");
        f.events.borrow_mut().clear();
        f.action(&["restore-lan"]).unwrap();
        assert_eq!(
            *f.events.borrow(),
            [
                "stop",
                "gateway-backup",
                "gateway-verify",
                "gateway-backup",
                "launch",
                "gateway-status",
                "gateway-finish"
            ]
        );
        assert!(f.record().pending.is_none());
        let restored = f.record().active.unwrap();
        assert_eq!(
            restored.gateway.unwrap().public_key.as_deref(),
            Some(WG_PUBLIC)
        );
        let state = f.gateway_state.borrow();
        assert_eq!(state["revision"], 9);
        assert_eq!(state["devices"][0]["enabled"], false);
        assert!(!state.to_string().contains(revoked));
        assert_eq!(f.running.borrow().as_ref().unwrap().port, 18888);
        assert!(f.restart.get());
        assert!(f.hold.borrow().is_empty());
        assert!(!fs::read_to_string(f.dir.path().join("deployment.json"))
            .unwrap()
            .contains("private"));
    }
}

#[test]
fn gateway_requires_a_capable_image_before_recording_a_new_volume() {
    let f = Fixture::new();
    f.save(Some(config(OLD)), None);
    f.upgrade().unwrap();
    f.action(&["rollback"]).unwrap();
    let before = f.stops.get();
    f.action(&[
        "reconfigure",
        "--wireguard",
        "--wg-bind",
        "192.0.2.10",
        "--wg-endpoint",
        "93.184.216.34",
    ])
    .unwrap_err();
    assert!(f.record().pending.is_none());
    assert!(f.record().gateway_volume.is_none());
    assert!(f.gateway_receipt.borrow().is_none());
    assert_eq!(f.stops.get(), before);
    assert_eq!(*f.running.borrow(), Some(config(OLD)));
    f.action(&WG_REQUEST).unwrap();
}

#[test]
fn gateway_resumes_a_new_empty_volume_after_the_launch_marker() {
    for fault in ["gateway-before-start", "gateway-launch-failed"] {
        let f = Fixture::new();
        f.save(Some(config(OLD)), None);
        f.failure.set(fault);
        if fault == "gateway-before-start" {
            assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                || f.action(&WG_REQUEST)
            ))
            .is_err());
        } else {
            f.action(&WG_REQUEST).unwrap_err();
        }
        let volume = f.record().gateway_volume.unwrap();
        assert!(!volume.creating && volume.public_key.is_none());
        assert!(!f.gateway_written.get());
        f.failure.set("");
        f.action(&WG_REQUEST).unwrap();
        let pinned = f.record().gateway_volume.unwrap();
        assert_eq!(pinned.id, volume.id);
        assert_eq!(pinned.public_key.as_deref(), Some(WG_PUBLIC));
        assert_eq!(
            f.events
                .borrow()
                .iter()
                .filter(|e| **e == "gateway-provision")
                .count(),
            1
        );
    }
}

#[test]
fn gateway_refuses_uncertain_unpinned_volumes_before_attempting_creation() {
    let f = Fixture::new();
    f.save(Some(config(OLD)), None);
    f.failure.set("gateway-launch-failed");
    f.action(&WG_REQUEST).unwrap_err();
    let id = f.gateway_receipt.borrow().clone().unwrap();
    for fault in ["wg-dotfile", "wg-truncated", "wg-owner", "other-receipt"] {
        f.failure.set(fault);
        if fault == "other-receipt" {
            f.gateway_receipt.replace(Some(ID.into()));
        }
        f.action(&["remove"]).expect_err(fault);
        assert!(!f.gateway_written.get());
        assert_eq!(f.record().gateway_volume.unwrap().id, id);
        assert_eq!(f.stops.get(), 0);
    }
}

#[test]
fn interrupted_provision_pins_the_original_disabled_identity_once() {
    let f = Fixture::new();
    f.save(Some(config(OLD)), None);
    f.failure.set("gateway-provision");
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f.action(&WG_REQUEST))).is_err()
    );
    let receipt = f.record().gateway_volume.unwrap();
    assert!(receipt.public_key.is_none());
    assert_eq!(f.stops.get(), 0);
    f.failure.set("wg-incompatible");
    f.action(&["remove"]).unwrap_err();
    assert!(f.record().gateway_volume.unwrap().public_key.is_none());
    let before = f.events.borrow().len();
    f.failure.set("");
    f.action(&["restore-lan"]).unwrap();
    assert_eq!(
        &f.events.borrow()[before..],
        ["gateway-backup", "gateway-verify", "gateway-backup"]
    );
    let pinned = f.record().gateway_volume.unwrap();
    assert_eq!(receipt.id, pinned.id);
    assert_eq!(pinned.public_key.as_deref(), Some(WG_PUBLIC));
    f.action(&WG_REQUEST).unwrap();
    assert_eq!(
        f.events
            .borrow()
            .iter()
            .filter(|s| **s == "gateway-provision")
            .count(),
        1
    );
}

#[test]
fn missing_replaced_or_incompatible_state_never_gets_a_new_identity() {
    for failure in [
        "missing",
        "other-key",
        "other-receipt",
        "wg-incompatible",
        "wg-empty",
    ] {
        let f = deployed_gateway();
        revoke(&f);
        f.action(&["reconfigure", "--no-wireguard"]).unwrap();
        f.events.borrow_mut().clear();
        match failure {
            "missing" => *f.gateway_receipt.borrow_mut() = None,
            "other-receipt" => *f.gateway_receipt.borrow_mut() = Some(ID.into()),
            _ => f.failure.set(failure),
        }
        f.action(&["rollback"]).expect_err(failure);
        assert!(
            f.running
                .borrow()
                .as_ref()
                .is_some_and(|c| c.gateway.is_none()),
            "{failure}"
        );
        assert!(!f.events.borrow().contains(&"gateway-provision"));
        assert_eq!(f.gateway_state.borrow()["revision"], 9);
        assert_eq!(
            f.record().gateway_volume.unwrap().public_key.as_deref(),
            Some(WG_PUBLIC)
        );
    }
}

#[test]
fn interrupted_removal_does_not_restart_the_udp_publisher_at_boot() {
    let f = deployed_gateway();
    revoke(&f);
    f.failure.set("gateway-backup");
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f.action(&["remove"]))).is_err()
    );
    assert!(f.record().pending.is_some());
    f.failure.set("");
    f.events.borrow_mut().clear();
    f.action(&["restore-lan"]).unwrap();
    assert!(!f.events.borrow().contains(&"launch"));
    assert!(f.running.borrow().is_none());
    assert!(f.record().active.is_none());
    assert_eq!(f.gateway_state.borrow()["revision"], 9);
}

#[test]
fn unresolved_exchange_refuses_further_changes_and_preserves_every_copy() {
    let f = deployed_gateway();
    let preserved = f.dir.path().join(format!(".outbound-proxy-recovery-{ID}"));
    fs::hard_link(f.dir.path().join("gateway.tar.gz"), &preserved).unwrap();
    let state = fs::read(&preserved).unwrap();
    f.action(&["reconfigure"]).unwrap_err();
    assert!(f.events.borrow().is_empty());
    assert!(fs::read(&preserved).unwrap() == state);
}

#[test]
fn boot_denies_new_route_collisions_without_stopping_the_proxy() {
    let f = deployed_gateway();
    f.failure.set("gateway-overlap");
    assert!(f.action(&["restore-lan"]).is_err());
    assert!(f.gateway_stopped.get());
    assert!(f.running.borrow().is_some());
}

#[test]
fn interrupted_empty_volume_is_only_provisioned_by_the_original_transaction() {
    let f = Fixture::new();
    f.save(Some(config(OLD)), None);
    f.failure.set("gateway-volume");
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f.action(&WG_REQUEST))).is_err()
    );
    let receipt = f.gateway_receipt.borrow().clone().unwrap();
    f.failure.set("");
    f.action(&WG_REQUEST).unwrap();
    assert_eq!(f.record().gateway_volume.unwrap().id, receipt);
    assert_eq!(
        f.events
            .borrow()
            .iter()
            .filter(|s| **s == "gateway-provision")
            .count(),
        1
    );
}

#[test]
fn gateway_fails_closed_on_commit_failure_and_retains_a_finished_transaction() {
    for fault in ["wg-commit", "marker-cleanup"] {
        let f = deployed_gateway();
        revoke(&f);
        f.failure.set(fault);
        let reason = f.action(&["rollback"]).unwrap_err();
        assert_eq!(reason.0.contains("applied"), fault == "marker-cleanup");
        assert!(f.record().pending.is_none());
        assert_eq!(
            f.record().active.unwrap().gateway.is_some(),
            fault == "wg-commit"
        );
        assert_eq!(f.gateway_state.borrow()["revision"], 9);
        assert!(f.record().gateway_volume.unwrap().public_key.is_some());
    }
}

#[test]
fn gateway_fails_closed_before_compose_on_untrusted_or_unverified_maintenance_rules() {
    for fault in ["hold-drift", "foreign-hold"] {
        let f = Fixture::new();
        f.save(Some(config(OLD)), None);
        if fault == "foreign-hold" {
            *f.hold.borrow_mut() = "foreign".into();
        }
        f.failure.set(fault);
        assert!(f.action(&WG_REQUEST).is_err());
        assert!(!f.started.borrow().iter().any(|img| img == NEW));
        assert_eq!(*f.running.borrow(), Some(config(OLD)));
        if fault == "foreign-hold" {
            assert_eq!(f.hold.borrow().as_str(), "foreign");
        }
    }
}

#[test]
fn gateway_replacement_requires_forwarding_to_match_the_verified_route() {
    for (enabled, fault) in [
        (true, "gateway-no-data"),
        (false, "gateway-extra-data"),
        (false, "gateway-missing-data"),
    ] {
        let f = Fixture::new();
        f.save(Some(config(OLD)), None);
        f.live.borrow_mut()["enabled"] = enabled.into();
        f.failure.set(fault);
        f.action(&WG_REQUEST).expect_err(fault);
        assert!(!f.events.borrow().contains(&"gateway-finish"));
        assert_eq!(*f.running.borrow(), Some(config(OLD)));
        assert!(f.record().pending.is_none());
    }
}

#[test]
fn gateway_readiness_allows_startup_delay_and_explicitly_disabled_forwarding() {
    for enabled in [true, false] {
        let f = Fixture::new();
        f.save(Some(config(OLD)), None);
        f.live.borrow_mut()["enabled"] = enabled.into();
        if enabled {
            f.failure.set("gateway-late-data");
        }
        f.action(&WG_REQUEST).unwrap();
        let events = f.events.borrow();
        assert_eq!(
            events.iter().filter(|e| **e == "gateway-status").count(),
            if enabled { 2 } else { 1 }
        );
        assert_eq!(events.last(), Some(&"gateway-finish"));
        drop(events);
        f.action(&["restore-lan"]).unwrap();
        assert!(!f.gateway_stopped.get());
    }
}

#[test]
fn recovering_a_legacy_gateway_migration_preserves_docker_opt_in() {
    for changed in [false, true] {
        let f = client_fixture();
        f.action(&WG_REQUEST).unwrap();
        revoke(&f);
        f.failure.set("profile-upgrade-interruption");
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f.action(&DISCONNECT)))
                .is_err()
        );
        assert_eq!(f.live.borrow()["docker"], false);
        assert_eq!(f.live.borrow()["routing"]["enabled"], true);
        if changed {
            f.generation.set("edited");
            f.live.borrow_mut()["routing"]["profiles"][0]["domains"] = json!(["later.example"]);
        }
        f.failure.set("profile-upgrade-recover");
        f.action(&["restore-lan"]).unwrap();
        assert_eq!(f.live.borrow()["docker"], !changed);
        assert_eq!(f.docker_on.get(), usize::from(!changed));
        assert!(f.record().pending.is_none());
    }
}

#[test]
fn gateway_readiness_follows_recovery_of_the_docker_client_preference() {
    let f = client_fixture();
    f.action(&WG_REQUEST).unwrap();
    f.failure.set("interrupt-clients");
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f.action(&DISCONNECT))).is_err()
    );
    assert_eq!(f.live.borrow()["docker"], false);
    f.failure.set("gateway-after-restore");
    f.action(&["restore-lan"]).unwrap();
    assert_eq!(f.live.borrow()["docker"], true);
    assert!(f.record().pending.is_none());
    assert!(f.restart.get());
}

#[test]
fn gateway_withdrawal_does_not_require_a_working_data_socket() {
    let f = deployed_gateway();
    f.failure.set("gateway-no-data");
    f.action(&["reconfigure", "--no-wireguard"]).unwrap();
    assert!(f.running.borrow().as_ref().unwrap().gateway.is_none());
    assert_eq!(f.live.borrow()["enabled"], true);
}

#[test]
fn gateway_boot_checks_local_readiness_even_when_the_external_probe_fails() {
    for fault in ["healthy", "gateway-api", "gateway-no-data"] {
        let f = deployed_gateway();
        revoke(&f);
        f.action(&[
            "reconfigure",
            "--lan",
            "192.0.2.10",
            "--subnet",
            "192.0.2.0/26",
        ])
        .unwrap();
        f.events.borrow_mut().clear();
        f.route.set(false);
        f.failure.set(fault);
        let error = f.action(&["restore-lan"]).expect_err(fault);
        assert!(error.0.contains("HTTPS forwarding probe"), "{fault}");
        assert!(f.table.borrow().is_empty(), "{fault}");
        assert!(f.running.borrow().is_some(), "{fault}");
        assert_eq!(f.gateway_stopped.get(), fault != "healthy", "{fault}");
        assert!(f.events.borrow().contains(&"gateway-status"), "{fault}");
    }
}

#[test]
fn gateway_boot_preserves_verified_proxy_and_lan_on_isolated_failure() {
    for fault in [
        "gateway-no-data",
        "gateway-api",
        "gateway-uid",
        "gateway-host",
        "gateway-receipt",
        "gateway-wider",
        "gateway-stopped",
        "gateway-contained",
    ] {
        let f = deployed_gateway();
        f.action(&[
            "reconfigure",
            "--lan",
            "192.0.2.10",
            "--subnet",
            "192.0.2.0/26",
        ])
        .unwrap();
        f.failure.set(fault);
        f.gateway_stopped.set(fault == "gateway-stopped");
        if fault == "gateway-receipt" {
            f.gateway_receipt.replace(Some(ID.into()));
        }
        assert_eq!(
            f.action(&["restore-lan"]).is_ok(),
            fault == "gateway-contained",
            "{fault}"
        );
        assert_eq!(
            f.gateway_stopped.get(),
            fault != "gateway-contained",
            "{fault}"
        );
        assert!(f.running.borrow().is_some(), "{fault}");
        assert!(f.table.borrow().contains("192.0.2.10"), "{fault}");
    }
}

#[test]
fn stopped_gateway_can_be_reconfigured_withdrawn_and_removed_without_a_live_control_api() {
    for operation in [
        &["reconfigure"][..],
        &["reconfigure", "--no-wireguard"],
        &["remove"],
    ] {
        let f = deployed_gateway();
        revoke(&f);
        f.gateway_stopped.set(true);
        for fault in [
            "gateway-uid",
            "gateway-image",
            "stopped-binding",
            "gateway-alias",
            "session",
            "other-key",
        ] {
            f.failure.set(fault);
            f.action(operation).expect_err(fault);
            assert!(!f.events.borrow().contains(&"stop"));
        }
        f.failure.set("");
        f.events.borrow_mut().clear();
        f.action(operation).unwrap();
        let events = f.events.borrow();
        let stop = events.iter().position(|v| *v == "stop").unwrap();
        assert!(events[..stop].contains(&"gateway-verify"));
        assert!(!events[..stop].contains(&"gateway-status"));
        assert_eq!(f.gateway_state.borrow()["revision"], 9);
        assert_eq!(f.record().active.is_some(), operation[0] != "remove");
    }
}

#[test]
fn private_dns_rules_survive_backup_and_invalid_rules_preserve_the_last_snapshot() {
    let f = Fixture::new();
    f.live.borrow_mut()["upstreams"][0]["dns"] = json!({
        "mode":"split", "domains":["example.org"], "block_dot":true,
        "provider":{"protocol":"dot", "addresses":["8.8.8.8"], "tls_name":"resolver.example.org"}
    });
    f.backup().unwrap();
    let good = fs::read(f.file()).unwrap();
    f.live.borrow_mut()["upstreams"][0]["dns"]["domains"] = json!([]);
    assert!(f.backup().is_err());
    assert_eq!(fs::read(f.file()).unwrap(), good);
}

#[test]
fn backup_validates_vless_transport_and_preserves_last_good_archive() {
    let f = Fixture::new();
    let link =
        "vless://12345678-1234-1234-1234-123456789abc@proxy.invalid:443?security=tls&type=tcp";
    f.live.borrow_mut()["upstreams"][0]["uri"] = json!(link);
    f.backup().unwrap();
    let good = fs::read(f.file()).unwrap();
    f.live.borrow_mut()["upstreams"][0]["uri"] = json!(format!("{link}&allowInsecure=1"));
    assert!(f.backup().is_err());
    assert!(fs::read(f.file()).unwrap() == good);
}

#[test]
fn only_the_exact_enabled_gateway_profile_migration_is_allowed() {
    for fault in [
        "profile-upgrade",
        "profile-upgrade-off",
        "profile-upgrade-secret",
        "profile-upgrade-rules",
        "profile-upgrade-dns",
        "profile-upgrade-stale",
    ] {
        let f = deployed_gateway();
        if fault != "profile-upgrade-off" {
            revoke(&f);
        }
        f.failure.set(fault);
        let result = f.upgrade();
        assert_eq!(
            result.is_ok(),
            fault == "profile-upgrade",
            "{fault}: {result:?}"
        );
        if result.is_ok() {
            assert_eq!(f.record().active.unwrap().port, 19999);
            assert_eq!(f.gateway_state.borrow()["revision"], 9);
        }
    }
}

#[test]
fn profile_probe_accepts_a_working_member_and_skips_inactive_entries() {
    let f = Fixture::new();
    f.save(Some(lan_config()), None);
    f.live.borrow_mut()["upstreams"]
        .as_array_mut()
        .unwrap()
        .push(json!({"name":"two","uri":"https://other:secret@proxy.invalid"}));
    f.live.borrow_mut()["routing"] = json!({"enabled":true,"profiles":[
        {"name":"office","upstreams":["one","two"],"domains":["example.org"]}
    ]});
    // The fixture rejects "one", which is also the saved standalone choice.
    f.action(&["restore-lan"]).unwrap();
    assert_eq!(f.live.borrow()["selected"], "one");
    for other in [
        json!({"name":"other","upstreams":["two"],"domains":["other.org"],"disabled":true}),
        json!({"name":"draft","upstreams":["two"],"domains":[]}),
    ] {
        f.live.borrow_mut()["routing"] = json!({"enabled":true,"profiles":[
            {"name":"office","upstreams":["one"],"domains":["example.org"]},other
        ]});
        let error = f.action(&["restore-lan"]).unwrap_err();
        assert!(error.0.contains("HTTPS forwarding probe"), "{error:?}");
        assert!(f.table.borrow().is_empty());
    }
}

#[test]
fn direct_probe_cannot_mask_an_unhealthy_upstream() {
    let f = Fixture::new();
    f.save(Some(lan_config()), None);
    f.live.borrow_mut()["routing"] = json!({
        "enabled":true,"profiles":[{"name":"office","upstreams":["one"],"domains":["example.org"]}]});
    assert!(f.action(&["restore-lan"]).is_err());
    assert!(f.table.borrow().is_empty());
    assert!(f.running.borrow().is_some());
    f.failure.set("healthy-prior");
    f.action(&["restore-lan"]).unwrap();
}
