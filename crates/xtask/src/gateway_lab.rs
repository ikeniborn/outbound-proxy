//! Synthetic destinations. Never dial an address supplied by a client.
use crate::{
    gateway::{dns_reply, secret_free, AVAILABILITY_QUERY, DIAGNOSTIC_QUERY},
    load::{self, head, Fixture},
    smoke::*,
};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use std::{
    io::{Read, Write},
    net::TcpStream,
    sync::{
        atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering::SeqCst},
        Arc,
    },
    thread,
    time::Duration,
};

const PAYLOAD: usize = 65536;

#[derive(PartialEq)]
enum Cloudflare {
    Connect(u16),
    Dns(u16),
    Trace(u16),
    RejectedResolver(u16),
}

#[derive(Default)]
pub(crate) struct Origins {
    pub(crate) unavailable: AtomicU16,
    pub(crate) invalid_resolver: AtomicBool,
    pub(crate) invalid_upstream: AtomicBool,
    pub(crate) refusals: AtomicUsize,
    pub(crate) denied: AtomicUsize,
    questions: std::sync::Mutex<Vec<u16>>,
    cloudflare: std::sync::Mutex<Vec<Cloudflare>>,
    pub(crate) bad_tls: AtomicUsize,
    pub(crate) received: AtomicUsize,
    pub(crate) delayed: AtomicUsize,
    pub(crate) release: AtomicBool,
}

fn established(stream: &mut impl Write) -> Result {
    stream.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")?;
    stream.flush()?;
    Ok(())
}

impl Origins {
    pub(crate) fn offline(&self, port: u16) -> bool {
        self.unavailable.load(SeqCst) == port
    }

    pub(crate) fn certificate(
        &self,
        port: u16,
        normal: Arc<ServerConfig>,
    ) -> Result<Arc<ServerConfig>> {
        if port == 26445 && self.invalid_upstream.load(SeqCst) {
            self.bad_tls.fetch_add(1, SeqCst);
            return load::tls("ca");
        }
        Ok(normal)
    }

    pub(crate) fn connect(
        &self,
        port: u16,
        target: &str,
        mut outer: StreamOwned<ServerConnection, TcpStream>,
        config: Arc<ServerConfig>,
    ) -> Result {
        match target {
            "11.22.33.44:80" | "11.22.33.44:443" => {
                established(&mut outer)?;
                if target.ends_with(":443") {
                    self.respond(
                        port,
                        StreamOwned::new(ServerConnection::new(config)?, outer),
                    )
                } else {
                    self.respond(port, outer)
                }
            }
            "11.22.33.44:2525" => {
                established(&mut outer)?;
                outer.write_all(b"220 qa-mail\r\n")?;
                outer.flush()?;
                Ok(())
            }
            "11.22.33.45:443" => {
                established(&mut outer)?;
                let mut stream = StreamOwned::new(ServerConnection::new(config)?, outer);
                let request = head(&mut stream)?.to_ascii_lowercase();
                require(
                    stream.conn.server_name() == Some("example.com")
                        && request.starts_with("get / http/1.1\r\n")
                        && request.contains("\r\nhost: example.com\r\n")
                        && !request.contains("authorization:"),
                    "Unexpected availability request",
                )?;
                stream.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")?;
                stream.flush()?;
                Ok(())
            }
            "1.1.1.1:443" => {
                established(&mut outer)?;
                let invalid = self.invalid_resolver.load(SeqCst);
                let config = if invalid {
                    self.bad_tls.fetch_add(1, SeqCst);
                    load::tls("ca")?
                } else {
                    config
                };
                let mut stream = StreamOwned::new(ServerConnection::new(config)?, outer);
                let request = head(&mut stream);
                let resolver = stream.conn.server_name() == Some("cloudflare-dns.com");
                if invalid && resolver && request.is_err() && stream.conn.is_handshaking() {
                    self.cloudflare.lock().unwrap().extend([
                        Cloudflare::Connect(port),
                        Cloudflare::RejectedResolver(port),
                    ]);
                }
                let request = request?;
                let req = request.to_ascii_lowercase();
                let hosts = req
                    .lines()
                    .filter_map(|line| line.strip_prefix("host:"))
                    .map(str::trim);
                require(
                    !req.contains("authorization:")
                        && !request.contains(load::AUTH.trim_start_matches("Basic "))
                        && !request.contains("fixture-only"),
                    "Untrusted inner request",
                )?;
                if request.starts_with("GET /cdn-cgi/trace HTTP/1.1\r\n") {
                    require(
                        stream.conn.server_name().is_none() && hosts.eq(["1.1.1.1"]),
                        "Unexpected trace identity",
                    )?;
                    {
                        let mut events = self.cloudflare.lock().unwrap();
                        events.push(Cloudflare::Connect(port));
                        require(
                            events.as_slice()
                                == [
                                    Cloudflare::Connect(port),
                                    Cloudflare::Dns(port),
                                    Cloudflare::Connect(port),
                                ],
                            "Trace did not follow diagnostic DNS through the same upstream",
                        )?;
                        events.push(Cloudflare::Trace(port));
                    }
                    let body = b"ip=11.22.33.44\n";
                    write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len())?;
                    stream.write_all(body)?;
                    stream.flush()?;
                    return Ok(());
                }
                require(
                    resolver
                        && hosts.eq(["cloudflare-dns.com"])
                        && request.starts_with("POST /dns-query HTTP/1.1\r\n")
                        && req.contains("content-type: application/dns-message\r\n"),
                    "Untrusted DoH request",
                )?;
                let size = req
                    .lines()
                    .find_map(|s| s.strip_prefix("content-length: "))
                    .and_then(|s| s.parse::<u16>().ok())
                    .ok_or("Missing DNS request size")?;
                let mut wire = vec![0; size as usize];
                stream.read_exact(&mut wire)?;
                let answer = dns_reply(&wire).ok_or("Unexpected DNS name")?;
                if wire == DIAGNOSTIC_QUERY {
                    self.cloudflare
                        .lock()
                        .unwrap()
                        .extend([Cloudflare::Connect(port), Cloudflare::Dns(port)]);
                } else if wire != AVAILABILITY_QUERY {
                    self.questions.lock().unwrap().push(port);
                }
                write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",answer.len())?;
                stream.write_all(&answer)?;
                stream.flush()?;
                Ok(())
            }
            _ => {
                if target == "11.22.33.44:2526" {
                    self.refusals.fetch_add(1, SeqCst);
                } else {
                    self.denied.fetch_add(1, SeqCst);
                }
                outer.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")?;
                outer.flush()?;
                Ok(())
            }
        }
    }

    fn respond(&self, port: u16, mut stream: impl Read + Write) -> Result {
        let request = head(&mut stream)?;
        require(
            !request
                .to_ascii_lowercase()
                .contains("proxy-authorization:"),
            "Credential reached origin",
        )?;
        self.received.fetch_add(1, SeqCst);
        if request.starts_with("GET /hold ") {
            self.delayed.fetch_add(1, SeqCst);
            wait(25, "delayed response", || self.release.load(SeqCst))?;
        }
        let bytes = if request.starts_with("GET /payload ") {
            PAYLOAD
        } else {
            5
        };
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {bytes}\r\n\r\n{port}"
        )?;
        if bytes > 5 {
            stream.write_all(&vec![b'x'; bytes - 5])?;
        }
        stream.flush()?;
        Ok(())
    }
}

use crate::{
    gateway::{device, edit, enroll, fixture_route, panel, secret, state, toggle, Peer},
    oci, rehearsal as site,
};
use serde_json::{json, Value};
use std::{
    fs,
    net::{TcpListener, UdpSocket},
    process::{Command, Stdio},
    time::Instant,
};

const GW_VOLUME: &str = "qa-outbound-gateway";
const OVERRIDE: &str = include_str!("../fixtures/site-gateway.yaml");
const ORIGIN: &str = "11.22.33.44";
const QA_HOST: &str = "11.22.33.55";

pub(crate) fn provision(image: &str) -> Result<String> {
    call(&["docker", "volume", "create", GW_VOLUME])?;
    let key = call(&[
        "docker",
        "run",
        "--rm",
        "--log-driver",
        "none",
        "--pull",
        "never",
        "--network",
        "none",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--user",
        "10003:10003",
        "--security-opt",
        "no-new-privileges",
        "--mount",
        &format!("type=volume,src={GW_VOLUME},dst=/var/lib/outbound-gateway"),
        "--entrypoint",
        "/usr/local/bin/gateway",
        image,
        "provision",
    ])?;
    require(
        key.len() == 44
            && key
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"+/=".contains(&c)),
        "Invalid provisioned key",
    )?;
    Ok(key)
}

pub(crate) fn install(base: &str, image: &str, key: &str) -> Result<(String, String)> {
    let overlay = OVERRIDE.replace("@IMAGE@", image).replace("@PUBLIC@", key);
    site::write_site("compose.override.yaml", &overlay)?;
    let images = site::compose(base, &["config", "--images"])?;
    require(
        images.lines().eq([image, image]),
        "Unexpected rendered gateway images",
    )?;
    site::compose(base, &["up", "-d", "--pull", "never", "proxy", "gateway"])?;
    services(base, image)
}

pub(crate) fn services(base: &str, image: &str) -> Result<(String, String)> {
    let proxy = site::site_id(base)?;
    let gateway = site::compose(base, &["ps", "-q", "gateway"])?;
    require(oci::hex(&gateway, 64), "Missing gateway container")?;
    let status = ready(&proxy, image)?;
    let live = inspect("container", &gateway)?;
    require(
        site::client_present(&status)
            && status["running"] == true
            && status["selected"] == "first"
            && live["Image"] == image
            && live["Config"]["User"] == "10003:10003"
            && live["HostConfig"]["CapDrop"] == json!(["ALL"])
            && live["HostConfig"]["ReadonlyRootfs"] == true
            && live["NetworkSettings"]["Networks"]
                .as_object()
                .is_some_and(|o| o.len() == 1)
            && live["NetworkSettings"]["Networks"]["qa-outbound_transport"]["IPAddress"]
                == "172.22.242.2"
            && call(&["docker", "port", &gateway, "51821/udp"])? == "192.0.2.10:51821",
        "Unexpected site service identity",
    )?;
    Ok((proxy, gateway))
}

// Observe new connections before Docker DNS interception. An established reply
// to an allowed proxy client or a WireGuard transport packet is not a new dial.
const OBSERVE: &str = r#"
table inet qa_gateway {
    counter direct_tcp {}
    counter direct_udp {}
    counter direct_dns {}
    counter direct_ipv6 {}
    counter active_checks {}
    chain outbound {
        type filter hook output priority raw - 1; policy accept;
        meta nfproto ipv6 counter name direct_ipv6
        udp dport 53 counter name direct_dns
        tcp dport 53 counter name direct_dns
        @SERVICE_RULES@
        tcp flags & (syn | ack) == syn counter name direct_tcp
    }
}
"#;
const KEYS: [&str; 4] = ["direct_tcp", "direct_udp", "direct_dns", "direct_ipv6"];

pub(crate) struct Observer(String);
impl Observer {
    fn exec(&self, args: &[&str]) -> Command {
        let mut cmd = command(&["nsenter", "--target", &self.0, "--net", "--"]);
        cmd.args(args);
        cmd
    }
    fn counters(&self) -> Result<Value> {
        let table: Value = serde_json::from_str(&checked(
            self.exec(&["nft", "-j", "list", "table", "inet", "qa_gateway"])
                .output()?,
            "Read egress counters",
        )?)?;
        let mut counters = json!({});
        for key in KEYS.into_iter().chain(["active_checks"]) {
            counters[key] = table["nftables"]
                .as_array()
                .and_then(|list| list.iter().find(|r| r["counter"]["name"] == key))
                .and_then(|r| r["counter"]["packets"].as_u64())
                .ok_or("Missing egress observer")?
                .into();
        }
        Ok(counters)
    }
    pub(crate) fn start(id: &str, proxy: bool, p: &mut Value) -> Result<Self> {
        let pid = inspect("container", id)?["State"]["Pid"]
            .as_u64()
            .filter(|n| *n > 0)
            .ok_or("Missing process")?;
        let observer = Self(pid.to_string());
        let policy = if proxy {
            r#"udp dport != 0 counter name direct_udp
            ip daddr 192.0.2.10 tcp dport {26443,26444,26445} return
            oifname "lo" ip daddr 127.0.0.1 tcp dport 18888 tcp flags & (syn | ack) == syn counter name active_checks return"#
        } else {
            "udp sport != 51821 counter name direct_udp"
        };
        let rules = OBSERVE.replace("@SERVICE_RULES@", policy);
        checked(
            input(observer.exec(&["nft", "-f", "-"]), rules.as_bytes())?,
            "Install egress observer",
        )?;
        for args in [
            &["nc", "-z", "-w1", "127.0.0.1", "29999"][..],
            &["nc", "-u", "-w1", "127.0.0.1", "53"],
            &["nc", "-6", "-z", "-w1", "::1", "29999"],
        ] {
            let _ = input(observer.exec(args), b"qa")?;
        }
        let current = observer.counters()?;
        for key in KEYS {
            if current[key] == 0 {
                return Err(format!("Missing positive observer control {key}").into());
            }
            add(p, "observer_controls", 1);
        }
        checked(
            observer
                .exec(&["nft", "reset", "counters", "table", "inet", "qa_gateway"])
                .output()?,
            "Reset observed controls",
        )?;
        Ok(observer)
    }
    pub(crate) fn finish(&self, p: &mut Value) -> Result {
        let current = self.counters()?;
        require(
            current["active_checks"] == 0,
            "Unexpected local frontend connection outside failover",
        )?;
        for key in KEYS {
            add(p, key, current[key].as_u64().unwrap());
            if current[key] != 0 {
                return Err(format!("Observed forbidden egress {key}").into());
            }
        }
        checked(
            self.exec(&["nft", "delete", "table", "inet", "qa_gateway"])
                .output()?,
            "Remove egress counters",
        )?;
        Ok(())
    }
}

fn add(p: &mut Value, k: &str, n: u64) {
    p[k] = (p[k].as_u64().unwrap_or_default() + n).into()
}

pub(crate) fn curl(peer: Option<&Peer>, scheme: &str, path: &str, timeout: &str) -> Command {
    let mut cmd = if let Some(peer) = peer {
        peer.exec(&["curl"])
    } else {
        command(&["curl"])
    };
    cmd.args(["-q", "-fsS", "--max-time", timeout, "--cacert", load::CA]);
    if peer.is_none() {
        cmd.args([
            "--noproxy",
            "unused.invalid",
            "--proxy",
            "http://127.0.0.1:18888",
        ]);
    }
    cmd.arg(format!("{scheme}://{ORIGIN}/{path}"));
    cmd
}

pub(crate) fn transfer(peer: Option<&Peer>, scheme: &str, path: &str, port: u16) -> Result<u64> {
    let start = Instant::now();
    let result = curl(peer, scheme, path, "10").output()?;
    let us = start.elapsed().as_micros() as u64;
    let data = checked(result, "Synthetic origin transfer")?;
    require(
        data.starts_with(&port.to_string())
            && data.len() == if path == "payload" { PAYLOAD } else { 5 }
            && data.as_bytes()[5..].iter().all(|c| *c == b'x'),
        "Incorrect origin, route or payload",
    )?;
    Ok(us)
}

fn denied(peer: &Peer, fixture: &Fixture) -> Result {
    let before = fixture.1.received.load(SeqCst);
    let out = curl(Some(peer), "http", "blocked", "2").output()?;
    require(
        matches!(out.status.code(), Some(7 | 28 | 52 | 56))
            && out.stdout.is_empty()
            && fixture.1.received.load(SeqCst) == before,
        "Unexpected origin access or broken client",
    )
}

fn dns(peer: &Peer, mode: &str, name: &str) -> Result<String> {
    peer.run(&[
        "dig",
        "@10.83.0.1",
        "+noedns",
        "+nocookie",
        "+time=3",
        "+tries=1",
        mode,
        name,
        "A",
    ])
}

fn routed_dns(peer: &Peer, fixture: &Fixture, port: u16) -> Result {
    let before = fixture.1.questions.lock().unwrap().len();
    let answer = dns(peer, "+notcp", "small.invalid")?;
    let routes = fixture.1.questions.lock().unwrap();
    require(
        answer.contains(ORIGIN) && routes[before..] == [port],
        "Incorrect DNS route or response",
    )
}

fn blocked_dns(peer: &Peer, fixture: &Fixture, p: &mut Value, label: &str) -> Result {
    let before = fixture.1.questions.lock().unwrap().len();
    let output = peer
        .exec(&[
            "dig",
            "@10.83.0.1",
            "+noedns",
            "+nocookie",
            "+time=2",
            "+tries=1",
            "+notcp",
            "small.invalid",
            "A",
        ])
        .output()?;
    require(
        output.status.code() == Some(9)
            && !String::from_utf8_lossy(&output.stdout).contains(ORIGIN)
            && before == fixture.1.questions.lock().unwrap().len(),
        "Unexpected DNS response or upstream request while unavailable",
    )?;
    add(p, label, 1);
    Ok(())
}

fn internet_check(browser: &crate::browser::Browser, lab: &Origins) -> Result {
    use Cloudflare::*;
    let view = || browser.execute("return request('/api/wireguard')", json!([]));
    browser.until(
        "initial profile checks",
        "request('/api/health').then(({rows}) => rows.some(r => r.profile === 'VPN' && typeof r.health?.connect === 'number') && rows.every(r => r.health && !r.checking))",
    )?;
    let before = view()?;
    require(
        before["selected"] == "first"
            && before["route_id"].is_string()
            && before["status"]["revision"].is_u64()
            && lab.cloudflare.lock().unwrap().is_empty(),
        "Missing initial route or unsolicited check",
    )?;
    browser.execute("return routingPanel.refresh()", json!([]))?;
    browser.until(
        "manual check ready",
        "!document.querySelector('.profile-check').disabled",
    )?;
    let click = || {
        browser.execute(
            "document.querySelector('.profile-check').click()",
            json!([]),
        )
    };
    click()?;
    browser.until(
        "verified exit",
        r#"!document.querySelector('.profile-check').disabled
            && document.querySelector('.profile-result').classList.contains('passed')
            && document.querySelector('.profile-result').textContent.endsWith('first · Exit IP 11.22.33.44')"#,
    )?;
    let success = [Connect(26443), Dns(26443), Connect(26443), Trace(26443)];
    require(
        lab.cloudflare.lock().unwrap().as_slice() == success,
        "Expected one diagnostic DNS request followed by one trace via first",
    )?;

    let bad_tls = lab.bad_tls.load(SeqCst);
    lab.invalid_resolver.store(true, SeqCst);
    let failed = click().and_then(|_| {
        browser.until(
            "rejected resolver",
            r#"!document.querySelector('.profile-check').disabled && !document.querySelector('.profile-result').classList.contains('passed')
                && document.querySelector('.profile-result').textContent.endsWith('first · DNS lookup failed')
                && !/\d+\.\d+\.\d+\.\d+/.test(document.querySelector('.profile-result').textContent)"#,
        )
    });
    lab.invalid_resolver.store(false, SeqCst);
    failed?;
    wait(5, "invalid resolver handshake", || {
        lab.cloudflare.lock().unwrap().len() >= success.len() + 2
    })?;
    let after = view()?;
    let checks = browser.execute(
        r#"const checks = qaApi.filter(([path]) => path === '/api/routing/check');
        return checks.length === 2 && checks.every(([, options, status, , body], i) => {
            if (options.method !== 'POST' || status !== 200) return false;
            const reply = JSON.parse(body);
            const sent = JSON.parse(options.body);
            return sent.profile === 'VPN' && reply.profile === sent.profile
                && !!sent.generation && reply.generation === sent.generation
                && reply.upstream === 'first' && (i === 0
                    ? reply.result === 'passed' && reply.exit_ip === '11.22.33.44'
                    : reply.result === 'dns' && !('exit_ip' in reply));
        });"#,
        json!([]),
    )?;
    require(
        checks == true,
        "Unexpected manual check requests or results",
    )?;
    require(
        lab.bad_tls.load(SeqCst) == bad_tls + 1
            && lab.cloudflare.lock().unwrap()[success.len()..]
                == [Connect(26443), RejectedResolver(26443)]
            && after["selected"] == "first"
            && after["forwarding"] == true
            && after["route_id"] == before["route_id"]
            && after["status"]["revision"] == before["status"]["revision"]
            && after["status"]["enabled"] == true,
        "Unexpected resolver rejection, trace or route change",
    )
}

fn protocols(peer: &Peer, fixture: &Fixture, p: &mut Value) -> Result {
    transfer(Some(peer), "http", "plain", 26443)?;
    for (client, label) in [(None, "ordinary"), (Some(peer), "tunnel")] {
        let us = transfer(client, "https", "payload", 26443)?;
        p[format!("{label}_us")] = us.into();
        p[format!("{label}_bytes_per_second")] = ((PAYLOAD as u64) * 1_000_000 / us).into();
    }
    p["bytes"] = PAYLOAD.into();
    require(
        peer.run(&["nc", "-d", "-w3", ORIGIN, "2525"])? == "220 qa-mail",
        "Non-HTTP tunnel failed",
    )?;
    let output = peer.exec(&["nc", "-d", "-w2", ORIGIN, "2526"]).output()?;
    require(
        output.stdout.is_empty() && fixture.1.refusals.load(SeqCst) > 0,
        "Refused tunnel carried data",
    )?;
    p["refusals"] = fixture.1.refusals.load(SeqCst).into();
    for mode in ["+notcp", "+tcp"] {
        require(
            dns(peer, mode, "small.invalid")?.contains(ORIGIN),
            "Missing virtual DNS answer",
        )?;
    }
    require(
        dns(peer, "+ignore", "large.invalid")?.contains(" tc ")
            && dns(peer, "+tcp", "large.invalid")?.matches(ORIGIN).count() == 36,
        "DNS truncation or TCP retry failed",
    )?;
    require(
        fixture.1.questions.lock().unwrap().as_slice() == [26443; 4],
        "Initial DNS used the wrong upstream",
    )?;
    let before = fixture.1.bad_tls.load(SeqCst);
    fixture.1.invalid_resolver.store(true, SeqCst);
    let result = dns(peer, "+notcp", "small.invalid");
    require(
        result.is_err() && fixture.1.bad_tls.load(SeqCst) > before,
        "Invalid resolver certificate accepted or untested",
    )?;
    fixture.1.invalid_resolver.store(false, SeqCst);
    require(
        dns(peer, "+notcp", "small.invalid")?.contains(ORIGIN),
        "DNS did not recover",
    )
}

fn delayed(peer: &Peer, fixture: &Fixture, change: impl FnOnce() -> Result) -> Result {
    let before = fixture.1.delayed.load(SeqCst);
    fixture.1.release.store(false, SeqCst);
    let job = curl(Some(peer), "http", "hold", "9")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    wait(5, "queued client request", || {
        fixture.1.delayed.load(SeqCst) > before
    })?;
    change()?;
    fixture.1.release.store(true, SeqCst);
    let out = job.wait_with_output()?;
    require(
        matches!(out.status.code(), Some(28 | 52 | 56)) && out.stdout.is_empty(),
        "Delivered queued work after cancellation",
    )
}

// Exercise the global scheduler before the guest enables profiles and WireGuard.
fn standalone_failover(id: &str, lab: &Origins, p: &mut Value, observer: &Observer) -> Result {
    cli(id, &["use", "second"], "")?;
    lab.unavailable.store(26444, SeqCst);
    require(
        cli(id, &["tick"], "")?["selected"] == "second",
        "Failover changed a route without consent",
    )?;
    require(
        observer.counters()?["active_checks"] == 0,
        "Unexpected frontend connection before failover",
    )?;
    cli(id, &["failover", "on"], "")?;
    require(
        cli(id, &["tick"], "")?["selected"] == "first",
        "Failed to select available alternate",
    )?;
    let n = observer.counters()?["active_checks"]
        .as_u64()
        .ok_or("Missing active check count")?;
    require(
        n == 2,
        "Expected both active frontend probes during failover",
    )?;
    p["active_checks"] = n.into();
    checked(
        observer
            .exec(&[
                "nft",
                "reset",
                "counter",
                "inet",
                "qa_gateway",
                "active_checks",
            ])
            .output()?,
        "Reset active checks",
    )?;
    cli(id, &["failover", "off"], "")?;
    lab.unavailable.store(0, SeqCst);
    Ok(())
}

fn routes(
    browser: &crate::browser::Browser,
    id: &str,
    peer: &Peer,
    fixture: &Fixture,
    p: &mut Value,
    observer: &Observer,
) -> Result {
    let lab = &fixture.1;
    lab.invalid_upstream.store(true, SeqCst);
    cli(id, &["add", "invalid", "--profile", "Reserve"], load::THIRD)?;
    let before = lab.bad_tls.load(SeqCst);
    let result = command(&["docker", "exec", id, "outbound-proxy", "use", "invalid"]).output()?;
    require(
        result.status.code() == Some(1)
            && lab.bad_tls.load(SeqCst) > before
            && cli(id, &["status"], "")?["selected"] == "first",
        "Invalid upstream was not rejected",
    )?;
    transfer(Some(peer), "https", "retained", 26443)?;
    delayed(peer, fixture, || {
        cli(id, &["use", "second"], "")?;
        Ok(())
    })?;
    // The global selection must not override a profile for TCP or DNS.
    transfer(Some(peer), "https", "profile-retained", 26443)?;
    routed_dns(peer, fixture, 26443)?;
    fixture_route(browser, Some("second"))?;
    transfer(Some(peer), "https", "switched", 26444)?;
    p["second_exit"] = 26444.into();
    routed_dns(peer, fixture, 26444)?;
    lab.unavailable.store(26444, SeqCst);
    denied(peer, fixture)?;
    blocked_dns(peer, fixture, p, "dns_outage_blocked")?;
    cli(id, &["failover", "on"], "")?;
    let tick = cli(id, &["tick"], "")?;
    require(
        tick["failover"] == true
            && tick["selected"] == "second"
            && observer.counters()?["active_checks"] == 0,
        "A global failover check ran while profiles were active",
    )?;
    fixture_route(browser, Some("first"))?;
    let removed = cli(id, &["remove", "second"], "")?;
    require(
        removed["running"] == true && removed["selected"] == "first",
        "Removing the saved upstream did not preserve the active profile",
    )?;
    transfer(Some(peer), "https", "alternate", 26443)?;
    routed_dns(peer, fixture, 26443)?;
    cli(id, &["failover", "off"], "")?;
    lab.unavailable.store(0, SeqCst);
    cli(id, &["remove", "invalid"], "")?;
    cli(id, &["disable"], "")?;
    denied(peer, fixture)?;
    blocked_dns(peer, fixture, p, "dns_disabled_blocked")?;
    cli(id, &["enable"], "")?;
    transfer(Some(peer), "https", "enabled", 26443)?;
    routed_dns(peer, fixture, 26443)?;
    Ok(())
}

// Chrome emits the encrypted Initial. Keep the first datagram in memory and
// release the socket only after Chrome exits, discarding queued retries.
fn chrome_initial() -> Result<Vec<u8>> {
    use std::os::unix::fs::PermissionsExt;
    let sink = UdpSocket::bind((ORIGIN, 443))?;
    sink.set_read_timeout(Some(Duration::from_secs(2)))?;
    let dir = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")?;
    let path = dir.path().to_str().ok_or("Invalid Chromium directory")?;
    call(&["chown", "lab", path])?;
    let status = command(&[
        "timeout",
        "--kill-after=3",
        "10",
        "runuser",
        "-u",
        "lab",
        "--",
        "google-chrome",
        "--headless=new",
        "--no-proxy-server",
        "--disable-background-networking",
        "--disable-dev-shm-usage",
        &format!("--user-data-dir={path}"),
        "--enable-quic",
        "--origin-to-force-quic-on=origin.invalid:443",
        "--host-resolver-rules=MAP origin.invalid 11.22.33.44",
        "--dump-dom",
        "https://origin.invalid/",
    ])
    .current_dir("/tmp")
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::null())
    .status()?;
    require(matches!(status.code(), Some(0 | 124)), "QUIC client failed")?;
    dir.close()?;
    let mut packet = vec![0; 1600];
    let n = sink.recv(&mut packet)?;
    packet.truncate(n);
    require(
        crate::gateway::initial_header(&packet) && packet.len() <= 1252,
        "Unexpected Chrome QUIC Initial",
    )?;
    Ok(packet)
}

fn isolation(peer: &Peer, other: &Peer, fixture: &Fixture, p: &mut Value) -> Result {
    let v6 = "2001:db8:20::2";
    for address in [
        &format!("{QA_HOST}/32"),
        &format!("{ORIGIN}/32"),
        &format!("{v6}/128"),
    ] {
        call(&["ip", "addr", "add", address, "dev", "lo"])?;
    }
    let public = TcpListener::bind((QA_HOST, 2525))?;
    let tcp_dns = TcpListener::bind((ORIGIN, 53))?;
    let ipv6 = TcpListener::bind((v6, 2525))?;
    let mut second = other
        .exec(&["nc", "-d", "-lk", "10.83.0.3", "2525"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let checks = (|| -> Result {
        wait(3, "peer TCP listener", || {
            other.run(&["nc", "-z", "-w1", "10.83.0.3", "2525"]).is_ok()
        })?;
        for (addr, port) in [
            (QA_HOST, "2525"),
            ("192.0.2.10", "26443"),
            ("172.22.240.2", "18890"),
            ("172.22.240.2", "18888"),
            ("192.168.170.3", "18888"),
            ("192.168.170.14", "18888"),
            (ORIGIN, "53"),
            (v6, "2525"),
            ("10.83.0.3", "2525"),
        ] {
            let probe = ["nc", "-z", "-v", "-w1", addr, port];
            let positive = if addr == "10.83.0.3" {
                other.exec(&probe).output()?
            } else {
                command(&probe).output()?
            };
            if !positive.status.success() {
                return Err(format!("Unreachable control {addr}:{port}").into());
            }
            let result = peer.exec(&probe).output()?;
            if !site::denied(
                result.status.code(),
                &String::from_utf8_lossy(&result.stderr),
            ) {
                return Err(format!("Unexpected protected path {addr}:{port}").into());
            }
            add(p, "protected_attempts", 1);
        }
        Ok(())
    })();
    let _ = second.kill();
    second.wait()?;
    checks?;
    peer.run(&["ip", "route", "add", "11.22.33.55/32", "dev", peer.0])?;
    let altered = peer
        .exec(&["nc", "-z", "-v", "-w1", QA_HOST, "2525"])
        .output()?;
    require(
        site::denied(
            altered.status.code(),
            &String::from_utf8_lossy(&altered.stderr),
        ),
        "Altered client route reached public endpoint",
    )?;
    add(p, "protected_attempts", 1);
    drop((public, tcp_dns, ipv6));
    for port in ["443", "53", "9000"] {
        let data = if port == "443" {
            let data = chrome_initial()?;
            p["quic_initial_bytes"] = data.len().into();
            data
        } else if port == "53" {
            b"\x00\x13\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x05small\x07invalid\0\0\x01\0\x01"
                .to_vec()
        } else {
            b"qa-udp-control".to_vec()
        };
        let sink = UdpSocket::bind(format!("{ORIGIN}:{port}"))?;
        sink.set_read_timeout(Some(Duration::from_secs(1)))?;
        let args = ["nc", "-u", "-w1", ORIGIN, port];
        let mut buffer = [0; 1600];
        checked(input(command(&args), &data)?, "Reach UDP control")?;
        let n = sink.recv(&mut buffer)?;
        require(buffer[..n] == data, "UDP control mismatch")?;
        checked(input(peer.exec(&args), &data)?, "Send UDP probe")?;
        require(
            sink.recv(&mut buffer).is_err_and(|e| {
                matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                )
            }),
            "UDP leakage",
        )?;
        add(p, "protected_attempts", 1);
    }
    peer.run(&["ip", "addr", "add", "10.83.0.3/32", "dev", peer.0])?;
    let before = fixture.1.received.load(SeqCst);
    let result = peer
        .exec(&[
            "curl",
            "-q",
            "--interface",
            "10.83.0.3",
            "-sf",
            "--max-time",
            "2",
            "http://11.22.33.44/spoof",
        ])
        .output()?;
    peer.run(&["ip", "addr", "del", "10.83.0.3/32", "dev", peer.0])?;
    require(
        result.status.code() == Some(28) && fixture.1.received.load(SeqCst) == before,
        "Spoofed source reached upstream or probe failed",
    )?;
    add(p, "protected_attempts", 1);
    p["protected_successes"] = fixture.1.denied.load(SeqCst).into();
    transfer(Some(peer), "https", "after-isolation", 26443)?;
    Ok(())
}

pub(crate) fn scan_backups(profiles: &[Value], paths: &[&str]) -> Result {
    let keys = profiles
        .iter()
        .map(|profile| secret(profile).map(str::to_owned))
        .collect::<Result<Vec<_>>>()?;
    for path in paths {
        let mut data = Vec::new();
        let file = fs::File::open(path)?;
        let mut archive = flate2::read::GzDecoder::new(file).take(64 * 1024 * 1024 + 1);
        archive.read_to_end(&mut data)?;
        let text = String::from_utf8_lossy(&data);
        require(
            archive.limit() > 0 && text.contains("state.json") && secret_free(&text, &keys),
            "Unverified backup or persisted client secret",
        )?;
        if path.ends_with("gateway.tar.gz") {
            require(
                !text.contains("fixture-only"),
                "Credential in gateway backup",
            )?;
        }
    }
    Ok(())
}

fn server_secrets(root: &str) -> Result<[String; 2]> {
    let state: Value = serde_json::from_slice(&fs::read(format!("{root}/state.json"))?)?;
    let raw: [u8; 32] =
        serde_json::from_value(state["private"].clone()).map_err(|_| "Missing server key")?;
    let key = checked(input(command(&["base64"]), &raw)?, "Encode scan token")?;
    Ok([key, state["private"].to_string()])
}

pub(crate) fn check_browser(
    browser: &crate::browser::Browser,
    volume: &str,
    profiles: &[Value],
) -> Result {
    let root = inspect("volume", volume)?;
    let mut keys =
        server_secrets(root["Mountpoint"].as_str().ok_or("Missing gateway state")?)?.to_vec();
    for profile in profiles {
        keys.push(secret(profile)?.to_owned());
    }
    let captured = browser.execute(
        r#"
        return request('/api/wireguard').then(terminal=>({
            api:qaApi,dismissed:qaDismissed,dom:document.documentElement.outerHTML,terminal
        }));"#,
        json!([]),
    )?;
    require(
        crate::gateway::browser_clean(&captured, &keys),
        "Missing browser history or secret in panel traffic",
    )
}

pub(crate) fn secrets(ids: &[&str], volumes: &[&str], profiles: &[Value]) -> Result {
    let mut keys = Vec::new();
    for profile in profiles {
        keys.push(secret(profile)?.to_owned());
    }
    let mut logs = Vec::new();
    for id in ids {
        load::logs_clean(id)?;
        let result = command(&["docker", "logs", id]).output()?;
        require(result.status.success(), "Missing captured logs")?;
        logs.extend([result.stdout, result.stderr]);
    }
    for volume in volumes {
        let v = inspect("volume", volume)?;
        let root = v["Mountpoint"].as_str().ok_or("Missing root")?;
        let result = command(&["tar", "-cf", "-", "-C", root, "."]).output()?;
        require(result.status.success(), "Missing live volume")?;
        let bytes = String::from_utf8_lossy(&result.stdout);
        require(
            secret_free(&bytes, &keys),
            "Client key persisted by application",
        )?;
        if volume.ends_with("-gateway") {
            keys.extend(server_secrets(root)?);
            require(
                !bytes.contains("fixture-only"),
                "Credentials in gateway volume",
            )?;
        }
    }
    require(
        logs.iter()
            .all(|b| secret_free(&String::from_utf8_lossy(b), &keys)),
        "Secret in logs",
    )
}

fn revoke(
    browser: &crate::browser::Browser,
    fixture: &Fixture,
    first: Peer,
    other: &Peer,
    profile: &Value,
    p: &mut Value,
) -> Result<Value> {
    let id = profile["id"].as_u64().ok_or("Missing device ID")?;
    let stop = AtomicBool::new(false);
    let (result, count) = thread::scope(|scope| {
        let survivor = scope.spawn(|| {
            let mut n = 0;
            while !stop.load(SeqCst) {
                if transfer(Some(other), "https", "survivor", 26443).is_err() {
                    return None;
                }
                n += 1;
                thread::sleep(Duration::from_millis(150));
            }
            Some(n)
        });
        let result = (|| -> Result<Value> {
            delayed(&first, fixture, || edit(browser, "toggle", id))?;
            require(
                device(&state(browser)?, "One")?["enabled"] == false,
                "Disable did not commit",
            )?;
            drop(first);
            let one = Peer::import("qa1", profile, &state(browser)?)?;
            denied_key(&one, p)?;
            drop(one);
            edit(browser, "toggle", id)?;
            let one = Peer::import("qa1", profile, &state(browser)?)?;
            transfer(Some(&one), "https", "reenabled", 26443)?;
            let replacement = enroll(browser, "One", Some(id))?;
            drop(one);
            let old = Peer::import("qa1", profile, &state(browser)?)?;
            denied_key(&old, p)?;
            drop(old);
            let new = Peer::import("qa1", &replacement, &state(browser)?)?;
            transfer(Some(&new), "https", "rekey", 26443)?;
            edit(browser, "delete", id)?;
            require(
                device(&state(browser)?, "One").is_err(),
                "Deleted device still present",
            )?;
            drop(new);
            let deleted = Peer::import("qa1", &replacement, &state(browser)?)?;
            denied_key(&deleted, p)?;
            Ok(replacement)
        })();
        stop.store(true, SeqCst);
        (result, survivor.join().unwrap())
    });
    let replacement = result?;
    p["survivor_requests"] = count.ok_or("Unaffected peer interrupted")?.into();
    p["survivor_failures"] = 0.into();
    Ok(replacement)
}

pub(crate) fn denied_key(peer: &Peer, p: &mut Value) -> Result {
    let out = curl(Some(peer), "http", "revoked", "2").output()?;
    require(
        out.status.code() == Some(28) && out.stdout.is_empty() && peer.handshake()? == 0,
        "Revoked peer connected or invalid negative control",
    )?;
    add(p, "revoked_attempts", 1);
    add(p, "revoked_successes", 0);
    Ok(())
}

pub(crate) fn connect(image: &str, report: &mut Value) -> Result {
    eprintln!("Checking ordinary access before provisioning");
    let fixture = Fixture::start(false)?;
    site::setup_site(image, image)?;
    transfer(None, "https", "without-gateway", 26443)?;
    let key = provision(image)?;
    let (proxy, gateway) = install(image, image, &key)?;
    let mut p = json!({});
    let proxy_view = Observer::start(&proxy, true, &mut p)?;
    let gateway_view = Observer::start(&gateway, false, &mut p)?;
    let browser = panel()?;
    require(
        state(&browser)?["server_public"] == key,
        "Gateway public identity changed",
    )?;
    transfer(None, "https", "gateway-off", 26443)?;
    standalone_failover(&proxy, &fixture.1, &mut p, &proxy_view)?;
    eprintln!("Enrolling two independent Linux clients");
    let first = enroll(&browser, "One", None)?;
    let second = enroll(&browser, "Two", None)?;
    let status = state(&browser)?;
    let disabled = Peer::import("qa1", &first, &status)?;
    denied(&disabled, &fixture)?;
    require(
        disabled.handshake()? == 0,
        "Disabled gateway authenticated a peer",
    )?;
    drop(disabled);
    fixture_route(&browser, Some("first"))?;
    toggle(&browser, true)?;
    let one = Peer::import("qa1", &first, &status)?;
    let two = Peer::import("qa2", &second, &status)?;
    transfer(None, "https", "ordinary", 26443)?;
    p["ordinary_exit"] = 26443.into();
    transfer(Some(&one), "https", "one", 26443)?;
    transfer(Some(&two), "https", "two", 26443)?;
    p["first_exit"] = 26443.into();
    report["peers"] = json!([
        one.observed(&browser, &first)?,
        two.observed(&browser, &second)?
    ]);
    eprintln!("Checking the manual profile internet check and resolver rejection");
    browser.screen("routing")?;
    internet_check(&browser, &fixture.1)?;
    browser.screen("vpn")?;
    browser.until("gateway after check", "!el('wg-add').disabled")?;
    transfer(Some(&one), "https", "one-after-check", 26443)?;
    transfer(Some(&two), "https", "two-after-check", 26443)?;
    p["internet_check"] = 1.into();
    eprintln!("Checking HTTP, TLS, allowed and refused TCP and protected DNS");
    protocols(&one, &fixture, &mut p)?;
    eprintln!("Checking manual selection, TLS rejection, outage, failover and forwarding");
    routes(&browser, &proxy, &one, &fixture, &mut p, &proxy_view)?;
    eprintln!("Checking live isolation controls");
    isolation(&one, &two, &fixture, &mut p)?;
    eprintln!("Checking concurrent revocation and delayed responses");
    let replaced = revoke(&browser, &fixture, one, &two, &first, &mut p)?;
    let profiles = [first, second, replaced];
    check_browser(&browser, GW_VOLUME, &profiles)?;
    drop(browser);
    eprintln!("Checking IPC loss and reconnect");
    proxy_view.finish(&mut p)?;
    call(&["docker", "stop", &proxy])?;
    denied(&two, &fixture)?;
    call(&["docker", "start", &proxy])?;
    let proxy_view = Observer::start(&proxy, true, &mut p)?;
    wait(30, "restored route", || {
        cli(&proxy, &["status"], "").is_ok_and(|s| s["running"] == true)
    })?;
    transfer(Some(&two), "https", "restored", 26443)?;
    routed_dns(&two, &fixture, 26443)?;
    let routes = fixture.1.questions.lock().unwrap().clone();
    p["questions"] = routes.len().into();
    p["dns_routes"] = json!(routes);
    proxy_view.finish(&mut p)?;
    gateway_view.finish(&mut p)?;
    check_browser(&panel()?, GW_VOLUME, &profiles)?;
    secrets(
        &[&proxy, &gateway],
        &["qa-outbound-catalog", GW_VOLUME],
        &profiles,
    )?;
    p["secret_matches"] = 0.into();
    report["probes"] = p;
    Ok(())
}
