//! Test-only HTTPS upstream and origin. Never resolve a supplied target.
use crate::smoke::*;
use rustls::{
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
    ServerConfig, ServerConnection, StreamOwned,
};
use serde_json::{json, Value};
use std::{
    fs,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

pub(crate) const CA: &str = "/opt/qa-outbound-proxy/ca.pem";
pub(crate) const FIRST: &str = "https://lab:fixture-only@qa-proxy.invalid:26443";
pub(crate) const SECOND: &str = "https://lab:fixture-only@qa-proxy.invalid:26444";
pub(crate) const THIRD: &str = "https://lab:fixture-only@qa-proxy.invalid:26445";
pub(crate) const AUTH: &str = "Basic bGFiOmZpeHR1cmUtb25seQ==";

pub fn hourly_check(elapsed: [u64; 2], delta: &[usize]) -> bool {
    elapsed
        .iter()
        .all(|seconds| (3598..=3660).contains(seconds))
        && delta == [1, 1]
}

pub fn exactly_once(expected: &[&str], actual: &[(u16, &str)], direct: usize) -> bool {
    // Every forwarding scenario selects first. Health checks use separate counts.
    let mut expected = expected
        .iter()
        .map(|path| (26443, *path))
        .collect::<Vec<_>>();
    let mut actual = actual.to_vec();
    expected.sort_unstable();
    actual.sort_unstable();
    direct == 0 && expected == actual && expected.windows(2).all(|pair| pair[0] != pair[1])
}

fn certificates() -> Result {
    fs::DirBuilder::new().mode(0o700).create(LAB)?;
    for args in [
        &[
            "req",
            "-new",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-days",
            "2",
            "-subj",
            "/CN=Disposable laboratory",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-keyout",
            "ca.key",
            "-out",
            "ca.pem",
        ][..],
        &[
            "req",
            "-new",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-subj",
            "/CN=qa-proxy.invalid",
            "-addext",
            "subjectAltName=DNS:qa-proxy.invalid,DNS:example.com,DNS:origin.invalid,DNS:cloudflare-dns.com,IP:11.22.33.44,IP:1.1.1.1",
            "-keyout",
            "test.key",
            "-out",
            "test.csr",
        ],
        &[
            "x509",
            "-req",
            "-in",
            "test.csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-days",
            "2",
            "-copy_extensions",
            "copy",
            "-out",
            "test.pem",
        ],
    ] {
        checked(
            command(&["openssl"]).args(args).current_dir(LAB).output()?,
            "Generate synthetic CA and leaf",
        )?;
    }
    fs::set_permissions(CA, fs::Permissions::from_mode(0o644))?;
    Ok(())
}

#[derive(Default)]
struct Counts {
    probes: [Vec<Instant>; 3],
    direct: usize,
    requests: Vec<(u16, String)>,
    active: usize,
    peak: usize,
}

#[derive(Clone, Default)]
pub(crate) struct Fixture(
    Arc<Mutex<Counts>>,
    pub(crate) Arc<crate::gateway_lab::Origins>,
);

pub(crate) fn head(mut stream: impl Read) -> Result<String> {
    let mut buffer = Vec::new();
    while !buffer.ends_with(b"\r\n\r\n") {
        require(buffer.len() < 16384, "Large synthetic request")?;
        let mut byte = [0];
        stream.read_exact(&mut byte)?;
        buffer.push(byte[0]);
    }
    Ok(String::from_utf8(buffer)?)
}

fn respond(mut stream: impl Write) -> Result {
    stream
        .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 9\r\n\r\nqa-origin")?;
    stream.flush()?;
    Ok(())
}

pub(crate) fn tls(name: &str) -> Result<Arc<ServerConfig>> {
    let key = PrivateKeyDer::from_pem_file(format!("{LAB}/{name}.key"))?;
    let cert = CertificateDer::from_pem_file(format!("{LAB}/{name}.pem"))?;
    Ok(Arc::new(
        ServerConfig::builder_with_provider(
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)?,
    ))
}
impl Fixture {
    pub(crate) fn start(resuming: bool) -> Result<Self> {
        if !resuming {
            certificates()?;
        }
        let config = tls("test")?;
        let fixture = Self::default();
        for port in [26443, 26444, 26445, 26080, 443] {
            let socket = TcpListener::bind(("192.0.2.10", port))?;
            let fixture = fixture.clone();
            let config = config.clone();
            thread::spawn(move || {
                for conn in socket.incoming().flatten() {
                    let fixture = fixture.clone();
                    if port < 26443 {
                        fixture.0.lock().unwrap().direct += 1;
                        continue;
                    }
                    let config = config.clone();
                    thread::spawn(move || {
                        // Timed-out sockets, bare TCP health probes and closed tunnels are expected.
                        let _ = fixture.serve(conn, port, config);
                    });
                }
            });
        }
        Ok(fixture)
    }

    fn serve(&self, conn: TcpStream, port: u16, config: Arc<ServerConfig>) -> Result {
        conn.set_read_timeout(Some(Duration::from_secs(8)))?;
        conn.set_write_timeout(Some(Duration::from_secs(8)))?;
        if self.1.offline(port) {
            return Ok(());
        }
        let mut outer = StreamOwned::new(
            ServerConnection::new(self.1.certificate(port, config.clone())?)?,
            conn,
        );
        let request = head(&mut outer)?;
        let auth: Vec<_> = request
            .lines()
            .filter_map(|s| s.split_once(':'))
            .filter(|(k, _)| k.eq_ignore_ascii_case("proxy-authorization"))
            .map(|(_, v)| v.trim())
            .collect();
        require(
            auth == [AUTH] && outer.conn.server_name() == Some("qa-proxy.invalid"),
            "Proxy authentication or SNI mismatch",
        )?;
        let mut fields = request.split_ascii_whitespace();
        match (fields.next(), fields.next()) {
            (Some("CONNECT"), Some(host @ ("example.com:443" | "origin.invalid:443"))) => {
                if host == "example.com:443" {
                    let route = usize::from(port - 26443);
                    self.0.lock().unwrap().probes[route].push(Instant::now());
                }
                outer.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")?;
                outer.flush()?;
                let mut stream = StreamOwned::new(ServerConnection::new(config)?, outer);
                let request = head(&mut stream)?;
                require(
                    !request
                        .to_ascii_lowercase()
                        .contains("proxy-authorization:"),
                    "Credential reached origin",
                )?;
                if host == "example.com:443" {
                    require(
                        request.starts_with("GET / HTTP/1."),
                        "Unexpected route probe",
                    )?;
                    return respond(stream);
                }
                let path = request
                    .split_ascii_whitespace()
                    .nth(1)
                    .ok_or("Missing path")?;
                self.origin(port, path, stream)
            }
            (Some("CONNECT"), Some(target)) => self.1.connect(port, target, outer, config),
            (Some("GET"), Some(target)) => {
                let path = target
                    .strip_prefix("http://origin.invalid:26080")
                    .ok_or("Unexpected HTTP origin")?;
                self.origin(port, path, outer)
            }
            _ => Err("Unknown synthetic target".into()),
        }
    }

    fn origin(&self, port: u16, path: &str, stream: impl Write) -> Result {
        {
            let mut counts = self.0.lock().unwrap();
            counts.requests.push((port, path.to_owned()));
            counts.active += 1;
            counts.peak = counts.peak.max(counts.active);
        }
        // Keep requests in flight long enough to observe overlapping connections.
        thread::sleep(Duration::from_millis(100));
        let result = respond(stream);
        self.0.lock().unwrap().active -= 1;
        result
    }

    pub(crate) fn probes(&self) -> [usize; 3] {
        self.0.lock().unwrap().probes.each_ref().map(Vec::len)
    }

    pub(crate) fn verify(&self, expected: &[&str]) -> Result {
        let counts = self.0.lock().unwrap();
        require(
            exactly_once(
                expected,
                &counts
                    .requests
                    .iter()
                    .map(|(port, path)| (*port, path.as_str()))
                    .collect::<Vec<_>>(),
                counts.direct,
            ),
            "Missing, duplicate, direct or misrouted origin request",
        )
    }
}

pub(crate) fn network() -> Result {
    call(&[
        "docker",
        "network",
        "create",
        "--subnet",
        "172.30.240.0/28",
        "qa-ingress",
    ])?;
    Ok(())
}

pub(crate) fn start(image: &str, suffix: &str, ip: &str, publish: bool) -> Result<String> {
    let mut args = command(&[
        "docker",
        "run",
        "--detach",
        "--pull",
        "never",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--tmpfs",
        "/tmp:rw,nosuid,nodev,noexec,mode=1777",
        "--network",
        "qa-ingress",
        "--ip",
        ip,
        "--add-host",
        "qa-proxy.invalid:192.0.2.10",
        "--add-host",
        "origin.invalid:192.0.2.10",
        "--add-host",
        "example.com:192.0.2.10",
        "--mount",
        &format!("type=bind,src={CA},dst=/etc/ssl/certs/ca-certificates.crt,readonly"),
        "--mount",
        &format!("type=volume,src=qa-{suffix},dst=/var/lib/outbound-proxy"),
        "-e",
        &format!("OP_IMAGE={image}"),
        "-e",
        &format!("OP_MANAGEMENT_IP={ip}"),
        "-e",
        &format!("OP_FORWARD_IP={ip}"),
        "-e",
        "OP_MANAGEMENT_SOURCES=172.30.240.1/32,127.0.0.1/32",
        "-e",
        "OP_FORWARD_SOURCES=172.30.240.1/32,127.0.0.1/32",
    ]);
    if publish {
        args.args(["-p", "127.0.0.1:18888:18888", "-p", "127.0.0.1:18890:18890"]);
    }
    let id = checked(args.arg(image).output()?, "Start TLS fixture")?;
    ready(&id, image)?;
    Ok(id)
}

pub(crate) fn hourly(old: &str, new: &str) -> Result<Value> {
    let service = Fixture::start(false)?;
    network()?;
    let one = start(old, "old", "172.30.240.2", false)?;
    let two = start(new, "new", "172.30.240.3", false)?;
    for (id, uri) in [(&one, FIRST), (&two, SECOND)] {
        cli(id, &["add", "first"], uri)?;
    }
    wait(20, "add measurements", || service.probes() == [1, 1, 0])?;
    call(&["docker", "restart", &one, &two])?;
    ready(&one, old)?;
    ready(&two, new)?;
    wait(20, "startup measurements", || service.probes() == [2, 2, 0])?;
    eprintln!("Verified both startup checks. Waiting for the hourly checks with the panel closed.");
    wait(3660, "both hourly measurements", || {
        service.probes() == [3, 3, 0]
    })?;
    let elapsed = {
        let log = service.0.lock().unwrap();
        [0, 1].map(|i| (log.probes[i][2] - log.probes[i][1]).as_secs())
    };
    require(
        hourly_check(
            elapsed,
            &service.probes()[..2]
                .iter()
                .map(|n| n - 2)
                .collect::<Vec<_>>(),
        ),
        "Incorrect hourly measurement timing",
    )?;
    for id in [&one, &two] {
        let status = cli(id, &["status"], "")?;
        require(
            status["enabled"] == false
                && status["selected"].is_null()
                && catalog_matches(&status, &["first"]),
            "Measurement changed the route",
        )?;
    }
    service.verify(&[])?;
    Ok(
        json!({"elapsed_seconds":elapsed,"startup_per_image":1,"hourly_per_image":1,"browser_closed":true}),
    )
}
pub fn metrics_complete(metrics: &Value, requests: usize) -> bool {
    requests > 0
        && metrics["requests"] == requests
        && metrics["errors"] == 0
        && metrics["process_sample"]["processes"]
            .as_u64()
            .is_some_and(|n| n > 0)
        && metrics["process_sample"]["in_flight"]
            .as_u64()
            .is_some_and(|n| n > 1)
        && [
            "cpu",
            "memory",
            "latency",
            "throughput",
            "concurrent_connections",
        ]
        .iter()
        .all(|key| metrics[key].as_f64().is_some_and(|v| v > 0.0))
}

pub(crate) fn traffic(proxy: &str, secure: bool, path: &str) -> Result {
    let origin = if secure {
        "https://origin.invalid"
    } else {
        "http://origin.invalid:26080"
    };
    let result = call(&[
        "curl",
        "-q",
        "--cacert",
        CA,
        "-fsS",
        "--max-time",
        "8",
        "--noproxy",
        "unused.invalid",
        "--proxy",
        proxy,
        &format!("{origin}{path}"),
    ])?;
    require(result == "qa-origin", "Incorrect origin response")
}

fn cgroup(id: &str) -> Result<std::path::PathBuf> {
    let pid = inspect("container", id)?["State"]["Pid"]
        .as_u64()
        .ok_or("Missing service PID")?;
    let data = fs::read_to_string(format!("/proc/{pid}/cgroup"))?;
    let group = data
        .trim()
        .strip_prefix("0::/")
        .filter(|s| s.contains(id))
        .ok_or("Require a private cgroup v2 for this Docker service")?;
    Ok(std::path::Path::new("/sys/fs/cgroup").join(group))
}

fn cpu(group: &std::path::Path) -> Result<u64> {
    let stat = fs::read_to_string(group.join("cpu.stat"))?;
    Ok(stat
        .lines()
        .find_map(|s| s.strip_prefix("usage_usec "))
        .ok_or("Missing CPU usage")?
        .parse()?)
}

pub(crate) fn logs_clean(id: &str) -> Result {
    let logs = command(&["docker", "logs", id]).output()?;
    require(
        logs.status.success()
            && [logs.stdout, logs.stderr].iter().all(|text| {
                let text = String::from_utf8_lossy(text);
                !text.contains("fixture-only") && !text.contains(AUTH.trim_start_matches("Basic "))
            }),
        "Unverified or sensitive service log",
    )
}

const PARALLEL: usize = 4;
const DURATION: u64 = 15;

fn measure(fixture: &Fixture, image: &str, version: &str) -> Result<Value> {
    eprintln!("Preparing the {version} workload");
    let id = start(image, version, "172.30.240.2", true)?;
    cli(&id, &["add", "first"], FIRST)?;
    cli(&id, &["use", "first"], "")?;
    cli(&id, &["enable"], "")?;
    let group = cgroup(&id)?;
    let memory = group.join("memory.current");
    let mut peak_memory = 0_u64;
    let before = cpu(&group)?;
    let start = Instant::now();
    let jobs = (0..PARALLEL)
        .map(|worker| {
            thread::spawn(move || {
                let mut paths = Vec::new();
                let mut errors = 0;
                let mut time = Duration::ZERO;
                while start.elapsed() < Duration::from_secs(DURATION) && errors == 0 {
                    for secure in [false, true] {
                        let path = format!("/qa-{worker}-{}", paths.len());
                        let sent = Instant::now();
                        if traffic("http://127.0.0.1:18888", secure, &path).is_err() {
                            errors += 1;
                        }
                        time += sent.elapsed();
                        paths.push(path);
                    }
                }
                (paths, errors, time)
            })
        })
        .collect::<Vec<_>>();
    let mut sample = None;
    while jobs.iter().any(|j| !j.is_finished()) {
        if sample.is_none() {
            let active = fixture.0.lock().unwrap().active;
            if active >= 2 {
                let table = call(&["docker", "top", &id, "-eo", "pid,uid,gid,comm"])?;
                require(
                    version != "new" || crate::rehearsal::process_layout(&table, None),
                    "Unexpected forwarding process",
                )?;
                sample =
                    Some(json!({"in_flight":active,"processes":table.lines().skip(1).count()}));
            }
        }
        peak_memory = peak_memory.max(fs::read_to_string(&memory)?.trim().parse()?);
        thread::sleep(Duration::from_millis(20));
    }
    let elapsed = start.elapsed().as_secs_f64();
    let compute = cpu(&group)?
        .checked_sub(before)
        .ok_or("Invalid CPU sample")?;
    let mut paths = Vec::new();
    let mut errors = 0;
    let mut time = Duration::ZERO;
    for job in jobs {
        let (seen, failed, latency) = job.join().map_err(|_| "Load worker failed")?;
        paths.extend(seen);
        errors += failed;
        time += latency;
    }
    logs_clean(&id)?;
    call(&["docker", "stop", &id])?;
    fixture.verify(&paths.iter().map(String::as_str).collect::<Vec<_>>())?;
    let peak = fixture.0.lock().unwrap().peak;
    let count = paths.len();
    let metrics = json!({
        "process_sample":sample,
        "image":image,"cpu":compute as f64/1e6,"memory":peak_memory,
        "latency": time.as_secs_f64()*1000.0/count as f64,
        "throughput":count as f64/elapsed,"concurrent_connections":peak,
        "requests":count,"errors":errors,"elapsed_seconds":elapsed
    });
    require(
        metrics_complete(&metrics, count) && peak > 1 && peak <= PARALLEL,
        "Invalid or incomplete load measurement",
    )?;
    call(&["docker", "rm", &id])?;
    *fixture.0.lock().unwrap() = Counts::default();
    Ok(metrics)
}

pub(crate) fn compare(old: &str, new: &str) -> Result<Value> {
    let fixture = Fixture::start(false)?;
    network()?;
    let prior = measure(&fixture, old, "old")?;
    let candidate = measure(&fixture, new, "new")?;
    Ok(
        json!({"old":prior,"new":candidate,"duration_seconds":DURATION,"parallelism":PARALLEL,
        "mix":"Paired HTTP GET and HTTPS GET via CONNECT, nine response bytes, 100 ms origin delay",
        "units":{"cpu":"CPU seconds","memory":"peak sampled cgroup bytes","latency":"mean milliseconds","throughput":"requests per second","concurrent_connections":"peak overlapping origin requests"}}),
    )
}
