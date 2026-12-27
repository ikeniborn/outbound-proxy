//! Exercise the shipped JavaScript and compare public behavior on both images.
use crate::{
    contract,
    load::{self, Fixture, FIRST, SECOND, THIRD},
    smoke::*,
};
use serde_json::{json, Value};
use std::{
    fs::{self, Permissions},
    net::{SocketAddrV4, TcpListener},
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Child, Command, Stdio},
};

const PANEL: &str = "http://127.0.0.1:18890/";

pub fn displayed_members(expected: &Value, dom: &Value) -> bool {
    expected.as_array().is_some_and(|members| {
        dom["rows"] == *expected
            && dom["count"] == format!("Attached containers ({})", members.len())
            && dom["visible"] == !members.is_empty()
    })
}

pub fn displayed_health(rows: &Value, expected: [(&str, &str); 2]) -> bool {
    let [(first, a), (second, b)] = expected;
    *rows == json!([["first", first, a], ["second", second, b]])
}

/// Compare the exact downloaded bytes with the decoder output and expected peer.
pub fn enrollment_matches(file: &[u8], qr: &[u8], status: &Value, row: &Value) -> bool {
    let Ok(data) = std::str::from_utf8(file) else {
        return false;
    };
    let Some(private) = data
        .lines()
        .nth(1)
        .and_then(|line| line.strip_prefix("PrivateKey = "))
    else {
        return false;
    };
    let [Some(ipv4), Some(ipv6), Some(dns), Some(public), Some(endpoint)] = [
        row["ipv4"].as_str(),
        row["ipv6"].as_str(),
        status["dns"].as_str(),
        status["server_public"].as_str(),
        status["endpoint"].as_str(),
    ] else {
        return false;
    };
    // A 32-byte standard Base64 key has 42 full characters, four data
    // bits in the final character, then one padding byte.
    let key = |value: &str| {
        let b = value.as_bytes();
        b.len() == 44
            && b[..42]
                .iter()
                .all(|c| c.is_ascii_alphanumeric() || b"+/".contains(c))
            && b"AEIMQUYcgkosw048".contains(&b[42])
            && b[43] == b'='
            && b[..43].iter().any(|c| *c != b'A')
    };
    let (Ok(ip), Ok(v6), Ok(destination)) = (
        ipv4.parse::<std::net::Ipv4Addr>(),
        ipv6.parse::<std::net::Ipv6Addr>(),
        endpoint.parse::<SocketAddrV4>(),
    ) else {
        return false;
    };
    file == qr && key(private) && key(public)
        && matches!(ip.octets(),[10,83,0,2..=254]) && v6.octets()[0]==0xfd && v6.octets()[15]==ip.octets()[3]
        && dns=="10.83.0.1" && destination.port()!=0 && destination.to_string()==endpoint
        && data == format!("[Interface]\nPrivateKey = {private}\nAddress = {ipv4}/32, {ipv6}/128\nDNS = {dns}\n\n[Peer]\nPublicKey = {public}\nEndpoint = {endpoint}\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n")
}

/// Read the enrollment outputs on a disposable guest. Never log the canvas or file.
pub fn verify_enrollment(
    browser: &Browser,
    dir: &Path,
    status: &Value,
    row: &Value,
    public: &str,
) -> Result {
    let metadata = dir.symlink_metadata()?;
    require(
        metadata.is_dir()
            && metadata.permissions().mode() & 0o777 == 0o700
            && dir.read_dir()?.next().is_none(),
        "Expected an empty private download directory",
    )?;
    browser.cdp(
        "Page.setDownloadBehavior",
        json!({"behavior":"allow","downloadPath":dir}),
    )?;
    let png = browser.execute(
        "document.querySelector('#wg-download').click(); return document.querySelector('#wg-qr').toDataURL().split(',')[1]",
        json!([]),
    )?;
    let path = dir.join("outbound.conf");
    wait(10, "profile download", || path.is_file())?;
    fs::set_permissions(&path, Permissions::from_mode(0o600))?;
    let data = fs::read(&path)?;
    let image = input(
        command(&["base64", "-d"]),
        png.as_str().ok_or("Missing QR")?.as_bytes(),
    )?;
    require(image.status.success(), "Invalid QR canvas")?;
    let decoded = input(
        command(&["zbarimg", "--quiet", "--raw", "-"]),
        &image.stdout,
    )?;
    require(
        decoded.status.success()
            && decoded
                .stdout
                .strip_suffix(b"\n")
                .is_some_and(|qr| enrollment_matches(&data, qr, status, row)),
        "Invalid profile or QR mismatch",
    )?;
    let secret = std::str::from_utf8(&data)?
        .lines()
        .nth(1)
        .and_then(|s| s.strip_prefix("PrivateKey = "))
        .ok_or("Missing device key")?;
    let key = input(command(&["wg", "pubkey"]), secret.as_bytes())?;
    require(
        key.status.success() && key.stdout.strip_suffix(b"\n") == Some(public.as_bytes()),
        "Device public key mismatch",
    )
}

pub fn health_ok(data: &Value) -> bool {
    let Some(rows) = data["rows"].as_array() else {
        return false;
    };
    rows.len() == 2
        && rows
            .iter()
            .zip([("first", 26443), ("second", 26444)])
            .all(|(row, (name, port))| {
                row["name"] == name
                    && row["host"] == "qa-proxy.invalid"
                    && row["port"] == port
                    && row["checking"] == false
                    && ["tcp", "connect", "icmp"]
                        .iter()
                        .all(|metric| row["health"][metric].as_f64().is_some_and(|ms| ms >= 0.0))
            })
}

// Send all JSON through a pipe. Neither the session nor the synthetic password enters argv.
fn webdriver(method: &str, url: &str, data: Value) -> Result<Value> {
    let mut cmd = command(&[
        "curl",
        "-q",
        "--noproxy",
        "*",
        "-fsS",
        "--max-time",
        "30",
        "-X",
        method,
        "-H",
        "Content-Type: application/json",
        url,
    ]);
    if method == "POST" {
        cmd.args(["--data-binary", "@-"]);
    }
    let output = if method == "POST" {
        input(cmd, &serde_json::to_vec(&data)?)?
    } else {
        cmd.output()?
    };
    let text = checked(output, "WebDriver")?;
    let result: Value = serde_json::from_str(&text)?;
    Ok(result["value"].clone())
}

pub struct Browser {
    child: Child,
    session: String,
}

impl Drop for Browser {
    fn drop(&mut self) {
        if !self.session.is_empty() {
            let _ = webdriver("DELETE", &self.session, Value::Null);
        }
        let _ = command(&["kill", "-TERM", &self.child.id().to_string()]).output();
        let _ = self.child.wait();
    }
}

impl Browser {
    pub(crate) fn open() -> Result<Self> {
        Self::start(command(&["runuser", "-u", "lab", "--", "chromedriver"]))
    }

    pub fn fixture(driver: &Path, address: SocketAddrV4) -> Result<Self> {
        require(address.ip().is_loopback(), "Expected loopback address")?;
        let browser = Self::start(Command::new(driver))?;
        webdriver(
            "POST",
            &format!("{}/url", browser.session),
            json!({"url":format!("http://{address}/")}),
        )?;
        Ok(browser)
    }

    fn start(mut cmd: Command) -> Result<Self> {
        let port = TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
        let driver = format!("http://127.0.0.1:{port}");
        let child = cmd
            .arg(format!("--port={port}"))
            .arg("--allowed-ips=127.0.0.1")
            .current_dir("/tmp")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let mut browser = Self {
            child,
            session: String::new(),
        };
        wait(10, "ChromeDriver", || {
            webdriver("GET", &format!("{driver}/status"), Value::Null)
                .is_ok_and(|v| v["ready"] == true)
        })?;
        let response = webdriver(
            "POST",
            &format!("{driver}/session"),
            json!({
                "capabilities":{"alwaysMatch":{"browserName":"chrome","goog:chromeOptions":{
                    "args":["--headless=new","--no-proxy-server","--disable-background-networking","--disable-dev-shm-usage"]}}}
            }),
        )?;
        let id = response["sessionId"]
            .as_str()
            .filter(|s| !s.is_empty() && s.bytes().all(|c| c.is_ascii_hexdigit() || c == b'-'))
            .ok_or("Missing WebDriver session")?;
        browser.session = format!("{driver}/session/{id}");
        Ok(browser)
    }

    pub fn execute(&self, script: &str, args: Value) -> Result<Value> {
        webdriver(
            "POST",
            &format!("{}/execute/sync", self.session),
            json!({"script":script,"args":args}),
        )
    }

    pub fn cdp(&self, cmd: &str, params: Value) -> Result {
        webdriver(
            "POST",
            &format!("{}/goog/cdp/execute", self.session),
            json!({"cmd":cmd,"params":params}),
        )?;
        Ok(())
    }

    pub(crate) fn until(&self, label: &str, test: &str) -> Result {
        wait(30, label, || {
            self.execute(
                &format!("return !document.querySelector('#panel').disabled && ({test})"),
                json!([]),
            )
            .is_ok_and(|v| v == true)
        })
    }

    pub(crate) fn screen(&self, screen: &str) -> Result {
        // Upgrade tests also exercise a release with a single scrolling panel.
        if self.execute("return !!document.querySelector('#navigation')", json!([]))? == true {
            self.click(&format!("#nav-{screen}"))?;
        }
        Ok(())
    }

    fn click(&self, selector: &str) -> Result {
        let clicked=self.execute("const el=document.querySelector(arguments[0]); if (!el || el.disabled) return false; el.click(); return true;",json!([selector]))?;
        require(clicked == true, "Missing or disabled panel action")?;
        self.until(
            selector,
            "document.querySelector('#notice').textContent===''",
        )
    }

    fn set_entry(&self, edit: bool, name: &str, uri: &str, legacy: bool) -> Result {
        self.click(if edit {
            r#"[aria-label="Edit second"]"#
        } else {
            "#add"
        })?;
        let clean=self.execute(r#"
            const name=document.querySelector('#name'),uri=document.querySelector('#uri');
            if (!document.querySelector('#editor').open || uri.value || name.readOnly!==(arguments[0] && arguments[3])) return false;
            if (arguments[0] && name.value!==arguments[1]) return false;
            name.value=arguments[1];
            uri.value=arguments[2];
            document.querySelector('#editor-form').requestSubmit();
            return !uri.value;"#,json!([edit,name,uri,legacy]))?;
        require(clean == true, "Editor did not protect the saved credential")?;
        self.until("saved entry","!document.querySelector('#editor').open && document.querySelector('#notice').textContent===''")
    }

    fn api(&self, route: &str, body: Option<&str>, token: bool, status: u16) -> Result<Value> {
        let result = self.execute(
            r#"
            const [route,body,token]=arguments;
            const headers={"X-CSRF-Token": token ? csrf : "invalid"};
            if (body) headers["Content-Type"]="application/json";
            return fetch(route,{headers,method:body?"POST":"GET",body})
                .then(async r=>[r.status,await r.text()]);"#,
            json!([route, body, token]),
        )?;
        let raw = result[1]
            .as_str()
            .ok_or("Missing panel response")?
            .as_bytes();
        require(
            result[0] == status && contract::api_matches(route, (status, raw), (status, raw)),
            "Unexpected API status or response shape",
        )?;
        Ok(serde_json::from_slice(raw)?)
    }

    pub(crate) fn navigate(&self) -> Result {
        webdriver(
            "POST",
            &format!("{}/url", self.session),
            json!({"url":PANEL}),
        )?;
        self.until(
            "local session",
            "!document.querySelector('#panel').hidden && document.querySelector('#login').hidden",
        )
    }

    fn listener_settings(&self) -> Result {
        // Older releases kept the listener controls on Settings.
        if self.execute(
            "return !!document.querySelector('[data-screen=overview] #failover')",
            json!([]),
        )? == true
        {
            self.screen("overview")?;
        } else {
            self.screen("settings")?;
        }
        self.until(
            "visible failover control",
            "document.querySelector('#failover').getClientRects().length > 0",
        )
    }

    fn visit(&self) -> Result<Value> {
        self.navigate()?;
        self.listener_settings()?;
        self.until("local panel","!document.querySelector('#panel').hidden && document.querySelector('#enabled').textContent==='Disabled' && document.querySelector('#empty').hidden===false")?;
        if self.execute("return !!document.querySelector('#connections')", json!([]))? == true {
            self.screen("access")?;
            self.until(
                "local proxy address",
                "document.querySelector('#port-form').hidden &&
                 document.querySelector('#local-endpoint').innerText==='http://127.0.0.1:18888'",
            )?;
            self.screen("overview")?;
        } else {
            self.until(
                "published forwarding endpoint",
                "document.querySelector('#port-form').hidden &&
                 !document.querySelector('#host-listeners').hidden &&
                 document.querySelector('#endpoints').innerText==='127.0.0.1:18888'",
            )?;
        }
        let errors = json!([
            self.api("/api/state", None, false, 403)?,
            self.api("/api/action", Some(r#"{"action":"disable"}"#), false, 403)?,
            self.api(
                "/api/action",
                Some(r#"{"action":"disable","action":"enable"}"#),
                true,
                400
            )?,
            self.api("/api/action", Some(r#"{"action":"enable"}"#), true, 409)?,
            self.api("/api/action", Some(r#"{"action":"check-all"}"#), true, 202)?
        ]);
        Ok(errors)
    }

    fn exercise(&self, id: &str, fixture: &Fixture, version: &str) -> Result<Value> {
        let errors = self.visit()?;
        self.until(
            "initial bridge preference",
            "!document.querySelector('#docker').checked",
        )?;
        self.click("#failover")?;
        self.check_reload()?;
        self.listener_settings()?;
        self.click("#failover")?;
        for (header, route) in [
            ("Host: bad.invalid", "api/session"),
            ("Origin: https://bad.invalid", "api/session"),
        ] {
            let code = call(&[
                "curl",
                "-q",
                "--noproxy",
                "*",
                "--silent",
                "--max-time",
                "5",
                "-o",
                "/dev/null",
                "-w",
                "%{http_code}",
                "-H",
                header,
                "-H",
                if header.starts_with("Host:") {
                    "Origin: http://127.0.0.1:18890"
                } else {
                    "Host: 127.0.0.1:18890"
                },
                "-H",
                "Content-Type: application/json",
                "--data",
                "{}",
                &format!("{PANEL}{route}"),
            ])?;
            require(code == "403", "Invalid management origin or host accepted")?;
        }
        self.screen("upstreams")?;
        let mut probes = fixture.probes();
        for (edit, name, uri, n) in [
            (false, "first", FIRST, 0),
            (false, "second", THIRD, 2),
            (true, "second", SECOND, 1),
        ] {
            self.set_entry(edit, name, uri, version == "old")?;
            probes[n] += 1;
            wait(25, "changed credential measurement", || {
                fixture.probes() == probes
            })?;
        }
        self.manual(fixture, probes)?;
        if version == "new" {
            let health = self.api("/api/health", None, true, 200)?;
            require(
                health["rows"].as_array().is_some_and(|rows| {
                    rows.len() == 2
                        && rows.iter().all(|row| {
                            row["protocol"] == "HTTPS"
                                && row["rx_bytes"].is_u64()
                                && row["tx_bytes"].is_u64()
                        })
                }),
                "Missing upstream traffic counters",
            )?;
        }
        self.measurement_updates()?;
        let disabled = self.api("/api/state", None, true, 200)?;
        require(
            disabled["selected"].is_null()
                && disabled["enabled"] == false
                && disabled == cli(id, &["list"], "")?,
            "Measurement changed selection or CLI view",
        )?;
        if version == "old" {
            self.click(r#"[aria-label="Select first"]"#)?;
        }
        self.screen("overview")?;
        if version == "new" {
            self.execute(
                "const choice = document.querySelector('#upstream-choice');
                 choice.value = 'first';
                 choice.dispatchEvent(new Event('change'));",
                json!([]),
            )?;
            self.click("#select-upstream")?;
        }
        self.click("#enable")?;
        let mut state = self.api("/api/state", None, true, 200)?;
        require(
            state["selected"] == "first"
                && state["enabled"] == true
                && state == cli(id, &["status"], "")?,
            "Panel did not enable the selected route",
        )?;
        for secure in [false, true] {
            load::traffic(
                "http://127.0.0.1:18888",
                secure,
                &format!("/{version}-{secure}"),
            )?;
        }
        self.click("#disable")?;
        let disabled = cli(id, &["status"], "")?;
        require(
            disabled["enabled"] == false
                && disabled["running"] == false
                && load::traffic("http://127.0.0.1:18888", false, "/disabled").is_err(),
            "Disabled route still forwards",
        )?;
        state["deployment"]["image"] = Value::Null;
        Ok(json!([errors, state]))
    }

    fn check_reload(&self) -> Result {
        webdriver("POST", &format!("{}/refresh", self.session), json!({}))?;
        self.until(
            "saved preference after reload",
            "!document.querySelector('#panel').hidden && document.querySelector('#login').hidden &&
             document.querySelector('#running').textContent==='Stopped' &&
             document.querySelector('#failover').checked",
        )
    }

    fn manual(&self, fixture: &Fixture, mut probes: [usize; 3]) -> Result {
        self.until(
            "bulk measurement control",
            "document.querySelector('#check-all').getBoundingClientRect().x <
             document.querySelector('#add').getBoundingClientRect().x &&
             !document.body.innerText.includes('Last check')",
        )?;
        for (selector, extra) in [
            (r#"[aria-label="Check first"]"#, [1, 0, 0]),
            ("#check-all", [1, 1, 0]),
        ] {
            self.until(
                "panel measurement buttons",
                "!document.querySelector('#check-all').disabled",
            )?;
            self.click(selector)?;
            for i in 0..3 {
                probes[i] += extra[i];
            }
            wait(15, "manual checks", || {
                fixture.probes() == probes
                    && self
                        .api("/api/health", None, true, 200)
                        .is_ok_and(|v| health_ok(&v))
            })?;
            self.until("both displayed measurements","document.querySelectorAll('.health .available').length===2 && Array.from(document.querySelectorAll('.health small')).every(s=>s.textContent.includes('CONNECT ') && s.textContent.includes('ICMP ') && s.textContent.includes('TCP '))")?;
        }
        require(fixture.probes() == probes, "Unexpected measurement scope")
    }

    fn measurements(&self, expected: [(&str, &str); 2]) -> Result {
        wait(30, expected[0].1, || {
            self.execute(r#"
                if (document.querySelector('#panel').hidden || !document.querySelector('#login').hidden ||
                    document.documentElement.outerHTML.includes('fixture-only')) return null;
                return Array.from(document.querySelectorAll('#upstreams tr'), row => [
                    row.querySelector('th').innerText,
                    row.querySelector('.health strong')?.innerText,
                    row.querySelector('.health small')?.innerText
                ]);"#, json!([])).is_ok_and(|rows| displayed_health(&rows, expected))
        })
    }

    fn measurement_updates(&self) -> Result {
        // Change only timing fields after a successful authenticated read.
        // The real row and bulk requests have already been counted by manual().
        self.execute(r#"
            const original=window.fetch;
            window.qaRestore=()=>{ window.fetch=original; delete window.samples; delete window.qaRestore; };
            window.fetch=async (url,options)=>{
                const response=await original(url,options);
                if (url!=='/api/health' || !response.ok) return response;
                const state=await response.json();
                for (const row of state.rows) {
                    const [connect,icmp]=window.samples[row.name];
                    row.health={connect,icmp,tcp:7};
                }
                return Response.json(state);
            };
            window.samples={first:[22,null],second:[22,null]};
            return refreshHealth();"#, json!([]))?;
        let initial = ("Available", "CONNECT 22 ms · ICMP — · TCP 7 ms");
        self.measurements([initial; 2])?;
        self.execute("samples.first=[19,8]; return refreshHealth();", json!([]))?;
        self.measurements([
            ("Available", "CONNECT 19 ms · ICMP 8 ms · TCP 7 ms"),
            initial,
        ])?;
        self.execute(
            "samples.first=samples.second=[14,3]; return refreshHealth();",
            json!([]),
        )?;
        let bulk = ("Available", "CONNECT 14 ms · ICMP 3 ms · TCP 7 ms");
        self.measurements([bulk; 2])?;

        // Leave the page open. Its own polling timer must replace the first row.
        self.execute("samples.first=['failed',9];", json!([]))?;
        self.measurements([
            ("Unavailable", "CONNECT failed · ICMP 9 ms · TCP 7 ms"),
            bulk,
        ])?;

        // The HttpOnly cookie is scoped to /api/. Remove it only in this disposable profile.
        webdriver(
            "POST",
            &format!("{}/goog/cdp/execute", self.session),
            json!({
                "cmd":"Network.deleteCookies",
                "params":{"name":"outbound_proxy_18890","url":format!("{PANEL}api/health")}
            }),
        )?;
        self.api("/api/health", None, true, 403)?;
        self.execute(
            "samples.first=['timeout',9]; return refreshHealth();",
            json!([]),
        )?;
        self.measurements([
            ("Unavailable", "CONNECT timeout · ICMP 9 ms · TCP 7 ms"),
            bulk,
        ])?;
        self.execute("qaRestore(); return refreshHealth();", json!([]))?;
        require(
            health_ok(&self.api("/api/health", None, true, 200)?),
            "Live measurements did not resume",
        )
    }

    fn members(&self, expected: &Value) -> Result {
        let dom = self.execute(
            r#"
            const count=document.querySelector('#member-count');
            if (!count.getClientRects().length) return null;
            return {
                count:count.innerText,
                visible:!!document.querySelector('#member-table').getClientRects().length &&
                    !document.querySelector('#members').hidden,
                rows:Array.from(document.querySelectorAll('#members tr'),row=>({
                    name:row.cells[0].innerText, ip:row.cells[1].innerText
                }))
            };"#,
            json!([]),
        )?;
        require(
            displayed_members(expected, &dom),
            "Displayed inventory differs from the client list",
        )
    }

    fn inventory_refresh(&self, members: &Value) -> Result {
        self.members(members)?;
        // Return an empty client list for just one refresh. Leave the bridge untouched.
        self.execute(
            r#"
            const original=window.fetch;
            window.fetch=async (url,options)=>{
                if (url!=='/api/state') return original(url,options);
                window.fetch=original;
                const response=await original(url,options);
                if (!response.ok) return response;
                const state=await response.json();
                state.bridge.members=[];
                return Response.json(state);
            };"#,
            json!([]),
        )?;
        self.click("#refresh")?;
        self.members(&json!([]))?;
        self.click("#refresh")?;
        self.members(members)
    }
}

fn empty_cli(id: &str, image: &str) -> Result<Vec<Value>> {
    let mut output = Vec::new();
    for &(args, code) in contract::EMPTY_CATALOG_EXITS {
        let response = command(&["docker", "exec", id, "outbound-proxy"])
            .args(args.split_whitespace())
            .output()?;
        require(
            response.status.code() == Some(code),
            "Unexpected historical CLI exit",
        )?;
        let text = std::str::from_utf8(&response.stdout)?;
        let stdout = if text.starts_with('{') {
            let mut view = contract::status(&response.stdout)?;
            require(view["deployment"]["image"] == image, "Wrong CLI image")?;
            view["deployment"]["image"] = Value::Null;
            view
        } else {
            json!(text)
        };
        let stderr = std::str::from_utf8(&response.stderr)?;
        // Compare historical usage errors apart from the added priority command.
        output.push(json!([
            code,
            stdout,
            stderr.replace("add,update,priority,use", "add,update,use")
        ]));
    }
    Ok(output)
}

pub(crate) fn compare(old: &str, new: &str) -> Result<Value> {
    load::network()?;
    let fixture = Fixture::start(false)?;
    let browser = Browser::open()?;
    let mut reports = Vec::new();
    for (image, version) in [(old, "old"), (new, "new")] {
        eprintln!("Checking CLI, API and Chromium on {version}");
        let id = load::start(image, version, "172.30.240.2", true)?;
        let cli = empty_cli(&id, image)?;
        let panel = browser.exercise(&id, &fixture, version)?;
        reports.push((cli, panel));
        load::logs_clean(&id)?;
        call(&["docker", "stop", &id])?;
        call(&["docker", "rm", &id])?;
    }
    fixture.verify(&["/old-false", "/old-true", "/new-false", "/new-true"])?;
    require(
        reports[0] == reports[1],
        "Different baseline and candidate CLI or panel responses",
    )?;
    Ok(
        json!({"cli_examples":contract::EMPTY_CATALOG_EXITS.len(),"browser":"ChromeDriver","csrf":true,"editor":true,"row":true,"bulk":true,"forwarding":true}),
    )
}

pub(crate) fn smoke(id: &str, image: &str) -> Result {
    let browser = Browser::open()?;
    browser.visit()?;
    browser.until("disabled local session", "document.querySelector('#login').hidden && document.querySelector('#running').textContent==='Stopped' && !document.querySelector('#failover').checked")?;
    let payload = r#"{"action":"failover","value":true}"#;
    browser.api("/api/action", Some(payload), false, 403)?;
    require(
        cli(id, &["status"], "")?["failover"] == false,
        "Invalid CSRF changed state",
    )?;
    browser.execute(r#"
        const original=window.fetch;
        window.fetch=async (url,options)=>{
            const result=await original(url,options);
            if (url==='/api/action') {
                const state=await result.clone().json();
                window.verifiedChange=Boolean(options.headers['X-CSRF-Token']) && result.status===200 && state.failover===true;
            }
            return result;
        };"#,json!([]))?;
    browser.click("#failover")?;
    browser.until(
        "authenticated failover change",
        "window.verifiedChange && document.querySelector('#failover').checked",
    )?;
    browser.check_reload()?;
    let state = cli(id, &["status"], "")?;
    require(
        state["deployment"]["image"] == image
            && state["failover"] == true
            && state["running"] == false
            && state["recovery_pending"] == false,
        "Failover CLI mismatch",
    )
}
pub fn stable_site(before: &Value, after: &Value) -> bool {
    before["enabled"] == true
        && before["selected"] == "first"
        && crate::rehearsal::client_present(before)
        && before == after
}

pub(crate) fn site(id: &str, fixture: &Fixture) -> Result {
    let browser = Browser::open()?;
    browser.navigate()?;
    browser.until("active route and client","document.querySelector('#selected').textContent==='first' && document.querySelector('#members').textContent.includes('qa-client')")?;
    let prior = browser.api("/api/state", None, true, 200)?;
    browser.screen("settings")?;
    browser.inventory_refresh(&prior["bridge"]["members"])?;
    browser.screen("upstreams")?;
    browser.manual(fixture, fixture.probes())?;
    let after = browser.api("/api/state", None, true, 200)?;
    require(
        stable_site(&prior, &after) && after == cli(id, &["status"], "")?,
        "Site checks changed the route or inventory",
    )
}
