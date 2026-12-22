//! Native Linux guest checks. Only the aggregate counters leave the guest.
use crate::{gateway_lab as lab, oci, smoke::*};
use serde_json::{json, Value};
use std::path::Path;

const PREVIOUS: &str = "98fa81269f7f4fd9165040ca21d1197e35d00586";
const MANIFEST: &str = "sha256:cdb15dfacd3444847729e6eefdb6a1055b7fedd29c532f9d230a4b865e116095";
const CONFIG: &str = "sha256:4da1bcdeed0d2e966128465a451703ced2e75fcb16405357987efabd3a07a14d";

fn phase_known(phase: &str) -> bool {
    matches!(
        phase,
        "connect" | "recover" | "resume" | "site" | "site-resume"
    )
}

pub fn guest(phase: &str, vm: &str, address: &str) -> bool {
    phase_known(phase) && matches!(vm, "kvm" | "qemu") && address == "192.0.2.10/24"
}

fn count(value: &Value, name: &str) -> u64 {
    value[name].as_u64().unwrap_or_default()
}

pub fn accepted(data: &Value, revision: &str, index: &str, image: &str, phase: &str) -> bool {
    let Some(peers) = data["peers"].as_array() else {
        return false;
    };
    let p = &data["probes"];
    let zero = [
        "direct_tcp",
        "direct_dns",
        "direct_udp",
        "direct_ipv6",
        "protected_successes",
        "revoked_successes",
        "survivor_failures",
        "secret_matches",
    ];
    let positive = [
        ("observer_controls", 12),
        ("active_checks", 2),
        ("protected_attempts", 14),
        ("revoked_attempts", 3),
        ("survivor_requests", 4),
        ("ordinary_exit", 1),
        ("first_exit", 1),
        ("second_exit", 1),
        ("questions", 10),
        ("internet_check", 1),
        ("quic_initial_bytes", 1200),
        ("dns_outage_blocked", 1),
        ("dns_disabled_blocked", 1),
        ("refusals", 1),
        ("ordinary_us", 1),
        ("tunnel_us", 1),
        ("bytes", 65536),
        ("ordinary_bytes_per_second", 1),
        ("tunnel_bytes_per_second", 1),
    ];
    let checks = if phase == "connect" {
        p.as_object()
            .is_some_and(|o| o.len() == zero.len() + positive.len() + 1)
            && zero.iter().all(|k| p[k] == 0)
            && positive.iter().all(|(k, n)| count(p, k) >= *n)
            && p["bytes"] == 65536
            && ["tunnel", "ordinary"].iter().all(|path| {
                let latency = count(p, &format!("{path}_us"));
                count(p, &format!("{path}_bytes_per_second")) == 65_536_000_000u64 / latency
            })
            && p["protected_attempts"] == 14
            && p["questions"] == 10
            && p["internet_check"] == 1
            && p["dns_routes"]
                == json!([26443, 26443, 26443, 26443, 26443, 26443, 26444, 26443, 26443, 26443])
            && p["active_checks"] == 2
            && p["ordinary_exit"] == p["first_exit"]
            && p["first_exit"] == 26443
            && p["second_exit"] == 26444
    } else {
        p.as_object().is_some_and(|o| o.len() == 14)
            && p["observer_controls"] == 8
            && ["direct_tcp", "direct_udp", "direct_dns", "direct_ipv6"]
                .iter()
                .all(|k| p[k] == 0)
            && p["revoked_attempts"] == 3
            && p["revoked_successes"] == 0
            && p["secret_matches"] == 0
            && p["live_connections"] == 2
            && [
                "identity_matches",
                "disabled",
                "deleted",
                "rollback",
                "backup_refusal",
            ]
            .iter()
            .all(|name| p[name] == 1)
    };
    phase_known(phase)
        && checks
        && data.as_object().is_some_and(|o| o.len() == 8)
        && data["revision"] == revision
        && data["index"] == index
        && data["image"] == image
        && data["phase"] == phase
        && data["client"] == "linux-kernel"
        && data["platform"] == "linux/amd64"
        && peers.len() == 2
        && peers[0]["id"] != peers[1]["id"]
        && peers.iter().all(|peer| {
            peer.as_object().is_some_and(|o| o.len() == 5)
                && peer["handshake_age_secs"]
                    .as_u64()
                    .is_some_and(|n| n <= 180)
                && ["id", "tx_bytes", "rx_bytes", "kernel_handshake"]
                    .iter()
                    .all(|k| count(peer, k) > 0)
        })
}

pub(crate) const AVAILABILITY_QUERY: &[u8] =
    b"\0\0\x01\0\0\x01\0\0\0\0\0\0\x07example\x03com\0\0\x01\0\x01";
pub(crate) const DIAGNOSTIC_QUERY: &[u8] =
    b"\0\0\x01\0\0\x01\0\0\0\0\0\0\x03one\x03one\x03one\x03one\0\0\x01\0\x01";

pub fn dns_reply(query: &[u8]) -> Option<Vec<u8>> {
    if query.get(4..12)? != b"\x00\x01\0\0\0\0\0\0" {
        return None;
    }
    let (answers, address) = match &query[12..] {
        b"\x05small\x07invalid\0\0\x01\0\x01" => (1, [11, 22, 33, 44]),
        b"\x05large\x07invalid\0\0\x01\0\x01" => (36, [11, 22, 33, 44]),
        _ if query == AVAILABILITY_QUERY => (1, [11, 22, 33, 45]),
        _ if query == DIAGNOSTIC_QUERY => (1, [1, 1, 1, 1]),
        _ => return None,
    };
    let mut packet = query.to_vec();
    packet[2..4].copy_from_slice(&[0x81, 0x80]);
    packet[7] = answers;
    for _ in 0..answers {
        packet.extend_from_slice(b"\xc0\x0c\0\x01\0\x01\0\0\0\x01\0\x04");
        packet.extend_from_slice(&address);
    }
    Some(packet)
}

pub fn run(layout: &Path, phase: &str) -> Result {
    require(phase_known(phase), "Unknown gateway phase")?;
    let resume = matches!(phase, "resume" | "site-resume");
    guard(resume)?;
    require(
        !Path::new("/opt/minipc-outbound-proxy").try_exists()?,
        "Never run gateway exercises on the site host",
    )?;
    let address = call(&["ip", "-o", "-4", "addr", "show", "dev", "enp0s3"])?;
    require(
        guest(
            phase,
            &call(&["systemd-detect-virt", "--vm"])?,
            address.split_whitespace().nth(3).unwrap_or_default(),
        ),
        "Require the isolated gateway VM",
    )?;
    let revision = std::env::var("OP_REVISION").map_err(|_| "Set OP_REVISION")?;
    let index = std::env::var("OP_INDEX_DIGEST").map_err(|_| "Set OP_INDEX_DIGEST")?;
    let verified = oci::validate_layout(layout, &revision)?;
    require(verified.index == index, "Unapproved gateway index")?;
    let containerd = call(&["docker", "info", "--format", "{{json .DriverStatus}}"])?
        .contains("io.containerd.snapshotter.v1");
    let (old, new) = if containerd {
        (MANIFEST, &verified.amd64_manifest)
    } else {
        (CONFIG, &verified.amd64_config)
    };
    if phase != "connect" {
        require(
            matches_image(&inspect("image", old)?, old, PREVIOUS),
            "Wrong Rust baseline",
        )?;
    }
    if !resume {
        load(layout, &verified, containerd)?;
    }
    require(
        matches_image(&inspect("image", new)?, new, &revision),
        "Wrong gateway candidate",
    )?;
    let mut report = json!({"revision":revision,"index":index,"image":new,"phase":phase,"platform":"linux/amd64","client":"linux-kernel"});
    let mut pending = None;
    match phase {
        "connect" => lab::connect(new, &mut report)?,
        "recover" => pending = Some(("gateway-resume", recover(old, new, &mut report)?)),
        "resume" | "site-resume" => {
            let context = rehearsal::resume(&format!("gateway-{phase}"), old, new, &index)?;
            let previous = if phase == "resume" { "recover" } else { "site" };
            require(
                accepted(&context["before"], &revision, &index, new, previous)
                    && context["driver"] == oci::sha256(&fs::read("/proc/self/exe")?),
                "Unrelated gateway checkpoint",
            )?;
            if phase == "resume" {
                self::resume(new, &context, &mut report)?
            } else {
                site_resume(old, new, &context, &mut report)?
            }
            for k in ["rollback", "backup_refusal"] {
                report["probes"][k] = context["before"]["probes"][k].clone();
            }
            require(
                report["peers"][0]["id"] == context["before"]["peers"][0]["id"]
                    && report["peers"][1]["id"] == context["before"]["peers"][1]["id"],
                "Client identity changed after reboot",
            )?;
        }
        "site" => pending = Some(("gateway-site-resume", site_start(old, new, &mut report)?)),
        _ => unreachable!(),
    }
    require(
        accepted(&report, &revision, &index, new, phase),
        "Incomplete gateway evidence",
    )?;
    evidence(&format!("gateway-{phase}"), report.clone())?;
    if let Some((next, mut context)) = pending {
        context["driver"] = oci::sha256(&fs::read("/proc/self/exe")?).into();
        context["before"] = report;
        rehearsal::checkpoint(next, old, new, &index, context)?;
        return Err(Reboot(next).into());
    }
    if resume {
        fs::remove_file(format!("{LAB}/pending.json"))?;
    }
    Ok(())
}

use crate::browser::{verify_enrollment, Browser};
use std::{fs, os::unix::fs::PermissionsExt, process::Command};

pub(crate) fn panel() -> Result<Browser> {
    let browser = Browser::open()?;
    browser.cdp(
        "Page.addScriptToEvaluateOnNewDocument",
        json!({"source":r#"
        const qaFetch=window.fetch;
        window.qaApi=[];
        window.qaDismissed=[];
        window.fetch=async (path,opts)=>{
            const capture=[path,opts];
            qaApi.push(capture);
            const answer=await qaFetch(path,opts);
            capture.push(answer.status,[...answer.headers],await answer.clone().text());
            return answer;
        };"#}),
    )?;
    browser.navigate()?;
    browser.screen("vpn")?;
    browser.until(
        "available gateway",
        "!el('wireguard').hidden && !el('wg-add').disabled && !el('wg-details').hidden",
    )?;
    Ok(browser)
}

pub(crate) fn state(browser: &Browser) -> Result<Value> {
    let view = browser.execute("return request('/api/wireguard')", json!([]))?;
    require(
        view["installed"] == true && view["available"] == true,
        "Missing WireGuard status",
    )?;
    Ok(view["status"].clone())
}

// This isolated guest owns the catalog. Keep a second profile with no
// domains so a failed member cannot silently borrow the other exit.
pub(crate) fn fixture_route(browser: &Browser, member: Option<&str>) -> Result {
    browser.execute(
        r#"
        const member=arguments[0];
        return request('/api/routing').then(async ({generation,upstreams})=>{
            const profiles=member ? [
                {name:'VPN',domains:['*'],upstreams:[member]},
                {name:'Reserve',domains:[],upstreams:upstreams.filter(n=>n!==member)}
            ] : [];
            await request('/api/routing',{generation,routing:{enabled:!!member,profiles}});
            await wireguard.refresh();
        });"#,
        json!([member]),
    )?;
    Ok(())
}

pub(crate) fn toggle(browser: &Browser, enabled: bool) -> Result {
    require(
        state(browser)?["enabled"] == !enabled,
        "Unexpected gateway setting",
    )?;
    browser.execute("el('wg-toggle').click()", json!([]))?;
    browser.until("gateway toggle",&format!("!el('wg-toggle').disabled && el('wg-toggle').getAttribute('aria-checked')==='{enabled}'"))
}

pub(crate) fn edit(browser: &Browser, action: &str, id: u64) -> Result {
    let clicked=browser.execute(r#"
        const [action,id]=arguments;
        const elAction=document.querySelector('#wg-devices tr[data-id="'+id+'"] button[data-action="'+action+'"]');
        if(!elAction || elAction.disabled)return false;
        elAction.click();
        if(action!=='toggle')el('wg-submit').click();
        return true;"#,json!([action,id]))?;
    require(clicked == true, "Missing device command")?;
    browser.until(
        "device command",
        "!el('wg-add').disabled && el('wg-notice').hidden",
    )
}

pub(crate) fn enroll(browser: &Browser, name: &str, rekey: Option<u64>) -> Result<Value> {
    if let Some(id) = rekey {
        edit(browser, "rekey", id)?;
    } else {
        browser.execute(
            "el('wg-add').click(); el('wg-name').value=arguments[0]; el('wg-submit').click()",
            json!([name]),
        )?;
    }
    browser.until(
        "one-time enrollment",
        "!el('wg-download').hidden && !el('wg-add').disabled",
    )?;
    let status = state(browser)?;
    let row = device(&status, name)?;
    let public=browser.execute("return JSON.parse(qaApi.filter(([path,opts])=>path==='/api/wireguard' && opts?.body).at(-1)[1].body).action.public",json!([]))?;
    let dir = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")?;
    call(&["chown", "lab", dir.path().to_str().ok_or("Download path")?])?;
    verify_enrollment(
        browser,
        dir.path(),
        &status,
        row,
        public.as_str().ok_or("Missing submitted public key")?,
    )?;
    let profile = fs::read_to_string(dir.path().join("outbound.conf"))?;
    dir.close()?;
    let clean=browser.execute(r#"
        el('wg-close').click();
        qaDismissed.push(document.documentElement.outerHTML);
        return indexedDB.databases().then(dbs=>!dbs.length && !localStorage.length && !sessionStorage.length &&
            !el('wg-dialog').open && !el('wg-qr').width && !el('wg-download').hasAttribute('href'))"#,json!([]))?;
    require(clean == true, "Browser retained enrollment material")?;
    Ok(json!({"name":name,"id":row["id"],"ipv4":row["ipv4"],"ipv6":row["ipv6"],"profile":profile}))
}

pub(crate) fn secret(profile: &Value) -> Result<&str> {
    profile["profile"]
        .as_str()
        .and_then(|s| s.lines().nth(1)?.strip_prefix("PrivateKey = "))
        .filter(|s| s.len() == 44)
        .ok_or("Missing device key".into())
}

pub(crate) fn device<'a>(status: &'a Value, name: &str) -> Result<&'a Value> {
    status["devices"]
        .as_array()
        .and_then(|rows| rows.iter().find(|row| row["name"] == name))
        .ok_or("Missing enrolled device".into())
}

pub(crate) struct Peer(pub(crate) &'static str);
impl Drop for Peer {
    fn drop(&mut self) {
        let _ = command(&["ip", "netns", "delete", self.0]).output();
    }
}

impl Peer {
    pub(crate) fn exec(&self, args: &[&str]) -> Command {
        let mut cmd = command(&["ip", "netns", "exec", self.0]);
        cmd.args(args);
        cmd
    }

    pub(crate) fn run(&self, args: &[&str]) -> Result<String> {
        checked(self.exec(args).output()?, args[0])
    }

    pub(crate) fn import(name: &'static str, profile: &Value, status: &Value) -> Result<Self> {
        let file = profile["profile"].as_str().ok_or("Missing enrollment")?;
        require(
            crate::browser::enrollment_matches(file.as_bytes(), file.as_bytes(), status, profile),
            "Unexpected profile fields",
        )?;
        let dir = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in("/run")?;
        let path = dir.path().join("wg0.conf");
        fs::write(&path, file)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        let config = call(&[
            "wg-quick",
            "strip",
            path.to_str().ok_or("Private profile path")?,
        ])?;
        dir.close()?;
        // Keep the UDP socket in the guest root namespace. Route only the
        // disposable outer endpoint to the local publication in this isolated LAN.
        call(&["ip", "netns", "add", name])?;
        let peer = Self(name);
        peer.run(&["ip", "link", "set", "lo", "up"])?;
        call(&["ip", "link", "add", name, "type", "wireguard"])?;
        if let Err(e) = call(&["ip", "link", "set", name, "netns", name]) {
            let _ = command(&["ip", "link", "del", name]).output();
            return Err(e);
        }
        let config = config.replace("11.22.33.55:51821", "192.0.2.10:51821");
        checked(
            input(
                peer.exec(&["wg", "setconf", name, "/dev/stdin"]),
                config.as_bytes(),
            )?,
            "Import kernel WireGuard profile",
        )?;
        for (addr, prefix) in [("ipv4", 32), ("ipv6", 128)] {
            peer.run(&[
                "ip",
                "addr",
                "add",
                &format!(
                    "{}/{prefix}",
                    profile[addr].as_str().ok_or("Missing peer address")?
                ),
                "dev",
                name,
            ])?;
        }
        peer.run(&["ip", "link", "set", name, "mtu", "1280", "up"])?;
        for family in ["-4", "-6"] {
            peer.run(&["ip", family, "route", "add", "default", "dev", name])?;
        }
        Ok(peer)
    }

    pub(crate) fn handshake(&self) -> Result<u64> {
        Ok(self
            .run(&["wg", "show", self.0, "latest-handshakes"])?
            .split_whitespace()
            .nth(1)
            .ok_or("Missing kernel peer")?
            .parse()?)
    }

    pub(crate) fn observed(&self, browser: &Browser, profile: &Value) -> Result<Value> {
        let status = state(browser)?;
        let row = device(
            &status,
            profile["name"].as_str().ok_or("Missing peer label")?,
        )?;
        require(
            row["enabled"] == true
                && row["id"] == profile["id"]
                && row["ipv4"] == profile["ipv4"]
                && row["ipv6"] == profile["ipv6"],
            "Changed device identity",
        )?;
        Ok(
            json!({"id":row["id"],"tx_bytes":row["tx_bytes"],"rx_bytes":row["rx_bytes"],"handshake_age_secs":row["handshake_age_secs"],"kernel_handshake":self.handshake()?}),
        )
    }
}

use crate::rehearsal::{self as rehearsal, Reboot};
use std::{net::UdpSocket, os::unix::fs::DirBuilderExt};

const VOLUME: &str = "outbound-proxy-gateway";

fn snapshot(volume: &str, new: &str, active: bool) -> Result {
    let dir = format!("{LAB}/{}", if active { "busy" } else { "offline" });
    fs::DirBuilder::new().mode(0o700).create(&dir)?;
    let binary = std::env::current_exe()?;
    let result = command(&[
        binary.to_str().ok_or("Missing driver")?,
        "snapshot-gateway",
        volume,
        &dir,
    ])
    .env("OP_UTILITY_IMAGE", new)
    .output()?;
    if active {
        require(
            result.status.code() == Some(1)
                && String::from_utf8_lossy(&result.stderr).contains("stopped catalog volume")
                && fs::read_dir(&dir)?.next().is_none(),
            "Gateway snapshot failed to reject a live writer",
        )
    } else {
        checked(result, "Offline gateway snapshot")?;
        Ok(())
    }
}

fn fixture_gateway(browser: &Browser, volume: &str, enabled: bool) -> Result {
    // The standalone rehearsal starts with an empty catalog. The site
    // rehearsal already has two entries. Restore both before proxy-only rollback.
    if enabled {
        if volume == VOLUME {
            cli(&default_service()?, &["add", "first"], crate::load::FIRST)?;
        }
        fixture_route(browser, Some("first"))?;
        toggle(browser, true)
    } else {
        toggle(browser, false)?;
        fixture_route(browser, None)?;
        if volume == VOLUME {
            cli(&default_service()?, &["remove", "first"], "")?;
        }
        Ok(())
    }
}

fn profiles(volume: &str) -> Result<Value> {
    let browser = panel()?;
    fixture_gateway(&browser, volume, true)?;
    let retired = enroll(&browser, "One", None)?;
    let one = enroll(&browser, "One", Some(count(&retired, "id")))?;
    let two = enroll(&browser, "Two", None)?;
    let disabled = enroll(&browser, "Off", None)?;
    let removed = enroll(&browser, "Deleted", None)?;
    edit(&browser, "toggle", count(&disabled, "id"))?;
    edit(&browser, "delete", count(&removed, "id"))?;
    let status = state(&browser)?;
    let profiles = [one, two, disabled, removed, retired];
    lab::check_browser(&browser, volume, &profiles)?;
    Ok(
        json!({"server":status["server_public"],"generation":status["revision"],"profiles":profiles}),
    )
}

fn deployed(base: Option<&str>, image: &str, context: &Value, report: &mut Value) -> Result {
    let (proxy, gateway, volumes) = if let Some(base) = base {
        let (proxy, gateway) = lab::services(base, image)?;
        (proxy, gateway, [CATALOG, SITE_STATE])
    } else {
        let id = default_service()?;
        let gateway = call(&[
            "docker",
            "ps",
            "-q",
            "--no-trunc",
            "--filter",
            "label=com.docker.compose.service=gateway",
        ])?;
        require(
            ready(&id, image)?["enabled"] == false
                && oci::hex(&gateway, 64)
                && inspect("container", &gateway)?["Image"] == image
                && call(&["docker", "port", &gateway, "51821/udp"])? == "192.0.2.10:51821",
            "Unexpected installer recovery",
        )?;
        (id, gateway, ["outbound-proxy-catalog", VOLUME])
    };
    let browser = panel()?;
    let status = state(&browser)?;
    let profiles = context["profiles"]
        .as_array()
        .filter(|v| v.len() == 5)
        .ok_or("Missing private client checkpoint")?;
    require(
        status["enabled"] == true
            && status["server_public"] == context["server"]
            && status["revision"] == context["generation"]
            && status["devices"]
                .as_array()
                .is_some_and(|list| list.len() == 3)
            && device(&status, "Off")?["enabled"] == false
            && device(&status, "Deleted").is_err(),
        "Changed identity, settings or revocations",
    )?;
    let mut p = json!({"identity_matches":1,"disabled":1,"deleted":1});
    let proxy_view = lab::Observer::start(&proxy, true, &mut p)?;
    let gateway_view = lab::Observer::start(&gateway, false, &mut p)?;
    let mut peers = Vec::new();
    for (name, profile) in ["qa1", "qa2"].into_iter().zip(profiles) {
        let peer = Peer::import(name, profile, &status)?;
        if base.is_none() {
            // The unmodified standalone installer has no laboratory CA. Leave
            // forwarding off and distinguish a handshake from origin access.
            let output = lab::curl(Some(&peer), "http", "disabled", "2").output()?;
            require(
                matches!(output.status.code(), Some(7 | 28 | 52 | 56)) && output.stdout.is_empty(),
                "Unexpected forwarding after recovery",
            )?;
        } else {
            lab::transfer(Some(&peer), "https", "reconnected", 26443)?;
        }
        let observed = peer.observed(&browser, profile)?;
        require(
            count(&observed, "kernel_handshake") > 0
                && observed["handshake_age_secs"]
                    .as_u64()
                    .is_some_and(|n| n <= 180),
            "Missing authenticated recovery peer",
        )?;
        peers.push(observed);
    }
    p["live_connections"] = peers.len().into();
    for profile in &profiles[2..] {
        let peer = Peer::import("qa3", profile, &status)?;
        lab::denied_key(&peer, &mut p)?;
    }
    proxy_view.finish(&mut p)?;
    gateway_view.finish(&mut p)?;
    lab::check_browser(&browser, volumes[1], profiles)?;
    lab::secrets(&[&proxy, &gateway], &volumes, profiles)?;
    if base.is_none() {
        lab::scan_backups(
            profiles,
            &[
                &format!("{STATE}/catalog.tar.gz"),
                &format!("{STATE}/gateway.tar.gz"),
            ],
        )?;
    }
    p["secret_matches"] = 0.into();
    report["peers"] = peers.into();
    report["probes"] = p;
    Ok(())
}

fn absent(old: &str) -> Result {
    require(
        ready(&default_service()?, old)?["enabled"] == false
            && call(&[
                "docker",
                "ps",
                "-aq",
                "--filter",
                "label=com.docker.compose.service=gateway",
            ])?
            .is_empty()
            && UdpSocket::bind("192.0.2.10:51821").is_ok(),
        "Gateway survived application rollback",
    )
}

fn recover(old: &str, new: &str, report: &mut Value) -> Result<Value> {
    fs::DirBuilder::new().mode(0o700).create(LAB)?;
    eprintln!("Installing the prior Rust release with its own wrapper");
    checked(
        command(&[
            "/root/baseline/scripts/docker-proxy.sh",
            "install",
            "--image",
            old,
            "--local-only",
        ])
        .current_dir("/root/baseline")
        .output()?,
        "Install previous Rust baseline",
    )?;
    absent(old)?;
    let original = default_service()?;
    let upgrade = [
        WRAPPER,
        "install",
        "--image",
        new,
        "--wireguard",
        "--wg-bind",
        "192.0.2.10",
        "--wg-endpoint",
        "11.22.33.55",
    ];
    let conflict = || -> Result {
        let failure = command(&upgrade).output()?;
        require(
            failure.status.code() == Some(1)
                && default_service()? == original
                && rehearsal::record()?["pending"].is_null(),
            "Conflict changed the running proxy",
        )
    };
    eprintln!("Checking UDP and route conflicts before replacement");
    let socket = UdpSocket::bind("192.0.2.10:51821")?;
    conflict()?;
    drop(socket);
    call(&["ip", "addr", "add", "10.83.0.254/24", "dev", "lo"])?;
    let result = conflict();
    call(&["ip", "addr", "del", "10.83.0.254/24", "dev", "lo"])?;
    result?;
    eprintln!("Upgrading the standalone deployment");
    call(&upgrade)?;
    let mut context = profiles(VOLUME)?;
    context["owner"] = rehearsal::record()?["owner"].clone();
    snapshot(VOLUME, new, true)?;
    eprintln!("Rolling back to the proxy only and reattaching current peers");
    fixture_gateway(&panel()?, VOLUME, false)?;
    call(&[WRAPPER, "rollback"])?;
    absent(old)?;
    call(&upgrade)?;
    fixture_gateway(&panel()?, VOLUME, true)?;
    context["generation"] = (count(&context, "generation") + 2).into();
    deployed(None, new, &context, report)?;
    report["probes"]["rollback"] = 1.into();
    report["probes"]["backup_refusal"] = 1.into();
    eprintln!("Interrupting a new deployment with a durable pending journal");
    rehearsal::interrupt()?;
    require(
        rehearsal::record()?["pending"]["gateway"]["public_key"] == context["server"],
        "Lost identity in pending journal",
    )?;
    Ok(context)
}

fn resume(new: &str, context: &Value, report: &mut Value) -> Result {
    wait(90, "standalone boot reconciliation", || {
        rehearsal::record().is_ok_and(|r| r["pending"].is_null())
    })?;
    let record = rehearsal::record()?;
    require(
        record["owner"] == context["owner"]
            && record["active"]["gateway"]["public_key"] == context["server"]
            && record["active"]["image"] == new
            && record["active"]["port"] == 18888
            && call(&[
                "systemctl",
                "show",
                "--value",
                "-p",
                "Result",
                "outbound-proxy-lan.service",
            ])? == "success",
        "Boot did not restore the committed deployment",
    )?;
    deployed(None, new, context, report)
}

const CATALOG: &str = "qa-outbound-catalog";
const SITE_STATE: &str = "qa-outbound-gateway";
const UDP_POLICY: &str = r#"
table ip qa_gateway_maintenance {
  chain hold {
    type filter hook prerouting priority -301; policy accept;
    ip daddr { 192.0.2.10, 172.22.242.2 } udp dport 51821 counter drop
  }
}
"#;

fn hold() -> Result {
    rehearsal::hold()?;
    rehearsal::write_site("gateway-hold.nft", UDP_POLICY)?;
    fs::write(format!("{UNIT}.d/hold.conf"),format!("[Service]\nExecStartPre=/usr/sbin/nft -f {LAB}/hold.nft\nExecStartPre=/usr/sbin/nft -f {LAB}/gateway-hold.nft\n"))?;
    call(&["systemctl", "daemon-reload"])?;
    call(&["nft", "-f", &format!("{LAB}/gateway-hold.nft")])?;
    verify_hold()
}

fn verify_hold() -> Result {
    let active = call(&[
        "nft",
        "-s",
        "-n",
        "list",
        "table",
        "ip",
        "qa_gateway_maintenance",
    ])?;
    require(
        active.split_whitespace().eq(UDP_POLICY
            .replace("192.0.2.10, 172.22.242.2", "172.22.242.2, 192.0.2.10")
            .split_whitespace()),
        "Unexpected site UDP deny",
    )
}

fn reopen(
    old: &str,
    label: &str,
    fixture: &crate::load::Fixture,
    paths: &mut Vec<String>,
) -> Result {
    rehearsal::closed()?;
    verify_hold()?;
    rehearsal::activate(old, label, fixture, paths)?;
    call(&["nft", "delete", "table", "ip", "qa_gateway_maintenance"])?;
    Ok(())
}

const UDP_CONTROL: &str = "/etc/systemd/system/qa-udp-control.service";
const UDP_UNIT: &str = r#"[Unit]
Description=Unrelated UDP endpoint
After=network-online.target
[Service]
ExecStart=/usr/bin/nc -u -k -l -d -n 51820
StandardOutput=append:/opt/qa-outbound-proxy/control.txt
[Install]
WantedBy=multi-user.target
"#;

fn udp_check() -> Result {
    require(
        fs::read_to_string(UDP_CONTROL)? == UDP_UNIT,
        "Existing UDP service changed",
    )?;
    let socket = UdpSocket::bind("192.0.2.10:0")?;
    let payload = installer::uuid()?;
    wait(5, "unrelated UDP listener", || {
        socket
            .send_to(payload.as_bytes(), "192.0.2.10:51820")
            .is_ok()
            && fs::read_to_string(format!("{LAB}/control.txt")).is_ok_and(|s| s.contains(&payload))
    })
}

fn site_start(old: &str, new: &str, report: &mut Value) -> Result<Value> {
    let fixture = crate::load::Fixture::start(false)?;
    let mut paths = Vec::new();
    eprintln!("Checking the prior Rust service and unrelated UDP publication");
    fs::File::create_new(UDP_CONTROL)?;
    fs::write(UDP_CONTROL, UDP_UNIT)?;
    call(&["systemctl", "daemon-reload"])?;
    call(&["systemctl", "enable", "--now", "qa-udp-control.service"])?;
    udp_check()?;
    let client = rehearsal::setup_site(old, new)?;
    let ingress = rehearsal::site_policy()?;
    let entries = ["first", "second"];
    let prior = rehearsal::local(old, "prior", &entries, &mut paths)?;
    rehearsal::published("prior", &fixture, &mut paths)?;
    hold()?;
    rehearsal::stopped(old)?;
    let saved = rehearsal::snapshot(CATALOG, &format!("{LAB}/prior"), new)?;
    require(
        rehearsal::site_backup(&saved.state, false),
        "Invalid prior site catalog",
    )?;
    eprintln!("Installing the gateway under the verified site hold");
    let key = lab::provision(new)?;
    let (proxy, gateway) = lab::install(old, new, &key)?;
    rehearsal::identities(&proxy)?;
    require(
        rehearsal::local_image(old, new, "upgrade", &entries, &mut paths)? == prior,
        "Site inventory or published endpoints changed",
    )?;
    crate::browser::site(&proxy, &fixture)?;
    let mut context = profiles(SITE_STATE)?;
    require(context["server"] == key, "Mismatched site public identity")?;
    snapshot(SITE_STATE, new, true)?;
    reopen(old, "upgrade", &fixture, &mut paths)?;
    deployed(Some(old), new, &context, report)?;
    udp_check()?;
    eprintln!("Testing service loss, independent recovery and rollback");
    call(&["docker", "stop", &gateway])?;
    lab::transfer(None, "https", "gateway-down", 26443)?;
    call(&["docker", "start", &gateway])?;
    call(&["docker", "restart", &proxy])?;
    deployed(Some(old), new, &context, report)?;
    hold()?;
    fixture_gateway(&panel()?, SITE_STATE, false)?;
    rehearsal::compose(old, &["stop", "gateway"])?;
    rehearsal::stopped(old)?;
    snapshot(SITE_STATE, new, false)?;
    let catalog = rehearsal::snapshot(CATALOG, &format!("{LAB}/upgrade"), new)?;
    lab::scan_backups(
        context["profiles"].as_array().ok_or("Missing profiles")?,
        &[
            &format!("{LAB}/offline/gateway.tar.gz"),
            &format!("{LAB}/upgrade/catalog.tar.gz"),
            &format!("{LAB}/prior/catalog.tar.gz"),
        ],
    )?;
    require(
        catalog.state == saved.state,
        "Catalog changed during upgrade",
    )?;
    rehearsal::compose(old, &["rm", "-f", "gateway"])?;
    fs::remove_file(format!("{LAB}/compose.override.yaml"))?;
    rehearsal::launch_site(old)?;
    require(
        UdpSocket::bind("192.0.2.10:51821").is_ok()
            && rehearsal::local(old, "rollback", &entries, &mut paths)? == prior,
        "Incomplete site rollback",
    )?;
    reopen(old, "rollback", &fixture, &mut paths)?;
    hold()?;
    rehearsal::stopped(old)?;
    let _ = lab::install(old, new, &key)?;
    require(
        rehearsal::local_image(old, new, "reattach", &entries, &mut paths)? == prior
            && rehearsal::site_policy()? == ingress,
        "Unexpected site drift",
    )?;
    fixture_gateway(&panel()?, SITE_STATE, true)?;
    context["generation"] = (count(&context, "generation") + 2).into();
    deployed(Some(old), new, &context, report)?;
    report["probes"]["rollback"] = 1.into();
    report["probes"]["backup_refusal"] = 1.into();
    fixture.verify(&paths.iter().map(String::as_str).collect::<Vec<_>>())?;
    udp_check()?;
    context["ingress"] = ingress.into();
    context["client"] = client.into();
    context["prior"] = prior;
    context["backup"] = saved.sha256.into();
    Ok(context)
}

fn site_resume(old: &str, new: &str, context: &Value, report: &mut Value) -> Result {
    let fixture = crate::load::Fixture::start(true)?;
    let entered =
        |unit: &str, property: &str| call(&["systemctl", "show", "--value", "-p", property, unit]);
    require(
        rehearsal::boot_order(
            &entered("qa-outbound.service", "ActiveEnterTimestampMonotonic")?,
            &entered("docker.service", "ExecMainStartTimestampMonotonic")?,
        ) && rehearsal::site_policy()? == context["ingress"]
            && inspect("container", "qa-client")?["Id"] == context["client"]
            && oci::sha256(&fs::read(format!("{LAB}/prior/catalog.tar.gz"))?) == context["backup"],
        "Invalid boot hold, saved backup or existing site client",
    )?;
    udp_check()?;
    verify_hold()?;
    rehearsal::closed()?;
    let mut paths = Vec::new();
    let images = rehearsal::compose(old, &["config", "--images"])?;
    require(
        images.lines().eq([new, new])
            && rehearsal::local_image(old, new, "reboot", &["first", "second"], &mut paths)?
                == context["prior"],
        "Lost override or site settings",
    )?;
    deployed(Some(old), new, context, report)?;
    reopen(old, "reboot", &fixture, &mut paths)?;
    udp_check()
}

/// Check both WireGuard and Web Crypto's unpadded, URL-safe encoding.
pub fn secret_free(text: &str, needles: &[String]) -> bool {
    needles.iter().all(|key| {
        let jwk = key
            .trim_end_matches('=')
            .replace('+', "-")
            .replace('/', "_");
        !text.contains(key) && !text.contains(&jwk)
    })
}

pub fn browser_clean(data: &Value, keys: &[String]) -> bool {
    let text = data.to_string();
    let compact = text.split_whitespace().collect::<String>();
    data["api"].as_array().is_some_and(|a| !a.is_empty())
        && data["dismissed"].is_array()
        && data["dom"].is_string()
        && data["terminal"].is_object()
        && !text.contains("fixture-only")
        && !text.contains(crate::load::AUTH.trim_start_matches("Basic "))
        && secret_free(&text, keys)
        && secret_free(&compact, keys)
}

/// Check the invariant long header and QUIC v1 Initial packet type before replay.
pub fn initial_header(data: &[u8]) -> bool {
    data.len() >= 1200
        && data[0] & 0xf0 == 0xc0
        && data[1..5] == [0, 0, 0, 1]
        && (8..=20).contains(&data[5])
        && data[6 + usize::from(data[5])] <= 20
}
