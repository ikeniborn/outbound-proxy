#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use serde_json::json;
use std::{
    fs::Permissions,
    io::{Read, Write},
    net::{SocketAddr, TcpListener},
    os::unix::fs::PermissionsExt,
    path::PathBuf,
};
use xtask::browser::{enrollment_matches, verify_enrollment, Browser};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

#[test]
fn embeds_the_reviewed_qr_encoder_and_license() {
    for (bytes, expected) in [
        (
            include_bytes!("../../../scripts/outbound_proxy/web/qrcodegen.js").as_slice(),
            "06a9e58c9d67bf5526eae5af7b60b72be015268240b1e4d380fb5a78ca2417ba",
        ),
        (
            include_bytes!("../../../docs/security/qr-encoder-license.txt").as_slice(),
            "110454636597685437f32965dc4a574ffde0f86534e6387a6fa1801d6b157b63",
        ),
    ] {
        assert_eq!(xtask::oci::sha256(bytes), expected);
    }
}

#[test]
fn rejects_mismatched_qr_and_injected_directives() {
    let server = format!("{}Q=", "B".repeat(42));
    let status = json!({"server_public":server,"dns":"10.83.0.1","endpoint":"192.0.2.1:51821"});
    let row = json!({"ipv4":"10.83.0.2","ipv6":"fd00::2"});
    let file = format!("[Interface]\nPrivateKey = {}Y=\nAddress = 10.83.0.2/32, fd00::2/128\nDNS = 10.83.0.1\n\n[Peer]\nPublicKey = {server}\nEndpoint = 192.0.2.1:51821\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n", "x".repeat(42));
    let bytes = file.as_bytes();
    assert!(enrollment_matches(bytes, bytes, &status, &row));
    assert!(!enrollment_matches(bytes, &bytes[1..], &status, &row));
    for wrong in [
        file.replace("::/0", "::/1"),
        file.replace("::2", "::3"),
        file.replace("= 25", "= 25\nPostUp = extra"),
    ] {
        assert!(!enrollment_matches(
            wrong.as_bytes(),
            wrong.as_bytes(),
            &status,
            &row
        ));
    }
}

// Serve a single synthetic page. No browser request reaches a real panel.
fn fixture(screen: &str) -> Result<Browser> {
    let driver = PathBuf::from(std::env::var("OP_CHROMEDRIVER")?);
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let SocketAddr::V4(address) = listener.local_addr()? else {
        unreachable!()
    };
    let mut html = include_str!("../../../scripts/outbound_proxy/web/index.html")
        .replace("<body>", "<body data-local-session=\"true\">")
        .replace(
            "<link rel=\"stylesheet\" href=\"/style.css\">",
            &format!(
                "<style>{}</style>",
                include_str!("../../../scripts/outbound_proxy/web/style.css")
            ),
        );
    let mut scripts = format!("<script>{FIXTURE}</script>");
    for (name, script) in [
        (
            "qrcodegen",
            include_str!("../../../scripts/outbound_proxy/web/qrcodegen.js"),
        ),
        (
            "language",
            include_str!("../../../scripts/outbound_proxy/web/language.js"),
        ),
        (
            "app",
            include_str!("../../../scripts/outbound_proxy/web/app.js"),
        ),
        (
            "wireguard",
            include_str!("../../../scripts/outbound_proxy/web/wireguard.js"),
        ),
    ] {
        html = html.replace(&format!("<script src=\"/{name}.js\" defer></script>"), "");
        scripts.push_str(&format!("<script>{script}</script>"));
    }
    let body = html.replace("</body>", &(scripts + "</body>"));
    let server = std::thread::spawn(move || -> std::io::Result<()> {
        let (mut stream, _) = listener.accept()?;
        let _ = stream.read(&mut [0; 4096])?;
        write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len())
    });
    let browser = Browser::fixture(&driver, address)?;
    server.join().unwrap()?;
    check(
        &browser,
        "Open requested panel screen",
        &format!(
            r#"
        if (!await until(()=>shown('#navigation'))) return false;
        click('#nav-{screen}');
        return await until(()=>shown('[data-screen="{screen}"]') && ('{screen}' !== 'vpn' || shown('#wg-devices tr')));
    "#
        ),
    )?;
    Ok(browser)
}

const FIXTURE: &str = r#"
const qa = {
  status: {revision: 4, enabled: false, dns: "10.83.0.1", endpoint: "192.0.2.1:51821",
    server_public: btoa("s".repeat(32)), devices: [
      {id: 1, name: "<img src=x onerror=alert()>", enabled: false, ipv4: "10.83.0.2", ipv6: "fd00::2", handshake_age_secs: null, rx_bytes: 0, tx_bytes: 0},
      {id: 2, name: "Old", enabled: true, ipv4: "10.83.0.3", ipv6: "fd00::3", handshake_age_secs: 181, rx_bytes: 15, tx_bytes: 27},
      {id: 3, name: "Tablet", enabled: true, ipv4: "10.83.0.4", ipv6: "fd00::4", handshake_age_secs: 179, rx_bytes: 145, tx_bytes: 827}
    ]}, installed: true, available: true, profile_ready: true, forwarding: false, route_id: null, selected: "first", session_remaining_secs: 90
};
const posts = [], requests = [], revoke = URL.revokeObjectURL.bind(URL), revoked = [];
URL.revokeObjectURL = url => { revoked.push(url); revoke(url); };
const originalExport = crypto.subtle.exportKey.bind(crypto.subtle);
let generated, blob;
crypto.subtle.exportKey = async (...args) => {
  const result = await originalExport(...args);
  if (result.d) generated = result.d.replace(/-/g,"+").replace(/_/g,"/") + "=";
  return result;
};
const makeUrl = URL.createObjectURL.bind(URL);
URL.createObjectURL = object => { blob = object; return makeUrl(object); };
for (const name of ["debug","info","log","error","warn"]) console[name] = (...args) => requests.push(JSON.stringify(args));
let errorCode = 0, block = false, release, failGet = 0, reads = 0, lostReply = false;
let checkProfile, stage = "passed", holdReads = false, upstreams = [], docker = false;
const checks = [], pendingReads = [];
const panelState = () => Response.json({upstreams, selected:qa.selected, enabled:qa.forwarding,
  running:qa.forwarding, deployment:qa.deployment, docker, docker_supported:true, bridge:qa.bridge}, {headers:{"X-Catalog-Generation":qa.generation || "empty",
    ...(qa.forwarding ? {"X-Proxy-Listeners":qa.listeners || "HTTP"} : {})}});
window.fetch = async (path, opts) => {
  requests.push(JSON.stringify([path, opts]));
  if (path === "/api/session") return Response.json({csrf:"session"});
  if (path === "/api/state") return panelState();
  if (path === "/api/routing") return Response.json({generation:qa.generation || "empty",selected:qa.selected,routing:qa.routing || {enabled:false,profiles:[]},
    upstreams:upstreams.map(u=>u.name),errors:[]});
  if (path === "/api/health") return Response.json({generation:qa.routing?.enabled ? qa.generation || "empty" : undefined,rows:qa.health || [],choices:qa.choices});
  if (opts.headers["X-CSRF-Token"] !== "session") throw new Error();
  if (path === "/api/access") return Response.json({mode:"off"});
  if (path === "/api/proxy/connections") return Response.json(qa.connections || {password:null,device:null,docker:null});
  if (path === "/api/proxy/traffic") return Response.json({rx_bytes:0,tx_bytes:0});
  if (path === "/api/docker/traffic") return Response.json({listener:null,clients:[]});
  if (path === "/api/action" && opts.method === "POST") {
    const change = JSON.parse(opts.body);
    if (change.action === "docker") docker = change.value;
    else if (change.action !== "update") throw new Error();
    return panelState();
  }
  if (path === "/api/routing/check" && opts.method === "POST") {
    checks.push(JSON.parse(opts.body));
    const profile = checkProfile || checks.at(-1).profile;
    const upstream = qa.routing.profiles.find(p=>p.name===profile)?.upstreams[0];
    const result = {generation:qa.generation, profile, upstream, elapsed_ms:320, result:stage,
      session_remaining_secs:qa.session_remaining_secs};
    if (qa.groups) result.groups = qa.groups;
    if (stage === "passed") result.exit_ip = "11.22.33.44";
    const reply = errorCode ? Response.json({error:"untrusted"}, {status:errorCode}) : Response.json(result);
    if (block) await new Promise(resolve => release = resolve);
    return reply;
  }
  if (path !== "/api/wireguard") throw new Error();
  if (opts.method === "GET") {
    reads++;
    if (failGet) return Response.json({}, {status:failGet});
    const reply = Response.json(qa);
    if (holdReads) await new Promise(resolve => pendingReads.push(resolve));
    return reply;
  }
  const {revision, action} = JSON.parse(opts.body);
  posts.push(action);
  if (block) await new Promise(resolve => release = resolve);
  if (errorCode) return Response.json({}, {status:errorCode});
  if (revision !== qa.status.revision) return Response.json({}, {status:409});
  qa.status.revision++;
  const rows = qa.status.devices;
  let id = action.id, item = rows.find(row=>row.id === id);
  if (action.kind === "gateway") qa.status.enabled = action.enabled;
  if (action.kind === "enable") item.enabled = action.enabled;
  if (action.kind === "limits") item.limits = action.limits;
  if (action.kind === "delete") rows.splice(rows.indexOf(item), 1);
  if (action.kind === "add") {
    id = qa.status.revision;
    rows.push({id, name: action.name, enabled:true, ipv4:"10.83.0.5", ipv6:"fd00::5", handshake_age_secs:null, rx_bytes:0, tx_bytes:0});
  }
  if (action.kind === "rekey") Object.assign(item, {ipv4:"10.83.0.6", ipv6:"fd00::6"});
  if (action.public) {
    const raw = Uint8Array.from(atob(action.public), c => c.charCodeAt(0));
    rows.find(row=>row.id === id).key_fingerprint = base64(await crypto.subtle.digest("SHA-256", raw));
  }
  if (lostReply) return Response.json({}, {status:503});
  return Response.json({...qa, id});
};
const $ = selector => document.querySelector(selector);
const shown = selector => Boolean($(selector)?.getClientRects().length);
const click = selector => $(selector).click();
const observation = (i=0) => document.querySelectorAll('.profile-result')[i].textContent;
const passed = () => observation().includes('11.22.33.44');
const recoveryVisible = () => shown('#wg-notice') && $('#wg-notice').innerText.includes('Replace the key');
const addDevice = () => { click('#wg-add'); $('#wg-name').value = 'Test'; click('#wg-submit'); };
const chooseProfile = text => {
  const transfer = new DataTransfer();
  transfer.items.add(new File([text], 'outbound.conf'));
  $('#wg-profile-file').files = transfer.files;
  click('#wg-submit');
};
const cleared = () => !$('#wg-dialog').open && !$('#wg-qr').width && !$('#wg-download').hasAttribute('href') && !$('#wg-name').value;
const clean = async () => ![document.documentElement.outerHTML, ...requests].some(s=>s.includes(generated)
  || s.includes(generated.replace(/\+/g,"-").replace(/\//g,"_").replace("=","")))
  && !(localStorage.length || sessionStorage.length || (await indexedDB.databases()).length);
const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
async function until(test) {
  for (let i=0; i<120; i++) {
    if (test()) return true;
    await pause(20);
  }
  return false;
}
async function setupChecks() {
  qa.generation = 'current';
  qa.routing = {enabled:true,profiles:[
    {name:'ru',domains:['ru'],upstreams:['second']},
    {name:'Other',domains:['*'],upstreams:['first']},
    {name:'Draft',domains:[],upstreams:[]}
  ]};
  qa.forwarding=true;
  upstreams=['first','second'].map(name=>({name, host:'localhost', port:8080}));
  await refresh();
  return await until(()=>shown('.profile-check') && !$('.profile-check').disabled);
}
"#;

fn check(browser: &Browser, label: &str, script: &str) -> Result {
    let script = format!("return (async()=>{{ {script} }})().catch(()=>false)");
    assert!(browser.execute(&script, json!([]))? == true, "{label}");
    Ok(())
}

#[test]
#[ignore = "Requires OP_CHROMEDRIVER and an unprivileged user"]
fn internet_check_is_manual_and_bound_to_the_current_profile() -> Result {
    let browser = fixture("routing")?;
    check(
        &browser,
        "Test each saved profile independently while WireGuard is off",
        r#"
        if (!await setupChecks() || $('#wg-check') || $('#wg-result') || checks.length) return false;
        const buttons = document.querySelectorAll('.profile-check');
        if (buttons.length !== 3 || !buttons[2].disabled || qa.status.enabled) return false;
        block=true;
        buttons[0].click();
        if (!buttons[0].disabled || !buttons[1].disabled || !/Checking/.test(observation())
            || $('#nav-vpn').disabled || checks.length!==1) return false;
        block=false; release();
        if (!await until(passed) || !observation().includes('second') || !observation().includes('320')
            || !observation().includes('HTTPS') || !observation().includes('DNS')
            || checks[0].profile!=='ru' || checks[0].generation!=='current') return false;
        buttons[1].click();
        if (!await until(()=>observation(1).includes('first')) || !passed() || checks.length!==2) return false;
        if (checks[1].profile!=='Other' || posts.length || qa.selected!=='first') return false;
        qa.routing.enabled=false;
        await routingPanel.refresh();
        if (!$('.profile-check').disabled || passed()) return false;
        qa.routing.enabled=true; qa.forwarding=false; await refresh();
        return $('.profile-check').disabled && !passed() && checks.length===2;
    "#,
    )
}

#[test]
#[ignore = "Requires OP_CHROMEDRIVER and an unprivileged user"]
fn internet_check_refreshes_an_old_first_choice_but_rejects_late_results() -> Result {
    let browser = fixture("routing")?;
    check(
        &browser,
        "Distinguish a cached first choice from a choice reported during the probe",
        r#"
        if (!await setupChecks()) return false;
        upstreams.push({name:'third',host:'localhost',port:8081});
        qa.routing.profiles[0].upstreams.push('third');
        qa.choices = [{name:'ru',upstream:'third'}];
        await refresh();
        const preferred = () => $('.preferred').textContent;
        if (!await until(()=>preferred().includes('third'))) return false;
        qa.choices = [{name:'ru',upstream:'second'}];
        click('.profile-check');
        if (!await until(()=>passed() && preferred().includes('second'))) return false;
        block=true;
        click('.profile-check');
        qa.choices = [{name:'ru',upstream:'third'}];
        await refreshHealth();
        block=false; release();
        return await until(()=>!$('.profile-check').disabled) && !passed()
          && preferred().includes('third') && /changed/i.test(observation()) && checks.length===2;
    "#,
    )
}

#[test]
#[ignore = "Requires OP_CHROMEDRIVER and an unprivileged user"]
fn internet_check_rejects_late_success_on_panel_change() -> Result {
    let browser = fixture("routing")?;
    check(
        &browser,
        "Discard stale, mismatched and retired profile results",
        r#"
        if (!await setupChecks()) return false;
        block=true; click('.profile-check');
        qa.generation='later'; await routingPanel.refresh();
        block=false; release(); await pause(25);
        if (passed() || $('.profile-check').disabled) return false;
        for (const change of [()=>checkProfile='Other', ()=>{checkProfile=null; qa.generation='another'}]) {
          change(); click('.profile-check');
          if (!await until(()=>!$('.profile-check').disabled) || passed()) return false;
        }
        await routingPanel.refresh();
        click('.profile-check'); if (!await until(passed)) return false;
        routingPanel.updateChoices([{name:'ru',upstream:'replacement'}], null, qa.generation);
        if (passed()) return false;
        await refresh(); block=true; click('.profile-check');
        window.dispatchEvent(new PageTransitionEvent('pagehide',{persisted:true}));
        window.dispatchEvent(new PageTransitionEvent('pageshow',{persisted:true}));
        const stale = release;
        stage='dns'; click('.profile-check');
        stale(); await pause(25);
        if (passed() || !/Checking/.test(observation())) return false;
        block=false; release();
        return await until(()=>/DNS lookup failed/.test(observation())) && checks.length===6 && !posts.length;
    "#,
    )
}

#[test]
#[ignore = "Requires OP_CHROMEDRIVER and an unprivileged user"]
fn internet_check_revalidates_after_service_loss() -> Result {
    let browser = fixture("routing")?;
    check(
        &browser,
        "Never show a previous IP on errors, expired sessions or partial split DNS",
        r#"
        if (!await setupChecks()) return false;
        click('.profile-check'); if (!await until(passed)) return false;
        for (const [result,expected] of [['dns',/DNS lookup failed/],['https',/HTTPS request failed/],['exit_ip',/verify the exit IP/]]) {
          stage=result; qa.groups={ordinary:true,smart:false};
          click('.profile-check');
          if (!await until(()=>!$('.profile-check').disabled) || !expected.test(observation()) || passed()) return false;
          if (stage==='dns' && (!observation().includes('Cloudflare DNS OK') || !observation().includes('failed'))) return false;
        }
        stage='passed'; qa.groups=null;
        for (const [code,expected] of [[409,/changed/i],[429,/running/i],[503,/unavailable/i],[504,/timed out/i],[500,/failed/i]]) {
          errorCode=code; click('.profile-check');
          if (!await until(()=>!$('.profile-check').disabled) || passed() || !expected.test(observation())
              || document.body.innerText.includes('untrusted')) return false;
        }
        errorCode=0; qa.session_remaining_secs=1;
        click('.profile-check'); if (!await until(passed) || !await until(()=>!passed())) return false;
        qa.session_remaining_secs=90; click('.profile-check'); if (!await until(passed)) return false;
        errorCode=403; click('.profile-check');
        return await until(()=>!shown('#panel')) && !passed() && !csrf
          && requests.every(line=>line.startsWith('["/api/') && !line.includes('11.22.33.44'))
          && !localStorage.length && !sessionStorage.length && !(await indexedDB.databases()).length;
    "#,
    )
}

#[test]
#[ignore = "Requires OP_CHROMEDRIVER and an unprivileged user"]
fn internet_check_tracks_external_selection() -> Result {
    let browser = fixture("routing")?;
    check(
        &browser,
        "A WireGuard selection updates Forwarding without running any profile tests",
        r#"
        if (!await setupChecks()) return false;
        const actions = () => [...$('#upstreams').rows].map(row =>
          [...row.querySelectorAll('td:last-child button')].filter(b=>b.getClientRects().length)
            .map(b=>b.textContent).join(',')).join('|');
        click('#nav-upstreams');
        const all = 'Check,Edit,Remove|Check,Edit,Remove';
        if (actions() !== all || $('[aria-label="Remove first"]').disabled) return false;
        click('#nav-vpn');
        qa.status.enabled=true; qa.route_id='7'; await wireguard.refresh();
        holdReads = true;
        const old = wireguard.refresh();
        qa.selected = 'second'; qa.route_id = '8';
        holdReads = false; await wireguard.refresh();
        pendingReads.shift()(); await old;
        click('#nav-upstreams');
        if ($('#selected').textContent !== 'second' || checks.length || actions() !== all
            || $('[aria-label="Remove second"]').disabled) return false;
        qa.routing.enabled = false;
        await refresh();
        if (actions() !== 'Check,Edit,Remove|Check,Edit' || !$('[aria-label="Remove second"]').disabled) return false;
        qa.selected = 'first';
        await wireguard.refresh();
        return actions() === 'Check,Edit|Check,Edit,Remove' && $('[aria-label="Remove first"]').disabled;
    "#,
    )
}

#[test]
#[ignore = "Requires OP_CHROMEDRIVER and an unprivileged user"]
fn overview_selects_an_initial_upstream_or_changes_it_with_rules_off() -> Result {
    let browser = fixture("overview")?;
    check(
        &browser,
        "Use active profiles without a global choice and require selection only with rules off",
        r###"
        const original = window.fetch;
        const changes = [];
        window.fetch = async (path,opts) => {
          if (path !== "/api/action") return original(path,opts);
          const change = JSON.parse(opts.body);
          changes.push(change);
          if (change.action === "use") qa.selected = change.name;
          return panelState();
        };
        qa.selected = null;
        qa.routing = {enabled:false,profiles:[]};
        await refresh();
        if (shown("#upstream-choice") || !$("#enable").disabled) return false;
        upstreams = ["first","second"].map(name=>({name,host:name+".test",port:443}));
        await refresh();
        const choice = $("#upstream-choice");
        const select = $("#select-upstream");
        if (!shown("#upstream-choice") || !select.disabled || !$("#enable").disabled) return false;
        qa.routing = {enabled:true,profiles:[{name:"All",domains:["*"],upstreams:["first","second"]}]};
        await refresh();
        if (shown("#upstream-choice") || shown("#selected") || $("#enable").disabled ||
            $("#failover") || changes.length) return false;
        qa.routing.profiles[0].disabled = true;
        await refresh();
        if (!$("#enable").disabled) return false;
        qa.routing.enabled = false;
        await refresh();
        if (!shown("#upstream-choice") || !$("#enable").disabled || $("#failover")) return false;
        const choose = async name => {
          choice.value = name;
          choice.dispatchEvent(new Event("change"));
          if (select.disabled || !shown("#select-upstream") || qa.selected === name) return false;
          select.click();
          return await until(()=>!$("#panel").disabled && qa.selected === name);
        };
        if (!await choose("second") || $("#enable").disabled) return false;
        if (!shown("#upstream-choice") || choice.value || !select.disabled || !await choose("first")) return false;
        if ($("#selected").textContent !== "first" || changes.length !== 2 ||
            changes.some(c=>c.action !== "use")) return false;
        click("#nav-upstreams");
        return !$("#upstreams [aria-label^='Select ']") && !shown("#upstream-choice");
    "###,
    )
}

#[test]
#[ignore = "Requires OP_CHROMEDRIVER and an unprivileged user"]
fn overview_discards_an_initial_choice_completed_in_another_tab() -> Result {
    let browser = fixture("overview")?;
    check(
        &browser,
        "A stale standalone tab must not change the selection after profiles become active",
        r###"
        upstreams = ["first","second"].map(name=>({name,host:name+".test",port:443}));
        qa.routing = {enabled:false,profiles:[{name:"All",domains:["*"],upstreams:["first","second"]}]};
        for (const poll of [false,true]) {
          qa.routing.enabled = false;
          qa.selected = null;
          qa.generation = "setup";
          await refresh();
          const choice = $("#upstream-choice");
          choice.value = "second";
          choice.dispatchEvent(new Event("change"));
          if (!shown("#select-upstream") || $("#select-upstream").disabled) return false;
          qa.routing.enabled = true;
          qa.selected = "first";
          qa.generation = "saved";
          if (poll) {
            await refreshHealth();
            if (shown("#upstream-choice")) return false;
          }
          click("#select-upstream");
          if (!await until(()=>!$("#panel").disabled) || shown("#upstream-choice")) return false;
          if (!poll && $("#enable").disabled) return false;
        }
        return !requests.some(s=>s.includes("/api/action"));
    "###,
    )
}

#[test]
#[ignore = "Requires OP_CHROMEDRIVER and an unprivileged user"]
fn traffic_rates_follow_each_device_and_real_elapsed_time() -> Result {
    let browser = fixture("vpn")?;
    check(
        &browser,
        "Use actual intervals and keep the two directions and devices independent",
        r#"
        const [, p2, p3] = qa.status.devices;
        const row = id => $('#wg-devices tr[data-id="' + id + '"]');
        const rate = (id, direction) => row(id).querySelector('.wg-' + direction + ' .wg-rate').textContent;

        let now = 100000;
        Object.defineProperty(performance, 'now', {value: () => now, configurable: true});

        qa.status.enabled = true;
        qa.status.revision += 1;
        for (const p of [p2, p3]) Object.assign(p, {handshake_age_secs: 5, rx_bytes: 0, tx_bytes: 0});
        await wireguard.refresh();
        if ($('#wg-devices svg') || [1,2,3].some(id => rate(id, 'rx') !== '—' || rate(id, 'tx') !== '—')) return false;

        now += 8000;
        p2.rx_bytes = 16384; p2.tx_bytes = 4096;
        p3.rx_bytes = 800;
        await wireguard.refresh();
        if (rate(2, 'rx') !== '2 KiB/s' || rate(2, 'tx') !== '512 B/s') return false;
        if (rate(3, 'rx') !== '100 B/s' || rate(3, 'tx') !== '0 B/s') return false;
        if (!row(2).innerText.includes('16 KiB total') || !row(2).innerText.includes('4 KiB total')) return false;
        if (rate(1, 'rx') !== '—' || rate(1, 'tx') !== '—') return false;
        if (document.querySelectorAll('#wg-devices svg[role="img"]').length !== 4) return false;

        now += 4000;
        p3.tx_bytes += 4096;
        await wireguard.refresh();
        if (rate(2, 'rx') !== '0 B/s' || rate(2, 'tx') !== '0 B/s') return false;
        if (rate(3, 'rx') !== '0 B/s' || rate(3, 'tx') !== '1 KiB/s') return false;

        const chart = () => row(2).querySelector('.wg-rx svg');
        if (!chart().getAttribute('aria-label').includes('2 KiB/s') || !chart().getBBox().height) return false;
        for (let i=0; i<30; i++) {
          now += 10000;
          await wireguard.refresh();
        }
        return chart().getAttribute('aria-label').includes('0 B/s') && chart().getBBox().height === 0
          && !posts.length && !checks.length;
    "#,
    )?;
    Ok(())
}

#[test]
#[ignore = "Requires OP_CHROMEDRIVER and an unprivileged user"]
fn traffic_history_stops_at_discontinuities() -> Result {
    let browser = fixture("vpn")?;
    check(
        &browser,
        "Discard a broken interval, a changed identity or a hidden page without inventing zero or a spike",
        r#"
        let now = 100000;
        Object.defineProperty(performance, 'now', {value: () => now, configurable: true});
        qa.status.enabled = true;
        const peer = qa.status.devices[2];
        const card = '#wg-devices tr[data-id="3"] ';
        const rx = () => $(card + '.wg-rx .wg-rate').textContent;
        const empty = () => rx() === '—' && !$(card + 'svg');
        const tick = async (ms=10000) => {
          now += ms;
          peer.rx_bytes += 1000;
          await wireguard.refresh();
        };
        await wireguard.refresh();
        await tick();
        if (rx() !== '100 B/s') return false;
        await wireguard.refresh();
        if (rx() !== '100 B/s') return false;
        peer.tx_bytes = 0;
        await tick();
        if (!empty()) return false;
        await tick();
        if (rx() !== '100 B/s') return false;
        qa.status.revision++;
        await tick();
        if (!empty()) return false;
        await tick();
        if (rx() !== '100 B/s') return false;
        await tick(20000);
        if (!empty()) return false;
        await tick();
        if (rx() !== '100 B/s') return false;
        peer.handshake_age_secs = 181;
        await tick();
        if (!empty()) return false;
        peer.handshake_age_secs = 0;
        await tick();
        if (!empty()) return false;
        await tick();
        if (rx() !== '100 B/s') return false;

        Object.defineProperty(document, 'hidden', {value: true, configurable: true});
        document.dispatchEvent(new Event('visibilitychange'));
        if (!empty()) return false;
        await tick();
        delete document.hidden;
        document.dispatchEvent(new Event('visibilitychange'));
        await wireguard.refresh();
        if (!empty()) return false;
        await tick();
        if (rx() !== '100 B/s') return false;
        peer.rx_bytes = Number.MAX_SAFE_INTEGER;
        await tick();
        if (!empty()) return false;
        peer.rx_bytes = 0;
        await tick();
        if (!empty()) return false;
        await tick();
        if (rx() !== '100 B/s') return false;
        failGet = 503;
        await tick();
        if ($('#wg-devices tr')) return false;
        failGet = 0;
        await tick();
        return empty() && !checks.length && !posts.length;
    "#,
    )?;
    Ok(())
}

#[test]
#[ignore = "Requires OP_CHROMEDRIVER and an unprivileged user"]
fn limits_apply_per_device_and_clear_without_key_changes() -> Result {
    let browser = fixture("vpn")?;
    check(
        &browser,
        "Edit and clear one device without issuing a new profile",
        r#"
        const row = '#wg-devices tr[data-id="3"] ';
        const edit = () => click(row + '[data-action=limits]');
        const [down,up] = [$('#wg-down'),$('#wg-up')];
        edit();
        if (down.value || up.value || !shown('#wg-limits')) return false;
        click('#wg-submit');
        if (!cleared() || posts.length) return false;
        edit();
        down.value='0'; up.value='2'; click('#wg-submit');
        down.value='10001'; click('#wg-submit');
        down.value='1.5'; click('#wg-submit');
        if (posts.length || !$('#wg-dialog').open) return false;
        down.value='30'; click('#wg-submit');
        if (!await until(()=>cleared() && !$('#wg-add').disabled)) return false;
        if (posts.length!==1 || posts[0].kind!=='limits' || posts[0].id!==3
            || posts[0].limits.download_mbps!==30 || posts[0].limits.upload_mbps!==2
            || generated || !$(row).innerText.includes('30 Mbps')) return false;
        edit();
        if (down.value!=='30'||up.value!=='2') return false;
        up.value=''; click('#wg-submit');
        if (!await until(()=>cleared() && !$('#wg-add').disabled)) return false;
        if (posts[1].limits.download_mbps!==30 || posts[1].limits.upload_mbps!==0) return false;
        edit(); click('#wg-unlimit');
        if (down.value || up.value || posts.length !== 2) return false;
        click('#wg-submit');
        if (!await until(()=>cleared() && !$('#wg-add').disabled)) return false;
        if (posts[2].limits.download_mbps || posts[2].limits.upload_mbps || generated) return false;
        edit(); up.value='10000'; click('#wg-submit');
        if (!await until(()=>cleared() && !$('#wg-add').disabled)) return false;
        if (posts[3].limits.download_mbps!==0 || posts[3].limits.upload_mbps!==10000) return false;
        edit(); down.value='5'; qa.status.revision++; click('#wg-submit');
        return await until(()=>cleared() && $('#wg-notice').innerText.includes('changed'))
          && posts.length===5 && !qa.status.devices[2].limits.download_mbps;
    "#,
    )?;
    Ok(())
}

#[test]
#[ignore = "Requires OP_CHROMEDRIVER and an unprivileged user"]
fn existing_profile_is_verified_locally_and_reissued_without_a_mutation() -> Result {
    let browser = fixture("vpn")?;
    check(
        &browser,
        "Reopen only a matching configuration using current settings",
        r#"
        addDevice();
        if (!await until(()=>shown('#wg-download') && !$('#wg-add').disabled)) return false;
        const text = await blob.text(), old = $('#wg-qr').toDataURL(), key = generated;
        const profile = () => click('#wg-devices tr:last-child [data-action=profile]');
        click('#wg-close'); profile(); chooseProfile(text);
        if (!await until(()=>shown('#wg-download'))) return false;
        if (await blob.text()!==text || $('#wg-qr').toDataURL()!==old || posts.length!==1 || !await clean()) return false;
        click('#wg-close');
        if (!cleared() || $('#wg-profile-file').files.length || revoked.length!==2) return false;
        qa.status.endpoint='192.0.2.7:51821';
        await wireguard.refresh();
        const edited = text.replace('DNS = 10.83.0.1', 'DNS = 192.0.2.2\nPostUp = unwanted');
        profile(); chooseProfile(edited.replaceAll('\n','\r\n'));
        if (!await until(()=>shown('#wg-download'))) return false;
        if (await blob.text()!==text.replace('192.0.2.1:51821', qa.status.endpoint) || generated!==key) return false;
        click('#wg-close');
        const other = btoa('k'.repeat(32));
        for (const bad of [text.replace(key,other), text.replace(qa.status.server_public,other),
              text + 'PrivateKey = '+key, text + '[Peer]', text + 'PublicKey = '+other,
              'no key', text.repeat(100)]) {
          profile(); chooseProfile(bad);
          if (!await until(()=>shown('#wg-error')) || shown('#wg-download') || $('#wg-qr').width) return false;
          click('#wg-close');
        }
        if (posts.length!==1 || !await clean()) return false;
        profile(); click('#wg-replace');
        if (posts.length!==1 || !$('#wg-description').innerText.includes('stop working')) return false;
        click('#wg-submit');
        if (!await until(()=>shown('#wg-download') && !$('#wg-add').disabled)) return false;
        if (generated===key || posts.length!==2 || posts[1].kind!=='rekey') return false;
        click('#wg-close'); profile(); chooseProfile(text);
        return await until(()=>shown('#wg-error')) && !shown('#wg-download') && await clean()
          && !requests.some(s=>s.includes(key)) && posts.length===2;
    "#,
    )?;
    Ok(())
}

#[test]
#[ignore = "Requires OP_CHROMEDRIVER and an unprivileged user"]
fn profile_recovery_never_delivers_after_close_stale_read_or_session_loss() -> Result {
    let browser = fixture("vpn")?;
    check(
        &browser,
        "Never reveal a stale or cancelled profile",
        r#"
        addDevice();
        if (!await until(()=>shown('#wg-download') && !$('#wg-add').disabled)) return false;
        const text = await blob.text();
        click('#wg-close');
        const start = () => {
          click('#wg-devices tr:last-child [data-action=profile]');
          chooseProfile(text);
        };
        holdReads = true;
        start();
        if (!await until(()=>pendingReads.length===1)) return false;
        click('#wg-close');
        pendingReads.shift()();
        await pause(40);
        if (!cleared()) return false;
        start();
        if (!await until(()=>pendingReads.length===1)) return false;
        qa.status.revision++;
        const fresh = wireguard.refresh();
        if (pendingReads.length!==2) return false;
        pendingReads.shift()();
        await pause(40);
        if (shown('#wg-download') || $('#wg-qr').width) return false;
        pendingReads.shift()();
        await fresh;
        if (!cleared()) return false;
        holdReads=false;
        failGet=403;
        start();
        return await until(()=>cleared() && $('#panel').hidden) && posts.length===1 &&
          revoked.length===1 && await clean();
    "#,
    )?;
    Ok(())
}

#[test]
#[ignore = "Requires OP_CHROMEDRIVER and an unprivileged user"]
fn panel_states_actions_and_one_time_delivery() -> Result {
    let browser = fixture("vpn")?;
    check(
        &browser,
        "The installed panel must show disabled, old and recent devices safely",
        r#"
        const rows = document.querySelectorAll('#wg-devices tr');
        return shown('#wireguard') && rows.length === 3 && !$('#wg-devices img')
          && rows[0].innerText.includes(qa.status.devices[0].name)
          && rows[0].innerText.includes('Disabled') && rows[0].innerText.includes('Never')
          && !rows[1].innerText.includes('Recent') && rows[1].innerText.includes('3 min')
          && rows[2].innerText.includes('145') && rows[2].innerText.includes('827')
          && rows[2].innerText.includes('179') && rows[2].innerText.includes('Recent')
          && $('#wg-toggle').getAttribute('aria-checked') === 'false';
    "#,
    )?;
    for width in [1280, 390, 360] {
        browser.cdp(
            "Emulation.setDeviceMetricsOverride",
            json!({"width":width,"height":720,"deviceScaleFactor":1,"mobile":false}),
        )?;
        check(
            &browser,
            "The device card and actions must fit the viewport",
            r#"
          return document.documentElement.scrollWidth <= innerWidth &&
            (innerWidth > 390 || $('#wg-forwarding').offsetWidth === $('#wg-details dl').offsetWidth) &&
            [...document.querySelectorAll('#wireguard button')].every(button=>button.getBoundingClientRect().right<=innerWidth);
        "#,
        )?;
    }
    check(
        &browser,
        "Absent and stale readings must disable only WireGuard edits",
        r#"
        qa.installed=false; click('#refresh');
        if (!await until(()=>!shown('#wireguard') && !$('#panel').disabled)) return false;
        qa.installed=true; failGet=503; click('#refresh');
        if (!await until(()=>shown('#wireguard') && !$('#panel').disabled)) return false;
        if (shown('#wg-devices tr') || !$('#wg-add').disabled || $('#add').disabled) return false;
        failGet=0; click('#refresh');
        return until(()=>shown('#wg-devices tr') && !$('#panel').disabled);
    "#,
    )?;
    check(
        &browser,
        "Enable the gateway and re-enable a single device",
        r#"
        click('#wg-toggle');
        if (!await until(()=>$('#wg-toggle').getAttribute('aria-checked')==='true' && !$('#wg-toggle').disabled)) return false;
        click('#wg-devices button[data-action=toggle]');
        return until(()=>$('#wg-devices tr').innerText.includes('Enabled') && posts.at(-1).id === 1);
    "#,
    )?;
    check(
        &browser,
        "Reject unsupported crypto, canvas and encoder before POST",
        r#"
        const n = posts.length;
        for (const [object, key] of [[crypto.subtle,'generateKey'], [crypto.subtle,'exportKey'],
            [$('#wg-qr'),'getContext'], [qrcodegen.QrCode, 'encodeBinary']]) {
          const original = object[key];
          object[key] = () => { throw new Error(); };
          click('#wg-add');
          if (document.activeElement !== $('#wg-name')) return false;
          $('#wg-name').value='Test'; click('#wg-submit');
          if (!await until(()=>shown('#wg-error'))) return false;
          object[key]=original; click('#wg-close');
        }
        return posts.length===n && cleared();
    "#,
    )?;
    check(
        &browser,
        "Only public metadata may leave the browser. Escape removes the one-time output",
        r#"
        addDevice();
        if (!await until(()=>shown('#wg-download'))) return false;
        const url=$('#wg-download').href;
        if (!generated || !(await blob.text()).includes(generated) || !await clean()
          || Object.keys(posts.at(-1)).sort().join()!=='kind,name,public'
          || $('#wg-qr').getBoundingClientRect().right > innerWidth) return false;
        requests.push(generated);
        if (await clean()) return false;
        requests.pop();
        $('#wg-dialog').requestClose();
        return await until(cleared) && revoked.includes(url) && await clean();
    "#,
    )?;
    check(
        &browser,
        "Show recovery after a committed add loses its reply and status remains unavailable",
        r#"
        const n=posts.length;
        lostReply=true; failGet=503;
        click('#wg-add'); $('#wg-name').value='Travel'; click('#wg-submit');
        if (!await until(()=>!shown('#wg-devices tr')) || !recoveryVisible()) return false;
        await wireguard.refresh();
        lostReply=false; failGet=0;
        await wireguard.refresh(); await wireguard.refresh();
        if (!recoveryVisible() || !$('#wg-devices').innerText.includes('Travel')
          || posts.length!==n+1 || !cleared() || !await clean()) return false;
        click('#wg-add'); click('#wg-close');
        return !recoveryVisible();
    "#,
    )?;
    check(
        &browser,
        "A canceled POST must never reopen the profile",
        r#"
        block=true;
        click('#wg-devices tr:last-child button[data-action=rekey]');
        if (!$('#wg-dialog').innerText.includes('Travel')) return false;
        click('#wg-submit');
        if (!await until(()=>release)) return false;
        click('#wg-close'); block=false; failGet=503; release();
        if (!await until(()=>!shown('#wg-devices tr')) || !recoveryVisible()) return false;
        failGet=0; await wireguard.refresh();
        return !$('#wg-add').disabled && cleared() && await clean() && recoveryVisible();
    "#,
    )?;
    check(
        &browser,
        "Conflict and ambiguous replies require a new reading without repeating the change",
        r#"
        for (const code of [409,503]) {
          errorCode=code;
          const n=posts.length, before=reads;
          click('#wg-toggle');
          if (!await until(()=>reads>before && !$('#wg-toggle').disabled) || posts.length!==n+1 || recoveryVisible()) return false;
        }
        errorCode=0; return true;
    "#,
    )?;
    check(
        &browser,
        "Reject injected endpoints and malformed public keys after mutation",
        r#"
        for (const [field, bad] of [['endpoint','192.0.2.1:51821\nPostUp = extra'], ['dns','10.83.0.1\n'], ['server_public','bad']]) {
          const saved = qa.status[field], n = posts.length;
          qa.status[field] = bad;
          click('#wg-devices tr:last-child button[data-action=rekey]'); click('#wg-submit');
          if (!await until(()=>!$('#wg-add').disabled) || !cleared() || posts.length !== n+1 || !await clean()) return false;
          qa.status[field] = saved;
        }
        return true;
    "#,
    )?;
    check(
        &browser,
        "Delete only after confirmation by the device name",
        r#"
        const n = posts.length;
        click('#wg-devices button[data-action=delete]');
        if (!$('#wg-dialog').innerText.includes(qa.status.devices[0].name) || document.activeElement !== $('#wg-close')) return false;
        click('#wg-close');
        if (posts.length !== n) return false;
        click('#wg-devices button[data-action=delete]'); click('#wg-submit');
        return await until(()=>!$('#wg-devices tr[data-id="1"]') && !$('#wg-add').disabled) && posts.at(-1).id === 1;
    "#,
    )?;
    check(
        &browser,
        "Navigation must remove the QR and the download",
        r#"
        click('#wg-devices tr:last-child button[data-action=rekey]'); click('#wg-submit');
        if (!await until(()=>shown('#wg-download') && !$('#wg-add').disabled)) return false;
        const url=$('#wg-download').href;
        window.dispatchEvent(new PageTransitionEvent('pagehide', {persisted:true}));
        if (!cleared() || !revoked.includes(url)) return false;
        window.dispatchEvent(new PageTransitionEvent('pageshow', {persisted:true}));
        return until(()=>shown('#wg-devices tr') && !$('#wg-add').disabled);
    "#,
    )?;
    check(
        &browser,
        "Expiry must invalidate the QR and download even without a poll",
        r#"
        qa.session_remaining_secs=1;
        click('#wg-devices tr:last-child button[data-action=rekey]'); click('#wg-submit');
        if (!await until(()=>shown('#wg-download'))) return false;
        const url=$('#wg-download').href;
        return await until(cleared) && revoked.includes(url);
    "#,
    )?;
    check(
        &browser,
        "Session loss must invalidate one-time output",
        r#"
        qa.session_remaining_secs=90; click('#refresh');
        if (!await until(()=>!$('#wg-add').disabled && !$('#panel').disabled)) return false;
        click('#wg-devices tr:last-child button[data-action=rekey]'); click('#wg-submit');
        if (!await until(()=>shown('#wg-download'))) return false;
        const url=$('#wg-download').href;
        failGet=403; click('#refresh');
        if (!await until(cleared) || !revoked.includes(url) || !await clean()) return false;
        failGet=0; await reopen();
        if (!await until(()=>shown('#wg-devices tr'))) return false;
        lostReply=true; addDevice();
        if (!await until(recoveryVisible)) return false;
        failGet=403; await wireguard.refresh();
        failGet=0; await reopen();
        return await until(()=>shown('#wg-devices tr')) && !recoveryVisible() && cleared();
    "#,
    )?;
    Ok(())
}

#[test]
#[ignore = "Requires the disposable guest with OP_CHROMEDRIVER, zbarimg and wg"]
fn downloaded_profile_matches_qr_and_wireguard_public_key() -> Result {
    let browser = fixture("vpn")?;
    check(
        &browser,
        "Open a one-time profile",
        r#"
      click('#wg-add'); $('#wg-name').value = 'Test'; click('#wg-submit');
      return until(()=>shown('#wg-download'));
    "#,
    )?;
    let args = browser.execute(
        "return [qa.status, qa.status.devices.at(-1), posts.at(-1).public]",
        json!([]),
    )?;
    let verify = || -> Result<Vec<u8>> {
        let dir = tempfile::Builder::new()
            .permissions(Permissions::from_mode(0o700))
            .tempdir()?;
        verify_enrollment(
            &browser,
            dir.path(),
            &args[0],
            &args[1],
            args[2].as_str().ok_or("Missing public key")?,
        )?;
        Ok(std::fs::read(dir.path().join("outbound.conf"))?)
    };
    let original = verify()?;
    check(
        &browser,
        "Open the saved profile again",
        r#"
        const text = await blob.text();
        click('#wg-close');
        click('#wg-devices tr:last-child [data-action=profile]');
        chooseProfile(text);
        return await until(()=>shown('#wg-download')) && posts.length === 1;
    "#,
    )?;
    assert!(verify()? == original, "Reissued profile differs");
    Ok(())
}

#[test]
#[ignore = "Requires OP_CHROMEDRIVER and an unprivileged user"]
fn upstream_rates_use_the_existing_health_poll() -> Result {
    let browser = fixture("upstreams")?;
    check(
        &browser,
        "Show per-upstream rates, then reset after a counter decrease",
        r#"
        let now = 10000;
        Object.defineProperty(performance, 'now', {value: () => now});
        upstreams = [{name:'first',host:'local.test',port:443}];
        qa.health = [{...upstreams[0],protocol:'VLESS',rx_bytes:0,tx_bytes:0}];
        await refresh();
        await refreshHealth();
        now += 15000;
        qa.health[0].rx_bytes = 15360;
        qa.health[0].tx_bytes = 1500;
        await refreshHealth();
        if ($('#upstreams .wg-rx strong').textContent !== '1 KiB/s' ||
            $('#upstreams .wg-tx strong').textContent !== '100 B/s' ||
            document.querySelectorAll('#upstreams svg').length !== 2) return false;
        now += 15000;
        qa.health[0].rx_bytes = 0;
        await refreshHealth();
        return !$('#upstreams svg') && $('#upstreams .wg-rate').textContent === '—';
    "#,
    )
}

#[test]
#[ignore = "Requires OP_CHROMEDRIVER and an unprivileged user"]
fn routing_distinguishes_the_active_database_from_the_last_check() -> Result {
    let browser = fixture("routing")?;
    browser.cdp(
        "Emulation.setDeviceMetricsOverride",
        json!({"width":320,"height":777,"deviceScaleFactor":1,"mobile":false}),
    )?;
    check(
        &browser,
        "Show verified database details, optional checks and missing data in Russian",
        r###"
        if (shown("#geoip-status")) return false;
        const old = window.fetch;
        const database = {geoip_source:"sapics",geoip_epoch:1700000000,geoip_bytes:2097152};
        window.fetch = async (path, opts) => {
          const response = await old(path, opts);
          if (path !== "/api/routing") return response;
          return Response.json({...await response.json(),...database});
        };
        $("#language").value="ru";
        $("#language").dispatchEvent(new Event("change"));
        if (!await until(()=>shown("#geoip-size") && !$("#panel").disabled) ||
            !$("#geoip-status").innerText.includes("Размер базы") ||
            !$("#geoip-result").textContent.includes("Нет данных") ||
            document.documentElement.scrollWidth>innerWidth) return false;
        database.geoip_source="maxmind";
        database.geoip_update={checked_at:1740000000,ok:true};
        await refresh();
        if (!$("#geoip-source").textContent.includes("MaxMind") || $("#geoip-result").textContent!=="Успешно") return false;
        database.geoip_epoch=database.geoip_bytes=null;
        database.geoip_reload_failed=true;
        await refresh();
        return $("#geoip-status").classList.contains("warning") && $("#geoip-size").textContent==="—" &&
            $("#geoip-date").textContent==="—" && $("#geoip-age").textContent==="—" &&
            $("#geoip-source").textContent==="База стран недоступна" && !posts.length;
    "###,
    )
}

#[test]
#[ignore = "Requires OP_CHROMEDRIVER and an unprivileged user"]
fn optional_routing_profiles_manage_domains_upstreams_and_errors() -> Result {
    let browser = fixture("routing")?;
    check(
        &browser,
        "Save one profile at a time, validate globally and preserve the catalog order",
        r###"
        const original = window.fetch;
        let settings = {generation:1, routing:{enabled:false,profiles:[]}};
        let update = {checked_at:1740000000,ok:true}, reloadFailed = false;
        let action;
        window.fetch = async (path, opts) => {
          if (path === "/api/action") {
            action = JSON.parse(opts.body);
            return original("/api/state", {headers:opts.headers});
          }
          if (path !== "/api/routing") return original(path, opts);
          if (opts.headers["X-CSRF-Token"] !== "session") throw new Error();
          if (opts.method === "POST") {
            const edit = JSON.parse(opts.body);
            if (edit.generation !== settings.generation) return Response.json({error:"Settings changed."},{status:409});
            settings = {generation:settings.generation+1, routing:edit.routing};
            return Response.json({saved:true});
          }
          return Response.json({...settings, geoip_epoch:1700000000, geoip_source:"sapics", geoip_bytes:2097152, geoip_reload_failed:reloadFailed, geoip_update:update, country_codes:["US","DE","RU"], upstreams:["ft5","ft1","ft6","ft7ru"],
            errors:[{time:1,source:"VPN",host:"failed.test",profile:null,reason:"connection refused"}]});
        };
        const idle = () => until(()=>!$("#panel").disabled && !$("#routing-dialog").open);
        const picks = () => [...document.querySelectorAll("#routing-assignments input")];
        const edit = i => document.querySelectorAll("#routing-list .profile-edit")[i].click();
        const domains = $("#routing-domains");
        const save = () => { click("#routing-save"); return idle(); };
        const rejected = (input, message) => {
          domains.value = input;
          click("#routing-save");
          return shown("#routing-error") && $("#routing-error").textContent.includes(message);
        };
        click("#routing-refresh");
        if (!await idle() || !shown("#routing-add")) return false;
        const status = $("#geoip-status");
        if (!status.textContent.includes("Sapics server-country") || !status.textContent.includes("2025") || status.classList.contains("warning")) return false;
        if (!shown("#geoip-status") || $("#geoip-size").textContent!=="2 MiB" ||
            !$("#geoip-age").textContent.includes("day") || $("#geoip-result").textContent!=="Success") return false;
        update.ok = false;
        click("#routing-refresh");
        if (!await idle() || !status.textContent.includes("failed") || !status.classList.contains("warning")) return false;
        reloadFailed = true;
        update.ok = true;
        click("#routing-refresh");
        if (!await idle() || !status.classList.contains("warning") || !status.textContent.includes("last verified") ||
            $("#geoip-result").textContent!=="Success" || $("#geoip-size").textContent!=="2 MiB") return false;
        reloadFailed = false;
        click("#routing-refresh");
        if (!await idle() || status.classList.contains("warning")) return false;
        click("#routing-add");
        $("#routing-name").value = "ru";
        domains.value = "*.ru";
        const subnets = $("#routing-subnets");
        const countries = $("#routing-countries");
        if (!$("#geoip-status").textContent.includes("2023") || !$("#country-database").textContent.includes("Sapics server-country")) return false;
        subnets.value = "8.8.8.1/24";
        click("#routing-save");
        if (!shown("#routing-error") || !$("#routing-error").textContent.includes("8.8.8.1/24")) return false;
        subnets.value = "8.8.8.0/24, 9.9.9.9/32";
        countries.value = "zz";
        if (!rejected("*.ru", "ZZ")) return false;
        countries.value = "ru";
        $("#country-picker").value = "DE";
        $("#country-picker").dispatchEvent(new Event("change"));
        picks()[3].click();
        if (!await save() || settings.routing.enabled || settings.routing.profiles.length !== 1) return false;
        if (status.classList.contains("warning")) return false;
        if (settings.routing.profiles[0].countries.join() !== "RU,DE" || settings.routing.profiles[0].subnets.join() !== "8.8.8.0/24,9.9.9.9/32"
            || !$("#routing-list").innerText.includes("RU") || !$("#routing-list").innerText.includes("9.9.9.9/32")) return false;
        const first = JSON.stringify(settings.routing.profiles[0]);
        if (!$("#routing-list").innerText.includes("No backup") || !$("#routing-enabled").disabled) return false;
        click("#routing-add");
        $("#routing-name").value = "notru";
        if (subnets.value || countries.value) return false;
        countries.value = "RU";
        if (!rejected("*", "RU")) return false;
        countries.value = "";
        subnets.value = "8.8.8.128/25";
        if (!rejected("*", "8.8.8.128/25")) return false;
        subnets.value = "";
        if (!rejected("Home.RU.", "home.ru") || !rejected("*.*", "* alone") || !rejected("http://x", "http://x")
            || !rejected("*telegram.org", "*.telegram.org") || !rejected("*.ai,ai","Duplicate domain")) return false;
        domains.value = "*.com, *.ai\nkz\n*.telegram.org";
        for (const pick of picks().slice(0,3)) pick.click();
        if (!await save() || first !== JSON.stringify(settings.routing.profiles[0])
            || settings.routing.profiles[1].upstreams.join() !== "ft5,ft1,ft6"
            || settings.routing.profiles[1].domains.join() !== "*.com,*.ai,kz,*.telegram.org"
            || !$("#routing-list").innerText.includes("ft5 → ft1 → ft6")) return false;
        edit(1);
        if (domains.value !== "*.com\n*.ai\n*.kz\n*.telegram.org") return false;
        domains.value = "unsaved.test";
        click("#routing-cancel");
        if ($("#routing-log") || $("#routing-errors")) return false;
        click("#nav-analytics");
        $("#analytics-view").value = "errors";
        $("#analytics-view").dispatchEvent(new Event("change"));
        if (!await until(()=>shown("#analytics-rows select"))) return false;
        const log = $("#analytics-rows select");
        log.selectedIndex = 2;
        log.onchange();
        if (!domains.value.includes("failed.test") || domains.value.includes("unsaved")) return false;
        $("#routing-name").value = "Renamed";
        domains.value += "\n*";
        if (!await save() || settings.routing.profiles[1].name !== "Renamed"
            || !settings.routing.profiles[1].domains.includes("failed.test")) return false;
        click("#nav-routing");
        edit(0);
        if (countries.value !== "RU, DE" || subnets.value !== "8.8.8.0/24\n9.9.9.9/32") return false;
        if (domains.value !== "*.ru" || !rejected("*", "Duplicate domain *")) return false;
        click("#routing-cancel");
        window.confirm = () => true;
        click("#routing-enabled");
        if (!await idle() || !settings.routing.enabled) return false;
        const before = JSON.stringify(settings.routing);
        edit(1);
        if (!await save() || JSON.stringify(settings.routing) !== before) return false;
        click("#routing-list .profile-remove");
        if (!shown("#routing-notice") || JSON.stringify(settings.routing) !== before) return false;
        edit(0);
        picks()[1].click();
        if (!await save() || settings.routing.profiles[0].upstreams.join() !== "ft1,ft7ru"
          || settings.routing.profiles[1].upstreams.join() !== "ft5,ft6") return false;
        edit(0);
        settings.generation++;
        domains.value = "*.other";
        click("#routing-save");
        if (!await until(()=>shown("#routing-error")) || domains.value !== "*.other"
            || settings.routing.profiles[0].domains[0] !== "*.ru") return false;
        click("#routing-cancel");
        click("#routing-refresh");
        if (!await idle()) return false;
        click("#routing-add");
        $("#routing-name").value = "Empty";
        if (!await save() || settings.routing.profiles.length !== 3) return false;
        click("#routing-list article:last-child .profile-remove");
        if (!await idle() || settings.routing.profiles.length !== 2) return false;
        click("#add");
        if (!await until(()=>shown("#editor-profile"))) return false;
        $("#name").value = "d";
        $("#uri").value = "https://example.com";
        $("#editor-form").requestSubmit();
        if (action || !$("#editor-profile").required) return false;
        $("#editor-profile").selectedIndex = 2;
        $("#editor-form").requestSubmit();
        return await until(()=>action?.profile === "Renamed" && action?.name === "d");
    "###,
    )
}

#[test]
#[ignore = "Requires OP_CHROMEDRIVER and an unprivileged user"]
fn upstream_editor_reveals_only_on_request_and_never_resubmits_a_preview() -> Result {
    let browser = fixture("upstreams")?;
    check(
        &browser,
        "Keep saved URIs out of normal edits and discard late replies",
        r###"
        upstreams = [{name:"first",host:"proxy.test",port:443},{name:"second",host:"other.test",port:443}];
        const original = window.fetch;
        const saved = "https://test:private@proxy.test:443";
        let action, count = 0, wait, resume;
        window.fetch = async (path, opts) => {
          if (path === "/api/action") action = JSON.parse(opts.body);
          if (path !== "/api/upstream/uri") return original(path, opts);
          const data = JSON.parse(opts.body);
          if (opts.method !== "POST" || opts.cache !== "no-store" || opts.headers["X-CSRF-Token"] !== "session"
              || data.name !== "first" || data.generation !== "empty") throw new Error();
          count++;
          if (wait) await new Promise(resolve => resume = resolve);
          return Response.json(saved);
        };
        await refresh();
        const field = $("#uri");
        const edit = () => click('[aria-label="Edit first"]');
        edit();
        if (count || !field.placeholder.includes("•") || field.value || field.type !== "password") return false;
        click("#uri-show");
        if (!await until(()=>field.value === saved) || !field.readOnly || field.type !== "text") return false;
        click("#uri-show");
        if (field.value || field.readOnly || field.type !== "password") return false;
        const timer = window.setTimeout;
        let expire;
        window.setTimeout = (fn, delay, ...args) => delay === 30000 ? (expire = fn) : timer(fn, delay, ...args);
        click("#uri-show");
        if (!await until(()=>expire)) return false;
        window.setTimeout = timer;
        expire();
        if (field.value || field.readOnly || field.type !== "password") return false;
        click("#uri-show");
        if (!await until(()=>field.value === saved)) return false;
        $("#name").value = "renamed";
        $("#editor-form").requestSubmit();
        if (!await until(()=>!$("#panel").disabled) || action.new_name !== "renamed" || action.uri || field.value) return false;
        wait = true;
        edit();
        click("#uri-show");
        if (!await until(()=>resume)) return false;
        click("#cancel");
        await pause(30);
        click('[aria-label="Edit second"]');
        resume();
        await pause(30);
        if (field.value || field.type !== "password" || field.readOnly) return false;
        field.value = "https://user:new@other.test";
        click("#uri-show");
        if (count !== 4 || field.type !== "text") return false;
        $("#editor-form").requestSubmit();
        return await until(()=>action.uri === "https://user:new@other.test") && !field.value
          && ![document.documentElement.outerHTML, ...requests, JSON.stringify(localStorage),JSON.stringify(sessionStorage)]
            .some(s=>s.includes(saved));
    "###,
    )
}

#[test]
#[ignore = "Requires OP_CHROMEDRIVER and an unprivileged user"]
fn upstream_add_shows_localized_https_examples_without_filling_the_uri() -> Result {
    let browser = fixture("upstreams")?;
    check(
        &browser,
        "Show domain and fixed IPv4 examples only when adding an upstream",
        r###"
        upstreams = [{name:"first",host:"proxy.test",port:443}];
        await refresh();
        for (const [lang, domain, cert] of [
          ["en", "Domain", "certificate for a domain"],
          ["ru", "Домен", "сертификат на домен"]
        ]) {
          $("#language").value = lang;
          $("#language").dispatchEvent(new Event("change"));
          if (!await until(()=>!$("#panel").disabled)) return false;
          click("#add");
          if (!await until(()=>$("#editor").open) || !shown("#uri-examples")) return false;
          const field = $("#uri");
          const help = $("#uri-examples");
          const examples = [...help.querySelectorAll("code")].map(node=>node.textContent);
          const ip = "https://user:pass@192.0.2.10:443";
          if (field.value || field.type !== "password" || !field.required
            || !field.getAttribute("aria-describedby").split(" ").includes("uri-examples")
            || !help.innerText.includes(domain) || !help.innerText.includes(cert)
            || examples.length !== 3 || examples[0] !== "https://user:pass@proxy.example:443"
            || examples[1] !== ip || examples[2] !== ip + "?sni=proxy.example") return false;
          click("#cancel");
          await pause(30);
        }
        click('[aria-label="Изменить first"]');
        return $("#editor").open && !shown("#uri-examples") && !$("#uri").value
          && !$("#uri").getAttribute("aria-describedby").includes("uri-examples")
          && !requests.some(s=>s.includes("user:pass") || s.includes("/api/upstream/uri"));
        "###,
    )
}

#[test]
#[ignore = "Requires OP_CHROMEDRIVER and an unprivileged user"]
fn panel_language_switch_preserves_data_and_only_stores_the_preference() -> Result {
    let browser = fixture("vpn")?;
    check(
        &browser,
        "Localize static and live controls without translating operator data",
        r###"
      const language = $("#language");
      if (language.value !== "en" || localStorage.length) return false;
      const original = window.fetch;
      upstreams = [{name:"Edit",host:"proxy.test",port:443}];
      qa.status.devices[0].name = "Save";
      qa.selected = "Edit";
      window.fetch = async (path,opts) => path === "/api/routing"
        ? Response.json({generation:"demo",routing:{enabled:true,profiles:[{name:"Remove",domains:["ru"],upstreams:["Edit"]}]},
            upstreams:["Edit"],errors:[]}) : original(path,opts);
      const changeLanguage = async value => {
        language.value = value;
        language.dispatchEvent(new Event("change"));
        return await until(()=>document.documentElement.lang === value && !$("#panel").disabled);
      };
      $("#port").value = "20333";
      if (!await changeLanguage("ru") || localStorage.getItem("panel-language") !== "ru"
        || $("#wg-result") || $(".profile-check").textContent !== "Проверить интернет" || $("#port").value !== "20333" || $("#selected").textContent !== "Edit"
        || !$("#wg-devices").innerText.includes("Save") || !$("#wg-devices").innerText.includes("Удалить")
        || $("#routing-heading").textContent !== "Профили маршрутизации"
        || $("#routing-list h3").textContent !== "Remove" || $(".profile-edit").textContent !== "Изменить"
        || !$("#routing-save").textContent.includes("Сохранить") || $("#dns-mode").value !== "compare") return false;
      click(".profile-edit");
      if ($("#routing-save").textContent !== "Сохранить профиль" || $("#routing-domains").value !== "*.ru") return false;
      $("#routing-domains").value = "*telegram.org";
      click("#routing-save");
      if (!$("#routing-error").textContent.includes("правило") || !$("#routing-error").textContent.includes("*.telegram.org")) return false;
      click("#routing-cancel");
      click('[aria-label="Изменить Edit"]');
      if ($("#uri-show").textContent !== "Показать" || $("#uri").value) return false;
      click("#cancel");
      return await changeLanguage("en") && $("#routing-heading").textContent === "Routing profiles"
        && $(".profile-edit").textContent === "Edit" && $("#wg-devices").innerText.includes("Delete")
        && $("#selected").textContent === "Edit" && !posts.length && localStorage.length === 1;
    "###,
    )
}

#[test]
#[ignore = "Requires OP_CHROMEDRIVER and an unprivileged user"]
fn client_routes_survive_navigation_without_reusing_device_names_or_late_reads() -> Result {
    let browser = fixture("overview")?;
    check(
        &browser,
        "Filter by identity, keep unknown sources separate and discard late reads",
        r###"
      const original = window.fetch;
      const route = {host:"work.test",source:"VPN",profile:"Office",upstream:"first",successes:1,failures:0,last_seen:42};
      const items = [1,3,4].map(vpn=>({...route,client:{vpn}}));
      const alias = "7527f0b0f4987c14";
      items.push({...route, source:"Published", client:{published:alias}}, {...route,source:"Published"},
        {...route, source:"Secure", client:{account:alias}, label:"Phone <img>"},
        {...route, source:"Secure", client:{device:alias}},
        {...route, source:"Docker", client:{docker:"0123456789abcdef"}, label:"Bridge gateway"},
        {...route, source:"Docker", client:{docker:alias}, label:"telegram-bot"});
      let status = 200, count = 0, releaseRead;
      window.fetch = async (path,opts) => {
        if (path !== "/api/analytics/clients") return original(path,opts);
        if (opts.method !== "GET" || opts.headers["X-CSRF-Token"] !== "session" || opts.cache !== "no-store") throw new Error();
        count++;
        if (block) await new Promise(resolve => releaseRead=resolve);
        return Response.json(items, {status});
      };
      const rows = $("#analytics-rows");
      const picker = $("#analytics-client");
      const select = key => { picker.value = key; picker.dispatchEvent(new Event("change")); };
      click("#nav-analytics");
      if (!await until(()=>rows.rows.length===9) || !rows.innerText.includes("Docker · Bridge gateway · 0123456789abcdef") || rows.querySelector("img") || !rows.innerText.includes("Tablet · VPN #3")
          || !rows.innerText.includes("VPN #4 · unavailable") || !rows.innerText.includes("Unknown client")) return false;
      for (const [prefix, label] of [["", "Published"], ["account-", "HTTPS · Phone <img>"],
          ["device-", "HTTPS (certificate)"], ["docker-", "Docker · telegram-bot (current)"]]) {
        select(prefix + alias);
        const expected = label + " · " + alias;
        if (rows.rows.length!==1 || rows.rows[0].cells[1].textContent!==expected ||
            picker.selectedOptions[0].textContent!==expected) return false;
      }
      select("");
      $("#analytics-filter").value=alias;
      $("#analytics-filter").dispatchEvent(new Event("input"));
      if (rows.rows.length!==4) return false;
      $("#analytics-filter").value="telegram-bot";
      $("#analytics-filter").dispatchEvent(new Event("input"));
      if (rows.rows.length!==1 || !rows.innerText.includes("Docker · telegram-bot (current)")) return false;
      $("#analytics-filter").value="phone";
      $("#analytics-filter").dispatchEvent(new Event("input"));
      if (rows.rows.length!==1 || !rows.innerText.includes("Phone <img>")) return false;
      select("vpn-3");
      $("#analytics-filter").value="work.test";
      $("#analytics-filter").dispatchEvent(new Event("input"));
      if (rows.rows.length!==1 || $("#analytics-success").textContent!=="1") return false;
      block=true;
      click("#analytics-refresh");
      click("#nav-settings");
      releaseRead();
      await pause(30);
      await domainAnalytics.load();
      if (count!==2 || rows.rows.length || picker.options.length || shown("#analytics")) return false;
      block=false;
      delete items.at(-1).label;
      delete items.find(row=>row.client?.account).label;
      qa.status.devices[2].id=4;
      click("#nav-analytics");
      if (!await until(()=>rows.rows.length===1) || picker.value!=="vpn-3" || $("#analytics-filter").value!=="work.test"
          || !rows.innerText.includes("VPN #3 · unavailable") || rows.innerText.includes("Tablet")) return false;
      for (const [prefix, type] of [["docker-", "Docker"], ["account-", "HTTPS"]]) {
        select(prefix + alias);
        const expected = type + " · " + alias;
        if (rows.rows.length!==1 || rows.rows[0].cells[1].textContent!==expected ||
            picker.selectedOptions[0].textContent!==expected) return false;
      }
      select("vpn-4");
      if (!rows.innerText.includes("Tablet · VPN #4")) return false;
      failGet=503;
      click("#analytics-refresh");
      if (!await until(()=>rows.innerText.includes("VPN #4 · unavailable"))) return false;
      status=403;
      click("#analytics-refresh");
      return await until(()=>!shown("#panel")) && !rows.rows.length && !picker.options.length &&
        !$("#analytics-filter").value && !csrf && !localStorage.length && !sessionStorage.length && !posts.length;
    "###,
    )
}

#[test]
#[ignore = "Requires OP_CHROMEDRIVER and an unprivileged user"]
fn docker_joins_live_peers_with_optional_inventory_and_resets_stale_rates() -> Result {
    let browser = fixture("overview")?;
    for width in [1280, 320] {
        browser.cdp(
            "Emulation.setDeviceMetricsOverride",
            json!({"width":width,"height":777,"deviceScaleFactor":1,"mobile":false}),
        )?;
        check(
            &browser,
            "Show Docker peers from the proxy even without a socket and join the inventory by IP",
            r###"
        const old=window.fetch;
        const peer={ip:"172.29.241.5",method:"CONNECT",active:2,rx_bytes:1024,tx_bytes:2048};
        peer.route={profile:"office",upstream:"backup"};
        const traffic={listener:{ip:"172.29.241.2",port:18888,subnet:"172.29.241.0/28"},clients:[peer]};
        let now=1000, samples=0, failure=false, hold;
        performance.now=()=>now;
        window.fetch=async (path,opts)=>{
          if (path!=="/api/docker/traffic") return old(path,opts);
          if (opts.method!=="GET" || opts.headers["X-CSRF-Token"]!=="session") throw new Error();
          samples++;
          if (failure) return Response.json({}, {status:503});
          if (hold) await new Promise(resolve=>hold=resolve);
          return Response.json(traffic);
        };
        qa.forwarding=docker=true;
        qa.bridge={status:"unavailable",name:"qa-bridge"};
        await refresh();
        if (samples) return false;
        click("#nav-settings");
        const observed=()=>$("#docker-rows tr"), rows=()=>document.querySelectorAll("#members tr");
        if (!await until(observed) || rows().length || !shown("#member-table") ||
            $("#bridge-name").textContent!=="qa-bridge" || shown("#docker-endpoint") ||
            !shown("#docker-subnet") || $("#docker-subnet").textContent!==traffic.listener.subnet || $("#bridge").textContent.includes("18888")) return false;
        const cells=row=>Array.from(row.cells,cell=>cell.textContent);
        if (cells(observed()).slice(0,6).join()!=="Unknown,172.29.241.5,CONNECT,office → backup,2,1 KiB—") return false;
        peer.name="peer-a";
        await refreshProxyTraffic();
        if (cells(observed())[0]!=="peer-a") return false;
        delete peer.name;
        peer.gateway=true;
        await refreshProxyTraffic();
        if (cells(observed())[0]!=="Bridge gateway") return false;
        delete peer.gateway;
        await refreshProxyTraffic();
        if (cells(observed())[0]!=="Unknown") return false;
        qa.bridge={...qa.bridge,status:"present",interface:"qa0",link:"up",subnet:traffic.listener.subnet,gateway:"172.29.241.1",
          members:[{name:"idle",ip:"172.29.241.4"},{name:"<svg/onload=bad>",ip:peer.ip}]};
        peer.rx_bytes+=2048;
        peer.tx_bytes+=1024;
        now+=2000;
        await refresh();
        if (!await until(()=>rows().length===2 && rows()[1].textContent.includes("1.5 KiB/s")) ||
            observed() || $("#member-count").textContent!=="Attached containers (2)" || $("#members svg") ||
            cells(rows()[0]).slice(0,5).join()!=="idle,172.29.241.4,—,—,0" ||
            cells(rows()[1]).join()!=="<svg/onload=bad>,172.29.241.5,CONNECT,office → backup,2,3 KiB1 KiB/s,3 KiB512 B/s,6 KiB1.5 KiB/s" ||
            document.documentElement.scrollWidth>innerWidth) return false;
        for (const [route,expected] of [[{profile:null,upstream:null},"DIRECT"],
            [{profile:null,upstream:"single"},"Global selection → single"],[null,"—"]]) {
          peer.route=route;
          await refreshProxyTraffic();
          if (cells(rows()[1])[3]!==expected) return false;
        }
        failure=true;
        await refreshProxyTraffic();
        if ($("#docker-subnet").textContent!==qa.bridge.subnet || rows().length!==2 || rows()[1].textContent.includes("KiB") || !shown("#docker-message")) return false;
        failure=false;
        qa.bridge.members=[];
        await refresh();
        if (!await until(observed) || rows().length || observed().textContent.includes("/s")) return false;
        hold=true;
        const delayed=refreshProxyTraffic();
        if (!await until(()=>typeof hold==="function")) return false;
        click("#nav-overview");
        hold();
        await delayed;
        window.fetch=old;
        return !observed() && !posts.length;
    "###,
        )?;
    }
    check(
        &browser,
        "Clear Docker identities, listener details and rates when the session expires",
        r###"
        const old=window.fetch;
        const ip="172.29.241.5";
        qa.bridge.members=[{name:"private-client",ip}];
        await refresh();
        let expired=false;
        window.fetch=(path,opts)=>path!=="/api/docker/traffic" ? old(path,opts) : expired
          ? Response.json({}, {status:403})
          : Response.json({listener:{ip:"172.29.241.2",port:18888,subnet:qa.bridge.subnet},
              clients:[{ip,active:1,method:"HTTP",route:{profile:"site",upstream:"private-route"},rx_bytes:17,tx_bytes:42}]});
        click("#nav-settings");
        if (!await until(()=>$("#members").textContent.includes("private-route"))) return false;
        expired=true;
        await refreshProxyTraffic();
        return !csrf && !shown("#panel") && !$("#members tr") && !$("#docker-rows tr") &&
          !/172\.29\.241|private-client|private-route|qa-bridge|17 B/.test($("#bridge").textContent);
    "###,
    )
}

#[test]
#[ignore = "Requires OP_CHROMEDRIVER and an unprivileged user"]
fn proxy_shows_addresses_and_aggregate_rates_without_polling_logins() -> Result {
    let browser = fixture("overview")?;
    check(
        &browser,
        "Show service state without protocol labels and reset traffic samples between visits",
        r###"
        const old = window.fetch;
        let now=1000, counts={rx_bytes:1024,tx_bytes:2048}, accesses=0, samples=0, hold, fail=false;
        performance.now=()=>now;
        window.fetch=async (path,opts)=>{
          if (path==="/api/access") accesses++;
          if (path!=="/api/proxy/traffic") return old(path,opts);
          if (opts.method!=="GET" || opts.headers["X-CSRF-Token"]!=="session") throw new Error();
          samples++;
          if (fail) return Response.json({}, {status:503});
          if (hold) await new Promise(resolve=>hold=resolve);
          return Response.json(counts);
        };
        qa.forwarding=true;
        await refresh();
        if ($("#proxy-listeners") || $("#running").textContent!=="Running" || samples) return false;
        qa.listeners="HTTP + HTTPS";
        qa.deployment={endpoints:["127.0.0.1:23456","192.0.2.3:23456"]};
        qa.connections={password:"proxy.example.test:443",device:"cert.example.test:8443",
          docker:{ip:"172.29.241.2",port:18888,subnet:"172.29.241.0/28"}};
        await refresh();
        if ($("#proxy-listeners") || $("#https-status").textContent ||
            $("#nav-access").textContent.trim()!=="Proxy" || shown("#connections") ||
            $('[data-screen="overview"]').textContent.includes("23456")) return false;
        click("#nav-access");
        if (!await until(()=>$("#docker-endpoint").textContent==="http://172.29.241.2:18888") ||
            !shown("#connections") || shown("#port-form") ||
            $("#local-endpoint").textContent!=="http://127.0.0.1:23456" ||
            $("#lan-endpoint").textContent!=="http://192.0.2.3:23456" ||
            shown("#docker-subnet") || $("#connections").textContent.includes("/28") ||
            $("#password-endpoint").textContent!=="https://proxy.example.test:443" ||
            $("#device-endpoint").textContent!=="https://cert.example.test:8443") return false;
        const total=()=>$("#proxy-total").textContent, rate=()=>$("#proxy-total-rate").textContent;
        if (!await until(()=>total()==="3 KiB") || rate()!=="—" || !shown("#access-message")) return false;
        counts={rx_bytes:3072,tx_bytes:3072};
        now+=2000;
        await refreshProxyTraffic();
        if ($("#proxy-rx").textContent!=="3 KiB" || $("#proxy-tx").textContent!=="3 KiB" ||
            total()!=="6 KiB" || rate()!=="1.5 KiB/s" || $("#proxy-rx-rate").textContent!=="1 KiB/s" ||
            $("#proxy-tx-rate").textContent!=="512 B/s" || accesses!==1) return false;
        now+=2000;
        await refreshProxyTraffic();
        if (rate()!=="0 B/s") return false;
        fail=true;
        await refreshProxyTraffic();
        if (total()!=="—" || rate()!=="—") return false;
        fail=false;
        hold=true;
        const delayed=refreshProxyTraffic();
        if (!await until(()=>typeof hold==="function")) return false;
        click("#nav-overview");
        hold();
        await delayed;
        if (total()!=="—" || accesses!==1) return false;
        qa.deployment.endpoints.pop();
        qa.connections={password:"",device:null,docker:null};
        qa.forwarding=false;
        await refresh();
        click("#nav-access");
        if (!await until(()=>$("#password-endpoint").textContent==="Public address not supplied") ||
            shown("#device-endpoint") || $("#lan-endpoint").textContent!=="Not configured" ||
            $("#docker-endpoint").textContent!=="Not configured" || !$("#https-status").textContent ||
            $("#connections").textContent.includes("192.0.2.3") || $("#connections").textContent.includes("example.test")) return false;
        click("#nav-overview");
        await refresh();
        return !$("#proxy-listeners") && $("#running").textContent==="Stopped" && !posts.length;
    "###,
    )
}

#[test]
#[ignore = "Requires OP_CHROMEDRIVER and an unprivileged user"]
fn password_access_handles_stale_changes_and_clears_one_time_credentials() -> Result {
    let browser = fixture("overview")?;
    check(
        &browser,
        "Private access screen, login settings and one-time delivery",
        r###"
        let view = {mode:"managed", accounts:[], revision:"0"};
        const old = window.fetch, sends = [];
        const once = "one-time-test-value";
        let pending, stale = false, lost = false, expired = false, unavailable = false;
        window.confirm = () => true;
        window.fetch = async (path, opts) => {
          if (path !== "/api/access") return old(path, opts);
          if (opts.headers["X-CSRF-Token"] !== "session" || opts.cache !== "no-store") throw new Error();
          if (expired) return Response.json({}, {status:403});
          if (unavailable) return Response.json({error:"Check the private account file before retrying."}, {status:503});
          if (opts.method === "GET") return Response.json(view);
          const edit = JSON.parse(opts.body);
          sends.push(edit);
          if (lost) throw new TypeError("Lost reply");
          if (stale) return Response.json({error:"Settings changed. Refresh status and try again."}, {status:409});
          if (edit.change.action === "create") {
            view = {mode:"managed", revision:"1", accounts:[{...edit.change,login:edit.login,connections:1,suspended:false,expired:false}]};
            return Response.json({...view, password:once});
          }
          if (edit.change.action === "reset") {
            await new Promise(resolve => { pending = resolve; });
            return Response.json({...view, password:once});
          }
          return Response.json(view);
        };
        click("#nav-access");
        if (!await until(()=>shown("#access-add") && !$("#access-add").disabled)) return false;
        click("#access-add");
        $("#access-login").value="alice";
        $("#access-label").value="<img src=x>";
        $("#access-limit").value="2";
        click("#access-submit");
        if (!await until(()=>shown("#access-password") && $("#access-password").textContent === once)) return false;
        if (sends.length!==1 || sends[0].revision!=="0" || sends[0].login!=="alice" ||
            sends[0].change.limit!==2 || sends[0].change.expires!==null || $("#access-rows img")) return false;
        const gone=()=>!document.body.textContent.includes(once) && !$("#access-secret").open;
        click("#access-close");
        if (!await until(gone) || !$("#access-rows").textContent.includes("<img src=x>")) return false;
        click('#access-rows [data-action="reset"]');
        if (!await until(()=>pending)) return false;
        Object.defineProperty(document,"hidden",{configurable:true,value:true});
        document.dispatchEvent(new Event("visibilitychange"));
        delete document.hidden;
        pending();
        if (!await until(()=>!$("#panel").disabled) || !gone()) return false;
        stale=true;
        click('#access-rows [data-action="suspend"]');
        if (!await until(()=>document.body.innerText.includes("Settings changed."))) return false;
        if (sends.length!==3 || sends[2].revision!=="1" || sends[2].change.action!=="suspend") return false;
        stale = false;
        click('#access-rows [data-action="edit"]');
        if (!$("#access-login").readOnly) return false;
        $("#access-expires").value = "2030-07-14T05:10:14";
        click("#access-submit");
        if (!await until(()=>sends.length===4 && !$("#panel").disabled)) return false;
        if (sends[3].change.action!=="update" || sends[3].change.expires!==Date.UTC(2030,6,14,5,10,14)/1000) return false;
        lost = true;
        click('#access-rows [data-action="reset"]');
        if (!await until(()=>$("#access-message").textContent.includes("Change unconfirmed.")) || sends.length!==5) return false;
        if (JSON.stringify([sends,requests,sessionStorage,localStorage]).includes(once)) return false;
        lost = false;
        unavailable = true;
        click('#access-rows [data-action="suspend"]');
        if (!await until(()=>$("#access-message").textContent.includes("Check the private account file") && !$("#panel").disabled)) return false;
        if (shown("#access-add") || shown("#access-table") || $("#access-rows").children.length) return false;
        unavailable = false;
        expired = true;
        click("#refresh");
        if (!await until(()=>$("#panel").hidden && !$("#access-rows").children.length && $("#notice").textContent.includes("expired"))) return false;
        return gone() && !sessionStorage.length && !localStorage.length;
    "###,
    )
}

#[test]
#[ignore = "Requires OP_CHROMEDRIVER and an unprivileged user"]
fn navigation_keeps_one_responsive_screen_and_service_status() -> Result {
    let browser = fixture("overview")?;
    for width in [1280, 375, 320] {
        browser.cdp(
            "Emulation.setDeviceMetricsOverride",
            json!({"width":width,"height":777,"deviceScaleFactor":1,"mobile":false}),
        )?;
        check(
            &browser,
            "Keep active screen, keyboard focus and viewport across languages",
            r###"
          upstreams=[{name:"first",host:"proxy.test",port:443}];
          qa.forwarding=true;
          qa.listeners="HTTP + HTTPS";
          qa.installed=false;
          const previous=window.fetch;
          window.fetch=async (path,opts)=>path==="/api/analytics/clients" ?
            Response.json([{host:"example.org",source:"Published",client:{published:"7527f0b0f4987c14"},
              profile:null,upstream:null,successes:1,failures:0,last_seen:42}]) : previous(path,opts);
          for (const lang of ["ru","en"]) {
            $("#language").value=lang;
            $("#language").dispatchEvent(new Event("change"));
            if (!await until(()=>!$("#panel").disabled)) return false;
            if ($("#nav-access").textContent.trim()!==(lang==="ru" ? "Прокси" : "Proxy") ||
                $("#nav-settings").textContent.trim()!=="Docker" || $("#proxy-listeners")) return false;
            for (const section of ["analytics","vpn","routing","upstreams","access","settings","overview"]) {
              const button=$("#nav-"+section);
              button.focus();
              button.click();
              if ($("#failover") || shown("#port-form")!==(section==="access") ||
                  shown("#docker")!==(section==="settings")) return false;
              if (section==="vpn" && !await until(()=>shown("#wg-absent"))) return false;
              if (section==="analytics" && !await until(()=>shown("#analytics-rows td"))) return false;
              if (document.querySelectorAll("[data-screen]:not([hidden])").length!==1 ||
                  !shown('[data-screen="'+section+'"]') || !shown("#running") || document.activeElement!==button ||
                  $("#navigation [aria-current=page]")!==button || document.documentElement.scrollWidth>innerWidth ||
                  ![...$("#navigation").children].every(b=>b.scrollWidth<=b.clientWidth)) return false;
            }
          }
          window.fetch=previous;
          return !posts.length && localStorage.length===1;
        "###,
        )?;
    }
    Ok(())
}

#[test]
#[ignore = "Requires OP_CHROMEDRIVER and an unprivileged user"]
fn analytics_shows_routing_errors_from_the_current_profile_snapshot() -> Result {
    let browser = fixture("overview")?;
    browser.cdp(
        "Emulation.setDeviceMetricsOverride",
        json!({"width":320,"height":777,"deviceScaleFactor":1,"mobile":false}),
    )?;
    check(
        &browser,
        "Keep the separate error history and edit DIRECT domains using the displayed profiles",
        r###"
      const original = window.fetch;
      const profile = {name:"New profile",domains:["example.org"],upstreams:["second"]};
      const dns = {mode:"default",provider:null,domains:[],block_dot:false};
      const provider = {protocol:"doh",tls_name:"resolver.example",addresses:["192.0.2.1"]};
      const failure = {time:42,source:"VPN DNS",host:"failed.test",profile:null,reason:"Timeout during TLS handshake"};
      let errors = [{...failure,source:"Published",profile:"<img src=x>",reason:"429 Too Many Requests"}, failure];
      let delayed, status = 200, generation = "new", releaseDns;
      window.fetch = async (path,opts) => {
        if (path === "/api/analytics/clients") return Response.json([]);
        if (path === "/api/routing/dns") {
          const query = JSON.parse(opts.body);
          if (query.generation !== generation || query.name !== "second") throw new Error();
          if (block) await new Promise(resolve => releaseDns = resolve);
          return Response.json({...query,results:[{provider,elapsed_ms:12}]});
        }
        if (path !== "/api/routing") return original(path,opts);
        if (opts.method !== "GET" || opts.headers["X-CSRF-Token"] !== "session" || opts.cache !== "no-store") throw new Error();
        if (block) await new Promise(resolve => delayed = resolve);
        return Response.json({generation,routing:{enabled:true,profiles:[profile]},upstreams:["second"],dns_default:dns,errors}, {status});
      };
      const view = $("#analytics-view");
      const rows = $("#analytics-rows");
      const choose = value => { view.value = value; view.dispatchEvent(new Event("change")); };
      click("#nav-analytics");
      choose("errors");
      if (!await until(()=>rows.rows.length === 2) || view.selectedOptions[0].text !== "Errors"
          || !rows.innerText.includes("Timeout during TLS handshake")
          || !rows.innerText.includes("429 Too Many Requests") || !rows.innerText.includes("VPN DNS")
          || rows.querySelector("img") || rows.querySelectorAll("select").length !== 1
          || shown("#analytics-clear") || shown("#analytics-filter") || shown("#attempt-summary")
          || shown("#quality-summary") || shown("#analytics-help")) return false;
      const picker = rows.querySelector("select");
      picker.focus();
      errors = [failure];
      await domainAnalytics.load();
      if (document.activeElement !== picker || rows.rows.length !== 2) return false;
      picker.blur();
      await domainAnalytics.load();
      if (rows.rows.length !== 1) return false;
      const current = rows.querySelector("select");
      current.selectedIndex = 1;
      current.onchange();
      if (!$("#routing-dialog").open || $("#routing-name").value !== profile.name ||
          !$("#routing-domains").value.includes(failure.host)) return false;
      click("#dns-test");
      if (!await until(()=>shown("#dns-results button"))) return false;
      block = true;
      click("#dns-test");
      if (!await until(()=>releaseDns)) return false;
      block = false;
      generation = "later";
      await domainAnalytics.load();
      releaseDns();
      if (!await until(()=>!$("#dns-test").disabled) || shown("#dns-results button")
          || !$("#dns-results").textContent.includes("Settings changed")) return false;
      click("#routing-cancel");
      errors = [{...failure,profile:"Office",reason:"429 Too Many Requests"}];
      $("#language").value = "ru";
      $("#language").dispatchEvent(new Event("change"));
      if (!await until(()=>!$("#panel").disabled && rows.innerText.includes("429 Слишком много запросов"))
          || view.selectedOptions[0].text !== "Ошибки" || document.documentElement.scrollWidth > innerWidth) return false;
      errors = [];
      click("#analytics-refresh");
      if (!await until(()=>shown("#analytics-empty") && !rows.rows.length)
          || $("#analytics-empty").textContent !== "Недавних ошибок нет.") return false;
      status = 503;
      await domainAnalytics.load();
      if (!shown("#analytics-error") || shown("#analytics-empty")) return false;
      status = 200;
      errors = [failure];
      block = true;
      const pending = domainAnalytics.load();
      if (!await until(()=>delayed)) return false;
      choose("clients");
      delayed();
      await pending;
      return !rows.rows.length && shown("#analytics-clear") && !shown("#error-help") && !posts.length;
    "###,
    )
}

#[test]
#[ignore = "Requires OP_CHROMEDRIVER and an unprivileged user"]
fn analytics_groups_visible_routes_filters_and_clears_on_confirmation() -> Result {
    let browser = fixture("overview")?;
    check(
        &browser,
        "Display the successful reserve separately from failures and DIRECT",
        r###"
      const original = window.fetch;
      let calls = 0, cleared = 0;
      const item = {host:"work.test",source:"VPN",profile:"Office",upstream:"ft5",successes:0,failures:1,last_seen:42};
      const data = [
        item,{...item,upstream:"ft1",successes:5,failures:0},
        {...item,source:"Docker",host:"free.test",profile:null,upstream:null,successes:3,failures:0},
        {...item,source:"Published",host:"empty.test",profile:"<img src=x>",upstream:null},
        {...item,host:"",profile:null,upstream:"ft6",successes:2,failures:0}
      ];
      const quality = [{source:"Secure",upstream:"<img src=x>",retry_failures:1,recovered:2,
        setup_errors:{timeout:1,setup_error:2},setup_error_details:{dns_no_ipv4:1,tunnel_failed:1},
        relay:{complete:6,client_io:1,exit_io:1,idle:1,cancelled:1},
        exit_io_details:{tls_eof:1},relay_ms:5000,http_errors:1}];
      window.fetch = async (path,opts) => {
        if (path === "/api/quality/details" && opts.method === "GET" && opts.headers["X-CSRF-Token"] === "session")
          return Response.json(cleared ? [] : quality);
        if (path === "/api/analytics/clients") return Response.json([]);
        if (path !== "/api/analytics") return original(path,opts);
        if (opts.headers["X-CSRF-Token"] !== "session" || opts.cache !== "no-store") throw new Error();
        calls++;
        if (opts.method === "POST") {
          if (opts.body !== '{"clear":true}') throw new Error();
          cleared++;
          return Response.json({cleared:true});
        }
        return Response.json(cleared ? [] : data);
      };
      const rows = () => [...$("#analytics-rows").rows];
      const filter = text => {
        $("#analytics-filter").value = text;
        $("#analytics-filter").dispatchEvent(new Event("input"));
      };
      if (shown("#analytics-filter")) return false;
      click("#nav-analytics");
      $("#analytics-view").value = "attempts";
      $("#analytics-view").dispatchEvent(new Event("change"));
      if (!await until(()=>rows().length === 5) || $("#analytics-rows img") || calls !== 1) return false;
      if (!rows()[2].innerText.includes("DIRECT") || rows()[3].innerText.includes("DIRECT")
          || !rows()[3].innerText.includes("No upstream") || !rows()[4].innerText.includes("Unknown")) return false;
      filter("WORK.test");
      if (rows().length !== 2 || !rows()[0].innerText.includes("ft5") || !rows()[1].innerText.includes("ft1")
          || $("#analytics-success").textContent !== "5" || $("#analytics-failed").textContent !== "1") return false;
      filter("ft1");
      if (rows().length !== 1) return false;
      $("#language").value = "ru";
      $("#language").dispatchEvent(new Event("change"));
      if (!await until(()=>!$("#panel").disabled) || $("#analytics-filter").value !== "ft1" ||
          !$("#analytics-title").innerText.includes("Аналитика") || rows().length !== 1) return false;
      const switchTo = value => {
        $("#analytics-view").value = value;
        $("#analytics-view").dispatchEvent(new Event("change"));
      };
      switchTo("quality");
      if (!await until(()=>$("#quality-ended").textContent === "10") || shown("#analytics-filter")
          || $("#quality-failed").textContent !== "3" || $("#quality-errors").textContent !== "2"
          || $("#analytics-rows img") || !rows()[0].innerText.includes("500 мс")
          || !rows()[0].innerText.includes("Ошибка подключения × 2")
          || !rows()[0].innerText.includes("Нет IPv4-адреса × 1")
          || !rows()[0].innerText.includes("Не удалось открыть туннель × 1")
          || !rows()[0].innerText.includes("Обрыв TLS при чтении × 1")
          || !rows()[0].innerText.includes("Тайм-аут") || !rows()[0].innerText.includes("2 / 10")) return false;
      delete quality[0].setup_error_details;
      delete quality[0].exit_io_details;
      switchTo("attempts");
      if (!await until(()=>rows().length === 1 && rows()[0].innerText.includes("ft1")) ||
          $("#analytics-filter").value !== "ft1") return false;
      switchTo("quality");
      if (!await until(()=>$("#quality-ended").textContent === "10" && rows()[0]?.innerText.includes("На выходе × 1"))
          || rows()[0].innerText.includes("Обрыв TLS") || rows()[0].innerText.includes("Нет IPv4-адреса")
          || $("#quality-failed").textContent !== "3") return false;
      window.confirm = () => false;
      click("#analytics-clear");
      if (cleared) return false;
      window.confirm = () => true;
      click("#analytics-clear");
      if (!await until(()=>cleared === 1 && rows().length === 0)) return false;
      click("#nav-overview");
      return !shown("#analytics-filter") && !$("#analytics-filter").value
        && !JSON.stringify(localStorage).includes("work.test") && !posts.length;
    "###,
    )
}

#[test]
#[ignore = "Requires OP_CHROMEDRIVER and an unprivileged user"]
fn forwarding_distinguishes_profile_choices_from_the_global_selection() -> Result {
    let browser = fixture("overview")?;
    check(
        &browser,
        "Show profile choices instead of a global upstream while domain rules are on",
        r###"
        const original = window.fetch;
        upstreams = ["first", "second", "third"].map(name=>({name,host:name+".test",port:443}));
        const profiles = [
          {name:"Work",domains:["com"],upstreams:["second","first"]},
          {name:"Other",domains:["ru"],upstreams:["third"]},
          {name:"Empty",domains:["empty.test"],upstreams:[]}
        ];
        let enabled=true;
        const choices = [
          {name:"Work",upstream:"second",retry:false},
          {name:"Other",upstream:"third",retry:true},
          {name:"Empty",upstream:null,retry:false}
        ];
        window.fetch = async (path,opts) => {
          if (path === "/api/routing" && enabled === null) return Response.json({}, {status:503});
          if (path === "/api/routing") return Response.json({generation:enabled ? "demo" : "off",routing:{enabled,profiles},
            upstreams:upstreams.map(u=>u.name),errors:[]});
          if (path === "/api/health" && !enabled) return Response.json({rows:[]});
          if (path === "/api/health") return Response.json({generation:"demo",rows:[],choices:enabled && qa.forwarding ? choices : null});
          return original(path,opts);
        };
        qa.forwarding = true;
        await refresh();
        const exits = () => [...document.querySelectorAll("#profile-choices dd")].map(x=>x.textContent);
        if (!await until(()=>exits()[0] === "second") || !exits()[1].includes("Unavailable") || !exits()[1].includes("Retry") || !exits()[1].includes("third")
            || exits()[2] !== "No upstream" || exits()[3] !== "DIRECT" || shown("#selected")
            || shown("#selection-label") || shown("#upstream-choice") || !$(".preferred").textContent.includes("second")) return false;
        if (!document.querySelectorAll(".preferred")[1].textContent.includes("Unavailable")) return false;
        choices[1].retry=false;
        choices[0].upstream="first";
        await refreshHealth();
        if (exits()[0] !== "first" || exits()[1] !== "third" || !$(".preferred").textContent.includes("first")) return false;
        profiles[1].domains.push("*");
        await refresh();
        if (exits().length !== 3 || exits().includes("DIRECT")) return false;
        qa.forwarding=false;
        await refresh();
        if (shown("#profile-choices") || shown("#selected") || $(".preferred").textContent) return false;
        enabled=false;
        await refresh();
        if (shown("#profile-choices") || !shown("#selected") || !shown("#upstream-choice") || $("#selected").textContent !== "first"
            || $("#selection-label").textContent !== "Selected upstream") return false;
        $("#language").value = "ru";
        $("#language").dispatchEvent(new Event("change"));
        if (!await until(()=>!$("#panel").disabled && $("#selection-label").textContent === "Выбранный апстрим")) return false;
        if ($("#upstream-choice").options[0].text !== "Выберите апстрим" || $("#select-upstream").textContent !== "Выбрать") return false;
        // Another tab enables rules before this tab reloads its routing snapshot.
        enabled = qa.forwarding = true;
        await refreshHealth();
        if (shown("#selected") || shown("#upstream-choice") || shown("#profile-choices")) return false;
        enabled = false;
        await refresh();
        if (!shown("#selected")) return false;
        // A busy catalog can return profile rows without a verified generation.
        const savedFetch = window.fetch;
        window.fetch = async () => Response.json({rows:[{...upstreams[1],profile:"Work",rx_bytes:0,tx_bytes:0}]});
        await refreshHealth();
        if (shown("#selected") || shown("#upstream-choice")) return false;
        window.fetch = async () => Response.json({}, {status:503});
        await refreshHealth();
        window.fetch = savedFetch;
        if (shown("#selected")) return false;
        await refresh();
        if (!shown("#selected")) return false;
        enabled = null;
        await routingPanel.refresh();
        if (shown("#selected") || shown("#upstream-choice") || shown("#profile-choices")) return false;
        enabled = qa.forwarding = true;
        await refresh();
        return shown("#profile-choices") && !shown("#selected") && !shown("#selection-label") && !posts.length;
    "###,
    )
}

#[test]
#[ignore = "Requires OP_CHROMEDRIVER and an unprivileged user"]
fn late_panel_reads_cannot_rebase_open_edits_or_link_previews() -> Result {
    let browser = fixture("routing")?;
    check(
        &browser,
        "An editor must use the catalog generation it opened with after a delayed refresh",
        r###"
        const original = window.fetch;
        upstreams = [{name:"first",host:"proxy.test",port:443}];
        let generation = "one", submitted, requested, confirmations = 0;
        let routing = {enabled:false,profiles:[
          {name:"ru",domains:["ru"],upstreams:["first"]},
          {name:"notru",domains:["*"],upstreams:[]}
        ]};
        window.confirm = () => { confirmations++; return false; };
        window.fetch = async (path, opts) => {
          if (path === "/api/routing" && opts.method === "GET") {
            return Response.json({generation,routing,upstreams:["first"],errors:[]});
          }
          if (path !== "/api/routing" && path !== "/api/upstream/uri") return original(path, opts);
          const data = JSON.parse(opts.body);
          if (path === "/api/routing") submitted = data.generation;
          else requested = data.generation;
          if (data.generation !== generation) return Response.json({error:"Settings changed."},{status:409});
          if (path === "/api/upstream/uri") return Response.json("https://test:private@proxy.test");
          routing = data.routing;
          return Response.json({saved:true});
        };
        await refresh();
        click(".profile-edit");
        $("#routing-domains").value = "*.ru, *.su";
        generation = "two";
        routing.profiles[1].domains = ["com"];
        // An outstanding status read can finish after the editor opens.
        await refresh();
        click("#routing-save");
        if (!await until(()=>!$("#panel").disabled) || submitted !== "one" || confirmations
            || !shown("#routing-error") || $("#routing-domains").value !== "*.ru, *.su"
            || routing.profiles[1].domains[0] !== "com") return false;
        click("#routing-cancel");
        click(".profile-edit");
        $("#routing-domains").value = "*.ru, *.su";
        click("#routing-save");
        if (!await until(()=>!$("#panel").disabled) || submitted !== "two" || confirmations
            || routing.profiles[0].domains.length !== 2 || routing.profiles[1].domains[0] !== "com") return false;
        click('[aria-label="Edit first"]');
        generation = "three";
        await refresh();
        click("#uri-show");
        return await until(()=>!$("#uri-show").disabled) && requested === "two" && !$("#uri").value
          && $("#uri-help").textContent === "Settings changed.";
    "###,
    )
}

#[test]
#[ignore = "Requires OP_CHROMEDRIVER and an unprivileged user"]
fn profile_editor_saves_its_dns_and_confirms_vpn_shutdown() -> Result {
    let browser = fixture("vpn")?;
    check(
        &browser,
        "Require an active profile and save its DNS in the routing editor",
        r###"
      const original=window.fetch;
      const defaults={mode:"default",provider:null,domains:[],block_dot:false};
      let routing={enabled:true,profiles:[
        {name:"ru",domains:["ru"],upstreams:["first"],dns:defaults},
        {name:"notru",domains:["*"],upstreams:["next"],dns:defaults}
      ]};
      const saved=[];
      qa.profile_ready=false;
      window.fetch=async(path,opts)=>{
        if(path==="/api/routing"){
          if(opts.method==="GET") return Response.json({generation:"one",routing,upstreams:["first","next"],dns_default:defaults,errors:[]});
          const edit=JSON.parse(opts.body);
          if(!edit.routing.enabled && qa.status.enabled)
            return Response.json({code:"vpn_active",error:"VPN active"},{status:409});
          saved.push(edit);
          routing=edit.routing;
          qa.profile_ready=routing.enabled;
          return Response.json({});
        }
        return original(path,opts);
      };
      await refresh();
      await wireguard.refresh();
      if(!$("#wg-toggle").disabled || !shown("#wg-profile-required") || $("#wireguard #dns-edit")) return false;
      click("#wg-toggle");
      if(posts.length || !$(".profile-dns").textContent.includes("Cloudflare")) return false;
      click("#go-routing");
      if (!shown("#routing")) return false;
      click('[aria-label="Edit profile notru"]');
      if(!shown("#routing-form #dns-mode") || $("#dns-route")) return false;
      $("#dns-mode").value="custom";
      $("#dns-mode").dispatchEvent(new Event("change"));
      $("#dns-ips").value="8.8.8.8";
      $("#dns-host").value="DNS.example.org.";
      click("#dns-block");
      click("#routing-save");
      if(!await until(()=>saved.length===1 && !$("#panel").disabled)) return false;
      const [a,b]=routing.profiles;
      if(a.dns.block_dot || !b.dns.block_dot || b.member_dns.next.tls_name!=="dns.example.org"
        || !$("#routing-list").textContent.includes("dns.example.org")) return false;
      click("#nav-vpn");
      await wireguard.refresh();
      if($("#wg-toggle").disabled || shown("#wg-profile-required")) return false;
      click("#wg-toggle");
      if(!await until(()=>qa.status.enabled && !$("#wg-toggle").disabled)) return false;
      click("#nav-routing");
      let allow=false,stops=0;
      window.confirm=message=>{
        if(message.includes("WireGuard")){stops++;return allow;}
        return true;
      };
      click("#routing-enabled");
      if(!await until(()=>stops===1 && !$("#panel").disabled) || !qa.status.enabled || saved.length!==1) return false;
      allow=true;
      click("#routing-enabled");
      return await until(()=>!qa.status.enabled && saved.length===2 && !routing.enabled && !$("#panel").disabled)
        && posts.length===2 && posts[1].enabled===false;
    "###,
    )
}

#[test]
#[ignore = "Requires OP_CHROMEDRIVER and an unprivileged user"]
fn upstream_removal_rejects_a_replacement_between_state_and_routing_reads() -> Result {
    let browser = fixture("upstreams")?;
    check(
        &browser,
        "Never confirm an old row with a newer catalog generation",
        r###"
        const original = window.fetch, prompts = [], edits = [];
        upstreams = ["first","other"].map(name=>({name,host:name+".test",port:443}));
        qa.routing = {enabled:true,profiles:[{name:"All",domains:["*"],upstreams:["first","other"]}]};
        qa.generation = "old";
        qa.forwarding = true;
        window.confirm = text => { prompts.push(text); return true; };
        window.fetch = async (path,opts) => {
          if (path === "/api/action") {
            edits.push(JSON.parse(opts.body));
            return panelState();
          }
          const result = await original(path,opts);
          if (path === "/api/state" && qa.generation === "old") {
            upstreams = [{name:"first",host:"replacement.test",port:443}];
            qa.routing.profiles[0].upstreams = ["first"];
            qa.generation = "replacement";
          }
          return result;
        };
        await refresh();
        if (!$("#upstreams").textContent.includes("first.test")) return false;
        click('[aria-label="Remove first"]');
        if (edits.length || prompts.length || !$("#notice").textContent.includes("Refresh status")) return false;
        await refresh();
        if (!$("#upstreams").textContent.includes("replacement.test")) return false;
        click('[aria-label="Remove first"]');
        return await until(()=>!$("#panel").disabled) && prompts.length === 1 && prompts[0].includes("stop forwarding")
          && edits.length === 1 && edits[0].name === "first" && edits[0].generation === "replacement";
    "###,
    )
}

#[test]
#[ignore = "Requires OP_CHROMEDRIVER and an unprivileged user"]
fn profile_removal_names_the_new_standalone_route_before_switching_modes() -> Result {
    let browser = fixture("upstreams")?;
    check(
        &browser,
        "Show the current return route and warn before removing the last upstream",
        r###"
        const original = window.fetch;
        const edits = [], prompts = [];
        upstreams = ["first","other"].map(name=>({name, host:name+".test", port:443}));
        qa.routing = {enabled:true,profiles:[{name:"All",domains:["*"],upstreams:["first","other"]}]};
        qa.generation = "before";
        qa.forwarding = true;
        window.confirm = text => { prompts.push(text); return prompts.length === 1; };
        window.fetch = async (path,opts) => {
          if (path !== "/api/action") return original(path,opts);
          edits.push(JSON.parse(opts.body));
          upstreams.shift();
          qa.routing.profiles[0].upstreams.shift();
          qa.selected = "other";
          qa.generation = "after";
          return panelState();
        };
        await refresh();
        click('[aria-label="Remove first"]');
        if (!await until(()=>edits.length === 1 && !$("#panel").disabled)) return false;
        if (edits[0].action !== "remove" || edits[0].generation !== "before" || edits[0].name !== "first") return false;
        click('[aria-label="Remove other"]');
        click("#nav-routing");
        click("#routing-enabled");
        click('[aria-label="Remove profile All"]');
        return prompts.length === 4 && prompts[1].includes("stop forwarding")
          && prompts[2].includes("upstream other") && prompts[3].includes("upstream other")
          && edits.length === 1 && !posts.length;
    "###,
    )
}

#[test]
#[ignore = "Requires OP_CHROMEDRIVER and an unprivileged user"]
fn upstream_removal_keeps_its_generation_across_confirmed_shutdown() -> Result {
    let browser = fixture("upstreams")?;
    check(
        &browser,
        "Preserve a concurrent upstream change after stopping WireGuard",
        r###"
      const original=window.fetch;
      upstreams=[{name:"first",host:"one.example",port:443},{name:"next",host:"two.example",port:443}];
      qa.routing={enabled:true,profiles:[
        {name:"All",domains:["*"],upstreams:["next"]},
        {name:"Draft",domains:[],upstreams:["first"]}
      ]};
      qa.selected="next";
      qa.status.enabled=true;
      qa.dns_settings=[{generation:"empty"}];
      const removals=[];
      window.confirm=()=>true;
      window.fetch=async(path,opts)=>{
        if(path==="/api/action"){
          const edit=JSON.parse(opts.body);
          removals.push(edit);
          if(qa.status.enabled) return Response.json({code:"vpn_active",error:"VPN active"},{status:409});
          return Response.json({error:"Invalid proxy generation"},{status:409});
        }
        const response=await original(path,opts);
        if(path==="/api/wireguard" && opts.method==="POST") qa.dns_settings=[{generation:"replacement"}];
        return response;
      };
      await refresh();
      click('[aria-label="Remove next"]');
      if(!await until(()=>removals.length===2 && !$("#panel").disabled)) return false;
      return posts.length===1 && !qa.status.enabled && removals.every(r=>r.generation==="empty")
        && $("#notice").textContent.includes("Check WireGuard");
    "###,
    )
}

#[test]
#[ignore = "Requires OP_CHROMEDRIVER and an unprivileged user"]
fn profile_health_matches_the_catalog_after_external_changes() -> Result {
    let browser = fixture("routing")?;
    check(
        &browser,
        "Never pair a DNS or member edit with another generation's measurements or exit IP",
        r###"
        if (!await setupChecks()) return false;
        qa.choices = [{name:"ru",upstream:"second"}];
        qa.health = [{...upstreams[1],profile:"ru",check_domain:"example.com",protocol:"HTTPS",
            health:{connect:250},rx_bytes:0,tx_bytes:0,checking:false}];
        await refreshHealth();
        const results=()=>$(".profile-health-results").innerText;
        click(".profile-check");
        if (!await until(passed) || !results().includes("250 ms")) return false;
        // A second tab changes only the resolver. The site and endpoint are identical.
        qa.generation="new-dns";
        qa.routing.profiles[0].dns={mode:"custom",provider:{tls_name:"resolver.test",
            protocol:"dot",addresses:["8.8.8.8"]},domains:[],block_dot:false};
        qa.health[0].health.connect=412;
        await refreshHealth();
        if (passed() || results().includes("ms") || !shown("#routing-notice")) return false;
        qa.generation="newer-dns";
        qa.health[0].health.connect=734;
        click("#routing-refresh");
        if (!await until(()=>!$("#panel").disabled && results().includes("734 ms"))) return false;
        block=true;
        click(".profile-check");
        qa.generation="other-member";
        qa.choices[0].upstream="first";
        await refreshHealth();
        block=false; release(); await pause(25);
        if (passed() || results().includes("ms") || $(".preferred").textContent.includes("first")) return false;
        qa.choices[0].upstream="second";
        await refresh();
        click(".profile-check");
        if (!await until(passed)) return false;
        const original=window.fetch;
        window.fetch=(path,opts)=>path==="/api/health" ? Response.json({rows:[]}) : original(path,opts);
        await refreshHealth();
        return !passed() && checks.length===3 && !posts.length;
    "###,
    )
}

#[test]
#[ignore = "Requires OP_CHROMEDRIVER and an unprivileged user"]
fn profile_availability_domain_round_trips_and_rejects_non_domains() -> Result {
    let browser = fixture("routing")?;
    check(
        &browser,
        "Default test domains stay implicit and edited domains are canonical",
        r###"
        const original = window.fetch;
        const saves = [];
        qa.routing = {enabled:false,profiles:[]};
        window.fetch = async (path,opts) => {
          if (path!=="/api/routing" || opts.method!=="POST") return original(path,opts);
          qa.routing=JSON.parse(opts.body).routing;
          saves.push(qa.routing.profiles[0]);
          return Response.json({saved:true});
        };
        await refresh();
        click("#routing-add");
        const field = $("#routing-check-domain");
        const save = async () => {
          click("#routing-save");
          return until(()=>!$("#panel").disabled && !$("#routing-dialog").open);
        };
        $("#routing-name").value="Work";
        if (field.value!=="example.com" || !await save() || "check_domain" in saves[0]) return false;
        click(".profile-edit");
        for (const invalid of ["*.test.org","https://test.org","test.org:443","test.org/","ru","127.0.0.1",
          "site.123","a..org","-a.org","a".repeat(64)+".org","тест.рф"]) {
          field.value=invalid;
          click("#routing-save");
          if (!shown("#routing-error") || saves.length!==1) return false;
        }
        field.value="News.Test.";
        if (!await save() || saves[1].check_domain!=="news.test") return false;
        click(".profile-edit");
        if (field.value!=="news.test") return false;
        field.value="example.com";
        return await save() && !("check_domain" in saves[2]);
    "###,
    )
}

#[test]
#[ignore = "Requires OP_CHROMEDRIVER and an unprivileged user"]
fn profile_availability_checks_each_member_without_selecting_an_upstream() -> Result {
    let browser = fixture("routing")?;
    browser.cdp(
        "Emulation.setDeviceMetricsOverride",
        json!({"width":360,"height":720,"deviceScaleFactor":1,"mobile":false}),
    )?;
    check(
        &browser,
        "Queue only this profile and render current member results with forwarding off",
        r###"
        const original = window.fetch;
        upstreams = ["one","two","three"].map(name=>({name,host:name+".test",port:443}));
        qa.generation="catalog";
        qa.routing={enabled:true,profiles:[
          {name:"Work",domains:[],upstreams:["two","one"],check_domain:"work.test"},
          {name:"Other",domains:["*"],upstreams:["three"]},
          {name:"Empty",domains:["org"],upstreams:[]}
        ]};
        qa.health=upstreams.map((upstream,i)=>({...upstream,profile:i<2?"Work":"Other",
          check_domain:i<2?"work.test":"example.com",health:{connect:75,tcp:1,icmp:null},
          rx_bytes:0,tx_bytes:0,checking:false,protocol:"HTTPS"}));
        const sent=[];
        window.fetch=async (path,opts)=>{
          if (path!=="/api/routing/health") return original(path,opts);
          if (opts.method!=="POST" || opts.headers["X-CSRF-Token"]!=="session") throw new Error();
          sent.push(JSON.parse(opts.body));
          if (sent.length>1) return Response.json({error:"stale"},{status:409});
          for (const row of qa.health) row.checking = row.profile==="Work";
          return Response.json({checking:true},{status:202});
        };
        await refresh();
        const buttons=document.querySelectorAll(".profile-health-check");
        const results=()=>$(".profile-health-results").innerText;
        if (buttons.length!==3 || buttons[0].disabled || !buttons[2].disabled || sent.length
            || !$("#routing-list").innerText.includes("work.test") || !$(".profile-check").disabled) return false;
        buttons[0].click();
        if (!await until(()=>!$("#panel").disabled && buttons[0].disabled) || !results().includes("Checking")
            || buttons[1].disabled || results().includes("75") || sent[0].profile!=="Work"
            || sent[0].generation!=="catalog" || Object.keys(sent[0]).length!==2) return false;
        qa.health[0].checking=qa.health[1].checking=false;
        qa.health[0].health.connect=108;
        qa.health[1].health.connect="failed";
        await refreshHealth();
        if (buttons[0].disabled || !results().includes("108 ms") || !results().includes("Unavailable")
            || results().includes("three") || results().indexOf("one")>results().indexOf("two")) return false;
        qa.health[0].check_domain="old.test";
        qa.health[1].profile="Other";
        await refreshHealth();
        if (results().includes("108") || results().includes("Unavailable")) return false;
        buttons[0].click();
        if (!await until(()=>!$("#panel").disabled) || !shown("#routing-notice")
            || !$("#routing-notice").textContent.includes("Refresh")) return false;
        $("#language").value="ru";
        $("#language").dispatchEvent(new Event("change"));
        if (!await until(()=>!$("#panel").disabled) || $(".profile-health-check").textContent!=="Проверить апстримы"
            || !$(".profile-target").textContent.includes("Домен для проверки") || document.documentElement.scrollWidth>innerWidth) return false;
        qa.routing.enabled=false;
        await routingPanel.refresh();
        return $(".profile-health-check").disabled && !checks.length && !posts.length && sent.length===2;
    "###,
    )
}

#[test]
#[ignore = "Requires OP_CHROMEDRIVER and an unprivileged user"]
fn custom_resolver_keeps_saved_smart_settings() -> Result {
    let browser = fixture("routing")?;
    check(
        &browser,
        "Keep a saved Smart DNS provider through a no-op edit under Custom",
        r###"
      const previous=window.fetch;
      const dns={mode:"smart",provider:{protocol:"dot",tls_name:"resolver.example",addresses:["8.8.8.8","8.8.4.4"]},domains:[],block_dot:true};
      const profile={name:"Legacy",domains:["ru"],upstreams:["first"],dns};
      let saved;
      window.fetch=async(path,opts)=>{
        if(path!=="/api/routing")return previous(path,opts);
        if(opts.method==="GET")return Response.json({generation:"legacy",routing:{enabled:true,profiles:[profile]},
           upstreams:["first"],dns_default:dns,errors:[]});
        saved=JSON.parse(opts.body);
        return Response.json({});
      };
      await routingPanel.refresh();
      click(".profile-edit");
      if($("#dns-mode").value!=="custom" || $("#dns-mode").options.length!==2
         || $("#dns-host").value!==dns.provider.tls_name || $("#dns-protocol").value!=="dot"
         || !$("#dns-block").checked || !$("#dns-provider").textContent.includes("Smart DNS")) return false;
      click("#routing-save");
      return await until(()=>saved && !$("#panel").disabled)
        && JSON.stringify(saved.routing.profiles[0].dns)===JSON.stringify(dns);
    "###,
    )
}

#[test]
#[ignore = "Requires OP_CHROMEDRIVER and an unprivileged user"]
fn compare_dns_and_switch_profiles_independently() -> Result {
    let browser = fixture("routing")?;
    check(
        &browser,
        "Bind each choice to the tested member and save only on explicit selection",
        r###"
      const previous = window.fetch;
      const dns = {mode:"default",provider:null,domains:[],block_dot:false};
      const best = {protocol:"dot",tls_name:"common.dot.dns.yandex.net",addresses:["77.88.8.8"]};
      const fallback = {protocol:"doh",tls_name:"dns.google",addresses:["8.8.8.8"]};
      let routing = {enabled:true,profiles:[
        {name:"ru",domains:["ru"],upstreams:["a","b"],dns},
        {name:"other",domains:["*"],upstreams:["c"],dns}
      ]};
      const saved = [], probes = [];
      window.confirm=()=>true;
      window.fetch=async(path,opts)=>{
        if(path==="/api/routing/dns"){
          const query=JSON.parse(opts.body);
          probes.push(query);
          return Response.json({...query,results:[{provider:best,elapsed_ms:105},{provider:fallback,elapsed_ms:null}]});
        }
        if(path!=="/api/routing")return previous(path,opts);
        if(opts.method==="GET")return Response.json({generation:"demo",routing,upstreams:["a","b","c"],dns_default:dns,errors:[]});
        routing=JSON.parse(opts.body).routing;
        saved.push(routing);
        return Response.json({});
      };
      await routingPanel.refresh();
      click(".profile-edit");
      if ($("#dns-member").value!=="a" || $("#dns-mode").options.length!==2 || probes.length) return false;
      click("#dns-test");
      if (!await until(()=>$("#dns-results button")) || probes[0].name!=="a" || probes[0].generation!=="demo"
        || !$("#dns-results").textContent.includes("Fastest") || !$("#dns-results button:last-child").disabled || saved.length) return false;
      click("#dns-results button");
      const choose=(id,value)=>{ $(id).value=value; $(id).dispatchEvent(new Event("change")); };
      choose("#dns-member","b");
      choose("#dns-mode","custom");
      $("#dns-host").value="dns.google";
      $("#dns-ips").value="8.8.8.8";
      choose("#dns-mode","compare");
      choose("#dns-member","a");
      if (!$("#dns-current").textContent.includes("77.88.8.8")) return false;
      choose("#dns-member","b");
      if (!$("#dns-current").textContent.includes("dns.google") || $("#dns-mode").value!=="compare") return false;
      choose("#dns-mode","custom");
      if ($("#dns-host").value!=="dns.google" || $("#dns-ips").value!=="8.8.8.8") return false;
      $("#dns-ips").value="8.8.4.4";
      choose("#dns-mode","compare");
      click("#routing-save");
      const committed=n=>until(()=>saved.length===n&&!$("#panel").disabled);
      if(!await committed(1))return false;
      const original=routing.profiles[0].member_dns;
      if(original.a.protocol!=="dot" || original.b.tls_name!=="dns.google" || original.b.addresses[0]!=="8.8.4.4"
         || routing.profiles[1].member_dns) return false;
      click(".profile-toggle");
      if(!await committed(2) || !routing.profiles[0].disabled || !$(".profile-check").disabled
        || !$(".profile-health-check").disabled || $(".profile-toggle").getAttribute("aria-checked")!=="false")return false;
      click(".profile-toggle");
      if(!await committed(3) || "disabled" in routing.profiles[0] || JSON.stringify(routing.profiles[0].member_dns)!==JSON.stringify(original))return false;
      click('[aria-label="Edit profile other"]');
      click('#routing-assignments input[value="a"]');
      click("#routing-save");
      return await committed(4) && !routing.profiles[0].member_dns.a
        && routing.profiles[1].member_dns.a.tls_name===best.tls_name && probes.length===1;
    "###,
    )
}

#[test]
#[ignore = "Requires OP_CHROMEDRIVER and an unprivileged user"]
fn comparison_preserves_split_until_the_member_has_an_explicit_choice() -> Result {
    let browser = fixture("routing")?;
    check(
        &browser,
        "An explicit choice of the same provider replaces Split for one member only",
        r###"
      const previous = window.fetch;
      const provider = {protocol:"doh",tls_name:"dns.google",addresses:["8.8.8.8"]};
      const dns = {mode:"split",provider,domains:["example.org"],block_dot:true};
      const routing = {enabled:true,profiles:[{name:"old",domains:["*"],upstreams:["a","b"],dns}]};
      let saved;
      window.fetch=async(path,opts)=>{
        if(path==="/api/routing/dns")return Response.json({...JSON.parse(opts.body),results:[{provider,elapsed_ms:50}]});
        if(path!=="/api/routing")return previous(path,opts);
        if(opts.method==="GET")return Response.json({generation:"one",routing,upstreams:["a","b"],dns_default:dns,errors:[]});
        saved=JSON.parse(opts.body).routing.profiles[0];
        return Response.json({});
      };
      await routingPanel.refresh();
      click(".profile-edit");
      const choose=(id,value)=>{ $(id).value=value; $(id).dispatchEvent(new Event("change")); };
      choose("#dns-mode","compare");
      click("#dns-test");
      if(!await until(()=>$("#dns-results button"))) return false;
      click("#dns-results button");
      choose("#dns-mode","custom");
      choose("#dns-member","b");
      if(!$("#dns-current").textContent.includes("Saved Split DNS")) return false;
      click("#routing-save");
      return await until(()=>saved && !$("#panel").disabled) && JSON.stringify(saved.dns)===JSON.stringify(dns)
        && saved.member_dns.a.tls_name===provider.tls_name && !saved.member_dns.b;
    "###,
    )
}
