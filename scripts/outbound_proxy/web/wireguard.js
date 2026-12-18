"use strict";

window.wireguard = (() => {
  const dialog = el("wg-dialog");
  const canvas = el("wg-qr");
  const download = el("wg-download");
  const name = el("wg-name");
  const down = el("wg-down"), up = el("wg-up");
  const file = el("wg-profile-file");
  const checkButton = el("wg-check");
  const result = el("wg-result");
  const path = "/api/wireguard";
  const pollMs = 10000, historyMs = 5 * 60 * 1000;
  const traffic = new Map();
  const changed = "Route or settings changed. Not checked yet.";
  let status, draft, pendingSecret;
  let recovery = "";
  let saving = false, restoring = false, suspended = false;
  let generation = 0, reading = 0, deadline = 0;
  let poll, expiry, trafficExpiry;
  let routeId, selected, session;
  let checkNumber = 0, checking = false, revalidating = false;

  function message(id, text = "") {
    el(id).textContent = text;
    el(id).hidden = !text;
  }

  function enrollmentNotice(text = "") {
    recovery = text;
    message("wg-notice", text);
  }

  function clearProfile() {
    generation++;
    pendingSecret = draft = null;
    restoring = false;
    file.value = down.value = up.value = "";
    file.disabled = down.disabled = up.disabled = true;
    el("wg-profile").hidden = el("wg-limits").hidden = true;
    if (download.hasAttribute("href")) URL.revokeObjectURL(download.href);
    download.removeAttribute("href");
    download.hidden = el("wg-output").hidden = true;
    canvas.width = canvas.height = 0;
    name.value = "";
    el("wg-heading").textContent = el("wg-description").textContent = "";
    message("wg-error");
    if (dialog.open) dialog.close();
  }

  function validKey(value) {
    if (typeof value !== "string" || value.length !== 44) return false;
    const raw = atob(value);
    return raw.length === 32 && btoa(raw) === value && raw.charCodeAt(31) < 128 && /[^\0]/.test(raw);
  }

  async function deviceKeys() {
    const pair = await crypto.subtle.generateKey({name: "X25519"}, true, ["deriveBits"]);
    const publicBytes = await crypto.subtle.exportKey("raw", pair.publicKey);
    const privateJwk = await crypto.subtle.exportKey("jwk", pair.privateKey);
    const secret = privateJwk.d.replace(/-/g, "+").replace(/_/g, "/") + "=";
    const publicKey = base64(publicBytes);
    if (!validKey(publicKey) || atob(secret).length !== 32 || btoa(atob(secret)) !== secret) {
      throw new Error("Invalid key");
    }
    return {publicKey, secret};
  }

  function profile(secret, row, status) {
    const endpoint = /^(\d{1,3}(?:\.\d{1,3}){3}):([1-9]\d{0,4})$/.exec(status.endpoint);
    const ip = row.ipv4.split(".");
    const host = Number(ip[3]);
    if (status.dns !== "10.83.0.1" || !validKey(status.server_public)
        || !endpoint || Number(endpoint[2]) > 65535
        || endpoint[1].split(".").some(n => Number(n) > 255 || String(Number(n)) !== n)
        || row.ipv4 !== "10.83.0." + host || !Number.isInteger(host) || host < 2 || host > 254
        || !/^fd[0-9a-f:]+$/.test(row.ipv6) || !row.ipv6.endsWith(":" + host.toString(16))
        || new URL("http://[" + row.ipv6 + "]/").hostname !== "[" + row.ipv6 + "]") {
      throw new Error("Invalid assignment");
    }
    return new TextEncoder().encode([
      "[Interface]", "PrivateKey = " + secret,
      "Address = " + row.ipv4 + "/32, " + row.ipv6 + "/128", "DNS = " + status.dns,
      "", "[Peer]", "PublicKey = " + status.server_public,
      "Endpoint = " + status.endpoint, "AllowedIPs = 0.0.0.0/0, ::/0",
      "PersistentKeepalive = 25", ""
    ].join("\n"));
  }

  function renderQR(bytes) {
    const code = qrcodegen.QrCode;
    const qr = code.encodeBinary([...bytes], code.Ecc.MEDIUM);
    const context = canvas.getContext("2d");
    const scale = 6;
    canvas.width = canvas.height = (qr.size + 8) * scale;
    context.fillStyle = "#fff";
    context.fillRect(0, 0, canvas.width, canvas.height);
    context.fillStyle = "#000";
    for (let y = 0; y < qr.size; y++) {
      for (let x = 0; x < qr.size; x++) {
        if (qr.getModule(x, y)) context.fillRect((x + 4) * scale, (y + 4) * scale, scale, scale);
      }
    }
  }

  function deliver(row, secret) {
    const bytes = profile(secret, row, status);
    pendingSecret = draft = null;
    renderQR(bytes);
    download.href = URL.createObjectURL(new Blob([bytes], {type: "application/octet-stream"}));
    el("wg-heading").textContent = "Set up " + row.name;
    el("wg-description").textContent = "Scan in WireGuard or import the configuration file on this device.";
    el("wg-submit").hidden = el("wg-input").hidden = el("wg-profile").hidden = true;
    el("wg-output").hidden = download.hidden = false;
    el("wg-close").textContent = "Close";
    download.focus();
  }

  // Only accept the device key. Recreate every directive from the live assignment.
  async function readProfile(source, row, server) {
    if (!source || source.size > 16384) throw new Error();
    const lines = (await source.text()).split(/\r?\n/).map(line => line.split("#", 1)[0].trim());
    const sections = lines.filter(line => line.startsWith("["));
    if (sections.join(",") !== "[Interface],[Peer]") throw new Error();
    const peer = lines.indexOf("[Peer]");
    const keys = lines.filter(line => /^(PrivateKey|PublicKey)\s*=/i.test(line));
    if (keys.length !== 2 || lines.indexOf(keys[0]) <= lines.indexOf("[Interface]")
        || lines.indexOf(keys[0]) >= peer || lines.indexOf(keys[1]) <= peer
        || keys[1].replace(/^PublicKey\s*=\s*/, "") !== server) throw new Error();
    const secret = /^PrivateKey\s*=\s*([A-Za-z0-9+/]{43}=)$/.exec(keys[0])?.[1];
    if (!secret || btoa(atob(secret)) !== secret || !/[^\0]/.test(atob(secret))) throw new Error();

    // RFC 8410 PKCS#8 prefix for a 32-byte X25519 key. Multiplying the base
    // point (RFC 7748) gives the public key without exporting the private key.
    const pkcs8 = new Uint8Array(48);
    pkcs8.set([0x30, 0x2e, 2, 1, 0, 0x30, 5, 6, 3, 0x2b, 0x65, 0x6e, 4, 0x22, 4, 0x20]);
    pkcs8.set(Uint8Array.from(atob(secret), c => c.charCodeAt(0)), 16);
    try {
      const key = await crypto.subtle.importKey("pkcs8", pkcs8, "X25519", false, ["deriveBits"]);
      const base = new Uint8Array(32);
      base[0] = 9;
      const point = await crypto.subtle.importKey("raw", base, "X25519", false, []);
      const raw = await crypto.subtle.deriveBits({name: "X25519", public: point}, key, 256);
      const fingerprint = base64(await crypto.subtle.digest("SHA-256", raw));
      if (fingerprint !== row.key_fingerprint) throw new Error();
      return secret;
    } finally {
      pkcs8.fill(0);
    }
  }

  async function reopen() {
    const token = generation, owner = csrf;
    const row = status.devices.find(device => device.id === draft.id);
    const current = () => token === generation && owner === csrf && ready() && dialog.open;
    const source = file.files[0];
    file.value = "";
    restoring = true;
    controls();
    message("wg-error");
    try {
      const secret = await readProfile(source, row, status.server_public);
      if (!current()) return;
      const verified = await refresh();
      if (!current()) return;
      if (!verified) {
        message("wg-error", "Status changed during verification. Select the file again.");
        return;
      }
      const live = status.devices.find(device => device.id === row.id);
      if (live?.key_fingerprint !== row.key_fingerprint) throw new Error();
      deliver(live, secret);
    } catch {
      if (!current()) return;
      canvas.width = canvas.height = 0;
      message("wg-error", "Cannot verify this file. Select the current .conf for this device in a browser with X25519 support.");
    } finally {
      if (token === generation) {
        restoring = false;
        controls();
      }
    }
  }

  const dnsDialog = el("dns-dialog");
  const mode = el("dns-mode");
  const dnsRoute = el("dns-route");
  let policies = [];

  function dnsFields() {
    const custom = mode.value !== "default", split = mode.value === "split";
    el("dns-provider").hidden = !custom;
    el("dns-split").hidden = !split;
    el("dns-ips").required = el("dns-host").required = custom;
    el("dns-domains").required = split;
  }

  function clearDns() {
    dnsDialog.close();
    el("dns-form").reset();
    dnsRoute.replaceChildren();
    message("dns-error");
  }

  function showDns(settings) {
    if (policies[0]?.generation !== settings?.[0]?.generation) {
      const stale = dnsDialog.open && !saving;
      clearDns();
      message("dns-message", stale ? "Settings changed. Reopen DNS to edit the current upstream." : "");
    }
    policies = settings || [];
    const dns = policies.find(item => item.upstream === selected);
    el("wg-dns").hidden = !policies.length;
    if (!dns) {
      el("dns-summary").textContent = el("dns-note").textContent = "";
      return;
    }
    const {mode, provider, domains, block_dot} = dns.rules;
    const label = {default: "Cloudflare · DoH", custom: "Custom", smart: "Smart DNS", split: "Split DNS"}[mode];
    const via = provider ? " · " + provider.tls_name + " · " + (provider.protocol === "dot" ? "DoT" : "DoH") : "";
    el("dns-summary").textContent = label + via + (block_dot ? " · Device TCP 853 blocked" : "");
    el("dns-note").textContent = mode === "split"
      ? "Smart DNS for " + domains.length + (domains.length === 1 ? " domain" : " domains") + " and subdomains. Cloudflare for other names. Check internet tests both groups."
      : "All names sent to the VPN resolver use this service through the selected upstream.";
  }

  function loadDns() {
    const dns = policies[dnsRoute.selectedIndex];
    const {provider, domains, block_dot} = dns.rules;
    message("dns-error");
    mode.value = dns.rules.mode;
    el("dns-protocol").value = provider?.protocol || "doh";
    el("dns-host").value = provider?.tls_name || "";
    el("dns-ips").value = provider?.addresses.join(", ") || "";
    el("dns-domains").value = domains.join("\n");
    el("dns-block").checked = block_dot;
    dnsFields();
  }
  dnsRoute.addEventListener("change", loadDns);
  el("dns-edit").addEventListener("click", () => {
    if (!policies.length || !ready() || saving || checking) return;
    for (const {upstream} of policies) {
      const current = upstream === selected;
      dnsRoute.add(new Option(upstream + (current ? " · Selected" : ""), upstream, current, current));
    }
    loadDns();
    message("dns-message");
    dnsDialog.showModal();
  });
  mode.addEventListener("change", dnsFields);
  el("dns-cancel").addEventListener("click", clearDns);
  dnsDialog.addEventListener("cancel", event => {
    event.preventDefault();
    if (!saving) clearDns();
  });

  el("dns-form").addEventListener("submit", async event => {
    event.preventDefault();
    const dns = policies[dnsRoute.selectedIndex];
    if (!dns || !dnsDialog.open || !ready() || saving) return;
    const words = id => el(id).value.trim().split(/[\s,]+/);
    const canonical = name => name.trim().toLowerCase().replace(/\.$/, "");
    const provider = mode.value === "default" ? null : {
      protocol: el("dns-protocol").value, tls_name: canonical(el("dns-host").value), addresses: words("dns-ips")
    };
    const domains = mode.value === "split" ? words("dns-domains").map(canonical) : [];
    const rules = {mode: mode.value, provider, domains, block_dot: el("dns-block").checked};
    const owner = csrf;
    saving = true;
    reading++;
    clearTimeout(poll);
    controls();
    message("dns-error");
    let feedback = "";
    try {
      await request(path + "/dns", {...dns, rules});
      clearDns();
      feedback = "DNS settings saved for " + dns.upstream + ".";
    } catch (error) {
      if (error.status === 400) {
        message("dns-error", "Check the TLS name, public addresses and unique domains. Use ASCII or Punycode, without wildcards.");
      } else {
        clearDns();
        feedback = error.status === 409 ? "Settings changed. Reopen DNS to review them." : "Save uncertain. Check the current DNS settings.";
      }
    } finally {
      saving = false;
      if (owner === csrf && await refresh() && feedback) message("dns-message", feedback);
      controls();
      schedule();
    }
  });

  function ready() {
    return status && csrf && !suspended && Date.now() < deadline;
  }

  function canCheck() {
    return ready() && !saving && !checking && !revalidating && status.enabled && routeId;
  }

  function showForwarding() {
    el("wg-forwarding").textContent = revalidating ? "Refreshing…" : routeId ? "Ready" : "Unavailable";
    el("wg-forwarding").classList.toggle("ready", !revalidating && Boolean(routeId));
  }

  function controls() {
    const disabled = saving || !ready();
    for (const button of el("wireguard").querySelectorAll("button")) {
      button.disabled = button === checkButton ? !canCheck() : disabled;
    }
    el("dns-edit").disabled = disabled || !policies.length || checking || revalidating;
    for (const field of el("dns-form").elements) field.disabled = disabled;
    el("wg-submit").disabled = disabled || restoring;
    el("wg-replace").disabled = disabled || restoring;
    file.disabled = disabled || restoring || draft?.kind !== "profile";
    down.readOnly = up.readOnly = el("wg-unlimit").disabled = saving;
    name.readOnly = saving;
  }

  function resetCheck(text = "") {
    checkNumber++;
    checking = false;
    result.classList.remove("passed");
    result.textContent = text;
  }

  function revalidate(text) {
    if (!routeId || !status.enabled) return;
    resetCheck(text);
    revalidating = true;
    showForwarding();
    controls();
  }

  async function checkInternet() {
    if (!canCheck()) return;
    message("dns-message");
    resetCheck("Checking…");
    checking = true;
    controls();
    const token = checkNumber, revision = status.revision, route = routeId, owner = csrf;
    const current = () => token === checkNumber && owner === csrf && ready();
    try {
      const reply = await request(path + "/check", {route_id: route, revision});
      if (!current()) return;
      if (reply.route_id !== route || reply.revision !== revision) {
        revalidate(changed);
        await refresh();
        return;
      }
      const detail = {
        passed: "Exit IP " + reply.exit_ip,
        dns: "DNS lookup failed",
        https: "HTTPS request failed",
        exit_ip: "Could not verify the exit IP"
      };
      const passed = reply.result === "passed";
      result.classList.toggle("passed", passed);
      result.textContent = "Last check" + (passed ? " passed" : "") + " · " + new Date().toLocaleTimeString()
        + " · " + reply.elapsed_ms + " ms\n" + reply.upstream + " · " + detail[reply.result];
      if (reply.groups) result.textContent += "\nCloudflare DNS " + (reply.groups.ordinary ? "OK" : "failed")
        + " · Smart DNS " + (reply.groups.smart ? "OK" : "failed");
    } catch (error) {
      if (!csrf && !suspended) notice("Session expired. Reload the page to continue.", true);
      if (!current()) return;
      if (error.status === 409 || error.status === 503) {
        revalidate(error.status === 409 ? changed : "WireGuard forwarding unavailable.");
        await refresh();
        return;
      }
      result.textContent = {
        429: "Another check is running.",
        504: "Server check timed out."
      }[error.status] || "Server check failed.";
    } finally {
      if (current()) {
        checking = false;
        controls();
      }
    }
  }

  function edit(kind, row) {
    if (saving || !ready()) return;
    if (dialog.open) clearProfile();
    enrollmentNotice();
    const add = kind === "add", remove = kind === "delete", limits = kind === "limits", restore = kind === "profile";
    draft = add ? {kind} : {kind, id: row.id};
    const [title, description, submit] = {
      add: ["Add device", "Create a WireGuard profile for this device.", "Add device"],
      delete: ["Delete " + row?.name + "?", "This device will lose access immediately. Its profile will stop working.", "Delete device"],
      rekey: ["Replace key for " + row?.name + "?", "The old profile will stop working immediately. Save the new profile before closing this window.", "Replace key"],
      limits: ["Speed limits for " + row?.name, "All connections on this device share these limits. The existing profile keeps working.", "Save limits"],
      profile: ["QR & .conf for " + row?.name, "Select this device’s saved file. Your browser checks the key locally and uses the current server settings.", "Show QR & .conf"]
    }[kind];
    el("wg-heading").textContent = title;
    el("wg-description").textContent = description;
    name.disabled = el("wg-input").hidden = !add;
    down.disabled = up.disabled = el("wg-limits").hidden = !limits;
    if (limits) {
      down.value = row.limits?.download_mbps || "";
      up.value = row.limits?.upload_mbps || "";
    }
    file.disabled = el("wg-profile").hidden = !restore;
    el("wg-submit").textContent = submit;
    el("wg-submit").classList.toggle("danger", remove || kind === "rekey");
    el("wg-submit").hidden = false;
    el("wg-close").textContent = "Cancel";
    controls();
    dialog.showModal();
    (add ? name : limits ? down : restore ? file : el("wg-close")).focus();
  }

  function clearTraffic() {
    clearTimeout(trafficExpiry);
    traffic.clear();
    const rows = el("wg-devices");
    for (const rate of rows.querySelectorAll(".wg-rate")) rate.textContent = "—";
    for (const chart of rows.querySelectorAll(".wg-traffic svg")) chart.remove();
  }

  function sampleTraffic(device, recent, now) {
    const {id, rx_bytes: rx, tx_bytes: tx} = device;
    if (document.hidden || !status.enabled || !device.enabled || !recent
        || !Number.isSafeInteger(rx) || !Number.isSafeInteger(tx) || rx < 0 || tx < 0) {
      traffic.delete(id);
      return [];
    }
    const last = traffic.get(id);
    const elapsed = last ? now - last.time : 0;
    if (!last || rx < last.rx || tx < last.tx || elapsed < 0 || elapsed >= 2 * pollMs) {
      traffic.set(id, {time: now, rx, tx, points: []});
      return [];
    }
    // A settings response and its immediate refresh can arrive almost together.
    if (elapsed < 1000) return last.points;
    const points = last.points;
    points.push({
      start: last.time, end: now,
      rx: (rx - last.rx) * 1000 / elapsed, tx: (tx - last.tx) * 1000 / elapsed
    });
    while (points[0].end <= now - historyMs) points.shift();
    traffic.set(id, {time: now, rx, tx, points});
    return points;
  }

  function bytes(value) {
    const units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];
    let unit = 0;
    while (value >= 1024 && unit < units.length - 1) {
      value /= 1024;
      unit++;
    }
    return Number(value.toFixed(value < 10 ? 2 : 1)) + " " + units[unit];
  }

  function trafficChart(points, direction) {
    const svg = tag => document.createElementNS("http://www.w3.org/2000/svg", tag);
    const chart = svg("svg");
    chart.setAttribute("viewBox", "0 0 120 32");
    chart.setAttribute("preserveAspectRatio", "none");
    chart.setAttribute("role", "img");
    const peak = Math.max(...points.map(point => point[direction]));
    const title = svg("title");
    title.textContent = direction.toUpperCase() + " · Last 5 min · Peak " + bytes(peak) + "/s";
    chart.setAttribute("aria-label", title.textContent);

    // Each step spans its measured interval. Leave unsampled time blank.
    const now = points.at(-1).end;
    const x = time => (116 * Math.max(0, 1 - (now - time) / historyMs)).toFixed(2);
    const y = point => peak ? (29 - 26 * point[direction] / peak).toFixed(2) : 29;
    const start = x(points[0].start);
    const path = "M" + start + " " + points.map(p => y(p) + " H" + x(p.end)).join(" V");
    const area = svg("path"), line = svg("path"), latest = svg("path");
    area.setAttribute("d", path + " V29 H" + start + " Z");
    line.setAttribute("d", path);
    latest.setAttribute("d", "M116 " + y(points.at(-1)) + " h0");
    chart.append(title, area, line, latest);
    return chart;
  }

  function trafficRow(direction, total, points) {
    const row = document.createElement("div");
    row.className = "wg-" + direction;
    const label = document.createElement("span");
    label.textContent = direction.toUpperCase();
    const rate = document.createElement("strong");
    rate.className = "wg-rate";
    rate.textContent = points.length ? bytes(points.at(-1)[direction]) + "/s" : "—";
    const volume = document.createElement("small");
    volume.textContent = bytes(total) + " total";
    if (Number.isSafeInteger(total)) volume.title = total + " B";
    row.append(label, rate, volume);
    if (points.length) row.append(trafficChart(points, direction));
    return row;
  }

  function deviceRow(device, now) {
    const row = el("wg-devices").insertRow();
    row.dataset.id = device.id;
    function cell(label, main, detail) {
      const td = row.insertCell();
      if (label) td.dataset.label = label;
      td.textContent = main;
      if (detail) {
        const small = document.createElement("small");
        small.textContent = detail;
        td.append(small);
      }
      return td;
    }
    const identity = cell("", device.name, device.enabled ? "Enabled" : "Disabled");
    for (const [label, value] of [["Download", device.limits?.download_mbps], ["Upload", device.limits?.upload_mbps]]) {
      if (!value) continue;
      const cap = document.createElement("small");
      cap.className = "wg-cap";
      cap.textContent = label + " " + value + " Mbps";
      identity.append(cap);
    }
    cell("Tunnel addresses", device.ipv4, device.ipv6);
    const age = device.handshake_age_secs;
    const recent = age !== null && age <= 180;
    const elapsed = age === null ? "Never" : recent ? age + " s ago" : Math.floor(age / 60) + " min ago";
    const handshake = cell("Last handshake", recent ? "Recent" : elapsed, recent ? elapsed : "");
    handshake.classList.toggle("recent", recent);
    const points = sampleTraffic(device, recent, now);
    const counters = cell("Gateway traffic · 5 min", "");
    counters.className = "wg-traffic";
    counters.append(trafficRow("rx", device.rx_bytes, points), trafficRow("tx", device.tx_bytes, points));
    const actions = row.insertCell();
    function button(kind, text, click) {
      const action = document.createElement("button");
      action.type = "button";
      action.dataset.action = kind;
      action.textContent = text;
      action.setAttribute("aria-label", text + " " + device.name);
      action.addEventListener("click", click);
      actions.append(action);
    }
    button("limits", "Speed limits", () => edit("limits", device));
    button("profile", "QR & .conf", () => edit("profile", device));
    button("toggle", device.enabled ? "Disable" : "Enable",
      () => change({kind: "enable", id: device.id, enabled: !device.enabled}));
    button("rekey", "Replace key", () => edit("rekey", device));
    button("delete", "Delete", () => edit("delete", device));
  }

  function unavailable(text) {
    clearTraffic();
    status = session = routeId = null;
    showDns(null);
    revalidating = false;
    resetCheck();
    clearProfile();
    el("wireguard").hidden = !text;
    el("wg-details").hidden = true;
    el("wg-devices").replaceChildren();
    el("wg-toggle").hidden = true;
    message("wg-notice", text && recovery ? text + " " + recovery : text);
    controls();
  }

  function expired() {
    recovery = "";
    unavailable("Session expired. Refresh status to continue.");
  }

  function show(view, started) {
    if (view.installed === false) return unavailable("");
    if (!view.available || !Number.isSafeInteger(view.status?.revision)
        || !Number.isSafeInteger(view.session_remaining_secs)) throw new Error("Missing status");
    deadline = started + view.session_remaining_secs * 1000;
    clearTimeout(expiry);
    if (Date.now() >= deadline) return expired();
    expiry = setTimeout(expired, deadline - Date.now());
    if (!saving && status && dialog.open && (session !== csrf || status.revision !== view.status.revision
        || status.server_public !== view.status.server_public || status.endpoint !== view.status.endpoint)) {
      clearProfile();
      message("wg-notice", "WireGuard settings changed. Review the latest devices before trying again.");
    }
    if (!status) message("wg-notice", recovery);
    const route = view.forwarding ? view.route_id : null;
    if (session !== csrf || route !== routeId || status?.enabled !== view.status.enabled
        || status?.revision !== view.status.revision) {
      if (!view.status.enabled) resetCheck("WireGuard is off.");
      else if (!route) resetCheck("Forwarding unavailable.");
      else if ((checking || revalidating) && session === csrf) resetCheck(changed);
      else resetCheck("Not checked yet.");
    }
    if (session !== csrf || status?.revision !== view.status.revision
        || status?.server_public !== view.status.server_public) traffic.clear();
    routeId = route;
    session = csrf;
    status = view.status;
    selected = view.selected;
    showDns(view.dns_settings);
    if (!saving) revalidating = false;
    if (selected && !revalidating) showSelection(selected);
    el("wireguard").hidden = el("wg-details").hidden = el("wg-toggle").hidden = false;
    el("wg-toggle").setAttribute("aria-checked", String(status.enabled));
    el("wg-toggle").textContent = status.enabled ? "On" : "Off";
    el("wg-endpoint").textContent = status.endpoint;
    showForwarding();
    el("wg-count").textContent = "Devices (" + status.devices.length + ")";
    el("wg-empty").hidden = status.devices.length > 0;
    el("wg-table").hidden = !status.devices.length;
    const focus = document.activeElement;
    const id = focus.closest("#wg-devices tr")?.dataset.id;
    el("wg-devices").replaceChildren();
    const now = performance.now();
    for (const row of status.devices) deviceRow(row, now);
    clearTimeout(trafficExpiry);
    if (traffic.size) trafficExpiry = setTimeout(clearTraffic, 2 * pollMs);
    controls();
    if (id) el("wg-devices").querySelector('tr[data-id="' + id + '"] button[data-action="' + focus.dataset.action + '"]')?.focus({preventScroll: true});
  }

  function schedule() {
    clearTimeout(poll);
    if (csrf && !suspended && !document.hidden && !el("wireguard").hidden) poll = setTimeout(refresh, pollMs);
  }

  async function refresh(state, replaced) {
    if (state && (replaced || state.selected !== selected || state.running === false || state.recovery_pending)) {
      revalidate(changed);
    }
    if (saving || suspended || !csrf) return;
    const token = ++reading;
    const started = Date.now();
    try {
      const view = await request(path);
      if (token === reading) show(view, started);
    } catch (error) {
      if (!csrf) notice(error.message, true);
      else if (token === reading) unavailable("WireGuard status unavailable. Refresh status before making changes.");
    }
    if (token === reading) schedule();
    return token === reading && ready();
  }

  async function prepare(action, token) {
    renderQR(new Uint8Array(380));
    canvas.width = canvas.height = 0;
    const keys = await deviceKeys();
    if (token !== generation || !dialog.open || !ready()) return;
    action.public = keys.publicKey;
    pendingSecret = keys.secret;
  }

  async function change(action) {
    if (!ready() || saving) return;
    const token = generation;
    const revision = status.revision;
    const issuing = action.kind === "add" || action.kind === "rekey";
    saving = true;
    reading++;
    clearTimeout(poll);
    controls();
    enrollmentNotice();
    message("wg-error");
    let sent = false;
    try {
      if (issuing) {
        await prepare(action, token);
        if (!pendingSecret) return;
      }
      const started = Date.now();
      sent = true;
      const view = await request(path, {revision, action});
      if (!ready()) return;
      if (token !== generation) {
        clearTraffic();
        revalidate(changed);
        if (issuing) enrollmentNotice("Profile closed before delivery. Replace the key to create a new profile.");
        return;
      }
      show(view, started);
      if (!ready()) return;
      if (issuing) deliver(status.devices.find(row => row.id === view.id), pendingSecret);
      else if (dialog.open) clearProfile();
    } catch (error) {
      if (!csrf) notice(error.message, true);
      else if (!sent && token === generation) {
        message("wg-error", "This browser cannot create a profile. Use a browser with X25519 and QR support.");
      } else if (sent && ready()) {
        clearProfile();
        if (error.status !== 400) {
          clearTraffic();
          revalidate(error.status === 409 ? changed : "Not checked yet.");
        }
        if (error.status === 409) message("wg-notice", "WireGuard settings changed. Review the updated list.");
        else if (error.status === 400) message("wg-notice", action.kind === "limits"
          ? "Speed limits rejected. Check the device and values." : "Change rejected. Check the device name and available addresses.");
        else if (issuing) enrollmentNotice("Delivery uncertain. Check the device list. Replace the key if you need another profile.");
        else message("wg-notice", "Change uncertain. Check the current WireGuard settings.");
      }
    } finally {
      pendingSecret = null;
      saving = false;
      if (sent || revalidating) await refresh();
      controls();
      schedule();
    }
  }

  function reset() {
    reading++;
    recovery = "";
    clearTimeout(poll);
    clearTimeout(expiry);
    unavailable("");
  }

  checkButton.addEventListener("click", checkInternet);
  el("wg-add").addEventListener("click", () => edit("add"));
  el("wg-toggle").addEventListener("click", () => change({kind: "gateway", enabled: !status.enabled}));
  el("wg-close").addEventListener("click", clearProfile);
  el("wg-unlimit").addEventListener("click", () => {
    down.value = up.value = "";
    down.focus();
  });
  el("wg-replace").addEventListener("click", () => {
    if (draft?.kind === "profile") edit("rekey", status.devices.find(row => row.id === draft.id));
  });
  dialog.addEventListener("cancel", clearProfile);
  dialog.addEventListener("close", () => {
    if (!dialog.open && (draft || !download.hidden)) clearProfile();
  });
  el("wg-form").addEventListener("submit", event => {
    event.preventDefault();
    if (!draft || saving || restoring || !ready()) return;
    if (draft.kind === "profile") return reopen();
    if (draft.kind === "limits") {
      const limits = {download_mbps: Number(down.value), upload_mbps: Number(up.value)};
      const previous = status.devices.find(row => row.id === draft.id).limits;
      if (limits.download_mbps === (previous?.download_mbps || 0)
          && limits.upload_mbps === (previous?.upload_mbps || 0)) return clearProfile();
      draft.limits = limits;
    }
    if (draft.kind === "add") {
      if (!name.value.trim() || [...name.value].length > 64 || /[\x00-\x1f\x7f-\x9f\u2028\u2029]/.test(name.value)) {
        message("wg-error", "Enter a device name of 1 to 64 characters without control characters.");
        name.focus();
        return;
      }
      draft.name = name.value.trim();
    }
    change(draft);
  });
  download.addEventListener("click", event => {
    if (!ready()) {
      event.preventDefault();
      clearProfile();
    }
  });
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) {
      clearTimeout(poll);
      clearTraffic();
    } else {
      if (Date.now() >= deadline) clearProfile();
      refresh();
    }
  });
  window.addEventListener("pagehide", () => {
    suspended = true;
    reset();
  });
  window.addEventListener("pageshow", event => {
    suspended = false;
    if (event.persisted) refresh();
  });
  return {refresh, reset};
})();
