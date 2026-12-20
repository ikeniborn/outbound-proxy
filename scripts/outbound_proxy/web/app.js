"use strict";

const el = (id) => document.getElementById(id);
const localSession = document.body.dataset.localSession === "true";
let csrf = "";
let editing = null;
let busy = false;
let healthTimer;
let healthRows = [];
let dockerEnabled;

const historyMs = 5 * 60 * 1000;
const upstreamTraffic = new Map();
const healthInterval = 15000;
let upstreamExpiry;

function sampleTraffic(traffic, device, enabled, now, pollMs) {
  const {id, rx_bytes: rx, tx_bytes: tx} = device;
  if (document.hidden || !enabled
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

function clearUpstreamRates() {
  clearTimeout(upstreamExpiry);
  upstreamTraffic.clear();
  for (const {traffic} of healthRows) traffic.textContent = "—";
}

document.addEventListener("visibilitychange", () => {
  if (document.hidden) clearUpstreamRates();
});

function notice(text, failed = false) {
  el("notice").textContent = text;
  el("notice").classList.toggle("error", failed);
}

async function request(path, data) {
  const session = csrf;
  const headers = {};
  if (csrf) headers["X-CSRF-Token"] = csrf;
  const options = {method: "GET", headers, credentials: "same-origin", cache: "no-store"};
  if (data !== undefined) {
    headers["Content-Type"] = "application/json";
    options.method = "POST";
    options.body = JSON.stringify(data);
  }
  const response = await fetch(path, options);
  if (csrf !== session) throw new Error("Session changed.");
  if (response.status === 403) {
    const wasSignedIn = Boolean(csrf);
    csrf = "";
    clearUpstreamRates();
    window.wireguard?.reset();
    el("routing-dialog").close();
    el("panel").hidden = true;
    el("login").hidden = localSession;
    if (localSession) throw new Error("Local session expired. Reload this page to reopen the panel.");
    el("secret").focus();
    throw new Error(wasSignedIn
      ? "Session expired. Reload this page to sign in with your paired browser."
      : "Pairing or sign-in failed. Obtain a fresh code from the operator terminal.");
  }
  const result = await response.json();
  if (!response.ok) {
    const error = new Error(result.error || "Request failed.");
    error.status = response.status;
    throw error;
  }
  return result;
}

function showHealth(cell, health) {
  if (!health) {
    cell.textContent = "Pending";
    return;
  }
  const status = document.createElement("strong");
  const available = typeof health.connect === "number";
  status.textContent = available ? "Available" : "Unavailable";
  status.className = available ? "available" : "unavailable";
  const timings = document.createElement("small");
  const format = value => typeof value === "number" ? value + " ms" : value || "—";
  timings.textContent = "CONNECT " + format(health.connect) + " · ICMP " + format(health.icmp)
    + " · TCP " + format(health.tcp);
  cell.replaceChildren(status, timings);
}

function checking(active, all = false) {
  el("check-all").disabled = active || !healthRows.length;
  el("check-all").textContent = active && all ? "Checking…" : "Check";
}

async function refreshHealth() {
  const rows = healthRows;
  clearTimeout(healthTimer);
  if (!csrf || !rows.length) return;
  if (document.hidden || el("editor").open) {
    healthTimer = setTimeout(refreshHealth, healthInterval);
    return;
  }
  try {
    const state = await request("/api/health");
    if (rows !== healthRows) return;
    checking(state.rows.some(item => item.checking), state.rows.every(item => item.checking));
    const results = new Map(state.rows.map(item => [item.name, item]));
    clearTimeout(upstreamExpiry);
    upstreamExpiry = setTimeout(clearUpstreamRates, 2 * healthInterval);
    const now = performance.now();
    for (const {entry, cell, button, traffic, protocol} of rows) {
      const current = results.get(entry.name);
      const matches = current && current.host === entry.host && current.port === entry.port;
      if (matches && !document.hidden) {
        protocol.textContent = current.protocol;
        const points = sampleTraffic(upstreamTraffic, {...current, id: entry.name}, true, now, healthInterval);
        traffic.replaceChildren(trafficRow("rx", current.rx_bytes, points), trafficRow("tx", current.tx_bytes, points));
      } else {
        upstreamTraffic.delete(entry.name);
        traffic.textContent = "—";
      }
      button.disabled = Boolean(matches && current.checking);
      if (button.disabled) cell.textContent = "Checking…";
      else showHealth(cell, matches ? current.health : null);
    }
  } catch (error) {
    if (rows !== healthRows) return;
    clearUpstreamRates();
    if (!csrf) {
      // Sessions expire before the next hourly measurement. Repeat the normal sign-in.
      await reopen();
      return;
    }
    checking(false);
    for (const {cell, button} of rows) {
      button.disabled = false;
      cell.textContent = "No data";
    }
  }
  if (rows === healthRows) healthTimer = setTimeout(refreshHealth, el("check-all").disabled ? 1000 : healthInterval);
}

function checkHealth(action) {
  return perform(async () => {
    await request("/api/action", action);
    // Discard any outstanding read of the previous measurements.
    healthRows = healthRows.slice();
    await refreshHealth();
  });
}

function rowFor(entry, index, entries) {
  const row = document.createElement("tr");
  const name = document.createElement("th");
  name.scope = "row";
  name.textContent = entry.name;
  const host = entry.host.includes(":") ? "[" + entry.host + "]" : entry.host;
  const endpoint = document.createElement("td");
  endpoint.textContent = host + ":" + entry.port;
  const protocol = document.createElement("small");
  endpoint.append(protocol);
  const traffic = document.createElement("td");
  traffic.className = "wg-traffic";
  traffic.textContent = "—";
  const priority = document.createElement("td");
  priority.textContent = index + 1;
  const actions = document.createElement("td");
  function addButton(label, click) {
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = label;
    button.setAttribute("aria-label", label + " " + entry.name);
    button.addEventListener("click", click);
    actions.append(button);
    return button;
  }
  for (const [label, delta] of [["↑", -1], ["↓", 1]]) {
    const position = index + 1 + delta;
    const move = addButton(label, () => mutate({action: "priority", name: entry.name, position}));
    move.disabled = position < 1 || position > entries.length;
    move.setAttribute("aria-label", "Move " + entry.name + (delta < 0 ? " up" : " down"));
    priority.append(move);
  }
  const button = addButton("Check", () => checkHealth({action: "check", name: entry.name}));
  const select = addButton("Select", () => mutate({action: "use", name: entry.name}));
  addButton("Edit", () => openEditor(entry.name));
  const remove = addButton("Remove", () => {
    if (window.confirm("Remove upstream " + entry.name + "?")) {
      mutate({action: "remove", name: entry.name});
    }
  });
  const cell = document.createElement("td");
  cell.className = "health";
  showHealth(cell, null);
  healthRows.push({entry, cell, button, select, remove, traffic, protocol});
  row.append(priority, name, endpoint, cell, traffic, actions);
  return row;
}

function showSelection(selected) {
  el("selected").textContent = selected || "None";
  for (const {entry, select, remove} of healthRows) {
    select.hidden = select.disabled = remove.hidden = remove.disabled = entry.name === selected;
  }
}

function drawBridge(bridge) {
  el("bridge").hidden = !bridge;
  el("members").replaceChildren();
  if (!bridge) return;
  el("bridge-name").textContent = bridge.name;
  const messages = {
    missing: "Network has not been created.",
    unavailable: "Docker network information is unavailable.",
    conflict: "The existing network configuration conflicts with the dedicated bridge."
  };
  el("bridge-status").textContent = messages[bridge.status] || "";
  el("bridge-details").hidden = bridge.status !== "present";
  if (bridge.status !== "present") return;
  for (const field of ["interface", "link", "subnet", "gateway"]) {
    el("bridge-" + field).textContent = bridge[field];
  }
  const count = bridge.members.length;
  el("member-count").textContent = "Attached containers (" + count + ")";
  el("member-table").hidden = count === 0;
  for (const member of bridge.members) {
    const row = el("members").insertRow();
    row.insertCell().textContent = member.name;
    row.insertCell().textContent = member.ip || "Unassigned";
  }
}

function draw(state, updatedUpstream) {
  el("login").hidden = true;
  el("panel").hidden = false;
  el("running").textContent = state.running === null ? "Unknown" : state.running ? "Running" : "Stopped";
  el("service-dot").classList.toggle("online", state.running);
  el("enabled").textContent = state.enabled ? "Enabled" : "Disabled";
  el("boot").textContent = state.boot_enabled === null ? "Unknown" : state.boot_enabled ? "Enabled" : "Disabled";
  el("pending").hidden = !state.recovery_pending;
  el("enable").disabled = !state.selected || (state.running && state.enabled && state.boot_enabled);
  el("disable").disabled = state.running === false && !state.enabled && state.boot_enabled === false;
  el("port-form").hidden = Boolean(state.deployment);
  el("host-listeners").hidden = !state.deployment;
  if (state.deployment) el("endpoints").textContent = state.deployment.endpoints.join(" · ");
  el("port").value = state.port;
  el("failover").checked = state.failover;
  el("docker").checked = state.docker;
  el("docker").disabled = !state.docker_supported;
  el("docker-unavailable").hidden = state.docker_supported;
  if (state.deployment) {
    el("docker-unavailable").textContent = "Enable Docker clients in the deployment to use this listener.";
  }
  drawBridge(state.bridge);
  el("empty").hidden = state.upstreams.length !== 0;
  el("catalog").hidden = state.upstreams.length === 0;
  const previous = healthRows.find(row => row.entry.name === state.selected)?.entry;
  const current = state.upstreams.find(entry => entry.name === state.selected);
  const replaced = updatedUpstream === state.selected || dockerEnabled !== state.docker
    || previous?.host !== current?.host || previous?.port !== current?.port;
  dockerEnabled = state.docker;
  for (const key of upstreamTraffic.keys()) {
    if (key === updatedUpstream || !state.upstreams.some(entry => entry.name === key)) upstreamTraffic.delete(key);
  }
  healthRows = [];
  el("upstreams").replaceChildren(...state.upstreams.map(rowFor));
  showSelection(state.selected);
  checking(false);
  refreshHealth();
  window.wireguard?.refresh(state, replaced);
}

async function refresh() {
  draw(await request("/api/state"));
}

async function perform(work) {
  if (busy) return;
  busy = true;
  el("panel").disabled = true;
  el("panel").setAttribute("aria-busy", "true");
  notice("Working…");
  try {
    await work();
    notice("");
  } catch (error) {
    notice(error.message, true);
  } finally {
    el("panel").disabled = false;
    el("panel").setAttribute("aria-busy", "false");
    busy = false;
  }
}

async function mutate(action) {
  await perform(async () => {
    try {
      const state = await request("/api/action", action);
      // The public endpoint cannot reveal a change to the saved credentials.
      draw(state, action.action === "update" && action.uri ? (action.new_name || action.name) : undefined);
    } catch (failure) {
      if (csrf) {
        try {
          await refresh();
        } catch (refreshFailure) {
          throw new Error(failure.message + " Could not refresh status. " + refreshFailure.message);
        }
      }
      throw failure;
    }
  });
}

function openEditor(name) {
  editing = name;
  const update = name !== null;
  el("editor-title").textContent = update ? "Edit upstream" : "Add upstream";
  el("name").value = name || "";
  el("uri").value = "";
  el("uri").required = !update;
  el("uri-help").textContent = update ? "Leave blank to keep the saved URI." : "Use authenticated https:// or vless:// with TCP and TLS or REALITY.";
  el("editor").showModal();
  el(update ? "uri" : "name").focus();
}

function storedKey(candidate = null) {
  return new Promise((resolve, reject) => {
    const opening = indexedDB.open("outbound-proxy", 1);
    opening.onerror = () => reject(new Error("Browser key storage is unavailable."));
    opening.onupgradeneeded = () => opening.result.createObjectStore("keys");
    opening.onsuccess = () => {
      const db = opening.result;
      const tx = db.transaction("keys", candidate ? "readwrite" : "readonly");
      const store = tx.objectStore("keys");
      const get = store.get("signer");
      let keys;
      get.onsuccess = () => {
        keys = get.result || candidate;
        if (!get.result && candidate) store.put(candidate, "signer");
      };
      tx.onabort = () => {
        db.close();
        reject(new Error("The browser could not retain its signing key."));
      };
      tx.oncomplete = () => {
        db.close();
        resolve(keys);
      };
    };
  });
}

function base64(bytes) {
  return btoa(String.fromCharCode(...new Uint8Array(bytes)));
}

// WebCrypto emits two fixed-width integers. OpenSSL reads the ASN.1 signature.
function derSignature(raw) {
  function integer(part) {
    let first = 0;
    while (first < part.length - 1 && part[first] === 0) first++;
    const bytes = Array.from(part.slice(first));
    if (bytes[0] & 128) bytes.unshift(0);
    return [2, bytes.length, ...bytes];
  }
  const bytes = new Uint8Array(raw);
  const values = [...integer(bytes.slice(0, 32)), ...integer(bytes.slice(32))];
  return new Uint8Array([48, values.length, ...values]);
}

async function signIn(keys, code) {
  const publicBytes = await crypto.subtle.exportKey("spki", keys.publicKey);
  const fingerprint = new Uint8Array(await crypto.subtle.digest("SHA-256", publicBytes));
  const id = Array.from(fingerprint, octet => octet.toString(16).padStart(2, "0")).join("");
  if (code) await request("/api/pair", {code, public: base64(publicBytes)});
  const {challenge} = await request("/api/challenge", {id});
  const raw = await crypto.subtle.sign({name: "ECDSA", hash: "SHA-256"}, keys.privateKey,
                                       new TextEncoder().encode(challenge));
  const response = await request("/api/login", {id, challenge, signature: base64(derSignature(raw))});
  csrf = response.csrf;
  await refresh();
}

el("login-form").addEventListener("submit", event => {
  event.preventDefault();
  const code = el("secret").value.trim();
  el("secret").value = "";
  perform(async () => {
    let keys = await storedKey();
    if (!keys) {
      const candidate = await crypto.subtle.generateKey({name: "ECDSA", namedCurve: "P-256"},
                                                        false, ["sign", "verify"]);
      keys = await storedKey(candidate);
    }
    await signIn(keys, code);
  });
});

el("refresh").addEventListener("click", () => perform(refresh));
for (const action of ["enable", "disable"]) {
  el(action).addEventListener("click", () => mutate({action}));
}
for (const action of ["failover", "docker"]) {
  el(action).addEventListener("change", event => mutate({action, value: event.target.checked}));
}
el("port-form").addEventListener("submit", event => {
  event.preventDefault();
  mutate({action: "port", value: el("port").valueAsNumber});
});
el("check-all").addEventListener("click", () => checkHealth({action: "check-all"}));
el("add").addEventListener("click", () => openEditor(null));
el("cancel").addEventListener("click", () => el("editor").close());
el("editor").addEventListener("close", () => {
  el("uri").value = "";
  el("name").value = "";
});
el("editor-form").addEventListener("submit", event => {
  event.preventDefault();
  const action = {action: editing === null ? "add" : "update", name: editing ?? el("name").value};
  if (editing !== null && editing !== el("name").value) action.new_name = el("name").value;
  if (el("uri").value) action.uri = el("uri").value;
  el("uri").value = "";
  el("editor").close();
  mutate(action);
});

async function reopen() {
  el("login-form").inert = true;
  try {
    if (localSession) {
      csrf = (await request("/api/session", {})).csrf;
      await refresh();
      return;
    }
    const keys = await storedKey();
    if (keys) await signIn(keys);
  } catch (error) {
    notice(error.message, true);
  } finally {
    el("login-form").inert = false;
  }
}
window.addEventListener("DOMContentLoaded", reopen);

(() => {
  const dialog = el("routing-dialog");
  const list = el("routing-list");
  const fields = el("routing-assignments");
  const error = el("routing-error");
  const save = el("routing-save");
  let generation;
  let profiles = [];
  let assignments = [];

  function options(rows = assignments) {
    for (const {select} of rows) {
      const selected = select.value;
      select.replaceChildren(new Option("No profile · PROXY", ""));
      for (const row of profiles) select.add(new Option(row.name.value.trim() || "New profile", row.id));
      select.value = selected;
    }
    el("routing-add").disabled = profiles.length >= 32;
  }

  function assign(label, selected, device) {
    const field = document.createElement("label");
    const select = document.createElement("select");
    field.append(label, select);
    fields.append(field);
    assignments.push({select, device});
    options([{select}]);
    select.value = profiles.find(row => row.name.value === selected)?.id || "";
  }

  function add(profile) {
    const item = el("routing-profile").content.firstElementChild.cloneNode(true);
    const name = item.querySelector("input");
    const route = item.querySelector("select");
    const domains = item.querySelector("textarea");
    const row = {name, route, domains, id: String(Number(profiles.at(-1)?.id || 0) + 1)};
    profiles.push(row);
    name.value = profile.name;
    route.value = profile.default;
    domains.value = profile.domains.join("\n");
    const describe = () => {
      item.querySelector("span").textContent = route.value === "proxy" ? "DIRECT domains" : "PROXY domains";
    };
    describe();
    route.onchange = describe;
    name.oninput = () => options();
    item.querySelector("button").onclick = () => {
      if (assignments.some(a => a.select.value === row.id)) {
        error.textContent = "Unassign this profile before removing it.";
        error.hidden = false;
        return;
      }
      error.hidden = true;
      profiles = profiles.filter(p => p !== row);
      item.remove();
      options();
    };
    list.append(item);
    options();
    return name;
  }

  el("routing-add").onclick = () => add({name: "", default: "proxy", domains: []}).focus();
  el("routing-edit").onclick = () => perform(async () => {
    const edit = await request("/api/routing");
    generation = edit.generation;
    const routing = edit.routing;
    profiles = [];
    assignments = [];
    list.replaceChildren();
    fields.replaceChildren();
    error.hidden = true;
    for (const profile of routing.profiles) add(profile);
    assign("Published forwarding endpoints", routing.published);
    assign("Docker bridge", routing.docker);
    await window.wireguard?.refresh();
    if (!csrf) return;
    const devices = window.wireguard?.devices();
    for (const d of devices || routing.devices) {
      const {id, key_fingerprint} = d;
      const binding = routing.devices.find(b => b.id === id && b.key_fingerprint === key_fingerprint);
      assign("VPN · " + (d.name || "Device #" + id), binding?.profile, {id, key_fingerprint});
    }
    el("routing-vpn-note").textContent = devices
      ? "Replacing a device key resets its assignment. Saving removes obsolete assignments."
      : "Refresh WireGuard status to see current devices. Existing assignments are retained.";
    dialog.showModal();
  });
  el("routing-cancel").onclick = () => dialog.close();
  dialog.oncancel = event => { if (save.disabled) event.preventDefault(); };
  dialog.onclose = () => {
    list.replaceChildren();
    fields.replaceChildren();
    profiles = [];
    assignments = [];
  };
  el("routing-form").onsubmit = async event => {
    event.preventDefault();
    if (save.disabled) return;
    const selected = a => profiles.find(p => p.id === a.select.value)?.name.value.trim() || null;
    const routing = {
      profiles: profiles.map(p => ({
        name: p.name.value.trim(),
        default: p.route.value,
        domains: p.domains.value.split("\n").map(s => s.trim()).filter(Boolean)
          .map(s => s.toLowerCase().replace(/^\*\./, "").replace(/\.$/, ""))
      })),
      published: selected(assignments[0]),
      docker: selected(assignments[1]),
      devices: assignments.filter(a => a.device && selected(a)).map(a => ({...a.device, profile: selected(a)}))
    };
    error.hidden = true;
    save.disabled = dialog.inert = true;
    try {
      await request("/api/routing", {generation, routing});
      dialog.close();
      await perform(refresh);
    } catch (failure) {
      error.textContent = failure.message;
      error.hidden = false;
    } finally {
      save.disabled = dialog.inert = false;
    }
  };
  window.addEventListener("pagehide", () => dialog.close());
})();
