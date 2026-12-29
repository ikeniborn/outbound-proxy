"use strict";

const el = (id) => document.getElementById(id);
const localSession = document.body.dataset.localSession === "true";
let csrf = "";
let editing = null;
let busy = false;
let healthTimer;
let healthRows = [];
let dockerEnabled;
let activeScreen = "overview";

function showScreen(next) {
  if (next === activeScreen || !csrf || busy) return;
  if (activeScreen === "analytics") domainAnalytics.pause();
  if (activeScreen === "vpn") window.wireguard.leave();
  if (activeScreen === "access") passwordAccess.leave();
  if (activeScreen === "access" || activeScreen === "settings") clearProxyTraffic();
  if (activeScreen === "routing") routingPanel.clearChecks();
  if (activeScreen === "upstreams") hideUri();
  el("nav-" + activeScreen).removeAttribute("aria-current");
  activeScreen = next;
  const selected = el("nav-" + next);
  selected.setAttribute("aria-current", "page");
  for (const section of document.querySelectorAll("[data-screen]")) {
    section.hidden = section.dataset.screen !== next;
  }
  if (document.activeElement !== selected) selected.focus({preventScroll:true});
  window.scrollTo(0, 0);
  restartHealthPoll();
  if (next === "access" || next === "settings") refreshProxyTraffic();
  if (next === "vpn") window.wireguard.refresh();
  if (next === "access") {
    loadConnections();
    passwordAccess.load().catch(error => notice(error.message, true));
  }
  if (next === "analytics") domainAnalytics.load();
}

for (const button of el("navigation").querySelectorAll("button")) {
  button.onclick = () => showScreen(button.dataset.view);
}
el("go-routing").onclick = () => showScreen("routing");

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
  title.textContent = direction.toUpperCase() + t(" · Last 5 min · Peak ") + bytes(peak) + "/s";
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
  volume.textContent = bytes(total) + t(" total");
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

const proxySamples = new Map();
const proxyInterval = 5000;
let proxyTimer, proxyRead = 0;
let inventory = null;

function trafficTotals(data, id, now) {
  const {rx_bytes: rx, tx_bytes: tx} = data;
  if (![rx, tx, rx + tx].every(n => Number.isSafeInteger(n) && n >= 0)) throw new Error();
  const last = sampleTraffic(proxySamples, {...data, id}, true, now, proxyInterval).at(-1);
  return [["rx", rx], ["tx", tx], ["total", rx + tx]].map(([direction, total]) => {
    const rate = last && (direction === "total" ? last.rx + last.tx : last[direction]);
    return [direction, total, last ? bytes(rate) + "/s" : "—"];
  });
}

function clearProxyTraffic() {
  ++proxyRead;
  clearTimeout(proxyTimer);
  proxySamples.clear();
  drawDockerTraffic(null);
  for (const cell of el("proxy-traffic").querySelectorAll("dd")) {
    cell.textContent = "—";
    cell.removeAttribute("title");
  }
}

async function refreshProxyTraffic() {
  const docker = activeScreen === "settings" && !el("bridge").hidden;
  if (!csrf || (!docker && activeScreen !== "access") || document.hidden) return clearProxyTraffic();
  clearTimeout(proxyTimer);
  const current = ++proxyRead;
  try {
    const data = await request(docker ? "/api/docker/traffic" : "/api/proxy/traffic");
    if (current !== proxyRead) return;
    if (docker) {
      drawDockerTraffic(data);
    } else {
      for (const [direction, total, speed] of trafficTotals(data, "proxy", performance.now())) {
        const cell = el("proxy-" + direction);
        cell.textContent = bytes(total);
        cell.title = total + " B";
        el(cell.id + "-rate").textContent = speed;
      }
    }
  } catch {
    if (current !== proxyRead) return;
    clearProxyTraffic();
    if (docker) {
      el("docker-message").textContent = t("Client traffic is unavailable.");
      el("docker-message").hidden = false;
    }
  }
  proxyTimer = setTimeout(refreshProxyTraffic, proxyInterval);
}

document.addEventListener("visibilitychange", () => {
  if (document.hidden) clearUpstreamRates();
  if (activeScreen === "access" || activeScreen === "settings") refreshProxyTraffic();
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
  if (path.endsWith("/traffic")) options.signal = AbortSignal.timeout(proxyInterval);
  if (data !== undefined) {
    headers["Content-Type"] = "application/json";
    options.method = "POST";
    options.body = JSON.stringify(data);
  }
  const response = await fetch(path, options);
  if (csrf !== session) throw new Error(t("Session changed."));
  if (response.status === 403) {
    const wasSignedIn = Boolean(csrf);
    csrf = "";
    clearUpstreamRates();
    drawBridge(null);
    clearConnections();
    clearProxyTraffic();
    routingPanel.clearChecks();
    window.wireguard?.reset();
    passwordAccess.leave();
    domainAnalytics.close();
    el("routing-dialog").close();
    el("editor").close();
    el("panel").hidden = true;
    el("login").hidden = localSession;
    if (localSession) throw new Error(t("Local session expired. Reload this page to reopen the panel."));
    el("secret").focus();
    throw new Error(wasSignedIn
      ? t("Session expired. Reload this page to sign in with your paired browser.")
      : t("Pairing or sign-in failed. Obtain a fresh code from the operator terminal."));
  }
  const result = await response.json();
  if (!response.ok) {
    const error = new Error(t(result.error) || t("Request failed."));
    error.status = response.status;
    error.code = result.code;
    throw error;
  }
  if (path === "/api/state" || path === "/api/action") {
    result.catalogGeneration = response.headers.get("X-Catalog-Generation");
    result.proxyListeners = response.headers.get("X-Proxy-Listeners");
  }
  return result;
}

function showHealth(cell, health) {
  if (!health) {
    cell.textContent = t("Pending");
    return;
  }
  const status = document.createElement("strong");
  const available = typeof health.connect === "number";
  status.textContent = available ? t("Available") : t("Unavailable");
  status.className = available ? "available" : "unavailable";
  const timings = document.createElement("small");
  const format = value => typeof value === "number" ? value + t(" ms") : t(value) || "—";
  timings.textContent = "CONNECT " + format(health.connect) + " · ICMP " + format(health.icmp)
    + " · TCP " + format(health.tcp);
  cell.replaceChildren(status, timings);
}

function checking(active, all = false) {
  el("check-all").disabled = active || !healthRows.length;
  el("check-all").textContent = active && all ? t("Checking…") : t("Check");
}

async function refreshHealth() {
  const rows = healthRows;
  clearTimeout(healthTimer);
  if (!csrf || !rows.length || !["overview", "routing", "upstreams"].includes(activeScreen)) return;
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
      if (!matches) results.delete(entry.name);
      if (matches && !document.hidden) {
        protocol.textContent = current.protocol;
        const points = sampleTraffic(upstreamTraffic, {...current, id: entry.name}, true, now, healthInterval);
        traffic.replaceChildren(trafficRow("rx", current.rx_bytes, points), trafficRow("tx", current.tx_bytes, points));
      } else {
        upstreamTraffic.delete(entry.name);
        traffic.textContent = "—";
      }
      button.disabled = Boolean(matches && current.checking);
      if (button.disabled) cell.textContent = t("Checking…");
      else showHealth(cell, matches ? current.health : null);
    }
    // A legacy response has no active rules. A busy owner can still report
    // profile rows without a verified generation.
    const generation = state.generation ?? (state.rows.some(row => row.profile) ? undefined : null);
    routingPanel.updateChoices(state.choices, results, generation);
  } catch (error) {
    if (rows !== healthRows) return;
    clearUpstreamRates();
    routingPanel.updateChoices(null);
    if (!csrf) {
      // Sessions expire before the next hourly measurement. Repeat the normal sign-in.
      await reopen();
      return;
    }
    checking(false);
    for (const {cell, button} of rows) {
      button.disabled = false;
      cell.textContent = t("No data");
    }
  }
  if (rows === healthRows) healthTimer = setTimeout(refreshHealth, el("check-all").disabled ? 1000 : healthInterval);
}

function restartHealthPoll() {
  // Discard any outstanding read of the previous measurements.
  healthRows = healthRows.slice();
  return refreshHealth();
}

function checkHealth(action) {
  return perform(async () => {
    await request("/api/action", action);
    await restartHealthPoll();
  });
}

function rowFor(entry, index, entries, generation) {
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
    move.setAttribute("aria-label", t(delta < 0 ? "Move {0} up" : "Move {0} down", entry.name));
    priority.append(move);
  }
  const button = addButton(t("Check"), () => checkHealth({action: "check", name: entry.name}));
  addButton(t("Edit"), () => openEditor(entry.name));
  const remove = addButton(t("Remove"), () => {
    // A later routing read can already refer to a replacement with the same name.
    if (!generation || generation !== routingPanel.generation()) {
      return notice(t("Settings changed. Refresh status and try again."), true);
    }
    const prompt = entries.length === 1
      ? t("Remove the last upstream ({0}) and stop forwarding?", entry.name)
      : t("Remove upstream {0}?", entry.name);
    if (window.confirm(prompt)) {
      mutate({action: "remove", name: entry.name, generation});
    }
  });
  const cell = document.createElement("td");
  cell.className = "health";
  showHealth(cell, null);
  healthRows.push({entry, cell, button, remove, traffic, protocol});
  row.append(priority, name, endpoint, cell, traffic, actions);
  const headers = el("catalog").querySelectorAll("thead th");
  for (const [i, field] of [...row.cells].entries()) field.dataset.label = headers[i].textContent;
  return row;
}

const upstreamChoice = el("upstream-choice");
const selectUpstream = el("select-upstream");
upstreamChoice.onchange = () => { selectUpstream.disabled = !upstreamChoice.value; };
selectUpstream.onclick = () => {
  if (!el("upstream-picker").hidden && upstreamChoice.value) {
    mutate({action: "use", name: upstreamChoice.value});
  }
};

function showSelection(selected, started) {
  el("selected").textContent = selected || t("None");
  upstreamChoice.replaceChildren(new Option(t("Choose an upstream"), ""));
  selectUpstream.disabled = true;
  for (const {entry} of healthRows) {
    if (entry.name !== selected) upstreamChoice.add(new Option(entry.name, entry.name));
  }
  routingPanel.updateSelection(selected, started);
}

function drawBridge(bridge) {
  inventory = bridge?.status === "present" ? bridge : null;
  el("bridge").hidden = !bridge;
  drawDockerTraffic(null);
  el("bridge-name").textContent = bridge?.name || "";
  el("bridge-details").hidden = !inventory;
  for (const field of ["interface", "link", "gateway"]) {
    el("bridge-" + field).textContent = inventory?.[field] || "";
  }
  if (!bridge) return;
  const messages = {
    missing: t("Network has not been created."),
    unavailable: t("Showing addresses seen by the proxy. Names require a current bridge list."),
    conflict: t("The existing network configuration conflicts with the dedicated bridge.")
  };
  el("bridge-status").textContent = messages[bridge.status] || "";
  el("bridge-status").hidden = !el("bridge-status").textContent;
}

let connectionRead = 0;

function clearConnections() {
  ++connectionRead;
  for (const field of el("connections").querySelectorAll("dd, #https-status")) field.textContent = "";
  el("device-address").hidden = el("docker-off").hidden = true;
}

async function loadConnections() {
  const current = ++connectionRead;
  let data;
  try {
    data = await request("/api/proxy/connections");
  } catch {
    if (current !== connectionRead) return;
  }
  if (current !== connectionRead) return;
  const absent = data ? t("Not configured") : t("Address unavailable");
  for (const kind of ["password", "device"]) {
    const address = data?.[kind];
    el(kind + "-endpoint").textContent = address ? "https://" + address :
      address === "" ? t("Public address not supplied") : absent;
  }
  el("device-address").hidden = data?.device == null;
  const listener = data?.docker;
  el("docker-endpoint").textContent = listener ? "http://" + listener.ip + ":" + listener.port : absent;
  el("docker-off").hidden = !listener || dockerEnabled;
}

function drawDockerTraffic(data) {
  const subnet = data?.listener?.subnet || inventory?.subnet;
  el("docker-details").hidden = !subnet;
  el("docker-subnet").textContent = subnet || "";
  const peers = new Map(data?.clients.map(client => [client.ip, client]));
  if (data) {
    for (const ip of proxySamples.keys()) if (!peers.has(ip)) proxySamples.delete(ip);
  }
  const members = inventory?.members || [];
  el("members").replaceChildren();
  el("docker-rows").replaceChildren();
  el("members").hidden = !members.length;
  el("member-table").hidden = !members.length && !peers.size;
  el("member-count").textContent = inventory ? t("Attached containers") + " (" + members.length + ")"
    : t("Observed addresses") + (data ? " (" + peers.size + ")" : "");
  el("docker-message").hidden = !data || peers.size > 0;
  el("docker-message").textContent = t("No Docker client has connected yet.");
  const headers = el("member-table").querySelectorAll("th");
  const now = performance.now();
  function add(row, ip, name) {
    const peer = peers.get(ip);
    const totals = peer && trafficTotals(peer, ip, now);
    const route = peer?.route;
    let exit = "—";
    if (route?.upstream) exit = (route.profile || t("Global selection")) + " → " + route.upstream;
    else if (route?.upstream === null && route.profile === null) exit = "DIRECT";
    for (const value of [name, ip, peer?.method || "—", exit, peer?.active ?? (data ? 0 : "—")]) {
      row.insertCell().textContent = value;
    }
    for (let i = 0; i < 3; i++) {
      const cell = row.insertCell();
      if (!totals) {
        cell.textContent = "—";
        continue;
      }
      const [, total, rate] = totals[i];
      cell.title = total + " B";
      cell.textContent = bytes(total);
      const speed = document.createElement("small");
      speed.textContent = rate;
      cell.append(speed);
    }
    for (const cell of row.cells) cell.dataset.label = headers[cell.cellIndex].textContent;
  }
  for (const {ip, name} of members) {
    add(el("members").insertRow(), ip, name);
    peers.delete(ip);
  }
  for (const [ip, peer] of peers) {
    const gateway = peer.gateway || inventory?.gateway === ip;
    add(el("docker-rows").insertRow(), ip, gateway ? t("Bridge gateway") : peer.name || t("Unknown"));
  }
}

function draw(state, updatedUpstream) {
  el("login").hidden = true;
  el("panel").hidden = false;
  el("running").textContent = state.running === null ? t("Unknown") : state.running ? t("Running") : t("Stopped");
  el("service-dot").classList.toggle("online", state.running);
  const https = state.proxyListeners === "HTTP + HTTPS";
  el("enabled").textContent = state.enabled ? t("Enabled") : t("Disabled");
  el("boot").textContent = state.boot_enabled === null ? t("Unknown") : state.boot_enabled ? t("Enabled") : t("Disabled");
  el("pending").hidden = !state.recovery_pending;
  el("disable").disabled = state.running === false && !state.enabled && state.boot_enabled === false;
  el("port-form").hidden = Boolean(state.deployment);
  el("address-note").hidden = !state.deployment;
  const [local, lan] = state.deployment?.endpoints || [];
  el("local-endpoint").textContent = local ? "http://" + local :
    state.port ? "http://127.0.0.1:" + state.port : t("Not configured");
  el("lan-endpoint").textContent = lan ? "http://" + lan : t("Not configured");
  el("https-status").textContent = https && state.running ? "" : t("HTTPS is inactive.");
  el("port").value = state.port;
  el("docker").checked = state.docker;
  el("docker").disabled = !state.docker_supported;
  el("docker-unavailable").hidden = state.docker_supported;
  if (state.deployment) {
    el("docker-unavailable").textContent = t("Enable Docker clients in the deployment to use this listener.");
  }
  drawBridge(state.docker_supported ? state.bridge : null);
  el("empty").hidden = state.upstreams.length !== 0;
  el("catalog").hidden = state.upstreams.length === 0;
  const previous = healthRows.find(row => row.entry.name === state.selected)?.entry;
  const current = state.upstreams.find(entry => entry.name === state.selected);
  const replaced = updatedUpstream === state.selected || dockerEnabled !== state.docker
    || previous?.host !== current?.host || previous?.port !== current?.port;
  dockerEnabled = state.docker;
  if (activeScreen === "access") loadConnections();
  for (const key of upstreamTraffic.keys()) {
    if (key === updatedUpstream || !state.upstreams.some(entry => entry.name === key)) upstreamTraffic.delete(key);
  }
  healthRows = [];
  el("upstreams").replaceChildren(...state.upstreams.map((entry, index, entries) =>
    rowFor(entry, index, entries, state.catalogGeneration)));
  showSelection(state.selected, Boolean(state.running && state.enabled && state.boot_enabled));
  routingPanel.updateChoices(null);
  checking(false);
  refreshHealth();
  if (activeScreen === "access" || activeScreen === "settings") refreshProxyTraffic();
  if (activeScreen === "vpn") window.wireguard?.refresh(state, replaced);
  const routing = request("/api/routing");
  if (activeScreen === "analytics" && !el("analytics-view").disabled) domainAnalytics.load(false, routing);
  return Promise.all([routingPanel.refresh(routing), activeScreen === "access" && passwordAccess.load()]);
}

async function refresh() {
  await draw(await request("/api/state"));
}

async function perform(work) {
  if (busy) return;
  busy = true;
  el("language").disabled = true;
  el("panel").disabled = true;
  el("panel").setAttribute("aria-busy", "true");
  notice(t("Working…"));
  try {
    await work();
    notice("");
  } catch (error) {
    notice(t(error.message), true);
  } finally {
    el("panel").disabled = false;
    el("panel").setAttribute("aria-busy", "false");
    busy = false;
    el("language").disabled = false;
  }
}

// Only retry a catalog operation after the server explicitly declined it
// without writing. Never repeat an ambiguous WireGuard change.
async function saveWithVpnStop(path, data) {
  try {
    return await request(path, data);
  } catch (failure) {
    if (failure.status !== 409 || failure.code !== "vpn_active") throw failure;
  }
  const view = await request("/api/wireguard");
  if (!view.available || !view.status) throw new Error(t("Could not verify WireGuard status. No routing changes were saved."));
  const current = view.dns_settings?.[0]?.generation;
  if (data.generation && current && current !== data.generation) {
    throw new Error(t("Settings changed. Refresh status and try again."));
  }
  if (!view.status.enabled) return request(path, data);
  if (!window.confirm(t("This leaves no usable VPN profile. Turn off WireGuard and disconnect all devices before saving?"))) return null;
  try {
    const stopped = await request("/api/wireguard", {revision: view.status.revision, action: {kind: "gateway", enabled: false}});
    if (stopped.status?.enabled !== false) throw new Error(t("Could not verify WireGuard status. No routing changes were saved."));
    return await request(path, data);
  } catch (failure) {
    throw new Error(t("Check WireGuard and routing settings before retrying.") + " " + failure.message);
  } finally {
    await window.wireguard.refresh();
  }
}

async function mutate(action) {
  await perform(async () => {
    try {
      if (action.action === "use") {
        // Another tab can enable profiles between health polls.
        const current = await request("/api/routing");
        if (current.routing.enabled || current.generation !== routingPanel.generation() || el("upstream-picker").hidden) {
          throw new Error(t("Settings changed. Refresh status and try again."));
        }
      }
      const state = action.action === "remove" ? await saveWithVpnStop("/api/action", action) : await request("/api/action", action);
      if (!state) return;
      // The public endpoint cannot reveal a change to the saved credentials.
      await draw(state, action.action === "update" && action.uri ? (action.new_name || action.name) : undefined);
    } catch (failure) {
      if (csrf) {
        try {
          await refresh();
        } catch (refreshFailure) {
          throw new Error(failure.message + " " + t("Could not refresh status.") + " " + refreshFailure.message);
        }
      }
      throw failure;
    }
  });
}

const uri = el("uri");
const reveal = el("uri-show");
let preview = 0;
let previewTimer;

function hideUri() {
  preview++;
  clearTimeout(previewTimer);
  if (uri.readOnly) uri.value = "";
  uri.readOnly = false;
  uri.type = "password";
  reveal.disabled = false;
  reveal.textContent = t("Show");
  el("uri-help").textContent = editing === null
    ? t("Use authenticated https:// or vless:// with TCP and TLS or REALITY.")
    : t("A URI is saved. Paste a replacement only to change it.");
}

reveal.onclick = async () => {
  if (uri.type === "text") return hideUri();
  if (!uri.value && editing !== null) {
    const token = ++preview;
    reveal.disabled = uri.readOnly = true;
    try {
      if (!editing.generation) throw new Error(t("Refresh status before showing the saved URI."));
      const saved = await request("/api/upstream/uri", editing);
      if (token !== preview || !el("editor").open || document.hidden) return;
      uri.value = saved;
      el("uri-help").textContent = t("Saved URI · Read only. Hide it to paste a replacement.");
    } catch (failure) {
      if (token === preview) {
        hideUri();
        el("uri-help").textContent = t(failure.message);
      }
      return;
    }
  }
  uri.type = "text";
  reveal.disabled = false;
  reveal.textContent = t("Hide");
  previewTimer = setTimeout(hideUri, 30000);
};
document.addEventListener("visibilitychange", () => { if (document.hidden) hideUri(); });
window.addEventListener("pagehide", () => {
  hideUri();
  uri.value = "";
  el("editor").close();
});

function openEditor(name, routing) {
  const update = name !== null;
  editing = update ? {name, generation: routingPanel.generation()} : null;
  el("editor-title").textContent = update ? t("Edit upstream") : t("Add upstream");
  el("name").value = name || "";
  hideUri();
  uri.value = "";
  uri.placeholder = update ? "••••••••••••" : "";
  uri.required = !update;
  el("uri-examples").hidden = update;
  uri.setAttribute("aria-describedby", update ? "uri-help" : "uri-help uri-examples");
  const profile = el("editor-profile");
  profile.required = !update && routing.enabled;
  el("editor-routing").hidden = !profile.required;
  profile.replaceChildren(new Option(t("Choose a profile"), ""));
  if (profile.required) {
    if (!routing.profiles.length) throw new Error(t("Create a routing profile before adding an upstream."));
    for (const p of routing.profiles) profile.add(new Option(p.name, p.name));
  }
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

el("language").addEventListener("change", () => {
  if (!csrf) return;
  const port = el("port").value;
  perform(async () => {
    await refresh();
    el("port").value = port;
  });
});

el("refresh").addEventListener("click", () => perform(refresh));
for (const action of ["enable", "disable"]) {
  el(action).addEventListener("click", () => mutate({action}));
}
el("docker").addEventListener("change", event => mutate({action: "docker", value: event.target.checked}));
el("port-form").addEventListener("submit", event => {
  event.preventDefault();
  mutate({action: "port", value: el("port").valueAsNumber});
});
el("check-all").addEventListener("click", () => checkHealth({action: "check-all"}));
el("add").addEventListener("click", () => perform(async () => {
  openEditor(null, (await request("/api/routing")).routing);
}));
el("cancel").addEventListener("click", () => el("editor").close());
el("editor").addEventListener("close", () => {
  hideUri();
  uri.value = "";
  el("name").value = "";
  el("editor-profile").replaceChildren();
});
el("editor-form").addEventListener("submit", event => {
  event.preventDefault();
  const action = {action: editing === null ? "add" : "update", name: editing?.name ?? el("name").value};
  if (editing !== null && editing.name !== el("name").value) action.new_name = el("name").value;
  if (editing === null && el("editor-profile").required) action.profile = el("editor-profile").value;
  if (!uri.readOnly && uri.value) action.uri = uri.value;
  hideUri();
  uri.value = "";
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
    notice(t(error.message), true);
  } finally {
    el("login-form").inert = false;
  }
}
window.addEventListener("DOMContentLoaded", reopen);

const passwordAccess = (() => {
  const rows = el("access-rows"), message = el("access-message"), add = el("access-add");
  const form = el("access-form"), editor = el("access-dialog"), secret = el("access-secret");
  const login = el("access-login"), label = el("access-label"), limit = el("access-limit");
  const expires = el("access-expires"), error = el("access-error"), submit = el("access-submit");
  let revision, editingRevision, epoch = 0, disclosure = 0, timer;

  function hide() {
    disclosure++;
    clearTimeout(timer);
    el("access-password").textContent = "";
    el("access-issued-to").textContent = "";
    secret.close();
  }

  function leave() {
    epoch++;
    hide();
    editor.close();
    form.reset();
    rows.replaceChildren();
    add.hidden = el("access-table").hidden = true;
    message.textContent = "";
  }

  function open(account) {
    editingRevision = revision;
    error.hidden = true;
    el("access-title").textContent = account ? t("Edit access") : t("Add login");
    submit.textContent = account ? t("Save changes") : t("Create password");
    login.readOnly = Boolean(account);
    login.value = account?.login || "";
    label.value = account?.label || "";
    limit.value = account?.limit || 16;
    if (account?.expires == null) expires.value = "";
    else expires.valueAsNumber = account.expires * 1000;
    editor.showModal();
    (account ? label : login).focus();
  }

  function row(account) {
    const tr = document.createElement("tr"), name = document.createElement("th");
    name.scope = "row";
    name.textContent = account.login;
    if (account.label) {
      const description = document.createElement("small");
      description.textContent = account.label;
      name.append(description);
    }
    tr.append(name);
    function cell(title, data) {
      const td = tr.insertCell();
      td.dataset.label = t(title);
      td.textContent = data;
      return td;
    }
    const state = account.suspended ? t("Suspended") : account.expired ? t("Expired") : t("Active");
    const status = cell("Status", state);
    if (!account.suspended && !account.expired) status.className = "available";
    cell("Connections", account.connections + " / " + account.limit);
    cell("Expires (UTC)", account.expires == null ? t("No expiry") :
      new Date(account.expires * 1000).toLocaleString(document.documentElement.lang, {timeZone:"UTC"}));
    const actions = tr.insertCell();
    function button(action, text, prompt) {
      const control = document.createElement("button");
      control.type = "button";
      control.textContent = t(text);
      control.dataset.action = action;
      control.setAttribute("aria-label", t(text) + " · " + account.login);
      control.onclick = () => {
        if (action === "edit") open(account);
        else if (window.confirm(t(prompt, account.login))) save(account.login, {action});
      };
      actions.append(control);
    }
    button("edit", "Edit");
    if (account.suspended) button("enable", "Enable", "Enable access for {0}? The existing expiry still applies.");
    else button("suspend", "Suspend", "Suspend {0} and close their connections?");
    button("disconnect", "Disconnect", "Close connections for {0}? The password will still work.");
    button("reset", "Reset password", "Replace the password for {0} and close their connections?");
    button("delete", "Delete", "Delete {0} and close their connections? This cannot be undone.");
    return tr;
  }

  function render(view) {
    const managed = view.mode === "managed";
    revision = view.revision;
    rows.replaceChildren(...(view.accounts || []).map(row));
    add.hidden = !managed;
    el("access-table").hidden = !rows.childElementCount;
    message.textContent = view.mode === "off" ? t("The HTTPS password entrance is not configured.") :
      !managed ? t("Logins are managed in a read-only file. Configure a separate accounts directory to use this panel.") :
      rows.childElementCount ? t("Changes take effect immediately. Device certificates are managed separately.") :
      t("Add a login to issue a password. No password logins are active yet.");
  }

  async function load() {
    const current = ++epoch;
    rows.replaceChildren();
    add.hidden = el("access-table").hidden = true;
    message.textContent = t("Working…");
    try {
      const view = await request("/api/access");
      if (current === epoch) render(view);
    } catch (failure) {
      if (!csrf) throw failure;
      if (current === epoch) message.textContent = failure.message;
    }
  }

  function save(name, change, expected = revision) {
    perform(async () => {
      const current = ++epoch, visible = disclosure;
      submit.disabled = true;
      error.hidden = true;
      try {
        const view = await request("/api/access", {login:name, revision:expected, change});
        if (current !== epoch) return;
        editor.close();
        form.reset();
        render(view);
        if (view.password) {
          if (document.hidden || visible !== disclosure) {
            message.textContent = t("The new password was hidden. Reset it to get a new one.");
            return;
          }
          el("access-issued-to").textContent = name;
          el("access-password").textContent = view.password;
          secret.showModal();
          timer = setTimeout(hide, 30000);
        }
      } catch (failure) {
        if (!csrf) throw failure;
        if (current !== epoch) return;
        if (failure.status === 409 || failure.status === 503 || !failure.status) {
          editor.close();
          await load();
        }
        const target = editor.open ? error : message;
        target.hidden = false;
        target.textContent = failure.status ? failure.message :
          t("Change unconfirmed. Refresh status before retrying. Reset a lost password.");
      } finally {
        submit.disabled = false;
      }
    });
  }

  form.onsubmit = event => {
    event.preventDefault();
    save(login.value, {action:login.readOnly ? "update" : "create", label:label.value.trim(),
      limit:limit.valueAsNumber, expires:expires.value ? expires.valueAsNumber / 1000 : null}, editingRevision);
  };
  add.onclick = () => open(null);
  el("access-cancel").onclick = () => { hide(); editor.close(); };
  editor.addEventListener("cancel", hide);
  el("access-close").onclick = hide;
  secret.addEventListener("cancel", hide);
  secret.addEventListener("close", () => { if (!secret.open && el("access-password").textContent) hide(); });
  document.addEventListener("visibilitychange", () => { if (document.hidden) hide(); });
  window.addEventListener("pagehide", leave);
  return {leave, load};
})();

const routingPanel = (() => {
  const dialog = el("routing-dialog");
  const list = el("routing-list");
  const fields = el("routing-assignments");
  const error = el("routing-error");
  const notice = el("routing-notice");
  const enabled = el("routing-enabled");
  const name = el("routing-name");
  const domains = el("routing-domains");
  const subnets = el("routing-subnets");
  const countries = el("routing-countries");
  const picker = el("country-picker");
  const countryValues = () => countries.value.toUpperCase().split(/[,\s]+/).filter(Boolean);
  picker.onchange = () => {
    const values = new Set(countryValues());
    if (picker.value) values.add(picker.value);
    countries.value = [...values].join(", ");
    picker.value = "";
  };
  function databaseName(data) {
    return data.geoip_source === "sapics" ? "Sapics server-country" : "MaxMind GeoLite2 Country";
  }
  function databaseDate(data) {
    return new Date(data.geoip_epoch * 1000).toLocaleDateString(document.documentElement.lang, {timeZone: "UTC"});
  }
  function showDatabase(data) {
    const {routing, geoip_epoch: epoch, geoip_update: update, geoip_reload_failed: failed} = data;
    const status = el("geoip-status");
    const required = routing.enabled && routing.profiles.some(p => p.countries?.length);
    status.hidden = !(epoch || required || failed || update);
    status.classList.toggle("warning", Boolean(failed || update?.ok === false || (required && !epoch)));
    const lang = document.documentElement.lang;
    const days = Math.floor((Date.now() / 1000 - epoch) / 86400);
    el("geoip-source").textContent = epoch ? databaseName(data) : t("GeoIP database unavailable");
    el("geoip-date").textContent = epoch ? databaseDate(data) : "—";
    el("geoip-age").textContent = epoch && days >= 0
      ? new Intl.NumberFormat(lang, {style: "unit", unit: "day", unitDisplay: "long"}).format(days) : "—";
    el("geoip-size").textContent = data.geoip_bytes ? bytes(data.geoip_bytes) : "—";
    el("geoip-checked").textContent = update ? new Date(update.checked_at * 1000).toLocaleString(lang) : "—";
    el("geoip-result").textContent = update ? t(update.ok ? "Success" : "Check failed") : t("No automatic check recorded");
    message(el("geoip-notice"), !epoch && required
      ? t("The country database is unavailable. Requests requiring country rules are blocked.")
      : failed && epoch ? t("Could not refresh local data. Using the last verified database.") : "");
  }
  const hasRules = p => p.domains.length || p.subnets?.length || p.countries?.length;
  const testDomain = el("routing-check-domain");
  const defaultDomain = "example.com";
  let snapshot;

  const mode = el("dns-mode");
  const dnsSection = el("profile-dns");
  const memberSelect = el("dns-member");
  const results = el("dns-results");
  const compare = el("dns-test");
  const selectedMembers = () => [...fields.querySelectorAll("input:checked")].map(check => check.value);
  const builtin = {protocol: "doh", tls_name: "cloudflare-dns.com", addresses: ["1.1.1.1"]};

  function providerLabel(provider) {
    return [provider.tls_name, provider.protocol === "dot" ? "DoT" : "DoH", provider.addresses.join(", ")].join(" · ");
  }

  function policyLabel(rules) {
    if (!rules.provider) return "Cloudflare · DoH · 1.1.1.1";
    return (rules.mode === "split" ? t("Saved Split DNS") + " · " : "") + providerLabel(rules.provider);
  }

  function withProviders(profile, providers) {
    const next = {...profile};
    delete next.member_dns;
    if (providers.length) next.member_dns = Object.fromEntries(providers);
    return next;
  }

  // Keep the comparison and unsaved provider specific to one dialog and member.
  function editDns(rules, {generation, routing}, currentSnapshot) {
    dnsSection.hidden = dnsSection.disabled = !rules;
    if (!rules) return () => [];
    el("dns-block").checked = rules.block_dot;
    const drafts = new Map();
    let editingMember;
    const providerOf = member => {
      const saved = owner(routing, member)?.member_dns;
      return saved && Object.hasOwn(saved, member) ? saved[member] : undefined;
    };
    function displayMember() {
      editingMember = memberSelect.value;
      const present = Boolean(editingMember);
      el("dns-member-settings").hidden = !present;
      el("dns-empty").hidden = present;
      results.replaceChildren();
      if (!present) {
        el("dns-ips").required = el("dns-host").required = false;
        return;
      }
      const saved = providerOf(editingMember);
      const draft = drafts.get(editingMember);
      const provider = draft?.provider || saved || rules.provider || builtin;
      mode.value = draft?.mode || (saved || rules.provider ? "custom" : "compare");
      el("dns-protocol").value = provider.protocol;
      el("dns-host").value = provider.tls_name;
      el("dns-ips").value = provider.addresses.join(", ");
      el("dns-current").textContent = t("DNS for {0}", editingMember) + " · " +
        (draft?.provider || saved ? providerLabel(provider) : policyLabel(rules));
      showMode();
    }

    function showMode() {
      const manual = mode.value === "custom";
      el("dns-provider").hidden = !manual;
      el("dns-compare").hidden = manual;
      el("dns-ips").required = el("dns-host").required = manual;
    }

    function remember() {
      if (!editingMember) return;
      const draft = drafts.get(editingMember) || {};
      draft.mode = mode.value;
      // During a mode change the select already has its new value, but the
      // fields still belong to the mode being left.
      if (!el("dns-provider").hidden) {
        const provider = {
          protocol: el("dns-protocol").value,
          tls_name: el("dns-host").value.trim().toLowerCase().replace(/\.$/, ""),
          addresses: el("dns-ips").value.trim().split(/[\s,]+/)
        };
        const before = providerOf(editingMember) || rules.provider || builtin;
        if (draft.provider || providerLabel(provider) !== providerLabel(before)) draft.provider = provider;
      }
      drafts.set(editingMember, draft);
    }

    function updateMembers() {
      remember();
      const members = selectedMembers();
      memberSelect.replaceChildren(...members.map(member => new Option(member, member)));
      if (members.includes(editingMember)) memberSelect.value = editingMember;
      displayMember();
    }
    fields.onchange = updateMembers;
    memberSelect.onchange = () => { remember(); displayMember(); };
    mode.onchange = () => { remember(); displayMember(); };
    updateMembers();
    compare.disabled = false;
    compare.onclick = async () => {
      const member = editingMember;
      const run = compare.onclick;
      const current = () => dialog.open && member === editingMember && compare.onclick === run;
      compare.disabled = true;
      results.textContent = t("Checking…");
      try {
        const response = await request("/api/routing/dns", {generation, name: member});
        if (!current()) return;
        if (currentSnapshot()?.generation !== generation || response.generation !== generation || response.name !== member) {
          throw new Error(t("Settings changed. Refresh status and try again."));
        }
        results.replaceChildren();
        const any = response.results.some(row => row.elapsed_ms !== null);
        if (!any) results.textContent = t("No DNS server answered through this upstream.");
        for (const [i, row] of response.results.entries()) {
          const button = document.createElement("button");
          button.type = "button";
          button.disabled = row.elapsed_ms === null;
          const time = button.disabled ? t("Unavailable") : row.elapsed_ms + t(" ms");
          button.textContent = (any && i === 0 ? t("Fastest") + " · " : "") + time + " · " + providerLabel(row.provider);
          button.onclick = () => {
            drafts.set(member, {mode: "compare", provider: row.provider});
            displayMember();
          };
          results.append(button);
        }
      } catch (failure) {
        if (current()) results.textContent = failure.status === 429 ? t("A check is already running. Try again shortly.") : failure.message;
      } finally {
        if (compare.onclick === run) compare.disabled = false;
      }
    };
    return members => {
      remember();
      return members.map(member => [member, drafts.get(member)?.provider || providerOf(member)]).filter(([, p]) => p);
    };
  }

  // Older panel versions stored suffixes without the wildcard.
  const display = rule => rule === "*" || rule.startsWith("*.") ? rule : "*." + rule;
  const owner = (routing, upstream) => routing.profiles.find(p => p.upstreams.includes(upstream));

  function message(target, text) {
    target.textContent = text;
    target.hidden = !text;
  }

  let checkingProfile, checkExpiry;
  function clearResult(result) {
    result.textContent = "";
    result.classList.remove("passed", "failed");
    delete result.dataset.upstream;
  }

  function discardChecks() {
    clearTimeout(checkExpiry);
    checkingProfile = null;
    list.querySelectorAll(".profile-result").forEach(clearResult);
  }

  function clearChecks() {
    discardChecks();
    showChoices();
  }

  async function checkInternet(profile, item) {
    if (!csrf || checkingProfile || !snapshot || !item.isConnected) return;
    const generation = snapshot.generation;
    const initialChoices = choices;
    const result = item.querySelector(".profile-result");
    const started = Date.now();
    const token = Symbol();
    const current = () => checkingProfile === token && item.isConnected && snapshot?.generation === generation;
    checkingProfile = token;
    clearResult(result);
    result.textContent = t("Checking…");
    showChoices();
    try {
      const reply = await request("/api/routing/check", {generation, profile: profile.name});
      if (!current()) return;
      if (reply.generation !== generation || reply.profile !== profile.name || !profile.upstreams.includes(reply.upstream)) {
        result.textContent = t("Route or settings changed. Not checked yet.");
        return;
      }
      const remaining = reply.session_remaining_secs * 1000 - (Date.now() - started);
      if (!(remaining > 0)) return clearChecks();
      // A pre-check health sample can lag the server's verified choice.
      // Keep any newer sample so it can still invalidate a delayed result.
      if (choices === initialChoices && choices?.some(c => c.name === profile.name && c.upstream !== reply.upstream)) {
        choices = choices.filter(c => c.name !== profile.name);
        restartHealthPoll();
      }
      clearTimeout(checkExpiry);
      checkExpiry = setTimeout(clearChecks, remaining);
      const detail = {
        passed: "DNS OK · HTTPS OK · " + reply.upstream + " · " + t("Exit IP") + " " + reply.exit_ip,
        dns: reply.upstream + " · " + t("DNS lookup failed"),
        https: reply.upstream + " · DNS OK · " + t("HTTPS request failed"),
        exit_ip: reply.upstream + " · DNS OK · " + t("Could not verify the exit IP")
      };
      result.dataset.upstream = reply.upstream;
      result.classList.add(reply.result === "passed" ? "passed" : "failed");
      result.textContent = t("Last check") + " · " + new Date().toLocaleTimeString(document.documentElement.lang)
        + " · " + reply.elapsed_ms + t(" ms") + " · " + detail[reply.result];
      if (reply.groups) result.textContent += "\nCloudflare DNS " + (reply.groups.ordinary ? "OK" : t("failed"))
        + " · " + t("Custom") + " " + (reply.groups.smart ? "OK" : t("failed"));
    } catch (error) {
      if (!csrf) window.notice(error.message, true);
      if (!current()) return;
      result.classList.add("failed");
      result.textContent = t({
        409: "Route or settings changed. Not checked yet.",
        429: "Another check is running.",
        503: "Profile unavailable. Refresh profiles.",
        504: "Server check timed out."
      }[error.status] || "Server check failed.");
    } finally {
      if (current()) {
        checkingProfile = null;
        showChoices();
      }
    }
  }

  let measurements;
  function showAvailability(item, profile, enabled) {
    const domain = profile.check_domain ?? defaultDomain;
    const button = item.querySelector(".profile-health-check");
    button.disabled = !enabled || !profile.upstreams.length;
    for (const member of item.querySelectorAll(".profile-health-results small")) {
      const upstream = member.dataset.name;
      const sample = measurements?.get(upstream);
      const current = sample?.profile === profile.name && sample.check_domain === domain;
      const value = current ? sample.health?.connect : undefined;
      const checking = current && sample.checking;
      const available = typeof value === "number";
      let status = current ? t("Pending") : t("No data");
      if (checking) {
        button.disabled = true;
        status = t("Checking…");
      } else if (available) status = t("Available") + " · " + value + t(" ms");
      else if (value) status = t("Unavailable") + " · " + t(value);
      member.className = checking || value == null ? "" : available ? "available" : "unavailable";
      const text = upstream + " · " + status;
      if (member.textContent !== text) member.textContent = text;
    }
  }

  function row(profile, index) {
    const item = el("routing-profile").content.firstElementChild.cloneNode(true);
    item.querySelector("h3").textContent = profile.name;
    const rules = profile.domains.map(display);
    if (profile.countries?.length) rules.push(t("Countries") + " · " + profile.countries.join(", "));
    rules.push(...(profile.subnets || []));
    item.querySelector(".domains").textContent = rules.join(", ") || t("No rules");
    const dns = profile.dns ?? snapshot.dns_default;
    if (dns && snapshot.dns_default) {
      const summary = item.querySelector(".profile-dns");
      const overrides = profile.member_dns;
      const providers = overrides ? profile.upstreams.map(member =>
        member + " · " + (Object.hasOwn(overrides, member) ? providerLabel(overrides[member]) : policyLabel(dns))).join("\n") : policyLabel(dns);
      summary.textContent = t("Profile DNS") + " · " + providers + (dns.block_dot ? " · " + t("Device TCP 853 blocked") : "");
      summary.hidden = false;
    }
    const members = snapshot.upstreams.filter(u => profile.upstreams.includes(u));
    item.querySelector(".profile-target").textContent = t("Test domain") + " · " + (profile.check_domain ?? defaultDomain);
    const health = item.querySelector(".profile-health-check");
    health.setAttribute("aria-label", t("Check upstreams") + " · " + profile.name);
    if (snapshot.routing.enabled && !profile.disabled) {
      const results = item.querySelector(".profile-health-results");
      for (const member of members) {
        const sample = document.createElement("small");
        sample.dataset.name = member;
        results.append(sample);
      }
    } else health.title = t("Enable routing rules to check this profile.");
    health.onclick = () => perform(async () => {
      message(notice, "");
      try {
        await request("/api/routing/health", {generation: snapshot.generation, profile: profile.name});
      } catch (failure) {
        if (failure.status !== 409) throw failure;
        measurements = null;
        showChoices();
        return message(notice, t("Settings changed. Refresh status and try again."));
      }
      await restartHealthPoll();
    });
    item.querySelector(".priority").textContent = members.join(" → ") || t("No upstream");
    item.querySelector(".backup").textContent = members.length > 1 ? t("Catalog priority")
      : members.length ? t("No backup") : t("Matching requests fail");
    const check = item.querySelector(".profile-check");
    check.setAttribute("aria-label", t("Check internet") + " · " + profile.name);
    check.onclick = () => checkInternet(profile, item);
    const toggle = item.querySelector(".profile-toggle");
    toggle.textContent = profile.disabled ? t("Disabled") : t("Enabled");
    toggle.setAttribute("aria-label", t("Profile") + " " + profile.name);
    toggle.setAttribute("aria-checked", String(!profile.disabled));
    toggle.onclick = () => {
      const {generation, routing} = snapshot;
      const prompt = profile.disabled ? t("Enable profile {0}?", profile.name)
        : t("Disable profile {0}? Its domains, subnets and countries will go DIRECT for HTTP and VPN. HTTPS will refuse them.", profile.name);
      if (routing.enabled && !window.confirm(prompt + " " + t("Active sessions will close."))) return;
      const changed = {...profile};
      if (profile.disabled) delete changed.disabled;
      else changed.disabled = true;
      commit(generation, {...routing, profiles: routing.profiles.map(p => p === profile ? changed : p)});
    };
    const editButton = item.querySelector(".profile-edit");
    editButton.setAttribute("aria-label", t("Edit profile") + " " + profile.name);
    editButton.onclick = () => edit(index);
    const remove = item.querySelector(".profile-remove");
    remove.setAttribute("aria-label", t("Remove profile") + " " + profile.name);
    remove.onclick = () => {
      const {enabled, profiles} = snapshot.routing;
      const remaining = profiles.filter(p => p !== profile);
      const turnOff = enabled && members.length > 0;
      if (turnOff && remaining.some(p => hasRules(p) && p.upstreams.length)) {
        message(notice, t("Move these upstreams to another profile first, or turn off routing rules."));
        return;
      }
      const effect = turnOff ? rulesOffPrompt()
        : enabled ? t("Its domains, subnets and countries may go DIRECT. Active sessions will close.") : "";
      if (window.confirm(t("Remove profile {0}?", profile.name) + " " + effect)) {
        commit(snapshot.generation, {enabled: enabled && !turnOff, profiles: remaining});
      }
    };
    return item;
  }

  let choices, healthGeneration;
  let profileHealthSeen = false;
  let selectedUpstream, forwardingStarted;
  function showSelectionControls() {
    const routing = snapshot?.routing;
    const rulesOff = routing?.enabled === false && !profileHealthSeen;
    const profileReady = routing?.enabled && routing.profiles.some(p =>
      !p.disabled && hasRules(p) && p.upstreams.length);
    el("overview-selection").hidden = !rulesOff;
    el("upstream-picker").hidden = !rulesOff || upstreamChoice.options.length < 2;
    el("enable").disabled = forwardingStarted || !(rulesOff ? selectedUpstream : profileReady);
    for (const {entry, remove} of healthRows) {
      remove.hidden = remove.disabled = !(routing?.enabled || (rulesOff && entry.name !== selectedUpstream));
    }
  }

  function showChoices() {
    const rules = snapshot?.routing;
    // Profiles and health arrive independently. Even if names are identical,
    // a resolver or credentials may have changed in another tab.
    if (rules?.enabled && healthGeneration !== undefined && healthGeneration !== snapshot.generation) {
      choices = measurements = null;
      healthGeneration = undefined;
      discardChecks();
      message(notice, t("Settings changed. Refresh status and try again."));
    }
    showSelectionControls();
    const active = rules?.enabled && el("service-dot").classList.contains("online");
    el("profile-status").hidden = !active;
    const summary = el("profile-choices");
    summary.replaceChildren();
    function add(label, value, failed) {
      const item = document.createElement("div");
      const title = document.createElement("dt");
      const exit = document.createElement("dd");
      item.classList.toggle("unavailable", failed);
      title.textContent = label;
      exit.textContent = value;
      exit.classList.toggle("failed", failed);
      item.append(title, exit);
      summary.append(item);
    }
    for (const [index, profile] of (rules?.profiles || []).entries()) {
      const item = list.children[index];
      item.querySelector(".profile-health").hidden = Boolean(profile.disabled);
      showAvailability(item, profile, rules.enabled && !profile.disabled);
      const field = item.querySelector(".preferred");
      const check = item.querySelector(".profile-check");
      const ready = active && !profile.disabled && hasRules(profile) && profile.upstreams.length;
      check.disabled = !ready || Boolean(checkingProfile);
      check.title = t(ready ? "Tests DNS and Cloudflare HTTPS through this profile’s first choice."
        : "Enable forwarding and routing, then assign an upstream and a domain, subnet or country.");
      const choice = choices?.find(item => item.name === profile.name);
      const result = item.querySelector(".profile-result");
      if (result.dataset.upstream && (!ready || (choice && choice.upstream !== result.dataset.upstream))) {
        clearResult(result);
        result.textContent = t("Route or settings changed. Not checked yet.");
      }
      const value = !choice ? t("No data") : !choice.upstream ? t("No upstream")
        : choice.retry ? t("Unavailable · Retry via {0}", choice.upstream) : choice.upstream;
      const failed = Boolean(choice && (!choice.upstream || choice.retry));
      field.textContent = !active ? "" : profile.disabled ? "DIRECT" : failed ? value : t("First choice: {0}", value);
      if (profile.disabled) item.querySelector(".backup").textContent = t("Settings saved");
      field.classList.toggle("failed", failed);
      if (active && !profile.disabled) add(profile.name, value, failed);
    }
    if (active && !rules.profiles.some(p => !p.disabled && p.domains.includes("*"))) {
      add(t("Other destinations"), "DIRECT", false);
    }
  }

  async function load(response = request("/api/routing")) {
    snapshot = null;
    profileHealthSeen = false;
    showSelectionControls();
    clearChecks();
    el("routing-add").disabled = true;
    el("routing-content").hidden = true;
    message(notice, "");
    try {
      snapshot = await response;
      const {routing, upstreams} = snapshot;
      const free = upstreams.filter(u => !owner(routing, u));
      enabled.disabled = !routing.enabled && (!routing.profiles.length || free.length > 0);
      enabled.textContent = routing.enabled ? t("Routing rules on") : t("Routing rules off");
      enabled.setAttribute("aria-checked", String(routing.enabled));
      const fallback = routing.profiles.find(p => !p.disabled && p.domains.includes("*"));
      const remaining = fallback ? t("Other destinations use {0}.", fallback.name) : t("Other destinations go DIRECT from this server.");
      el("routing-summary").textContent = routing.enabled
        ? t("Profiles route VPN connections, VPN DNS, published endpoints and Docker. {0}", remaining)
        : t("Published endpoints and Docker use the selected upstream. Enable rules to use VPN.");
      message(el("routing-unassigned"), free.length ? t("Assign before enabling rules: {0}", free.join(", ")) : "");
      showDatabase(snapshot);
      list.replaceChildren(...routing.profiles.map(row));
      showChoices();
      el("routing-priority").hidden = !routing.profiles.length;
      el("routing-add").disabled = routing.profiles.length >= 32;
      el("routing-content").hidden = false;
    } catch (failure) {
      if (!csrf) throw failure;
      message(notice, t(failure.message) + " " + t("Refresh profiles to retry."));
    }
  }

  function commit(generation, routing) {
    return perform(async () => {
      dialog.inert = true;
      try {
        if (!await saveWithVpnStop("/api/routing", {generation, routing})) return;
        dialog.close();
        await refresh();
      } catch (failure) {
        const text = failure.status === 409
          ? t("Settings changed. Cancel and select Refresh status to see the latest version.")
          : failure.message || t("Could not confirm the save. Select Refresh status to check.");
        message(dialog.open ? error : notice, text);
      } finally {
        dialog.inert = false;
      }
    });
  }

  function validDomain(domain) {
    return domain.length <= 253 && /[a-z]/.test(domain.split(".").at(-1))
      && domain.split(".").every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label));
  }

  function validate(profiles, codes) {
    const seen = new Map();
    const names = new Set();
    const networks = [];
    const owners = new Map();
    for (const profile of profiles) {
      if (!profile.name || new TextEncoder().encode(profile.name).length > 64) return t("Enter a name of 1–64 bytes.");
      if (names.has(profile.name)) return t("Duplicate profile name {0}.", profile.name);
      names.add(profile.name);
      for (const code of profile.countries || []) {
        if (!codes.includes(code)) return t("Unknown country code {0}.", code);
        if (owners.has(code)) return t("Country {0} already belongs to {1}.", code, owners.get(code));
        owners.set(code, profile.name);
      }
      if (profile.subnets?.length > 128) return t("Use up to 128 subnets per profile.");
      for (const cidr of profile.subnets || []) {
        const [ip, prefix] = cidr.split("/");
        const bytes = ip.split(".");
        const start = bytes.reduce((n, octet) => n * 256 + Number(octet), 0);
        const size = 2 ** (32 - Number(prefix));
        if (!/^[\d.]+\/([1-9]|[12]\d|3[0-2])$/.test(cidr) || bytes.length !== 4
            || bytes.some(o => String(Number(o)) !== o || Number(o) > 255) || start % size) {
          return t("Invalid subnet {0}. Use a network address such as 8.8.8.0/24.", cidr);
        }
        networks.push({start, end: start + size, cidr});
      }
      if (profile.domains.length > 128) return t("Use up to 128 domains per profile.");
      if (profile.domains.join("").length > 8192) return t("Use up to 8,192 domain bytes per profile.");
      for (const rule of profile.domains) {
        if (rule.includes("*") && rule !== "*" && !/^\*\.[^*]+$/.test(rule)) {
          const example = /^\*[a-z0-9-]/i.test(rule) ? "*." + rule.slice(1) : "*.example.org";
          return t("Invalid rule “{0}”. Use {1} or * alone for remaining traffic.", rule, example);
        }
        const domain = rule.toLowerCase().replace(/^\*\./, "").replace(/\.$/, "");
        if (domain !== "*" && !validDomain(domain)) {
          return t("Invalid domain “{0}”. Enter an ASCII or Punycode name without a URL or port.", rule);
        }
        if (seen.has(domain)) return t("Duplicate domain {0} in {1} and {2}.", domain, seen.get(domain), profile.name);
        seen.set(domain, profile.name);
      }
    }
    networks.sort((a, b) => a.start - b.start);
    for (let i = 1; i < networks.length; i++) {
      if (networks[i].start < networks[i - 1].end) {
        return t("Subnets {0} and {1} overlap.", networks[i - 1].cidr, networks[i].cidr);
      }
    }
    for (const domain of seen.keys()) {
      let parent = domain;
      while (parent.includes(".")) {
        parent = parent.slice(parent.indexOf(".") + 1);
        if (seen.has(parent)) return t("{0} is already covered by {1} in {2}.", domain, parent, seen.get(parent));
      }
    }
  }

  function edit(index, host, currentSnapshot = () => snapshot) {
    // Keep the profile order and generation from the view that opened the editor.
    const source = currentSnapshot();
    const {generation, routing, upstreams, dns_default} = source;
    const profile = routing.profiles[index];
    el("routing-title").textContent = profile ? t("Edit profile") : t("Add profile");
    name.value = profile?.name || "";
    testDomain.value = profile?.check_domain ?? defaultDomain;
    const previousDns = dns_default && (profile?.dns ?? dns_default);
    const saved = new Map(profile?.domains.map(rule => [display(rule), rule]));
    domains.value = [...saved.keys(), host].filter(Boolean).join("\n");
    subnets.value = (profile?.subnets || []).join("\n");
    countries.value = (profile?.countries || []).join(", ");
    const codes = source.country_codes || [];
    const language = document.documentElement.lang;
    const regions = new Intl.DisplayNames(language, {type: "region"});
    const options = codes.map(code => new Option(regions.of(code) + " · " + code, code));
    options.sort((a, b) => a.text.localeCompare(b.text, language));
    picker.replaceChildren(new Option(t("Add a country…"), ""), ...options);
    el("country-database").textContent = source.geoip_epoch ? t("{0} · Database date {1}", databaseName(source), databaseDate(source))
      : t("Load a country database before enabling country rules.");
    message(error, "");
    message(notice, "");
    el("routing-impact").textContent = routing.enabled
      ? t("Changing only the test domain keeps connections open. DNS changes close VPN sessions. Routing changes close all forwarding sessions.") : t("Rules are off. Saving keeps current connections open.");
    el("routing-membership").textContent = routing.enabled
      ? t("To move a member, select it in the destination profile.") : t("Each upstream can belong to one profile.");
    fields.replaceChildren();
    if (!upstreams.length) fields.textContent = t("No upstreams configured.");
    for (const [i, upstream] of upstreams.entries()) {
      const current = owner(routing, upstream);
      const label = document.createElement("label");
      const check = document.createElement("input");
      check.type = "checkbox";
      check.value = upstream;
      check.checked = Boolean(profile && current === profile);
      check.disabled = check.checked && routing.enabled;
      const move = current && current !== profile ? " · " + t("Move from {0}", current.name) : "";
      label.append(check, (i + 1) + ". " + upstream + move);
      fields.append(label);
    }
    const readProviders = editDns(previousDns, source, currentSnapshot);
    el("routing-form").onsubmit = event => {
      event.preventDefault();
      if (dialog.inert) return;
      const members = selectedMembers();
      // Preserve bare suffixes and member order on an unchanged save. A rewrite can close live sessions.
      const rules = domains.value.split(/[,\n]/).map(s => s.trim()).filter(Boolean).map(rule => saved.get(rule) || rule);
      const unchanged = profile && members.length === profile.upstreams.length && members.every(u => profile.upstreams.includes(u));
      let changed = {...profile, name: name.value.trim(), domains: rules, upstreams: unchanged ? profile.upstreams : members};
      const ranges = subnets.value.split(/[,\n]/).map(s => s.trim()).filter(Boolean);
      if (ranges.length) changed.subnets = ranges;
      else delete changed.subnets;
      const selectedCountries = countryValues();
      if (selectedCountries.length) changed.countries = selectedCountries;
      else delete changed.countries;
      const target = testDomain.value.trim().toLowerCase().replace(/\.$/, "");
      if (!target.includes(".") || !validDomain(target) || /[^\x00-\x7F]/.test(testDomain.value)) {
        message(error, t("Enter a test domain such as example.com without a wildcard, URL or port."));
        testDomain.focus();
        return;
      }
      if (target === defaultDomain) delete changed.check_domain;
      else changed.check_domain = target;
      if (previousDns) {
        changed.dns = {...previousDns, block_dot: el("dns-block").checked};
        changed = withProviders(changed, readProviders(members));
      }
      const moves = members.filter(u => !profile?.upstreams.includes(u) && owner(routing, u));
      const profiles = routing.profiles.map(p => {
        if (p === profile) return changed;
        const remaining = p.upstreams.filter(u => !moves.includes(u));
        return withProviders({...p, upstreams: remaining}, Object.entries(p.member_dns || {}).filter(([u]) => !moves.includes(u)));
      });
      if (!profile) profiles.push(changed);
      const problem = validate(profiles, codes);
      if (problem) return message(error, problem);
      if (moves.length && !window.confirm(t("Move {0} to {1}? Profiles left without upstreams will fail matching requests.",
        moves.join(", "), changed.name))) return;
      commit(generation, {enabled: routing.enabled, profiles});
    };
    dialog.showModal();
    (host ? domains : name).focus();
  }

  function rulesOffPrompt() {
    const prompt = snapshot.selected
      ? t("Turn off rules and use upstream {0} for published endpoints and Docker?", snapshot.selected)
      : t("Turn off rules? Choose an upstream in Overview before enabling forwarding.");
    return prompt + " " + t("Active sessions will close.");
  }

  enabled.onclick = () => {
    const routing = snapshot.routing;
    const prompt = routing.enabled ? rulesOffPrompt()
      : t("Enable rules for VPN, VPN DNS, published endpoints and Docker? Unmatched and hidden names go DIRECT from this server unless a profile contains “*”.")
        + " " + t("Active sessions will close.");
    if (window.confirm(prompt)) commit(snapshot.generation, {...routing, enabled: !routing.enabled});
  };
  el("routing-refresh").onclick = () => perform(refresh);
  el("routing-add").onclick = () => edit(-1);
  el("routing-cancel").onclick = () => dialog.close();
  dialog.oncancel = event => { if (dialog.inert) event.preventDefault(); };
  window.addEventListener("pagehide", () => { dialog.close(); clearChecks(); });
  return {
    clearChecks,
    edit,
    refresh: load,
    generation: () => snapshot?.generation,
    updateSelection(selected, started) {
      selectedUpstream = selected;
      if (started !== undefined) forwardingStarted = started;
      showSelectionControls();
    },
    updateChoices(next, rows, generation) {
      // Only a new routing read can restore the global selection after a poll
      // reports a generation or profile rows, even if the next poll fails.
      if (rows && generation !== null) profileHealthSeen = true;
      healthGeneration = generation;
      choices = generation ? next : null;
      measurements = generation ? rows : null;
      showChoices();
    }
  };
})();

const domainAnalytics = (() => {
  const client = el("analytics-client");
  let selectedClient = "";
  let devices = new Map();
  const filter = el("analytics-filter");
  const view = el("analytics-view");
  const clear = el("analytics-clear");
  const refresh = el("analytics-refresh");
  const error = el("analytics-error");
  let rows = [];
  let errorSnapshot;
  let timer, revision = 0;

  const reasons = {
    read: "Exit read", write: "Exit write", shutdown: "Exit shutdown",
    tls_eof: "Unexpected TLS end", tls_shutdown: "TLS shutdown",
    complete: "Normal end", client_io: "Client I/O", exit_io: "Exit I/O", interrupted: "Unknown side",
    client_closed: "Client closed", idle: "Idle expiry", cancelled: "Cancelled", admission: "Admission denied",
    invalid_request: "Invalid request", timeout: "Timeout", refused: "Refused", setup_error: "Setup error",
    dns_no_ipv4: "No IPv4 address", dns_nxdomain: "Domain not found", dns_failure: "DNS failure",
    address_blocked: "Address blocked by policy", tunnel_failed: "Tunnel setup failed", no_candidate: "No eligible exit"
  };
  function renderQuality(body) {
    const headers = [...el("quality-columns").cells].map(cell => cell.textContent);
    const total = counts => Object.values(counts).reduce((sum, n) => sum + n, 0);
    const breakdown = (counts, details) => Object.entries(counts).map(([key, n]) => {
      const label = (reasons[key] ? t(reasons[key]) : key) + " × " + n;
      if (!details) return label;
      if (key === "setup_error") return label + " (" + t("Last attempt") + " · " + breakdown(details).join(", ") + ")";
      if (key !== "exit_io") return label;
      return label + " (" + breakdown(details).join(", ") + ")";
    });
    const percent = new Intl.NumberFormat(document.documentElement.lang, {style:"percent", maximumFractionDigits:2});
    let failed = 0, ended = 0, errors = 0;
    for (const row of rows) {
      const relay = row.relay;
      const count = total(relay);
      const lost = (relay.client_io || 0) + (relay.exit_io || 0) + (relay.interrupted || 0);
      failed += total(row.setup_errors);
      ended += count;
      errors += lost;
      const exit = row.upstream ? t("Via {0}", row.upstream) : row.direct ? "DIRECT" : t("No upstream");
      const results = breakdown(relay, row.exit_io_details);
      if (row.http_errors) results.push(t("Including HTTP errors") + " × " + row.http_errors);
      const values = [t(row.source), exit, breakdown(row.setup_errors, row.setup_error_details).join(" · ") || "—",
        t("Retried elsewhere {0} · Opened on retry {1}", row.retry_failures, row.recovered),
        results.join(" · ") || "—", count ? lost + " / " + count + " (" + percent.format(lost / count) + ")" : "—",
        count ? t("{0} ms", Math.round(row.relay_ms / count)) : "—"];
      const tr = body.insertRow();
      for (const [i, value] of values.entries()) {
        const cell = tr.insertCell();
        cell.dataset.label = headers[i];
        cell.textContent = value;
      }
      tr.cells[5].classList.toggle("failed", lost > 0);
    }
    el("quality-failed").textContent = failed;
    el("quality-ended").textContent = ended;
    el("quality-errors").textContent = errors;
  }

  function renderErrors(body, snapshot) {
    const headers = [...el("error-columns").cells].map(cell => cell.textContent);
    const date = new Intl.DateTimeFormat(document.documentElement.lang, {dateStyle:"short", timeStyle:"medium"});
    for (const {time, source, host, profile, reason} of rows) {
      const tr = body.insertRow();
      const values = [date.format(time * 1000), t(source), host || t("Unknown"), profile || "DIRECT", t(reason)];
      for (const [i, value] of values.entries()) {
        const cell = tr.insertCell();
        cell.dataset.label = headers[i];
        cell.textContent = value;
      }
      if (!profile && /[a-z]/i.test(host.split(".").at(-1)) && snapshot.routing.profiles.length) {
        const select = document.createElement("select");
        select.setAttribute("aria-label", t("Add {0} to a profile", host));
        select.add(new Option(t("Add to profile…"), ""));
        for (const p of snapshot.routing.profiles) select.add(new Option(p.name));
        select.onchange = () => {
          const index = select.selectedIndex - 1;
          select.selectedIndex = 0;
          if (index >= 0 && snapshot === errorSnapshot) routingPanel.edit(index, host, () => errorSnapshot);
        };
        tr.cells[3].append(select);
      }
    }
  }

  function render() {
    const clients = view.value === "clients";
    client.hidden = el("client-column").hidden = el("client-help").hidden = !clients;
    const quality = view.value === "quality";
    const errors = view.value === "errors";
    el("error-help").hidden = el("error-columns").hidden = !errors;
    clear.hidden = el("analytics-help").hidden = errors;
    el("quality-help").hidden = !quality;
    for (const part of ["columns", "summary"]) {
      el("quality-" + part).hidden = !quality;
      el("attempt-" + part).hidden = quality || errors;
    }
    el("attempt-help").hidden = view.value !== "attempts";
    filter.hidden = quality || errors;
    const body = el("analytics-rows");
    body.replaceChildren();
    if (errors) renderErrors(body, errorSnapshot);
    else if (quality) renderQuality(body);
    else renderAttempts(body);
    el("analytics-table").hidden = !body.rows.length;
    el("analytics-empty").hidden = body.rows.length > 0;
    el("analytics-empty").textContent = errors ? t("No recent errors.")
      : rows.length ? t("No matching routes.") : t("No traffic recorded yet.");
  }

  function clientKey(row) {
    for (const kind of ["vpn", "account", "device", "docker"]) {
      if (row.client?.[kind] != null) return kind + "-" + row.client[kind];
    }
    return row.client?.published || "unknown-" + row.source;
  }

  function clientLabel(row) {
    const id = row.client?.vpn;
    if (id != null) return devices.has(id) ? devices.get(id) + " · VPN #" + id : t("VPN #{0} · unavailable", id);
    if (row.client?.account) return "HTTPS · " + (row.label ? row.label + " · " : "") + row.client.account;
    if (row.client?.device) return t("HTTPS (certificate)") + " · " + row.client.device;
    if (row.client?.docker) {
      const name = row.label === "Bridge gateway" ? t("Bridge gateway") : row.label && t("{0} (current)", row.label);
      return "Docker · " + (name ? name + " · " : "") + row.client.docker;
    }
    return row.client?.published ? "Published · " + row.client.published : t("Unknown client");
  }

  function renderClients() {
    const labels = new Map(rows.map(row => [clientKey(row), clientLabel(row)]));
    if (selectedClient && !labels.has(selectedClient)) labels.set(selectedClient, t("Unavailable"));
    client.replaceChildren(new Option(t("All clients"), ""));
    for (const [key, label] of [...labels].sort((a,b) => a[1].localeCompare(b[1]))) {
      client.add(new Option(label, key));
    }
    client.value = selectedClient;
  }

  function renderAttempts(body) {
    const query = filter.value.trim().toLowerCase();
    const headers = [...el("attempt-columns").cells].filter(cell => !cell.hidden).map(cell => cell.textContent);
    const domains = new Set();
    let successes = 0, failures = 0;
    const date = new Intl.DateTimeFormat(document.documentElement.lang, {dateStyle:"short", timeStyle:"medium"});
    for (const row of rows) {
      const fields = [row.host || t("Unknown name"), row.source === "Secure" ? "HTTPS" : t(row.source),
        row.profile || (row.upstream ? t("Global selection") : "—"),
        row.upstream ? t("Via {0}", row.upstream) : (row.profile ? t("No upstream") : "DIRECT")];
      if (view.value === "clients") {
        if (selectedClient && selectedClient !== clientKey(row)) continue;
        fields.splice(1, 0, clientLabel(row));
      }
      if (query && !fields.some(value => value.toLowerCase().includes(query))) continue;
      if (row.host) domains.add(row.host);
      successes += row.successes;
      failures += row.failures;
      const tr = body.insertRow();
      for (const [i, value] of [...fields, row.successes, row.failures].entries()) {
        const cell = tr.insertCell();
        cell.dataset.label = headers[i];
        cell.textContent = value;
      }
      tr.cells[fields.length - 1].className = "exit";
      tr.cells[fields.length + 1].classList.toggle("failed", row.failures > 0);
      const time = document.createElement("time");
      time.textContent = date.format(row.last_seen * 1000);
      const last = tr.insertCell();
      last.dataset.label = headers.at(-1);
      last.append(time);
    }
    el("analytics-domains").textContent = domains.size;
    el("analytics-success").textContent = successes;
    el("analytics-failed").textContent = failures;
  }

  async function load(reset = false, routing) {
    clearTimeout(timer);
    if (!csrf || document.hidden || activeScreen !== "analytics") return;
    const token = ++revision;
    refresh.disabled = clear.disabled = true;
    view.disabled = reset;
    error.hidden = true;
    try {
      const paths = {clients:"/api/analytics/clients", attempts:"/api/analytics", quality:"/api/quality/details"};
      let result;
      if (reset) result = await request("/api/analytics", {clear:true});
      else if (view.value === "errors") result = await (routing || request("/api/routing"));
      else result = await request(paths[view.value]);
      if (token !== revision) return;
      // Keep an active DIRECT picker intact unless its profile list is obsolete.
      if (view.value === "errors" && result.generation === errorSnapshot?.generation
          && document.activeElement?.matches("#analytics-rows select")) return;
      let names = [];
      if (!reset && view.value === "clients" && result.some(row => row.client?.vpn != null)) {
        try {
          const vpn = await request("/api/wireguard");
          if (vpn.available) names = vpn.status.devices.map(device => [device.id, device.name]);
        } catch (failure) {
          if (!csrf) throw failure;
          // Keep the device number if the gateway is offline.
        }
      }
      if (token !== revision) return;
      if (reset) selectedClient = filter.value = "";
      errorSnapshot = view.value === "errors" ? result : null;
      rows = reset ? [] : errorSnapshot?.errors ?? result;
      devices = new Map(names);
      if (view.value === "clients") renderClients();
      render();
    } catch (failure) {
      if (!csrf) return notice(t(failure.message), true);
      if (token !== revision) return;
      rows = [];
      errorSnapshot = null;
      devices.clear();
      renderClients();
      render();
      el("analytics-empty").hidden = true;
      error.hidden = false;
      error.textContent = t(failure.message);
    } finally {
      if (token === revision) {
        refresh.disabled = view.disabled = false;
        clear.disabled = clear.hidden || !rows.length;
        timer = setTimeout(() => load(), 15000);
      }
    }
  }

  function pause() {
    revision++;
    clearTimeout(timer);
    rows = [];
    errorSnapshot = null;
    devices.clear();
    client.replaceChildren();
    error.hidden = true;
    refresh.disabled = view.disabled = false;
    clear.disabled = true;
    render();
    el("analytics-empty").hidden = true;
  }

  function close() {
    selectedClient = filter.value = "";
    view.value = "clients";
    pause();
  }

  view.onchange = () => {
    pause();
    load();
  };
  client.onchange = () => {
    selectedClient = client.value;
    render();
  };
  filter.oninput = render;
  refresh.onclick = () => load();
  clear.onclick = () => {
    if (window.confirm(t("Clear client data, domain attempts and connection quality, including hidden rows?"))) load(true);
  };
  el("language").addEventListener("change", () => {
    if (view.value === "clients" && activeScreen === "analytics") renderClients();
    render();
  });
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) pause();
    else load();
  });
  window.addEventListener("pagehide", close);
  return {close, pause, load};
})();
