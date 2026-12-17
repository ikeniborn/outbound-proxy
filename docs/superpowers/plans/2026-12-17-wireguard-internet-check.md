---
topic: wireguard-internet-check
chain:
  intent: docs/superpowers/intents/2026-12-17-wireguard-internet-check-intent.md
  spec: docs/superpowers/specs/2026-12-17-wireguard-internet-check-design.md
review:
  plan_hash: '68bc376075f56e50'
  last_run: '2026-12-17'
  phases:
    structure: {status: passed}
    coverage: {status: passed}
    dependencies: {status: passed}
    verifiability: {status: passed}
    consistency: {status: passed}
  findings: []
result_check:
  verdict: OK
  source: plan
  plan_hash: '68bc376075f56e50'
  last_run: '2026-12-17'
  reviewed: true
  docs_checked: true
---
# WireGuard Internet Check Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use subagent-driven-development (recommended) or executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace the ambiguous WireGuard status with a manual, route-specific DNS and HTTPS result in the deployed MiniPC panel.

**Architecture:** The Rust proxy takes a cancellable snapshot of the committed VPN route. One authenticated panel request verifies DNS and HTTPS through that entry. The browser displays only a measurement for its current session, route and gateway revision.

**Tech Stack:** Rust 1.96.1, Tokio, Hyper, rustls, the existing gateway IPC and vanilla JavaScript, ChromeDriver, Linux KVM and Docker Compose.

**Spec:** [WireGuard internet check](../specs/2026-12-17-wireguard-internet-check-design.md) and [approved intent](../intents/2026-12-17-wireguard-internet-check-intent.md).

## Global Constraints

- Use one non-queuing permit shared across panel connections. Release it on every exit.
- Start the single 15-second server deadline after authenticating the command. Include status checks, network I/O and final validation.
- Use the deployed Cloudflare service only. Use the same verified upstream and numeric target policy for both exchanges.
- Do not use the host resolver for the test name, follow redirects, retry another destination or fall back to direct traffic.
- Do not record addresses, third-party responses or credentials in logs, browser storage or durable state.
- Keep the existing polling interval. Polls refresh the gateway state only.
- Only the parent updates the MiniPC. Never restore old peer permissions from a snapshot.
- **HUMAN CHECKPOINT.** The maintenance permission covers the reviewed pair, backup, temporary protections and recovery only. Stop before changing provider, privileges, router, permanent rules, existing keys or publication scope. Do not reboot the MiniPC.

---

## File map and execution rules

Use only `dev-wireguard-internet-check`. Use `git-workflow` for every commit. Check the staged scope and the diff before each commit.
Record each step's evidence and commit in the task ledger. Keep this checked plan immutable. Keep private build inputs and reports outside version control.

| Task | Responsibility | Inputs |
|---|---|---|
| 1 | Route snapshot and positive network evidence in gateway policy, proxy runtime and a private probe module | Existing admission, resolver, TLS and CONNECT |
| 2 | Session, deadline and result handling in the panel and WireGuard control code | Task 1 |
| 3 | Manual action and transient results in the WireGuard assets and browser tests | Task 2 |
| 4 | Real panel check against private TLS fixtures in the gateway lab | Tasks 1 to 3 |
| 5 | Review, build, isolated qualification and rollback evidence | Task 4 |
| 6 | Parent-only update, operations documentation and reconciliation | Task 5 |

Use the existing locked workspace and Cargo package names. Set these compilation flags for native checks.

```bash
export AWS_LC_SYS_USE_SYSTEM=0 AWS_LC_SYS_CMAKE_BUILDER=0
```

### Task 1. Bind a positive DNS and HTTPS result to one active route

**Files**

- Modify `crates/gateway-api/src/policy.rs` and `crates/gateway-api/tests/policy.rs` for the shared public IPv4 classification.
- Modify `crates/proxy/src/vpn.rs`, `crates/proxy/src/runtime.rs`, `crates/proxy/src/operations.rs` and `crates/proxy/src/wireguard.rs` for the private route snapshot and status identifier.
- Create `crates/proxy/src/internet.rs` and declare it in `crates/proxy/src/lib.rs`. Keep the network probe and its tests together.
- Reuse `crates/proxy/tests/support/mod.rs`. Extend `crates/proxy/tests/wireguard.rs` to verify the nullable identifier.
- If the wire parser needs the answer traversal, keep that logic with `question` in `crates/gateway-api/src/message.rs` and test it in `crates/proxy/tests/doh.rs`.

**Interfaces**

- Consume `vpn::open(&Transport, &Entry, SocketAddrV4)`, `Resolver::query(&mut self, &[u8])`, `Transport::tls` and `Policy::allows_tcp`.
- Produce `Policy::is_public(ip: Ipv4Addr) -> bool`, `Routes::check_route(&self) -> Option<CheckRoute>` and `View::vpn: Option<CheckRoute>`, skipped by Serde.
- Expose only to the crate `CheckRoute` with `id: String`, `entry: Arc<Entry>`, `paused: watch::Receiver<()>`, `transport: Transport` and `policy: Policy`. Redact its Debug output.
- Produce `internet::probe(route: &CheckRoute) -> Result<Ipv4Addr, Failure>` as an async function. Use `Failure::{Dns, Https, ExitIp}`. Task 2 owns the deadline and cancellation.

- [ ] **Step 1.1 (R2, R3).** Write failing policy, admission and body tests first. Use a bound admission in the existing VPN test. Check that two reads share an identifier, pause closes its receiver and resuming the same entry creates a different identifier. Assert that the missing listener still reports no route. Exercise these parser cases with the pure `exit_ip(body: &[u8]) -> Option<Ipv4Addr>` helper.

```rust
assert!(Policy::is_public(Ipv4Addr::new(1, 1, 1, 1)));
assert!(!Policy::is_public(Ipv4Addr::LOCALHOST));
assert_eq!(exit_ip(b"fl=x\nip=11.22.33.44\n"), Some(Ipv4Addr::new(11, 22, 33, 44)));
for raw in ["", "ip=10.0.0.1", "ip=::1", "ip=1.1.1.1\nip=1.1.1.1", "ip=bad"] {
    assert_eq!(exit_ip(raw.as_bytes()), None);
}
```

- [ ] **Step 1.2 (R2, R3).** Use the loopback fixture CA to terminate two authenticated CONNECTs to `1.1.1.1:443`. Require inner TLS for `cloudflare-dns.com` and `1.1.1.1` respectively. Assert the exact DoH POST and trace GET, no inner proxy authorization and one IP. Repeat with a wrong certificate, a mismatched, negative, empty, truncated or unrelated answer, a 302, a 4097-byte body and short framing. Require no second connection after DNS failure. Run the following checks. Expect missing symbols or failing new assertions before implementation.

```rust
let mut outer = f.proxy().await;
let request = head(&mut outer).await;
assert!(request.starts_with("CONNECT 1.1.1.1:443 HTTP/1.1\r\n"));
assert!(authenticated(&request));
outer.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
let mut tls = f.ca.server("cloudflare-dns.com").accept(outer).await.unwrap();
assert!(head(&mut tls).await.starts_with("POST /dns-query HTTP/1.1\r\n"));
```

```bash
cargo test --locked -p gateway-api --test policy
cargo test --locked -p proxy --lib internet
```

- [ ] **Step 1.3 (R2).** On the first resume of each admission period, allocate a new identifier. Preserve it on unchanged reads. Under the admission mutex require both the bound listener and the active route. Clone only the entry, cancellation subscription and identifier. Supply the existing transport and policy in `Routes::check_route`. Keep the captured route private in `View::read`. In `wireguard::request` derive the following two fields without exposing the snapshot. Verify the old selection field and ordinary views are unchanged.

```rust
let route_id = view.as_ref().and_then(|v| v.vpn.as_ref()).map(|r| r.id.clone());
let forwarding = route_id.is_some();
```

- [ ] **Step 1.4 (R3).** Extract the existing special-range check to `Policy::is_public`. Keep the existing DNS, port and configured exclusions in `allows_tcp`. Use the exact question below and verify a positive matching answer after the resolver validates the packet. Accept the owner's complete name or its DNS compression reference. Traverse only the answer records, ignoring TTL and order. Reject truncation and negative responses. An A record from a different owner cannot authorize the test.

```rust
const QUERY: &[u8] = b"\0\0\x01\0\0\x01\0\0\0\0\0\0\x03one\x03one\x03one\x03one\0\0\x01\0\x01";
let mut dns = Resolver::new(route.transport.clone(), route.entry.clone(), &route.policy)
    .map_err(|_| Failure::Dns)?;
let reply = dns.query(QUERY).await.map_err(|_| Failure::Dns)?;
```

- [ ] **Step 1.5 (R3).** Recheck the fixed target against the policy. Open the second tunnel, verify its IP certificate and issue the following request with the existing bounded Hyper client. Poll the connection driver in the same future as the exchange. Require HTTP 200, unambiguous framing and a complete body of up to 4096 bytes. Parse one public `ip=` and discard all other text. Use fixed stage failures. Verify the positive and negative fixtures, existing DNS validation, admission and pending recovery.

```rust
let request = Request::get("/cdn-cgi/trace")
    .header(HOST, "1.1.1.1")
    .header(CONNECTION, "close")
    .body(Empty::<Bytes>::new())
    .map_err(|_| Failure::Https)?;
let bytes = Limited::new(response.into_body(), 4096).collect().await
    .map_err(|_| Failure::Https)?.to_bytes();
exit_ip(&bytes).ok_or(Failure::ExitIp)
```

```bash
cargo test --locked -p gateway-api --test policy
cargo test --locked -p proxy --lib
cargo test --locked -p proxy --test doh --test vpn --test wireguard
```

- [ ] **Step 1.6 (R2, R3).** Require zero failed tests. Review the diff for accidental URI exposure and direct destination dials. Commit `feat: verify DNS and HTTPS through a committed VPN route`. Verify that the commit contains only Task 1 files.

### Task 2. Add the authenticated, bounded panel command

**Files**

- Modify `crates/proxy/src/panel.rs` and `crates/proxy/src/wireguard.rs`.
- Test `crates/proxy/tests/wireguard.rs` and the existing internal test modules for session, cancellation and status handling.

**Interfaces**

- Define the internal async helper `bounded_check(slot: &Semaphore, expiry: Instant, work: impl Future<Output = (u16, Value)>) -> (u16, Value)` for time and admission limits. Consume `View::vpn`, `internet::probe`, `exchange`, `Owner::run(Action::Status)` and `Panel::authenticate`.
- Produce `POST /api/wireguard/check` with the exact body `{"route_id":"7","revision":4}` for the matching state. Expose a nullable string `route_id` on ordinary WireGuard views.
- Produce the R1 response table. Example success follows.

```json
{"route_id":"7","revision":4,"upstream":"first","elapsed_ms":320,"result":"passed","exit_ip":"11.22.33.44"}
```

- [ ] **Step 2.1 (R1).** Add negative HTTP cases to the existing panel fixture. Cover GET, wrong Host or Origin, invalid session or CSRF, a slow expired session, extra and duplicate fields, wrong types and the absent service. Run the tests and require the missing endpoint to fail with 404 for a valid command instead of 503.

```rust
let f = Fixture::new(false).await;
let valid = r#"{"route_id":"7","revision":4}"#;
raw(&f.panel, &post("wireguard/check", &f.auth, valid), 503).await;
for body in ["{}", "[]", r#"{"route_id":"7","revision":4,"url":"file:///"}"#,
             r#"{"route_id":"7","revision":4,"revision":4}"#] {
    raw(&f.panel, &post("wireguard/check", &f.auth, body), 400).await;
}
```

```bash
cargo test --locked -p proxy --test wireguard
```

- [ ] **Step 2.2 (R1, R2).** Drive a stalled future with paused Tokio time. Require immediate 429 on a second admission, 504 at 15 seconds, an earlier 403 on session expiry and a reusable permit. Change the route, gateway revision and enabled state before completion in separate cases. Verify cancellation drops the network future, permits an ordinary status read and never returns a superseded IP. Require failure of the new tests before wiring the controller.

```rust
let t0 = tokio::time::Instant::now();
let slot = Semaphore::new(1);
let expires = t0 + Duration::from_secs(30);
let reply = bounded_check(&slot, expires, std::future::pending()).await;
assert_eq!(reply.0, 504);
assert_eq!(slot.available_permits(), 1);
assert_eq!(tokio::time::Instant::now() - t0, Duration::from_secs(15));
```

- [ ] **Step 2.3 (R1).** Register the exact POST path before the generic command parser. Apply both existing authentication checks and strict JSON shape checking. Use a separate shared `Arc<Semaphore>` initialized to one. Acquire with `try_acquire` and hold the permit through final validation. Bound the entire check with `timeout_at` using the earlier of expiry and the absolute deadline. Do not wait for this permit.

```rust
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InternetCheck {
    pub route_id: String,
    pub revision: u64,
}
```

- [ ] **Step 2.4 (R1, R2).** Use only trusted gateway status exchanges and the committed view. Require availability, enabled state, revision and route identifier before probing. Drop the control permit before network work. Prioritize cancellation with `tokio::select!`. Revalidate after I/O and before exposing a result. Use 409 for stale identity and 503 for unavailable service or forwarding. Retain no IP on failure. The success timer starts at admission.

```rust
let mut retired = route.paused.clone();
let outcome = tokio::select! {
    biased;
    _ = retired.changed() => return (409, json!({"error":"Route changed."})),
    value = crate::internet::probe(&route) => value,
};
```

- [ ] **Step 2.5 (R1, R2).** Require all checks below to pass, including stale admission, unchanged health and ordinary management. Inspect the JSON and error responses for raw peer, URI or origin data. Commit `feat: add the authenticated WireGuard internet check`. Verify only the three named files changed.

```bash
cargo test --locked -p proxy --lib
cargo test --locked -p proxy --test wireguard --test management --test health --test routing
```

### Task 3. Present one manual check in the existing card

**Files**

- Modify `scripts/outbound_proxy/web/index.html`, `scripts/outbound_proxy/web/wireguard.js` and `scripts/outbound_proxy/web/style.css`.
- Test `crates/xtask/tests/enrollment.rs`. Reuse the session-aware `request(path, data)` from `scripts/outbound_proxy/web/app.js`.

**Interfaces**

- Consume the Task 2 status fields, response JSON and error codes. Use `#wg-check` for the button and `#wg-result` for the live result.
- Preserve `#wg-endpoint`, `#wg-forwarding`, `#selected`, enrollment and `window.wireguard.refresh/reset`.

- [ ] **Step 3.1 (R4).** Extend the synthetic page in `enrollment.rs` with an authenticated fetch branch for the exact check path. Use a blocked response and controlled status changes. Assert zero checks at page load and refresh, one call on double click, disabled states, progress and continued device access. Expect the missing button to fail the new ChromeDriver case.

```javascript
if (!shown("#wg-check") || $("#wg-route") || !$("#wg-check").disabled) return false;
qa.status.enabled = qa.forwarding = true;
qa.route_id = "7";
await wireguard.refresh();
click("#wg-check");
click("#wg-check");
return $("#wg-check").disabled && !$("#wg-add").disabled
  && requests.filter(line => line.includes("/api/wireguard/check")).length === 1;
```

```bash
cargo test --locked -p xtask --test enrollment internet -- --ignored
```

- [ ] **Step 3.2 (R4).** Replace the repeated field, keeping readiness separate. Explain the server test. Fit the measurement at 360, 390 and 1280 pixels. Verify a single selected upstream label, keyboard focus, text-based feedback and no horizontal page overflow.

```html
<div>
  <dt>Internet check</dt>
  <dd>
    <button type="button" id="wg-check" disabled>Check internet</button>
    <small id="wg-result" role="status" aria-live="polite"></small>
  </dd>
</div>
```

- [ ] **Step 3.3 (R1, R4).** Integrate independent check state with `controls`, `show`, `unavailable` and `reset`. Clear the old observation before dispatch. Capture the request number, session, revision and route. Invalidate them on loss of readiness, a revision change, a new route, session reset or page exit. Keep status reads and device actions available. Ignore obsolete responses, including error and cleanup paths.

```javascript
const result = await request(path + "/check", {route_id: routeId, revision: status.revision});
if (!ready() || result.route_id !== routeId || result.revision !== status.revision) return;
```

- [ ] **Step 3.4 (R4).** Render the tested name, IP, elapsed milliseconds and local completion time with text content. Label the last check. Map `dns`, `https` and `exit_ip` to specific messages. Distinguish 409, 429, 503 and 504. Preserve session reset on 403. Never copy exception or remote text. Exercise a delayed reply after the same name receives another identifier. Require the old IP to disappear before and after releasing the reply. Assert no external browser fetch or storage write.

```javascript
await wireguard.refresh();
if (!$("#wg-result").textContent.includes("11.22.33.44")) return false;
qa.route_id = "8";
await wireguard.refresh();
return !$("#wg-result").textContent.includes("11.22.33.44")
  && !localStorage.length && !sessionStorage.length;
```

- [ ] **Step 3.5 (R4).** With `OP_CHROMEDRIVER` set to a matching driver, require clean syntax and passing browser cases. Run the QR decoding case separately in Task 5. Commit `feat: show manual server checks in the WireGuard card` and verify the four named files.

```bash
node --check scripts/outbound_proxy/web/wireguard.js
cargo test --locked -p xtask --test enrollment -- --ignored --skip downloaded_profile_matches_qr_and_wireguard_public_key --test-threads=1
```

### Task 4. Exercise the real proxy and browser together

**Files**

- Modify `crates/xtask/src/load.rs` for the test certificate and `crates/xtask/src/gateway_lab.rs` for the controlled origin and browser interaction.
- Modify `crates/xtask/src/gateway.rs` and `crates/xtask/tests/gateway.rs` for the diagnostic answer and strict evidence.

**Interfaces**

- Consume `dns_reply(query: &[u8]) -> Option<Vec<u8>>`, `Origins::connect`, `Browser::execute`, `Browser::until` and the Task 3 selectors.
- Produce `probes.internet_check` equal to one only after the controlled success and failure checks in the connect phase. Other phases retain their schemas.

- [ ] **Step 4.1 (R2, R3, R5).** Add the DNS assertion. Extend the valid connect report with `"internet_check":1`. Reject missing, zero and extra values using `accepted`. Expect the new positive case to fail.

```rust
let wire = b"\0\0\x01\0\0\x01\0\0\0\0\0\0\x03one\x03one\x03one\x03one\0\0\x01\0\x01";
assert!(dns_reply(wire).unwrap().ends_with(&[1, 1, 1, 1]));
```

```bash
cargo test --locked -p xtask --test gateway
```

- [ ] **Step 4.2 (R3, R5).** Add `IP:1.1.1.1` to the private fixture certificate. Answer the exact A query locally. Track diagnostic routes separately from the ten peer DNS observations. For the trace require the correct path, Host, no inner credentials and the same upstream port as the diagnostic DNS request. Reject unexpected targets. Serve a deterministic IP within the fixture.

```rust
let body = b"ip=11.22.33.44\n";
write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len())?;
stream.write_all(body)?;
stream.flush()?;
```

- [ ] **Step 4.3 (R1, R2, R4, R5).** With both native peers enrolled on `first`, use the real browser to check port 26443. Verify one matching DNS and trace exchange. Trigger a controlled resolver certificate failure, require the DNS message and no IP, then restore the fixture. Require the active route and existing client requests still to work. Only then set `internet_check` to one. Preserve existing direct-traffic and DNS evidence thresholds.

```rust
browser.until("manual check ready", "!el('wg-check').disabled")?;
browser.execute("el('wg-check').click()", json!([]))?;
browser.until("verified exit", "el('wg-result').textContent.includes('11.22.33.44') && el('wg-result').textContent.includes('first')")?;
```

- [ ] **Step 4.4 (R5).** Require passing evidence and fixture tests and a compiled driver. Commit `test: verify the WireGuard internet check in the isolated gateway lab`. Reserve the complete connect run for the exact image in Task 5.

```bash
cargo test --locked -p xtask --test gateway
cargo build --locked -p xtask
```

### Task 5. Qualify the exact candidate and rehearse rollback

**Files**

- Read `.github/workflows/pr-image.yml`, `crates/xtask/build-inputs.txt`, `scripts/installer.sha256`, `docs/image-channels.md` and `docs/container-acceptance.md`.
- Use private disposable build directories, isolated guests and the task ledger. Add no generated image or guest state to Git.

**Interfaces**

- Consume a clean reviewed checkout with Tasks 1 to 4. Produce a full revision, OCI index, AMD64 configuration, transfer archive, snapshot tool digests and isolated evidence for Task 6.

- [ ] **Step 5.1 (R1 to R5).** Review the implementation and tests against all five requirements. Resolve findings at their source and retest the affected paths. Require no open bypass, credential disclosure, stale success, deadline or recovery issue. Record the clean candidate revision and run the checks below on stable inputs. Require exit 0 and no failed tests. Run the full suite once per stable fingerprint.

```bash
git status --porcelain
git rev-parse HEAD
cargo fmt --all -- --check
cargo clippy --workspace --locked --all-targets -- -D warnings
cargo test --workspace --locked
cargo run --locked -p xtask -- check-retirement
```

- [ ] **Step 5.2 (R5).** Follow [the offline build and image procedure](../../image-channels.md#build-and-check-the-image). Require every pinned input to match. Use two clean isolated builds and compare all five installer payloads. Verify both OCI architectures and keep the approved AMD64 archive privately. Check the revision, platform configuration and tool digests after transfer. Require exact matches. Do not publish.

```bash
cargo run --offline --locked -p xtask -- installers
(cd dist/installers && sha256sum --strict --check /src/scripts/installer.sha256)
cargo run --offline --locked -p xtask -- image
target/debug/xtask verify-oci dist/image.oci.tar dist/layout "$OP_REVISION"
```

- [ ] **Step 5.3 (R4, R5).** Run opt-in tests from the built binaries on disposable guests. Use a private empty `/run` mount namespace for `isolated_linux_sockets`, the immutable local candidate for `guest_gateway_model` and unprivileged Chrome with zbar and WireGuard tools for enrollment. Expect all opt-in tests to pass. Run the [ordinary smoke test](../../container-acceptance.md#disposable-linux-amd64-smoke) on its own guest. Expect exit 0.

```bash
cargo test --locked -p gateway-api --test ipc --no-run
cargo test --locked -p installer --test gateway --no-run
cargo test --locked -p xtask --test enrollment --no-run
```

- [ ] **Step 5.4 (R2 to R5).** Follow [the gateway qualification procedure](../../container-acceptance.md#wireguard-qualification-on-disposable-guests) for the exact layout. Use fresh isolated guests for connect, recover and site. Preload the documented baseline for recover and site. Expect connect exit 0 with `internet_check=1`, zero direct counts, no secret matches and working peer transfers. Expect recover and site exit 75. Verify private checkpoints. Reboot only those guests. Require the matching continuations to exit 0 with identity and revocation checks intact.

```bash
target/debug/xtask gateway dist/layout connect
target/debug/xtask gateway dist/layout recover
target/debug/xtask gateway dist/layout resume
target/debug/xtask gateway dist/layout site
target/debug/xtask gateway dist/layout site-resume
```

- [ ] **Step 5.5 (R5).** On a separate isolated two-service site, start the deployed image at `c8cd20eb7d5ed319becda12f23f53ad5f53ef0c3`. Preserve a server identity and enrolled device on their volumes. Rehearse the [two-service upgrade and recovery](../../legacy-minipc.md#upgrade-both-services) with the temporary hold, private snapshots and prior override. Verify the new card after upgrade and the old card on rollback. Require the same identity, device, volume ownership, both original IDs and restored access. Record the evidence. Stop on any difference.

### Task 6. Update the MiniPC and verify the operator outcome

**Files**

- Parent only. Use the existing `/opt/minipc-outbound-proxy/compose.override.yaml` and a new private root-owned recovery directory. Preserve the base Compose file and environment.
- Update `docs/operations.md` and `docs/container-acceptance.md`, the corresponding wiki pages, architecture, executable specification bindings and task ledger.

**Interfaces**

- Consume the Task 5 evidence and [MiniPC procedure](../../legacy-minipc.md#operate-the-wireguard-deployment). Produce a verified live measurement, retained identities, an offline rollback record and redacted acceptance evidence.

- [ ] **Step 6.1 (R5).** Verify the explicit temporary protection and maintenance approval and completed review. Confirm the site, boot policy, addresses, UDP ownership, route, paired IDs, client membership, management denials and absence of pending work. Privately compare the catalog generation, server public identity and every current device's identity, addresses and enabled state. Recheck under the site locks. Require identical baselines. Do not hardcode the screenshot's upstream or device count.

```bash
sudo -n -H /usr/bin/docker compose --project-directory /opt/minipc-outbound-proxy config --images
sudo -n -H /usr/bin/docker compose --project-directory /opt/minipc-outbound-proxy ps --services --status running
sudo -n -H /usr/bin/docker port minipc-outbound-gateway-1 51821/udp
```

- [ ] **Step 6.2 (R5).** Retain both previous services' verified image and override. Create a private durable pending record. Follow the rehearsed startup and nftables protection for TCP 18888 and UDP 51821 including bridge access. Verify denials. Stop only the owned writers. Check both backups and the saved identity before replacing the override atomically. Keep both volumes. Require the merged configuration to differ only in the intended image references. Start both services without pulling. On failure restore the prior pair under protection.

```bash
sudo -n -H /usr/bin/docker compose --project-directory /opt/minipc-outbound-proxy config --quiet
sudo -n -H /usr/bin/docker compose --project-directory /opt/minipc-outbound-proxy up -d --no-deps --pull never proxy gateway
```

- [ ] **Step 6.3 (R1 to R5).** Verify the new IDs and local panel. Click the button in an authenticated browser. Match the tested upstream, displayed IP, elapsed time and check time with the observation and an independent proxied trace to the same destination. Compare privately and retain only the outcome. Do not disable, remove or rekey a real device. Require unchanged server and device identities. On failure use [pair recovery](../../legacy-minipc.md#recover-the-site-pair).

- [ ] **Step 6.4 (R5).** Withdraw the temporary hold. Verify permitted HTTP and CONNECT, remote management refusals, Docker clients, unchanged UDP 51820, gateway UDP 51821 and existing gateway state. Use the authorized LAN peer only for proxy and panel access checks. Require all probes to pass. On failure reapply the hold before recovery. On success remove the temporary startup protection and pending record. Verify normal boot policy and no temporary controls. Destroy disposable guests and private test keys while retaining verified rollback material.

- [ ] **Step 6.5 (R1 to R5).** Document the actual panel states, server-only limitation, independent IP comparison, failure handling, measured verification and delivery scope. Update the architecture and operations wiki, the acceptance record and the new internet-check scenario with its tests. Keep existing scenario IDs. Verify the recorded Clash Verge Rev comparison remains accurate. Check documentation links and `wiki_lint`. Commit `docs: record the WireGuard internet check and MiniPC verification`. Reconcile all tasks against the diff from the approved plan commit. Require no missing outcome or unrelated paths. Record the verdict in the plan frontmatter and ledger. Keep the branch local pending publication approval.
