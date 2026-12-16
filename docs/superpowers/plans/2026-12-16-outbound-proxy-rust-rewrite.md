---
topic: outbound-proxy-rust-rewrite
chain:
  intent: docs/superpowers/intents/2026-12-16-outbound-proxy-rust-rewrite-intent.md
  spec: docs/superpowers/specs/2026-12-16-outbound-proxy-rust-rewrite-design.md
review:
  plan_hash: '8e9c3c8a1d30b90e'
  last_run: '2026-12-16'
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
  plan_hash: '8e9c3c8a1d30b90e'
  last_run: '2026-12-17'
  reviewed: true
  docs_checked: true
---
# Outbound Proxy Rust rewrite implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use subagent-driven-development or executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace the Docker edition with Rust in one release and deploy the verified AMD64 image to MiniPC with a tested rollback.

**Architecture:** Keep one Compose service, one catalog owner and an optional isolated inventory process.
Ship the host installers inside the multi-platform image. Keep the existing browser assets and the private CLI socket.
Use the site Compose project for MiniPC.

**Tech Stack:** Rust, Cargo, Tokio, hyper, rustls, Docker, Compose, Buildx, Chromium, WebDriver and GitHub Actions.

**Spec:** [Approved design 66290ee615a15dfb](../specs/2026-12-16-outbound-proxy-rust-rewrite-design.md) and [intent ca760ac90faaea83](../intents/2026-12-16-outbound-proxy-rust-rewrite-intent.md).

## Global Constraints

- Use the verified topic worktree. Integrate only through a PR into `test`.
- Use Docker Engine 28 or newer and Compose 2.33.1 or newer. Preserve Linux Engine and both Desktop workflows.
- Use one Cargo workspace and one lockfile. Exclude Python, Tinyproxy, stunnel and build tools from the final image.
- Keep the previous Docker image as an external compatibility fixture. Never install its historical runtime on a host.
- Keep WireGuard, native delivery and native migration outside this release. Leave installed native services and their data untouched.
- Keep the panel local. Use only a verified authenticated HTTPS upstream. Never bypass it or replay a request.
- Preserve the catalog, CLI, API, wrappers, deployment formats, access policy, optional inventory and opt-in failover.
- Run the full functional, integration, recovery and load checks on Linux AMD64.
- For Linux ARM64, require a build and static OCI verification only.
- **HUMAN CHECKPOINT**. Obtain approval before changing architecture, contracts, formats or privileges. Stop on any loss of rollback, data, TLS or isolation.
- **HUMAN CHECKPOINT**. The user requested MiniPC deployment. Get separate permission before PR or registry publication. Use local OCI delivery without publication.
- **HUMAN CHECKPOINT**. Require independent final integration review before MiniPC deployment. Obtain explicit permission for any agent delegation.

---

## File ownership and evidence

Read the spec and `docs/profiles/outbound-proxy-rust-rewrite.yaml` alongside this plan. Keep the approved workflow and workspace profile. Use `da8d281d48caf390423ad6db776f12a4c65eb51e` for pre-rewrite source comparisons.
Tasks 1–7 own the service and its compatibility tests. Tasks 8–10 own delivery and recovery.
Tasks 11–14 own verification, retirement and release evidence. Task 15 owns the requested site operation.
The paths under each task define the write set. Include affected Cargo manifests and the lockfile with their dependency changes.
Keep the existing `scripts/outbound_proxy/web/` assets available throughout the switch.

Use Rust tests in the named modules or integration targets. Each example supplies the central assertion or branch.
Use one red and green cycle per behavior within each task. Start by compiling the fixture with the narrowest implementation that rejects the expected operation.
Confirm a failing assertion before adding the behavior. For a test-only task, first show that the harness rejects a known bad result. Compilation errors alone cannot demonstrate a failing behavioral check.
Declare shared test fixtures in the named integration file. Import the listed crate types and local traits in each module.
Use Cargo library roots to export modules needed by integration tests. Keep service targets Linux-only and host tools buildable on their native platforms.
Use synthetic credentials and temporary storage. Keep live catalog contents, private keys and browser tokens out of all reports.
Run Docker mutation, firewall, reboot and fault tests only on disposable hosts until Task 15. Use temporary guest-local Docker daemons with no production sockets or mounts.
Use a dedicated local Docker client configuration for the trusted plugin directory if default plugin discovery fails.
Never point a default installation test at the MiniPC daemon.

Use `git-workflow` for scoped commits. For each task, inspect the diff, stage only listed changes and run the staged whitespace check.
Record the commit, command, status, relevant input fingerprint and redacted results in the task ledger.
Keep the plan immutable after approval. Track actual results in the ledger.
Every step inherits the closure listed under its task. Use its focused commands for the red and green checks. Confirm each scope with the staged diff and record the resulting commit ID.
The commands and assertions below describe expected results. A missing fixture or skipped platform is missing evidence.
Check current wiki scenarios before touching their bindings. Keep the existing IDs for unchanged contracts.
Preserve existing selectors when the graph is unavailable and record `graph_unavailable`.

### Task 1. Lock the workspace and capture the Docker contract

**Closes** R2 and R5. Keep Cargo tests reproducible and preserve current public behavior.

**Files** Create `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `deny.toml`, `crates/{proxy,installer,inventory,xtask}/Cargo.toml` and their `src/main.rs` entry points. Create `crates/xtask/src/contract.rs`, `crates/xtask/fixtures/status.json` and `docs/security/rust-dependencies.md`. Update `.gitignore` for target outputs.

**Interfaces** Name packages `proxy`, `installer`, `inventory` and `xtask`. The Rust fixture reader returns `serde_json::Value`. Include the local package `xtask` library root at `crates/xtask/src/lib.rs`. Later checks invoke `cargo run --locked -p xtask -- <operation>`.

- [ ] **Step 1.** Review direct and transitive dependencies before selection. Record the candidates in R2, including Tokio, hyper, rustls and the TLS adapter. Include dev dependencies, archive parsers and native linkers. Record compiler, provider, feature flags, advisories, licenses, maintenance and Python-free build inputs. Choose a maintained Rust TLS provider compatible with the target builders. Check the baseline fixtures against the source before freezing them. Initialize the workspace with resolver 2, a pinned toolchain and a locked dependency graph. Capture synthetic disabled status through the previous image CLI in isolation. Add a negative fixture with an extra credential field.

```rust
let status: serde_json::Value = serde_json::from_str(include_str!("../fixtures/status.json")).unwrap();
assert_eq!(status["enabled"], false);
assert!(status.get("last_check").is_none());
assert!(status.get("upstreams").unwrap().as_array().unwrap().is_empty());
```

- [ ] **Step 2.** Run the focused check. Expect the negative fixture to be accepted before the contract check exists.

```bash
cargo test --locked -p xtask contract
```

- [ ] **Step 3.** Use the approved external Docker image for the old side of all comparisons. Create a field-by-field comparison for CLI exits, status, deployment endpoints, bridge responses and API errors. Normalize only transient values such as session tokens. Require the exact public key set, including nested upstream fields. Capture CLI help and accepted options separately. Pin the previous delivery by index digest `sha256:37861a4b564322d041ebfb663c75e36dc82bb3ce39340356c9a98ac7eb2c9c3b` under `ghcr.io/ikeniborn/outbound-proxy`. Verify the loaded AMD64 ID against the baseline.

```rust
let keys = row.as_object().unwrap();
assert_eq!(keys.len(), 3);
assert!(["name", "host", "port"].iter().all(|key| keys.contains_key(*key)));
```

- [ ] **Step 4.** Repeat the focused check after implementation. Require the synthetic baseline to pass and the leaked field to fail. Check the four packages with Cargo metadata. Reject an unresolved advisory that breaks the approved security boundary.

- [ ] **Step 5.** Commit the verified files as `build: pin the Rust workspace and Docker compatibility fixtures`. Confirm a clean task diff and record the commit ID.

### Task 2. Preserve catalog parsing and durable state

**Closes** R4 and R2. Keep the existing volume readable by both versions.

**Files** Create `crates/proxy/src/{lib,catalog,store}.rs` and `crates/proxy/tests/catalog.rs`. Read `scripts/minipc_proxy_apply.py`, `scripts/outbound_proxy/store.py` and `tests/test_store.py`.

**Interfaces** Expose `catalog::decode(bytes: &[u8]) -> Result<State, Error>` and `Store::load(&self) -> Result<State, Error>`. Define `Entry { name: String, uri: String }` with strict serde fields and no credential-bearing debug output. Use a typed, redacted `Error` in the proxy library. Keep `State` private to trusted code paths.

- [ ] **Step 1.** Use a temporary volume fixture. Exercise a disabled state, two ordered entries, encoded credentials, a duplicate normalized endpoint, an untrusted link and malformed pointers.

```rust
let bytes = br#"{"upstreams":[],"selected":null,"port":18888,"enabled":false,"docker":false,"failover":false,"interval":60}"#;
let state = proxy::catalog::decode(bytes).unwrap();
assert_eq!(state.interval, 60);
assert!(proxy::catalog::decode(b"{}").is_err());
```

- [ ] **Step 2.** Run the focused check. Expect a missing decoder or a failed strict field assertion.

```bash
cargo test --locked -p proxy --test catalog
```

- [ ] **Step 3.** Use strict serde structs and the existing URI grammar, defaults and range checks. Validate normalized endpoints without changing saved URI bytes. Open relative to private directories without following links. Validate ownership, 0700 directories, 0600 files and single links. Preserve the existing lock name, generation naming, pointer and pending formats. Initialize defaults only on fresh storage.

```rust
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub upstreams: Vec<Entry>, pub selected: Option<String>, pub port: u16,
    pub enabled: bool, pub docker: bool, pub failover: bool, pub interval: u64,
}
```

- [ ] **Step 4.** Repeat the focused check after implementation. Require a semantic round trip with unchanged entry order and secrets. Reject corrupt or unsafe fixtures without writing defaults. Confirm old-image readability with the Task 12 rehearsal in Task 14.

- [ ] **Step 5.** Commit the verified files as `feat: read and validate the compatible private catalog`. Confirm a clean task diff and record the commit ID.

### Task 3. Recover transactions on either side of the commit point

**Closes** R4. Prevent data loss during activation, power loss and failed synchronization.

**Files** Create `crates/proxy/src/activation.rs` and `crates/proxy/tests/activation.rs`. Extend `crates/proxy/src/store.rs`. Port `tests/test_activation.py`.

**Interfaces** Implement `activation::committed(previous: &str, candidate: &str, current: &str) -> Result<bool, Error>`. True selects the candidate. Provide `Store::commit(&self, id: &str) -> Result<(), Error>`.

- [ ] **Step 1.** Exercise old, new and unrelated pointers. Inject faults into temporary writes, file sync, rename, directory sync, effect application and journal cleanup using test-only adapters.

```rust
use proxy::activation::committed;
assert!(!committed("a", "b", "a").unwrap());
assert!(committed("a", "b", "b").unwrap());
assert!(committed("a", "b", "c").is_err());
```

- [ ] **Step 2.** Run the focused check. Expect failure when the directory sync fails after a successful rename.

```bash
cargo test --locked -p proxy --test activation
```

- [ ] **Step 3.** Stage validated generations under the exclusive lock. Persist the previous and candidate IDs with the runtime effect. Apply the prepared effect and atomically replace `current`. Re-read the pointer on failure, including post-rename sync errors. Reconcile only the authoritative state. Persist an explicit stop before withdrawing a broken route. Retain the journal until recovery succeeds.

```rust
file.sync_all()?;
std::fs::rename(temporary, destination)?;
directory.sync_all()?;
```

- [ ] **Step 4.** Repeat the focused check after implementation. Confirm exactly one committed generation after each fault. Check concurrent writers, pending disable, old journal recovery and pruning. Preserve all unrelated historical files.

- [ ] **Step 5.** Commit the verified files as `feat: reconcile catalog changes from the committed generation`. Confirm a clean task diff and record the commit ID.

### Task 4. Relay HTTP and CONNECT over authenticated upstream TLS

**Closes** R3. Prevent direct forwarding, credential exposure and connection-specific processes.

**Files** Create `crates/proxy/src/{transport,forward}.rs` and `crates/proxy/tests/{forward.rs,support/mod.rs}`. Use `tests/test_native_tls.py` and `tests/test_container_runtime.py` for behavior.

**Interfaces** Provide `forward::tunnel_ready(status: u16) -> bool`, `transport::connect(entry: &Entry) -> Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>, Error>` as an async function, and an async `transport::probe(entry: &Entry) -> Result<(), Error>`.

- [ ] **Step 1.** Generate a test CA, valid proxy, invalid chain, mismatched name and synthetic origin in Rust. Count upstream, origin and direct connections. Capture received headers and request counts without printing secrets.

```rust
assert!(proxy::forward::tunnel_ready(200));
assert!(proxy::forward::tunnel_ready(204));
assert!(!proxy::forward::tunnel_ready(407));
assert!(!proxy::forward::tunnel_ready(502));
```

- [ ] **Step 2.** Run the focused check. Expect failure before the TLS relay exists. Include a large streamed POST and a tunnel with bytes following its response headers.

```bash
cargo test --locked -p proxy --test forward
```

- [ ] **Step 3.** Use Tokio tasks and hyper HTTP/1 parsing. Verify the configured CA bundle and SNI with rustls before injecting upstream Basic authorization. Rebuild absolute-form requests and remove client proxy and hop-by-hop fields. Preserve origin authorization. Reject ambiguous framing, cap header and task resources, and stream bodies with backpressure. Bridge CONNECT only after success, including buffered bytes and half-closes. Enforce 100 connections per frontend and 600 seconds of idle time. Bound setup and cancel on shutdown.

```rust
pub fn tunnel_ready(status: u16) -> bool {
    (200..300).contains(&status)
}
```

- [ ] **Step 4.** Repeat the focused check after implementation. Require correct streaming, exactly one POST, no origin proxy credentials and zero direct calls on every failure. Verify invalid TLS never receives authentication. Test timeout, disconnect, header limits and capacity recovery.

- [ ] **Step 5.** Commit the verified files as `feat: stream HTTP and CONNECT through the verified TLS upstream`. Confirm a clean task diff and record the commit ID.

### Task 5. Serialize route changes and preserve failover timing

**Closes** R2–R4. Keep a working route until verification and prevent a stale probe from replacing it.

**Files** Create `crates/proxy/src/{operations,runtime,failover}.rs` and `crates/proxy/tests/routing.rs`. Use `scripts/outbound_proxy/{container_runtime,operations}.py` and `tests/test_apply.py`.

**Interfaces** Define `Owner`, `Action` and the redacted `View`. Expose async `Owner::run(&self, action: Action) -> Result<View, Error>`. Use `failover::due(enabled: bool, opted_in: bool, elapsed: u64, interval: u64) -> bool` with seconds.

- [ ] **Step 1.** Drive a paused Tokio clock. Hold a candidate probe across a manual edit. Keep one old tunnel open across failed and successful candidates.

```rust
use proxy::failover::due;
assert!(!due(true, false, 61, 60));
assert!(!due(true, true, 59, 60));
assert!(due(true, true, 60, 60));
```

- [ ] **Step 2.** Run the focused check. Expect an early retry or stale selection to fail the new assertions before the scheduler is implemented.

```bash
cargo test --locked -p proxy --test routing
```

- [ ] **Step 3.** Validate management and forwarding interfaces against `OP_*`. Keep container port 18888. Verify use, enable, active credential edits and enabled Docker access changes. Require CONNECT 200 and HTTPS 200 for `https://example.com/` within 15 seconds. Retry an active failure once after three seconds. Verify alternates in catalog order, skipping the active entry. Recheck the generation under the owner lock. Pause admissions during activation, commit through Task 3 and cancel old sessions at cutover. Reconcile boot and explicit recovery before serving traffic.

```rust
pub fn due(enabled: bool, opted_in: bool, elapsed: u64, interval: u64) -> bool {
    enabled && opted_in && elapsed >= interval
}
```

- [ ] **Step 4.** Repeat the focused check after implementation. Require first verified alternate selection, no switch on two failed candidates, no stale result, no replay and no tunnel closure on schedule changes. Test an explicit disable after failed recovery.

- [ ] **Step 5.** Commit the verified files as `feat: serialize forwarding activation and opt-in failover`. Confirm a clean task diff and record the commit ID.

### Task 6. Keep health measurements independent of forwarding

**Closes** R3. Preserve the timing, scope and meaning of each panel row.

**Files** Create `crates/proxy/src/health.rs` and `crates/proxy/tests/health.rs`. Port `tests/test_upstream_health.py`.

**Interfaces** Provide `health::next_due(now: u64, due: u64) -> u64` in monotonic seconds, `Monitor::request(&self, name: Option<&str>) -> Result<(), Error>` and `Monitor::snapshot(&self) -> Vec<Row>`.

- [ ] **Step 1.** Use a controlled clock, a slow DNS fixture, HTTP 407, successful CONNECT without ping and a credential edit while a result is outstanding.

```rust
use proxy::health::next_due;
assert_eq!(next_due(900, 3600), 3600);
assert_eq!(next_due(3600, 3600), 7200);
```

- [ ] **Step 2.** Run the focused check. Expect the premature hourly deadline shift to fail before scheduling is separated.

```bash
cargo test --locked -p proxy --test health
```

- [ ] **Step 3.** Measure TCP after DNS per address, authenticated CONNECT headers after verified TLS and ICMP independently. Use five-second TCP and CONNECT limits and a three-second unprivileged ping limit. Store milliseconds and the existing failure states in memory. Refresh on startup, addition, edit and hourly, even while disabled. Queue one row or all rows. Drop removed or stale results. Derive availability solely from CONNECT 2xx.

```rust
pub fn next_due(now: u64, due: u64) -> u64 {
    if now < due { due } else { now + 3600 }
}
```

- [ ] **Step 4.** Repeat the focused check after implementation. Verify row order, scoped refresh, no shared last check and zero route changes. Confirm a missing ICMP result preserves availability.

- [ ] **Step 5.** Commit the verified files as `feat: retain independent per-upstream measurements`. Confirm a clean task diff and record the commit ID.

### Task 7. Serve the panel, CLI and isolated inventory

**Closes** R1 and R2. Keep the existing browser workflow and CLI with a single state owner. Prevent daemon access from the service.

**Files** Create `crates/proxy/src/{panel,control,bootstrap,network}.rs`, `crates/proxy/src/bin/outbound-proxy.rs` and `crates/proxy/tests/management.rs`. Replace `crates/{proxy,inventory}/src/main.rs`. Add `crates/inventory/src/lib.rs` and `crates/inventory/tests/inventory.rs`. Port `tests/{test_ui,test_cli,test_docker_access}.py`. Keep the unmodified browser assets in `scripts/outbound_proxy/web/` as static inputs.

**Interfaces** Route CLI and panel actions through `Owner::run`. Define `inventory::network_name(value: &str) -> Option<&str>` and `panel::body_size(value: &str) -> Option<usize>`. Use a private socket pair for inventory.

- [ ] **Step 1.** Test CLI standard input, redaction, exit codes, strict JSON and HTTP rejection cases. Drive inventory against a fake Unix daemon. Assert the helper cannot select a second network.

```rust
assert_eq!(proxy::panel::body_size("16384"), Some(16384));
assert_eq!(proxy::panel::body_size("16385"), None);
assert_eq!(proxy::panel::body_size("+1"), None);
```

- [ ] **Step 2.** Run the focused check. Expect the missing management and inventory contracts to fail.

```bash
cargo test --locked -p proxy --test management
cargo test --locked -p inventory --test inventory
```

- [ ] **Step 3.** Start inventory only with explicit client and inventory options. Pass only the fixed network and socket descriptor. Validate the network name and internal bridge. Limit inspection to two seconds and 1 MiB. Drop extra groups and use UID 10002 for inventory and 10001 for the service. Refuse residual daemon access. Serve the assets and local session on the configured management interface at port 18890. Use one unique Host, POST Origin, expiring cookie and CSRF token. Reject duplicate JSON keys, transfer encoding and extra fields. Keep 1800-second sessions capped at 256. Preserve all R2 CLI commands through `/tmp/outbound-proxy/control.sock`. Keep `port` refused and `ui` local. Return 202 for panel measurements. Keep CLI check synchronous.

```rust
pub fn body_size(value: &str) -> Option<usize> {
    if value.len() > 5 || !value.bytes().all(|b| b.is_ascii_digit()) { return None; }
    value.parse().ok().filter(|n| (1..=16384).contains(n))
}
```

- [ ] **Step 4.** Repeat the focused check after implementation. Compare every CLI action, exit and sanitized result with the Task 1 fixtures. Exercise session, state, health, action, cookie expiry, 400, 403, 404, 409 and 503 responses. Confirm missing inventory degrades only the bridge view. Check real UIDs with the Task 12 rehearsal in Task 14.

- [ ] **Step 5.** Commit the verified files as `feat: preserve Docker management and isolate inventory access`. Confirm a clean task diff and record the commit ID.

### Task 8. Port host operations and firewall policy

**Closes** R1. Preserve existing installer inputs and restrict local, LAN and Docker entry points.

**Files** Create `crates/installer/src/{lib,options,compose,linux,windows,macos,preflight}.rs` and `crates/installer/tests/policy.rs`. Modify `crates/installer/src/main.rs`. Add `crates/proxy/src/bin/access-probe.rs`. Read `scripts/{docker_deploy,docker_lan,docker_pf}.py` and `scripts/{windows-lan,docker-proxy}.ps1`.

**Interfaces** Implement `installer::options::local_id(value: &str) -> bool`. Define `Config` for existing settings, `Deployment` for the host record and `preflight::check(candidate: &Config) -> Result<(), DeployError>`. Provide the Rust disposable listener and peer denial modes in `access-probe`.

- [ ] **Step 1.** Translate platform command fixtures from `tests/test_container_deploy.py`, `tests/test_macos_pf.py` and `tests/windows-deploy.ps1`. Exercise all actions, flags, tag changes, route conflicts, adapter checks and foreign resources.

```rust
use installer::options::local_id;
assert!(local_id(&format!("sha256:{}", "a".repeat(64))));
assert!(!local_id("sha256:ab"));
```

- [ ] **Step 2.** Run the focused check. Expect failure on shortened IDs, remote contexts or permissive policy fixtures before the checks exist.

```bash
cargo test --locked -p installer --test policy
```

- [ ] **Step 3.** Preserve tag, digest and offline ID resolution. Parse both wrapper syntaxes. Use argument arrays with fixed utilities. Preserve Compose ownership, defaults, overlay generation, external client attachments, source CIDRs and socket opt-in. Test loopback isolation and direct ingress before mounting the catalog. Implement owned Linux nftables policy and Rust systemd boot restoration. Preserve Windows Defender effective rules and temporary deny during replacement. Preserve PF anchor ownership and optional boot restoration. Reject missing policy hooks and unverified routes. Stop LAN publication before removing protection.

```rust
pub fn local_id(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|s| {
        s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    })
}
```

- [ ] **Step 4.** Repeat the focused check after implementation. Compare rendered settings and ordered system calls for local-only, clients, inventory, LAN, reboot, failure and removal. Verify no foreign rules change. Require host-specific verification in Task 14.

- [ ] **Step 5.** Commit the verified files as `feat: implement Docker host preflight and platform access policy`. Confirm a clean task diff and record the commit ID.

### Task 9. Restore failed deployments without losing live edits

**Closes** R4. Keep upgrades reversible and backups private.

**Files** Create `crates/installer/src/{journal,backup,deploy}.rs` and `crates/installer/tests/recovery.rs`. Connect the installer action dispatcher in `crates/installer/src/main.rs`.

**Interfaces** Consume `Deployment` and `Config` from Task 8. Provide `deploy::run(action: Action) -> Result<(), DeployError>` for host actions. Provide `backup::member_allowed(path: &std::path::Path) -> bool` for archive entry validation. Keep the snapshot routine independent of the default project name. Use `backup::snapshot(volume: &str, destination: &std::path::Path) -> Result<(), DeployError>` from the installer library for site rehearsal and delivery.

- [ ] **Step 1.** Simulate failures at preflight, snapshot creation, verification, image replacement, health, LAN restoration and record commit. Include a later catalog edit followed by rollback. Test a malformed archive without touching the live volume.

```rust
use installer::backup::member_allowed;
use std::path::Path;
assert!(!member_allowed(Path::new("../state.json")));
assert!(!member_allowed(Path::new("/current")));
assert!(member_allowed(Path::new("current")));
```

- [ ] **Step 2.** Run the focused check. Expect an unsafe member or a rollback that loses the later edit to fail.

```bash
cargo test --locked -p installer --test recovery
```

- [ ] **Step 3.** Lock the existing host record and preserve platform-specific missing and null fields. Verify the prior route and image. Record pending settings, close LAN and quiesce writers. Copy the read-only volume through the verified offline utility with no network. Validate file types, ownership, archive contents, pointer and generation. Sync and atomically replace a single protected backup outside the volume. Enforce POSIX modes or Windows ACLs. Abort on any backup failure. Compare CLI state, published endpoints, identity and enabled route before committing. Recover the previous image and settings against live data. Preserve pending status when recovery fails. Stop an unsafe panel and keep LAN closed on failed route verification.

```rust
pub fn member_allowed(path: &std::path::Path) -> bool {
    use std::path::Component;
    !path.as_os_str().is_empty() && path.components().all(|c| matches!(c, Component::Normal(_)))
}
```

- [ ] **Step 4.** Repeat the focused check after implementation. Require a consistent committed record on both sides of interruption, no automatic archive restore, no credential output and preservation of the prior good backup. Verify operator-only restore in isolation and repeated removal with retained volume.

- [ ] **Step 5.** Commit the verified files as `feat: protect upgrade snapshots and recover the last deployment`. Confirm a clean task diff and record the commit ID.

### Task 10. Package verified host installers and the runtime

**Closes** R1 and R5. Keep existing installation entry points without a host toolchain.

**Files** Replace `Dockerfile`, `.dockerignore` and `scripts/docker-proxy.{sh,ps1}`. Create `scripts/installer.sha256`, `crates/xtask/src/package.rs` and `crates/xtask/tests/bootstrap.rs`. Check `compose.yaml` against the resulting image.

**Interfaces** Expose `xtask` operations `installers` and `image`. The first stages host binaries under `dist/installers/` and verifies pins. The second emits `dist/image.oci.tar` for the exact revision. Use the same `xtask` dispatcher for the operations in Tasks 11–13. Generate candidate pins separately from the checked-in manifest.

- [ ] **Step 1.** Create fixture archives for missing helpers, symlinks, world-writable staging, incorrect hashes, changed tags and offline local IDs. Use a marker executable to prove rejected payloads never run. Set `reviewed_checkout` to the wrapper fixture root and `fixture_tools` to the stub Docker client and trusted utilities. Have the stub return a tampered executable for the synthetic local `fixture_id`. Embed the marker path in that executable. Keep the fixture independent of the host daemon.

```rust
let marker = tempfile::tempdir().unwrap();
let executed = marker.path().join("untrusted-ran");
let status = std::process::Command::new("sh")
    .args(["scripts/docker-proxy.sh", "install", "--image", &fixture_id])
    .current_dir(reviewed_checkout).env("PATH", fixture_tools)
    .status().unwrap();
assert!(!status.success());
assert!(!executed.exists());
```

- [ ] **Step 2.** Run the focused check. Expect the tampered installer fixture to fail the no-execution contract. Assert the marker again after the wrapper invocation and check its nonzero exit.

```bash
cargo test --locked -p xtask --test bootstrap
```

- [ ] **Step 3.** Produce native installer payloads for x86_64 and aarch64 Linux and macOS and supported Windows Desktop hosts. Use fixed build paths, locked dependencies and pinned builders. Keep installer inputs independent of commit labels and pins. Compare independently rebuilt payloads with reviewed hashes. Use stopped Docker create and copy to private staging, a platform SHA-256 tool and atomic cache installation. Recheck cached bytes before offline status, rollback or removal. Preserve the verified recovery utility image for older deployments. Fail before any change on unknown platform or identity. Use the same immutable identity through bootstrap and deployment. Replace runtime layers with the Rust binaries, host payloads, CA roots, unprivileged ping, init, offline archive tooling and browser assets. Preserve UID and socket isolation and the Compose restart contract.

```rust
use sha2::Digest;
let digest = format!("{:x}", sha2::Sha256::digest(&payload));
if digest != reviewed_pin {
    return Err(std::io::Error::other("Installer digest mismatch"));
}
```

- [ ] **Step 4.** Repeat the focused check after implementation. Run both wrappers against valid and invalid payloads. Require no staged resources after exit. Compare two independent installer builds and inspect the Compose configuration. Verify both OCI targets in Task 11. Stop on any nonreproducible pin.

- [ ] **Step 5.** Commit the verified files as `build: ship pinned Rust installers and one multi-platform proxy image`. Confirm a clean task diff and record the commit ID.

### Task 11. Validate OCI contents and isolate publication

**Closes** R5. Reject tampered artifacts and retain the release trust boundary.

**Files** Create `crates/xtask/src/{oci,qualification}.rs` and `crates/xtask/tests/oci.rs`. Read `.github/workflows/{verify_oci.py,qualify-image.sh,pr-image.yml,publish-image.yml}`. Switch workflows in Task 13 after the smoke driver exists.

**Interfaces** Provide `xtask verify-oci ARCHIVE LAYOUT REVISION` and `xtask qualify`. Return only the validated index digest on verifier success. Export `xtask::oci::platforms(actual: &[&str]) -> bool` through the xtask library.

- [ ] **Step 1.** Mutate one layer, revision label, platform, helper pin, archive member path and workflow identity at a time. Include duplicate layouts, unexpected links and malformed descriptors.

```rust
use xtask::oci::platforms;
assert!(platforms(&["linux/arm64","linux/amd64"]));
assert!(!platforms(&["linux/amd64","linux/amd64"]));
```

- [ ] **Step 2.** Run the focused check. Expect an invalid archive to reach the output directory before verification is enforced.

```bash
cargo test --locked -p xtask --test oci
```

- [ ] **Step 3.** Validate archive paths, types, sizes, media types, unique platform descriptors, shared blobs, recursive digests, configuration architecture, source and exact Git revision. Inspect layers and effective filesystems, including installer pins and forbidden artifacts. Read the candidate as data. Verify repository, event, workflow identity and bytes, head commit, PR, attempt, artifact ID, checksum and channel eligibility. Reject tag collisions and destination digest mismatches.

```rust
pub fn platforms(actual: &[&str]) -> bool {
    actual.len() == 2 && actual.contains(&"linux/amd64") && actual.contains(&"linux/arm64")
}
```

- [ ] **Step 4.** Repeat the focused check after implementation. Require a matching digest for the valid fixture. Require nonzero exit and no publication for every mutation. Test fork, same-repository preview, integrated test build, promotion, tagged release and latest-only stable decisions.

- [ ] **Step 5.** Commit the verified files as `feat: verify OCI artifacts and publication provenance with Rust`. Confirm a clean task diff and record the commit ID.

### Task 12. Rehearse migration and measure both versions

**Closes** R1–R5. Prove real runtime compatibility and failure recovery with the external version as the oracle.

**Files** Create `crates/xtask/src/{smoke,browser,rehearsal,load}.rs`, `crates/xtask/tests/rehearsal.rs`, `crates/proxy/benches/forward.rs` and `crates/xtask/fixtures/site-compose.yaml`. Connect operation dispatch in `crates/xtask/src/main.rs`.

**Interfaces** Bind the installer library in xtask for offline backup checks. Provide `xtask snapshot VOLUME PRIVATE_DIRECTORY`, `xtask smoke LAYOUT`, `xtask rehearse LAYOUT` and `xtask compare LAYOUT`. Use the digest-pinned external baseline and verified candidate layout. Write redacted evidence under ignored `dist/evidence/`.

- [ ] **Step 1.** Provision isolated disposable AMD64 guests with a test CA, upstream, origin and permitted and excluded peers. Build a site fixture matching MiniPC's custom ingress, external client bridge and volume. Exclude real data. Make one negative fixture erase the latest edit during rollback.

```rust
let expected = ["first", "second", "after-upgrade"];
assert_eq!(names_after_rollback, expected);
```

- [ ] **Step 2.** Run the focused check. Expect the deliberately stale restore to fail the catalog comparison.

```bash
cargo test --locked -p xtask --test rehearsal
```

- [ ] **Step 3.** Drive Chromium through WebDriver. Compare panel and CLI behavior, CSRF, startup, hourly, per-row and bulk checks. Run the host and peer checks from the same address classes used in production. Exercise default install, port changes, conflicts, enable, disable, upgrade, process interruption, reboot, rollback, restore and reinstall. Separately rehearse the site procedure in Task 15 on the site fixture. Verify its temporary deny, interrupted maintenance, image change, backup and rollback. Include a reboot between stopping writers and replacing the image. Require a closed LAN until recovery passes. Never invoke the default installer on the site layout. Check host, authorized LAN and Docker clients, excluded source, direct ingress, host gateway and management denial. Inspect live UIDs and denied socket and catalog access. Keep the final image unchanged for installation smoke. Provide a disposable HTTP listener and connect-only peer test in the verified probe utility. Use a separate private CA fixture only for synthetic TLS tests. Measure matched workloads on native AMD64. Add a Criterion benchmark for request preparation.

```rust
for key in ["cpu", "memory", "latency", "throughput", "concurrent_connections"] {
    assert!(old_metrics.contains_key(key) && new_metrics.contains_key(key));
}
```

- [ ] **Step 4.** Repeat the focused check after implementation. Reject a wrong image, missing peer, incomplete rollback, extra origin request or missing metric. Record request mix, duration, errors, parallelism and identities. Collect real candidate results in Task 14. Do not execute ARM64.

- [ ] **Step 5.** Commit the verified files as `test: rehearse Docker migration and compare native AMD64 workloads`. Confirm a clean task diff and record the commit ID.

### Task 13. Switch CI and retire replaced code

**Closes** R1, R2 and R5. Eliminate Python and native-only delivery while retaining behavioral coverage.

**Files** Modify `.github/workflows/{pr-image.yml,publish-image.yml,qualify-image.sh}` and `crates/xtask/src/main.rs`. Create `crates/xtask/src/retirement.rs` and `crates/xtask/tests/retirement.rs`. Remove the replaced files listed below. Update `README.md`, `docs/{operations,container-install,container-acceptance,image-channels,windows-lan,legacy-minipc,source-transfer}.md`.

**Interfaces** Add `xtask check-retirement` for tracked sources, workflows and dependency inputs. Connect the Task 10–12 operations to current GitHub events.

- [ ] **Step 1.** Map each legacy Docker assertion to the Rust unit, integration, browser or host test that replaces it. Separate native-only cases. Insert bad executable text, a hidden interpreter invocation and a dependency fixture into the scanner tests.

```rust
let forbidden = ["#!/usr/bin/env python3", "python -m pytest", "pip install playwright"];
assert!(forbidden.iter().all(|line| rejects_command(line)));
```

- [ ] **Step 2.** Run the focused check. Expect the repository audit to identify the remaining runtime, scripts and CI calls. Keep test inputs as inert text.

```bash
cargo test --locked -p xtask --test retirement
cargo run --locked -p xtask -- check-retirement
```

- [ ] **Step 3.** Replace the producer's service, Windows, OCI and AMD64 smoke jobs with Cargo tasks. Add macOS host checks and collect the pinned installer payloads before building the index. Preserve docs-only paths, event checks and immutable tag rules. Build publisher tools only from trusted master, including the required workspace sources outside the old sparse checkout. Use verified local content for transfer. Keep fork jobs unprivileged. Remove old source only after equivalent focused tests pass. Retain the immutable historical revision and historical image for subsequent comparisons. Replace active native and interpreter instructions. Label historical evidence with its version.

```rust
fn rejects_command(line: &str) -> bool {
    line.split_whitespace().any(|token| matches!(token, "python" | "python3" | "pytest" | "pip" | "pip3"))
}
```

- [ ] **Step 4.** Repeat the focused check after implementation. Require both commands to pass on the final source. Check executable scripts, shebangs, manifests, CI expressions, dependency graph and build inputs independently of the simple token test. Validate workflow syntax and positive and negative event fixtures. Keep existing browser assets and historical records intact.

- [ ] **Step 5.** Commit the verified files as `refactor: complete Rust delivery and retire Python and native-only tooling`. Confirm a clean task diff and record the commit ID.

#### Retirement scope for Task 13

Remove the following tracked source paths after the behavior map and focused checks pass.
Inspect the actual diff before committing. Never remove installation files outside the repo.

- Retire `scripts/legacy/`, `scripts/native/`, `scripts/outbound-proxy`, `scripts/install-outbound-proxy.sh`, `scripts/uninstall-outbound-proxy.sh` and `scripts/verify-install.sh`.
- Retire `scripts/container-cli`, `scripts/minipc_proxy_apply.py`, `scripts/docker_deploy.py`, `scripts/docker_lan.py`, `scripts/docker_pf.py` and `scripts/windows-lan.ps1`.
- Retire every tracked `scripts/outbound_proxy/*.py` module. Preserve `scripts/outbound_proxy/web/`.
- Retire `tests/test_*.py` and `tests/windows-deploy.ps1` after porting their applicable assertions.
- Retire `.github/workflows/verify_oci.py` and `.github/workflows/smoke-oci.py`.
- Keep the reviewed wrappers, Compose configuration and trusted workflow entry points. Remove obsolete executable examples from current runbooks.

### Task 14. Qualify the exact candidate and review integration

**Closes** R1–R5 and the five completion criteria. Require actual release evidence before using a live catalog.

**Files** Use the workspace, workflows and evidence drivers from Tasks 1–13. Store temporary outputs under ignored `dist/`.
Record redacted evidence in `docs/container-acceptance.md` and the task ledger. Keep code, test, dependency and environment fingerprints with each result.

**Interfaces** Use the locked Cargo workspace, verified OCI index and immutable Linux AMD64 configuration digest. Preserve the exact qualified artifact through Task 15.

- [ ] **Step 1.** Freeze the implementation commit after focused checks. Inspect the worktree and record the commit and tree. On the final stable inputs, run formatting, Clippy, dependency checks and the complete Rust suite once. Use a matching cached result only for the same fingerprint.

```bash
git status --short --branch
git rev-parse HEAD HEAD^{tree}
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo audit
cargo deny check
cargo test --locked --workspace
cargo run --locked -p xtask -- check-retirement
```

Expect a clean implementation tree, no failed tests, no unreviewed exclusions and no Python requirement.
Resolve a failure through its focused reproduction before qualifying changed inputs.

- [ ] **Step 2.** On isolated builders, compare independently produced platform hashes with the checked-in manifest. Build from the exact selected Git revision. Use a new empty layout path for verification.

```bash
revision=$(git rev-parse HEAD)
cargo run --locked -p xtask -- installers
cargo run --locked -p xtask -- image
cargo run --locked -p xtask -- verify-oci dist/image.oci.tar dist/layout "$revision"
sha256sum dist/image.oci.tar
```

Expect exactly `linux/amd64` and `linux/arm64` with matching labels, file contents, configuration and layer digests.
Record the index and AMD64 image ID separately. An OCI tar checksum alone cannot identify the loaded image.

- [ ] **Step 3.** Use disposable Linux AMD64 hosts for runtime qualification. Keep MiniPC outside these test contexts. Use the same candidate and baseline for the comparative workload. Require an isolated command context with the verified layout before starting any live fixture tests.

```bash
cargo run --locked -p xtask -- smoke dist/layout
cargo run --locked -p xtask -- rehearse dist/layout
cargo bench --locked -p proxy --bench forward
cargo run --locked -p xtask -- compare dist/layout
```

Expect all positive and negative paths from the R5 matrix, including the site rehearsal, recovery after interruption and reboot, to match.
Require zero losses, unauthorized sessions, bypasses, invalid TLS acceptances, exposed secrets, measurement-induced switches and per-connection child processes.
Record all five metrics for each image, including error counts. Performance has no pass threshold.

- [ ] **Step 4.** On Windows and macOS, run the installer policy and wrapper tests. Exercise real Desktop install, upgrade, host gateway denial, reboot and rollback on available test hosts. Check the Windows PowerShell 5.1 entry point and the signed-in macOS user path.

```bash
cargo test --locked -p installer --test policy
cargo test --locked -p xtask --test bootstrap
```

Record backend, platform and actual result separately. Mark missing real hosts pending. Keep Linux site qualification independent of unavailable Desktop infrastructure. Keep simulations distinct from real Desktop qualification.
Do not declare untested behavior verified. Stop on any observed safety or compatibility failure.

- [ ] **Step 5.** **HUMAN CHECKPOINT**. Obtain the independent final integration review for the whole candidate. Review the migration diff, old-image rollback, trust roots, installer pins, privilege boundaries, host policy, session cutover, tests and qualified artifact identity. Trace each requirement to executable evidence.

```bash
git diff --stat da8d281d48caf390423ad6db776f12a4c65eb51e "$revision"
git diff --check da8d281d48caf390423ad6db776f12a4c65eb51e "$revision"
```

Require a named independent reviewer, reviewed revision, resolved findings and a recorded go decision.
After relevant changes, renew affected evidence and review. Abort the live operation on unresolved critical findings or unverified deployment prerequisites.

### Task 15. Deploy and verify the MiniPC site

**Closes** R4, R5 and the explicit MiniPC delivery goal. Keep client settings and existing data through the image change.

**Files** Use the live `/opt/minipc-outbound-proxy/compose.yaml` without editing it.
Replace only the existing `OP_IMAGE` setting in the site's `.env` through an atomic, ownership-preserving update.
Preserve `ingress.nft`, deployment scripts, native backups and the external `minipc-outbound-catalog` volume.
Update `docs/container-acceptance.md` with sanitized results.

**Interfaces** Use the actual external volume and the immutable local image ID. Keep the saved previous ID, previous deployment settings and offline snapshot private.
Use the deployed owner and normal Compose client with local plugins. Clear inherited `OP_IMAGE`, `HOST_PROXY_PORT`, `HOST_PANEL_PORT` and Compose project overrides before comparing the settings. Reuse the qualified `revision` value from Task 14. Never run the generic installer against the site.

- [ ] **Step 1.** **HUMAN CHECKPOINT**. Apply the existing MiniPC authorization only to the reviewed candidate and current Docker site. Stop for unexpected ownership, topology changes, missing peers, an unavailable baseline, unsafe privileges or an unavailable rollback image. Recheck the live paths and settings just before deployment.

```bash
site=/opt/minipc-outbound-proxy
service=minipc-outbound-proxy-1
previous=$(docker inspect --format '{{.Image}}' "$service")
docker image inspect --format '{{.Id}} {{.Architecture}}' "$previous"
docker compose --project-directory "$site" config --images
docker inspect --format '{{range .Mounts}}{{println .Name .Destination}}{{end}}' "$service"
docker network inspect minipc-outbound_ingress minipc-outbound-proxy --format '{{.Name}} {{.Internal}} {{len .Containers}}'
docker exec "$service" outbound-proxy status
```

Confirm a native AMD64 host and compare the rendered image with the running ID. Confirm the site ingress unit and both bridges. Confirm project `minipc-outbound`, UID separation, external client network and inventory.
Compare the active policy with the owned site rules. Require the approved ingress address, client address and host ports 18888 and 18890.
Compare the actual client list with the recorded baseline. Never assume a fixed entry count or upstream name.

- [ ] **Step 2.** Transfer the qualified AMD64 platform from the verified layout to the site daemon. Verify its configuration digest against Task 14 before any service change. Use a unique local staging reference. Keep the previous image locally available. Use a trusted Skopeo installation on the delivery machine.

```bash
skopeo --override-os linux --override-arch amd64 copy "oci:dist/layout" "docker-daemon:outbound-proxy:review-$revision"
candidate=$(docker image inspect --format '{{.Id}}' "outbound-proxy:review-$revision")
docker image inspect --format '{{.Architecture}} {{index .Config.Labels "org.opencontainers.image.revision"}}' "$candidate"
```

Use a verified single-platform export if the local image store requires it. Preserve the exact configuration digest.
Check baseline host, LAN and attached client HTTP and CONNECT behavior. Require initial HTTPS status 200/200 when forwarding is enabled.
Verify the panel, source exclusions and denial of direct management from peers. Record redacted preferences, endpoints, selection and member identities.

```bash
curl -q --silent --show-error --max-time 15 --noproxy "" --proxy http://127.0.0.1:18888 --output /dev/null --write-out '%{http_connect} %{http_code}\n' https://example.com/
curl -q --silent --show-error --max-time 15 --noproxy "" --proxy http://127.0.0.1:18888 --output /dev/null --write-out '%{http_code}\n' http://example.com/
```

- [ ] **Step 3.** Use the rehearsed exclusive site operation. Use the backup and verification routines from Task 9 with the external site volume selected by inspection. Never initialize a default project. Save the original settings and a durable pending marker in private storage. Prepare restoration before stopping writers. Before replacement, apply the rehearsed, temporary deny for the site forwarding interfaces. Preserve the existing site-owned ingress rules. Verify the deny with a permitted peer. Confirm recovery after interruption keeps unverified LAN traffic blocked. Abort if this cannot be achieved within existing privileges. Stop only the proxy and verify the stopped state before taking the Task 9 snapshot. On snapshot failure, restart the original service and verify it before reopening access.

```bash
docker compose --project-directory "$site" stop proxy
docker inspect --format '{{.State.Running}}' "$service"
```

Expect a stopped writer. Verify there is no second writer. Run the snapshot driver with an absolute private host directory outside the checkout.
Set `backup_directory` to the reviewed operator-owned directory before invocation. Keep the verified offline utility image available and confirm its immutable ID against Task 14. Verify restrictive permissions, matching file digests, a readable generation and no unresolved pending catalog transaction.

```bash
cargo run --locked -p xtask -- snapshot minipc-outbound-catalog "${backup_directory:?Select the private backup directory}"
```
Never copy the archive into the worktree. Retain the previous verified backup until its replacement passes.

- [ ] **Step 4.** Apply only the new local image ID to the existing site settings. Preserve permissions, all other lines and the project name. Validate the rendered configuration before starting the service.

```bash
docker compose --project-directory "$site" config --quiet
docker compose --project-directory "$site" config --images
docker compose --project-directory "$site" up -d --no-deps --pull never proxy
docker inspect --format '{{.Image}} {{.State.Running}}' "$service"
docker exec "$service" outbound-proxy status
```

Require the candidate ID, completed recovery, unchanged mounts and settings, protected local management and host forwarding.
Compare catalog order and credentials privately. Accept a different selection only with verified auto-failover evidence.
After local checks, restore the verified site policy. Repeat Step 2 from host, permitted LAN and existing Docker clients.
Confirm excluded peers and remote management remain denied. Verify inventory and single-row and bulk checks without changing selection.
Clear the pending marker only after success. No production reboot or router change is part of this deployment.

- [ ] **Step 5.** On failure, close LAN, atomically restore the original settings and recreate only the proxy with the cached previous image. Keep the latest live catalog. Recheck identity, CLI state, routes and isolation using Steps 1–4 before restoring LAN. Leave isolated local management available on upstream failure. Stop the service on management isolation failure. Preserve the pending record if recovery remains incomplete.

```bash
docker compose --project-directory "$site" config --images
docker compose --project-directory "$site" up -d --no-deps --pull never proxy
test "$(docker inspect --format '{{.Image}}' "$service")" = "$previous"
```

Execute this rollback block only after restoring the old settings on failure. Never roll back a successful live deployment for test coverage.
Require successful isolated rollback evidence even when the live operation succeeds. A live rollback leaves the delivery incomplete.

- [ ] **Step 6.** Reconcile each task with paths, check results, Git revision, OCI identity and observed site behavior. Record all five metrics and any unavailable platform checks. Update repository docs, wiki runbooks and relevant scenario bindings. Run wiki lint and check the rendered links. Commit only repository evidence under `docs: record verified proxy delivery and recovery evidence`.

```bash
git diff --check da8d281d48caf390423ad6db776f12a4c65eb51e HEAD
git status --short --branch
```

Use `git-workflow` and run `check-chain result` against the committed plan with the pre-rewrite base as the comparison reference.
Require a clean diff check, traceable evidence and the expected running image before reporting delivery.
When the hosted graph is available, check scenario resolution against the verified source revision. Otherwise record the graph gap and retain manual coverage and executable evidence.
Record any pending publication separately. Never publish without the applicable authorization.
