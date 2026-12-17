---
topic: wireguard-outbound-gateway
chain:
  intent: docs/superpowers/intents/2026-12-16-wireguard-outbound-gateway-intent.md
  spec: docs/superpowers/specs/2026-12-17-wireguard-outbound-gateway-design.md
review:
  plan_hash: '02945899840dca7b'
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
  plan_hash: '02945899840dca7b'
  last_run: '2026-12-17'
  reviewed: true
  docs_checked: true
---
# WireGuard outbound gateway implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use subagent-driven-development (recommended) or executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give a remote user one WireGuard profile for supported internet traffic through the selected Outbound Proxy route and activate the verified release on MiniPC.

**Architecture:** Run an optional userspace WireGuard gateway alongside the Rust proxy on Linux Docker Engine. Exchange validated requests through two private Unix sockets. Keep the upstream credentials, TLS connections, route selection and local panel in the proxy.

**Tech Stack:** Rust 1.96.1, Cargo, Tokio, GotaTun, smoltcp, rustls, hyper, browser Web Crypto, Docker Compose, Chromium, WireGuard tools and isolated Linux guests.

**Spec:** [Approved design bde4bce78953e438](../specs/2026-12-17-wireguard-outbound-gateway-design.md) and [approved intent 163c189ac1df4ba6](../intents/2026-12-16-wireguard-outbound-gateway-intent.md).

## Global Constraints

- Use the existing topic worktree on the local Rust dependency `40228b9e2eb634444783f0d73a804de208db680b`. Keep `test` as the PR target.
- Keep one Cargo workspace and lockfile. Preserve the proxy-only default and existing Linux, Windows and macOS clients and installers.
- On Linux Docker Engine, install a second service only on request. Start a new gateway disabled and retain the saved setting on upgrade.
- Use one IPv4 UDP binding, default port 51821. Keep the management panel at `127.0.0.1:18890`. Preserve existing proxy access on 18888.
- Give the gateway no host network, TUN device, Docker socket, catalog, capabilities, forwarding rules or management bridge membership.
- Require the selected authenticated HTTPS upstream. Keep the 15-second setup and 600-second idle limits, verified TLS and existing opt-in failover.
- Allow virtual DNS and permitted public IPv4 TCP only. Block direct egress, general UDP, QUIC, IPv6, peers, host and LAN destinations.
- Generate client keys only in browser memory. Do not retain client private keys in application state. Keep secrets out of logs, fixtures, Git and evidence.
- Keep server state private at 0700 with files at 0600. Preserve revocations across restarts, upgrades and application rollback.
- **HUMAN CHECKPOINT**. The user authorized installation and activation on MiniPC after checks. Leave it enabled on success. Preserve UDP 51820.
- **HUMAN CHECKPOINT**. Obtain specific approval before a production firewall change, router change, privilege expansion, architecture change or external publication.
- **HUMAN CHECKPOINT**. Require approval of this checked plan and a choice of execution mode. Delegate only within explicit authorization. The parent owns deployment.
- Halt on a leak, unauthorized access, privilege change, lost recovery, secret exposure or regression. Stop dependent rollout work until corrected and reverified.

---

## File map and execution rules

The gateway, browser, proxy and installer form a single deliverable. A profile is usable only with all four boundaries in place.
Read the linked design and `docs/profiles/wireguard-outbound-gateway.yaml`. The paths below are relative to the worktree.
Use the existing library roots to declare new modules. Include only required manifest, lockfile, test fixture and caller changes with each interface.

| Tasks | Owner and files | Independent result |
|---|---|---|
| 1–2 | `crates/gateway-api` | Common destination rules, messages and private IPC verification |
| 3–4 | `crates/gateway` | Durable identities and authenticated packet transport |
| 5–6 | `crates/proxy` | Selected-route CONNECT and protected DNS |
| 7 | `crates/gateway` | Bounded virtual TCP and DNS with revocation |
| 8–9 | `crates/proxy`, `scripts/outbound_proxy/web` | Local administration and one-time enrollment |
| 10–11 | `crates/installer`, `scripts` | Optional installation, ownership and recovery |
| 12–13 | `crates/xtask`, `docs` | Release contents, browser and network acceptance harness |
| 14–15 | Isolated Linux hosts and site rehearsal | Qualified candidate and independent integration review |
| 16–17 | Parent, MiniPC and operations documentation | Verified activation, recovery evidence and result review |

Use the numbered order. Task 3 depends on 1–2. Task 5 uses 1–2 and the existing proxy. Task 7 joins 3–6.
Keep plan and design bodies immutable after approval. Record progress, check commands, exit codes, revision, inputs and redacted results in the task ledger.
Before changing existing GWT scenarios, retrieve their context. Preserve existing IDs for unchanged contracts. Add executable tests with new observable behavior.
Record `graph_unavailable` and use repository evidence when a current graph is unavailable.

Each task inherits its stated requirements and focused check. Use the command block for both the failing and passing run of each behavior.
Start with a compiling fixture and a rejecting branch. A compiler failure or a filter matching zero tests is insufficient.
The snippets identify core assertions and branches. Bind local fixture variables to the inputs named in that step.
Use synthetic keys, test CA roots and temporary paths. Run destructive, network and reboot experiments only on disposable guests.
For each code task, inspect the scoped diff, use `git-workflow` to stage the named paths and run the following check before the listed local commit.
Require exit 0, the intended file list and a recorded commit ID. Never push during this plan.

```bash
git diff --cached --check
git diff --cached --name-only
```

All results below are expected outcomes. Keep actual measurements, failures, retries and missing evidence distinct.

### Task 1. Enforce one destination policy in both services

**Closes R1, R2, R6.** A modified client must never turn the VPN into access to local services.

**Files**

Modify `Cargo.toml`, `Cargo.lock`, `deny.toml`, `crates/xtask/src/retirement.rs`, `crates/xtask/tests/retirement.rs` and `docs/security/rust-dependencies.md`.
Create `crates/gateway-api/Cargo.toml`, `crates/gateway-api/src/{lib,policy}.rs`, `crates/gateway-api/tests/policy.rs`, `crates/gateway/Cargo.toml` and `crates/gateway/src/lib.rs`.

**Interfaces**

Use packages `gateway-api` and `gateway`. Export `Policy { dns: Ipv4Addr, excluded: Vec<Ipv4Net> }` and `Policy::allows_tcp(&self, dst: SocketAddrV4) -> bool`.
Use `ipnet::Ipv4Net`. Only the gateway handles the exact virtual DNS exception before invoking this TCP predicate.

- [ ] **Step 1.** Resolve candidates outside the release build. Inspect GotaTun 0.11.0 with `device` and `aws-lc-rs`, and smoltcp 0.14.0 with `std`, `medium-ip`, `proto-ipv4`, `socket-tcp` and `socket-udp`. Disable default features. Review the resolved provider, Rust versions, transitive sources, advisories, licenses, notices, build programs and maintenance. Check MPL-2.0 and 0BSD individually. Use package-specific license exceptions only for reviewed dependencies. Keep the existing compiler pin and require at least Rust 1.95 for the gateway. Reject unresolved risks before adoption.
- [ ] **Step 2.** First reproduce the old retirement guard rejecting the new topic path. Replace only the unconditional WireGuard token ban with a check for separate WireGuard images. Keep the existing foreign-image negative fixture, all retired runtimes, tools and native paths. Test the approved gateway paths and CLI flag. Exercise a permitted address, zero port, external DNS, every special range boundary, a globally numbered connected route and the public endpoint. Require the initial positive or negative control to fail for its stated reason.

```rust
let policy = Policy {
    dns: "10.83.0.1".parse().unwrap(),
    excluded: vec!["9.9.9.9/32".parse().unwrap(), "8.8.4.0/24".parse().unwrap()],
};
assert!(policy.allows_tcp("1.1.1.1:443".parse().unwrap()));
for denied in ["8.8.8.8:53", "8.8.8.8:0", "9.9.9.9:443", "8.8.4.1:443",
               "10.83.0.1:53", "127.0.0.1:18890", "169.254.169.254:80", "224.0.0.1:80"] {
    assert!(!policy.allows_tcp(denied.parse().unwrap()));
}
```

- [ ] **Step 3.** Build a reviewed constant IPv4 exclusion table from the registry linked in R2, plus multicast and reserved ranges. Check every deployment exclusion, DNS address, port and broadcast before returning true. Include tunnel, host, bridge and endpoint exclusions in each runtime policy. Use numeric addresses throughout.
- [ ] **Step 4.** Require the complete matrix to pass. Verify the feature graph excludes operating-system tunnel adapters, tracing of packet contents and unbounded third-party stack adapters.

```bash
cargo test --locked -p xtask --test retirement
cargo run --locked -p xtask -- check-retirement
cargo test --locked -p gateway-api --test policy
cargo tree --locked --target all -e features
cargo audit -D warnings
cargo deny --locked check
```

- [ ] **Step 5.** Commit `feat: constrain gateway destinations and lock reviewed dependencies`.

### Task 2. Authenticate and bound the two private interfaces

**Closes R1, R3, R4.** Keep management, credentials and arbitrary network connections inaccessible from packet processing.

**Files**

Create `crates/gateway-api/src/{message,ipc}.rs` and `crates/gateway-api/tests/ipc.rs`. Modify `crates/gateway-api/src/lib.rs` and its manifest.

**Interfaces**

Use `tokio::net::UnixStream` and `std::io::Result`.
Export `async fn read_frame<T: DeserializeOwned>(s: &mut UnixStream) -> Result<T>`, `async fn write_frame<T: Serialize>(s: &mut UnixStream, value: &T) -> Result<()>` and `async fn connect(role: Role) -> Result<UnixStream>`.
Use `Role::Control` at `/run/op-control/gateway.sock` and `Role::Data` at `/run/op-data/proxy.sock`.
Use `Instance { id: u64, nonce: [u8; 16] }` for one active lifetime. Never serialize the nonce to HTTP.
Use version 1 frames with a four-byte network-order length, maximum 256 KiB, and exactly one typed request per connection.

- [ ] **Step 1.** Send zero, truncated, oversized, duplicate-field and wrong-version requests over paired streams. Exercise foreign UID, wrong group, regular files, symlinks, active second owner and stale socket replacement with isolated UIDs.

```rust
let (mut tx, mut rx) = UnixStream::pair().unwrap();
tx.write_all(&262145_u32.to_be_bytes()).await.unwrap();
tx.shutdown().await.unwrap();
assert!(read_frame::<Control>(&mut rx).await.is_err());
```

- [ ] **Step 2.** Define strict Serde types. Use `Control::Status { instance: Option<Instance> }` and `Control::Change(Change)`. Use a typed public `Status` containing server public key, revision, effective state, endpoint, DNS and device rows. Define `Rejection` with `Invalid`, `Conflict`, `Unavailable` and `Denied`. Use a public acknowledgment enum. Define `Change { revision: u64, action: Mutation }` with `#[serde(deny_unknown_fields)]` and a `kind` tag on `Mutation` with snake_case variants. Reject unknown action fields too. Use a distinct status response for a validated instance. Never return the peer nonce or internal control messages through the browser API. Reject extra or duplicate keys before execution.

```rust
pub enum Data {
    Tcp { peer: Instance, dst: std::net::SocketAddrV4 },
    Dns { peer: Instance, wire: Vec<u8> },
}
pub enum Mutation {
    Gateway { enabled: bool },
    Add { name: String, public: String },
    Enable { id: u64, enabled: bool },
    Rekey { id: u64, public: String },
    Delete { id: u64 },
}
```

- [ ] **Step 3.** Check length before allocation. Enforce a single versioned envelope and finite read, write and setup deadlines. Await a successful TCP acknowledgment before unframed bytes. Use the per-instance status connection as a lifetime check for each request. Require a positive response before connecting upstream. A revocation signal closes the guarded upstream and any pending read or dial. Track acknowledgment of cancellation or verified process loss before completing a mutation. End that connection on revocation or gateway loss. Distinguish TCP half-close from loss of authorization.
- [ ] **Step 4.** Require a verified listening directory with owner and peer group, mode 02710, and a 0660 socket. Use 10003:10001 for control and 10001:10003 for data. Check peer credentials at both ends. Lock the owner directory before unlinking only its own stale socket. Test read-only client mounts and loss of the peer. Expect no forwarding or mutation for malformed inputs.

```bash
cargo test --locked -p gateway-api --test ipc
```

- [ ] **Step 5.** Commit `feat: authenticate bounded gateway control and data sockets`.

### Task 3. Persist server identity and versioned device changes

**Closes R3, R4, R5.** Keep identities stable and protect against lost updates and restoration of retired keys.

**Files**

Create `crates/gateway/src/{state,store,main}.rs` and `crates/gateway/tests/state.rs`. Modify `crates/gateway/src/lib.rs`.

**Interfaces**

Use `Store::provision(root: &Path) -> io::Result<String>` for the server public key and `Store::open(root: &Path, expected: &str) -> io::Result<Store>` for exclusive startup. Provide `Store::status(&self) -> Status`.
Prepare a validated next state with `State::changed(&self, revision: u64, action: Mutation) -> Result<State, Rejection>`. Keep the private state type inside the gateway.

- [ ] **Step 1.** Start with an empty private temporary directory. Exercise absent storage, a second provision, wrong identity, write interruption, symlink swap, corruption and a stale writer. Require a newly provisioned gateway to be disabled.

```rust
let public = Store::provision(root).unwrap();
assert!(Store::provision(root).is_err());
let store = Store::open(root, &public).unwrap();
assert!(!store.status().enabled);
assert!(Store::open(root, &public).is_err());
drop(store);
assert_eq!(Store::open(root, &public).unwrap().status().server_public, public);
```

- [ ] **Step 2.** Implement `gateway provision` only for an explicitly new empty volume at `/var/lib/outbound-gateway`. Generate the private identity using the reviewed X25519 implementation and OS randomness. Return only the public key. Require the externally saved public identity for every normal open. Bind file operations to the verified owner directory without following links.
- [ ] **Step 3.** Reject overlong names above 64 Unicode scalar values, blank names, controls, duplicate normalized names, invalid or duplicate public keys, the server key, invalid IDs and stale revisions. Validate 32-byte canonical keys and reject non-contributory points with the reviewed library. Use a monotonically increasing ID and revision. Reserve .0, .1 and .255. Derive a unique IPv6 /128 from a private installation prefix and the slot. Reject exhaustion without changing state.
- [ ] **Step 4.** Keep existing addresses on re-enable. Quarantine retired slots until old work has drained. Allocate a different slot on rekey when outstanding packets cannot be distinguished. Write a versioned private temporary file, sync it, rename it and sync the directory. Load the complete document with strict version, ownership, range and uniqueness checks. Test failures on both sides of rename. Reopen under the same lock and reconcile uncertain commits. Never fall back to a fresh identity. Verify stored state and public output separately.

```bash
cargo test --locked -p gateway --test state
```

- [ ] **Step 5.** Commit `feat: persist gateway identity and revisioned peer state`.

### Task 4. Manage authenticated WireGuard peers in userspace

**Closes R1, R3, R4.** Turn the saved records into live peers with precise status and immediate individual revocation.

**Files**

Create `crates/gateway/src/{device,control,peers}.rs` and `crates/gateway/tests/peers.rs`. Modify `crates/gateway/src/{lib,main,store}.rs`.

**Interfaces**

Implement GotaTun `IpSend` and `IpRecv` over bounded queues. Emit `PacketEvent { peer: Instance, bytes: Vec<u8> }`.
Expose `Peers::active(&self, peer: &Instance) -> bool` and `async fn apply(&mut self, revision: u64, action: Mutation) -> Result<Status, Rejection>` on the control owner.
Represent each active lifetime with a fresh random nonce. Return only public device state to the panel.

- [ ] **Step 1.** Use two local WireGuard test peers with distinct addresses. Verify disabled startup, then admit traffic, remove one peer and delay its old work across re-enable. Confirm the other instance and its established connection survive.

```rust
assert!(!peers.active(&retired));
assert!(peers.active(&survivor));
assert_ne!(retired.nonce, reenabled.nonce);
assert!(peers.active(&reenabled));
```

- [ ] **Step 2.** Build the device with `with_ip_pair`, the saved private key and the UDP transport. Use an explicit listening port. Never open a system TUN or a WireGuard configuration socket. Use one IPv4 /32 per enabled peer with no initial endpoint. Validate the packet source against the authenticated mapping before queue insertion. Do not use the UDP-only IP channel adapter.
- [ ] **Step 3.** Keep control available while disabled. Read actual peer stats using `Device::peers`. Return handshake age, gateway RX and TX and the configured names and addresses. Map to the stable ID by public key. Return unknown readings explicitly. Cap queued packets and concurrent status connections. Exclude secrets and packet contents from diagnostics.
- [ ] **Step 4.** Serialize mutations. For destructive changes, invalidate admission and per-instance status connections first. Remove only the affected peer, discard in-flight packets and reconcile the durable change with the live device. Wait for canceled work before reporting success. On uncertainty keep that identity closed. On gateway disable stop the device and all work. Test failure before and after the write, gateway loss and reconnect. Require no disabled handshake or stale packet, and no restart of the unaffected peer.

```bash
cargo test --locked -p gateway --test peers
```

- [ ] **Step 5.** Commit `feat: control live WireGuard peers and revoke their sessions`.

### Task 5. Bind VPN streams to the committed upstream

**Closes R1, R2.** An imported profile must follow upstream selection and failover without gaining a direct path.

**Files**

Modify `crates/proxy/Cargo.toml`, `crates/proxy/src/{lib,main,network,operations,runtime,transport}.rs`. Create `crates/proxy/src/vpn.rs` and `crates/proxy/tests/vpn.rs`. Reuse `crates/proxy/tests/support/mod.rs`.

**Interfaces**

Add `VpnRoutes` to `Routes`. Use `VpnRoutes::pause(&mut self)`, `async fn drain(&mut self)` and `VpnRoutes::resume(&mut self, entry: Arc<Entry>)`.
Provide `async fn open(transport: &Transport, entry: &Entry, target: SocketAddrV4) -> Result<TunnelIo, Error>`.
Implement `AsyncRead` and `AsyncWrite` for `TunnelIo` over the upstream TLS stream and the buffered response prefix.

- [ ] **Step 1.** Start two synthetic authenticated HTTPS upstreams and a verified local IPC peer. Pause a request during preparation, reject a selection and then commit a real cutover. Check that the first upstream alone receives the initial numeric CONNECT and the second alone receives the next one.

```rust
assert_eq!(first_targets, ["1.1.1.1:443"]);
assert_eq!(second_targets, ["8.8.8.8:443"]);
assert_eq!(direct_connections, 0);
assert_eq!(retired_stream.read(&mut [0u8; 1]).await.unwrap(), 0);
```

- [ ] **Step 2.** Accept VPN requests on the separate data socket only in an installed configuration. Verify credentials, version, limits, destination and the exact instance using the private status connection. Reject stale or missing status before dialing. Race the whole task against instance invalidation, route cancellation and deadlines. Bound admission independently from `Frontend` and leave Docker client settings unchanged.
- [ ] **Step 3.** Use the existing `Transport::authenticated`, `transport::tunnel` and `forward::tunnel_ready` under one setup deadline. Use `crate::transport::bounded` for the whole exchange. Acknowledge only successful CONNECT. Deliver any hyper read-ahead before subsequent bytes. Preserve half-close and enforce the idle timeout on inactivity in both directions. Send no client headers or destination hostnames.

```rust
let (tls, auth) = transport.authenticated(entry).await?;
let (status, parts) = crate::transport::tunnel(tls, &target.to_string(), Some(auth)).await?;
if !crate::forward::tunnel_ready(status.as_u16()) {
    return Err(Error::Upstream);
}
let prefix = parts.read_buf;
let io = parts.io.into_inner();
```

- [ ] **Step 4.** Integrate with `Routes::pause`, `drain`, `resume`, `shutdown` and reconciliation. Never publish a staged route. Cancel and join retired VPN work before replacement. Reject admissions in uncertain recovery. Resume the committed entry after a rejected selection. Keep the listener supervisor independent of the catalog lock. Exercise invalid trust, malformed replies, refusal, bounded concurrency, partial data, gateway failure, disabled forwarding and automatic failover. Require no stale CONNECT or listener regression.

```bash
cargo test --locked -p proxy --test vpn
cargo test --locked -p proxy --test routing --test activation --test forward
```

- [ ] **Step 5.** Commit `feat: admit VPN streams through the committed proxy route`.

### Task 6. Resolve client DNS through verified HTTPS

**Closes R2, R6.** DNS must use the same upstream even when a selection changes or a resolver fails.

**Files**

Create `crates/proxy/src/doh.rs` and `crates/proxy/tests/doh.rs`. Modify `crates/proxy/src/{lib,vpn,transport}.rs` and the gateway API DNS message validation in `crates/gateway-api/src/message.rs`.

**Interfaces**

Use `async fn query(&mut self, wire: &[u8]) -> Result<Vec<u8>, Error>` on a route-owned `Resolver`. Use `fn matches_question(request: &[u8], reply: &[u8]) -> bool` in the DNS validator. Use the existing trusted connector for the inner TLS session over `TunnelIo`.

- [ ] **Step 1.** Feed a synthetic wire query, a valid reply and replies with a wrong ID, question, opcode, reply bit, content type or length. Include compressed name loops and truncated sections. Use a test proxy that records the requested destination and serves the inner TLS fixture with a test CA.

```rust
let request = b"\x00\x17\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01a\x00\x00\x01\x00\x01";
let mut reply = request.to_vec();
reply[2] = 0x81;
assert!(matches_question(request, &reply));
reply[1] ^= 1;
assert!(!matches_question(request, &reply));
```

- [ ] **Step 2.** Check one standard question, bounded names, compression offsets, record lengths and flags. Cap DNS wire size at 65535. Under the route and instance guard use `open` with `1.1.1.1:443`. Validate the server name `cloudflare-dns.com` using the existing roots. Issue HTTP/1.1 POST to `/dns-query` with Host, Accept and Content-Type for DNS wire format. Never enable redirects or transparent retries.
- [ ] **Step 3.** Require HTTP 200, `application/dns-message` and a matching response. Limit streaming bodies before accumulating them. Keep one bounded pool per active route. Drop ambiguous or canceled exchanges and close pooled connections on route change, disable and failure. Do not retain a detached HTTP driver.
- [ ] **Step 4.** Test connection reuse, resolver certificate failure, revoked work during DNS, timeout, cutover and pending recovery. Verify zero plaintext client questions outside the tunnel and no direct resolver connections. Reapply destination checks after DNS, including an answer with a private address.

```bash
cargo test --locked -p proxy --test doh
cargo test --locked -p proxy --lib doh
```

- [ ] **Step 5.** Commit `feat: protect VPN DNS with route-bound HTTPS`.

### Task 7. Terminate virtual TCP and DNS without host forwarding

**Closes R1, R2, R4.** A real WireGuard client should browse through the proxy while unsupported packets stay inside the gateway.

**Files**

Create `crates/gateway/src/{stack,flow,dns}.rs` and `crates/gateway/tests/packets.rs`. Modify `crates/gateway/src/{lib,main,device,peers}.rs`.

**Interfaces**

Consume `PacketEvent` and the policy from Tasks 1 and 4. Define `fn classify(policy: &Policy, dst: SocketAddrV4, tcp: bool) -> Option<Service>` with `Service::{Dns,Tcp}`. Use `async fn exchange(peer: Instance, wire: Vec<u8>) -> io::Result<Vec<u8>>` over `Data::Dns`. Route `Data::Tcp` over an acknowledged data stream.

- [ ] **Step 1.** Send valid synthetic raw IP packets, fragments, invalid lengths and checksums, spoofed sources, IPv6, UDP, ICMP and denied addresses. Require no socket allocation or IPC for rejected packets. Test the virtual DNS exception before other private network checks.

```rust
assert_eq!(classify(&policy, "10.83.0.1:53".parse().unwrap(), false), Some(Service::Dns));
assert_eq!(classify(&policy, "10.83.0.1:53".parse().unwrap(), true), Some(Service::Dns));
assert_eq!(classify(&policy, "10.83.0.1:443".parse().unwrap(), true), None);
assert_eq!(classify(&policy, "1.1.1.1:443".parse().unwrap(), false), None);
```

- [ ] **Step 2.** Implement an in-memory IP medium with a smoltcp interface, its virtual IPv4 address, an internal default route via that address and `set_any_ip(true)`. Filter packets before this interface. Drive polling with packet readiness and smoltcp deadlines. Never write host routes. Start listening on the exact target for an admitted initial SYN. Track the full tuple and instance. Do not allocate a new listener for a retransmission.
- [ ] **Step 3.** Bound the initial budget to 256 concurrent TCP streams, 32 per peer, 32 KiB per direction, 32 simultaneous DNS queries and 256 queued packets per direction. Enforce compatible proxy limits. Apply backpressure at both boundaries. Reject or drop excess work. Forward bytes only after a positive data acknowledgment. Translate FIN, reset, timeout and revocation without replay. Recheck the live instance immediately before sending packets.
- [ ] **Step 4.** Handle UDP and two-byte length-prefixed TCP DNS at the gateway address only. Bound buffering, truncate oversized UDP answers to a valid answer with TC set and the original question, and accept TCP retry. Return a failure or drop on resolver error. Test concurrent streams to the same destination, split TCP queries, slow readers, resets, delayed replies after key replacement, saturation and cancellation. Require the second peer to keep working and counters to remain bounded.

```bash
cargo test --locked -p gateway --test packets
cargo test --locked -p gateway --test peers
```

- [ ] **Step 5.** Commit `feat: bridge authenticated IP traffic to bounded proxy streams`.

### Task 8. Add local WireGuard administration endpoints

**Closes R3, R4.** The operator must manage devices independently of proxy forwarding or a failed gateway.

**Files**

Modify `crates/proxy/src/{main,panel,lib,vpn}.rs`. Create `crates/proxy/src/wireguard.rs` and `crates/proxy/tests/wireguard.rs`. Reuse `crates/proxy/tests/management.rs`.

**Interfaces**

Add authenticated `GET /api/wireguard` and `POST /api/wireguard`. Use `Change { revision: u64, action: Mutation }`. Consume the `kind` tag and snake_case names from Task 2. Return `installed`, `available`, `forwarding`, `selected`, remaining session lifetime and public `status` when available. Success for add and rekey also identifies the changed device. Never serialize the private store or internal instance.

- [ ] **Step 1.** Exercise the real panel parser with raw requests. Distinguish an absent installation, missing socket, healthy disabled service, forwarding off and running gateway. Reject duplicate fields, extra keys, invalid Origin or Host, wrong CSRF, expired sessions and stale revisions. Assert that rejection produces no control mutation.

```rust
let invalid = br#"{"revision":1,"revision":2,"action":{"kind":"delete","id":7}}"#;
assert!(serde_json::from_slice::<Change>(invalid).is_err());
assert_eq!(mutation_count, 0);
```

- [ ] **Step 2.** Extend `Panel::get`, `read` and `respond`. Authenticate again after reading POST and use the existing bounded body, exact header and no-store handling. Send only the typed operation to the control socket. Reject invalid input with 400, invalid authorization with 403, stale state with 409 and unavailable service with 503. Do not retry a mutation after uncertain delivery.
- [ ] **Step 3.** Return the actual committed selection and forwarding availability separately from a recent handshake. Snapshot these without holding the operation lock across IPC. Enforce short control deadlines and a separate concurrency bound. Check the returned version and public fields. Preserve the existing CLI and panel endpoints, raw session response and CSP. Derive remaining lifetime from the existing authenticated session on the new endpoint.
- [ ] **Step 4.** Assert status and mutation responses contain no private material. Check lost replies, mismatched versions, unavailable readings, slow devices and recovery. Require the ordinary management suite and new endpoint tests to pass.

```bash
cargo test --locked -p proxy --test wireguard --test management
```

- [ ] **Step 5.** Commit `feat: manage gateway devices from authenticated local sessions`.

### Task 9. Issue a one-time profile and show device activity

**Closes R3, R6.** Operators need one usable QR or configuration file, visible device health and safe rekeying.

**Files**

Modify `scripts/outbound_proxy/web/{index.html,style.css,app.js}`, `crates/proxy/src/panel.rs` and `crates/xtask/src/browser.rs`. Create `scripts/outbound_proxy/web/{wireguard.js,qrcodegen.js}`, `docs/security/qr-encoder-license.txt` and `crates/xtask/tests/enrollment.rs`. Record provenance in `docs/security/rust-dependencies.md`.

**Interfaces**

Call the existing `request(path, data)` with the Task 8 contract. Define `async function deviceKeys()`, `function profile(secret, row, status)` and `function clearProfile()`. Use `row.ipv4`, `row.ipv6`, `status.dns`, `status.server_public` and `status.endpoint`. Serve both new scripts from the same origin.

- [ ] **Step 1.** Add a browser fixture for absent, disabled, stale and connected devices. Check that the same generated secret occurs in decoded QR bytes and file bytes only. Include hostile display text, an unsupported crypto implementation and session loss. Instrument only disposable fixtures and assert with booleans to avoid printing secrets.

```javascript
const pair = await crypto.subtle.generateKey({name: "X25519"}, true, ["deriveBits"]);
const publicBytes = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
const privateJwk = await crypto.subtle.exportKey("jwk", pair.privateKey);
const secret = privateJwk.d.replace(/-/g, "+").replace(/_/g, "/") + "=";
if (publicBytes.length !== 32 || atob(secret).length !== 32) throw new Error("Invalid key size");
```

- [ ] **Step 2.** Pin the reviewed local QR encoder by content hash, source revision and license. Preflight X25519, export, encoder and canvas before POST. Send only the Base64 public key and requested action metadata. Validate addresses and Base64 public material before inserting values into profile lines. Use an ASCII configuration, a fixed safe filename and local canvas. Compare the public key derived by a standard WireGuard client from the generated private bytes. Use no external requests, persistent browser store or pairing keys.

```javascript
const lines = [
  "[Interface]", "PrivateKey = " + secret,
  "Address = " + row.ipv4 + "/32, " + row.ipv6 + "/128", "DNS = " + status.dns,
  "", "[Peer]", "PublicKey = " + status.server_public,
  "Endpoint = " + status.endpoint, "AllowedIPs = 0.0.0.0/0, ::/0",
  "PersistentKeepalive = 25", ""
];
const bytes = lines.join("\n");
```

- [ ] **Step 3.** Place the card after forwarding status. Hide only for an absent installation. Show switch, route, forwarding, endpoint, addresses, device enabled state, handshake age and current peer RX/TX with reset information. Mark recent within three minutes. Refresh when visible and after changes. Use text nodes and keyboard-accessible actions. Confirm deletion and rekey by name. Disable stale edits and refresh on conflict or uncertain delivery.
- [ ] **Step 4.** Invalidate pending dialog work on close, navigation, expiry and session loss. Clear canvas and text, revoke the Blob URL, drop key references and prevent late responses from reopening a dialog. Explain that downloaded credentials survive until revocation. Test small and wide layouts, initial keyboard focus, escape, re-enable, expiry and errors. The local fixture must reject mismatched QR and file, stale display and leaked material. Task 14 exercises the full installed UI.

```bash
node --check scripts/outbound_proxy/web/wireguard.js
node --check scripts/outbound_proxy/web/app.js
cargo test --locked -p xtask --test enrollment
cargo test --locked -p proxy --test wireguard --test management
```

- [ ] **Step 5.** Commit `feat: enroll WireGuard devices once in the local panel`.

### Task 10. Select and render the optional Linux installation

**Closes R1, R5.** First installation, upgrade and removal must preserve proxy-only behavior and retain settings when an option is omitted.

**Files**

Modify `scripts/docker-proxy.sh`, `crates/installer/src/{lib,options,preflight,compose}.rs` and existing `Config` construction sites in installer sources and tests. Create `crates/installer/src/gateway.rs` and `crates/installer/tests/gateway.rs`. Extend `crates/xtask/tests/bootstrap.rs`.

**Interfaces**

Add `Config.gateway: Option<GatewayConfig>` with a Serde default and omission when absent. Define `GatewayConfig` with bind and endpoint IPv4 addresses, port, tunnel, transport network, deployment exclusions and expected public identity. Keep a distinct provisioning request until identity creation. Omit the identity from a first pending request only. Reject an active record without a verified public identity. Extend `Options::parse` and `Options::candidate` with the existing `DeployError` channel. Provide `fn overlay(config: &Config, owner: &str) -> Result<Value>` for verified service settings.

- [ ] **Step 1.** Test old JSON records and both original wrapper syntaxes. Exercise first install, retained upgrade, no-image reconfiguration, explicit removal, duplicate options and unsupported hosts. Check no mutation on refusal.

```rust
assert!(Options::parse(&["install", "--wireguard", "--no-wireguard"]).is_err());
assert!(Options::parse(&["reconfigure", "--wireguard", "--wg-bind", BIND,
                        "--wg-endpoint", ENDPOINT, "--wg-port", "51821"]).is_ok());
```

- [ ] **Step 2.** Extend shell help and argument validation with `--wireguard`, `--no-wireguard`, `--wg-bind`, `--wg-endpoint` and `--wg-port`. Default the port to 51821. Require both IPv4 values for first use. Check actual native Linux Engine, verified local address, valid public endpoint and matching UDP ports. Reject invalid values, unknown combinations, Desktop and occupied bindings except an exact verified current publisher. Warn on profile endpoint changes. Preserve existing PowerShell behavior.
- [ ] **Step 3.** Collect host IPv4 addresses and connected routes, including global networks, and inspect Docker networks through the existing runner. Check tunnel and bridge candidates against each other, existing VPN, host and Docker subnets. Reject incomplete evidence and conflicts. Supply identical exclusions to both services. Keep the gateway off ingress and client networks. Do not mount any host or management socket in it.
- [ ] **Step 4.** Render an optional overlay in the current project with the same immutable image, `gateway` entry point, 10003:10003, restart policy, read-only root, private tmpfs, no capabilities, no new privileges and only the selected UDP publication. Mount the dedicated state volume and both IPC paths with write access only for their listener. Preserve all existing proxy mounts, inventory settings and labels. Test the rendered model with and without the option and compare omitted settings with the old model.

```bash
sh -n scripts/docker-proxy.sh
cargo test --locked -p installer --test gateway --test policy
cargo test --locked -p xtask --test bootstrap
```

- [ ] **Step 5.** Commit `feat: select an isolated WireGuard service on Linux Engine`.

### Task 11. Protect provisioning, upgrade and rollback

**Closes R4, R5.** A crash or failed update must not restore a revoked key or leave an unverified UDP listener.

**Files**

Modify `crates/installer/src/{gateway,compose,deploy,journal,linux,backup,lib}.rs` and `crates/installer/tests/{gateway,recovery,archive_transport,policy}.rs`. Create `crates/installer/src/gateway_backup.rs`. Extend `crates/xtask/src/main.rs` for offline gateway snapshots.

**Interfaces**

Extend `Host::ownership`, service inspection, `deploy::execute` and `Journal` recovery. Provide `gateway_backup::snapshot(volume: &str, directory: &Path) -> installer::Result<()>` and `xtask snapshot-gateway VOLUME PRIVATE_DIRECTORY`. Keep the existing catalog snapshot entry point.

- [ ] **Step 1.** In the runner fixtures inject a second catalog writer, foreign service, wrong image, unexpected publisher, volume alias, changed UID and extra bridge member. Inject interruption at provisioning, backup, replacement, verification and journal finish. Check the exact call sequence and retained identity after recovery.

```rust
assert_eq!(restored_public, expected_public);
assert_eq!(restored_revision, latest_revision);
assert!(!active_keys.contains(&revoked_public));
assert_eq!(unexpected_udp_publishers, 0);
```

- [ ] **Step 2.** Replace the single-container assumption with exact role, owner, image, port, mount and network verification per layout. Still require the proxy alone on ingress. Verify local volumes and stopped writers. Provision an explicitly new volume offline using only the verified gateway binary, no network and the service UID. Save the expected public identity in a protected deployment record outside the volume. Keep that identity across removal and later reattachment. Refuse missing or mismatched state.
- [ ] **Step 3.** Extend the private pending record to cover both layouts and the provisioning phase. Check and save previous settings and verified image before interruption. Stop both affected writers under maintenance controls. Independently archive and verify the stopped catalog and gateway state with restrictive ownership, allowed members, source digests and durable sync. Refuse links, active writers, incomplete archives and uncertain journal state.
- [ ] **Step 4.** Reconcile pending work before boot restoration or a new operation. Restart from current volumes. Verify persisted device flags and server identity without recording the keys. On application rollback keep current state, remove only the owned extra publisher and preserve the private volume. Reject incompatible prior binaries. Prove disabled and revoked state after reboot and rollback. Ensure status, remove, no-image reconfiguration and recovery work in either layout. Test failures before and after the journal commit.

```bash
cargo test --locked -p installer --lib --test gateway --test recovery --test archive_transport --test policy
```

- [ ] **Step 5.** Commit `feat: recover gateway deployments without reverting peer revocations`.

### Task 12. Package and verify both services

**Closes R1, R3, R5, R6.** Both CPU architectures must contain the reviewed executable, UI assets and correct directory permissions without adding a privileged startup helper.

**Files**

Modify `crates/xtask/src/{package,oci}.rs`, `crates/xtask/tests/oci.rs`, `crates/xtask/tests/fixtures/qualification.rs`, `scripts/installer.sha256` and `docs/image-channels.md`. Check `Dockerfile`, `.dockerignore` and `.github/workflows/qualify-image.sh` against the runtime tar contract. Keep the proxy entry point.

**Interfaces**

Extend the existing `xtask installers --candidate`, `installers`, `image` and `verify-oci ARCHIVE LAYOUT REVISION` commands. Keep manifests, OCI digests, local IDs and revision distinct.

- [ ] **Step 1.** Prepare OCI fixtures with a missing gateway, wrong architecture, omitted or modified QR script, missing notices, wrong directory group, writable assets, extra layer or embedded secret. Require rejection before transport.

```rust
assert!(xtask::oci::verify(&bad_archive, &new_layout, &revision).is_err());
assert!(!new_layout.join("index.json").exists());
```

- [ ] **Step 2.** Add `gateway` to the Linux release builds. Package `/usr/local/bin/gateway`, both scripts and required notices. Pre-create `/var/lib/outbound-gateway` as 10003:10003 mode 0700 and the two IPC directories with the exact owner, peer GID and setgid permissions from Task 2. Verify named-volume initialization from the image. Include only required files. Verify installed web bytes against the reviewed checkout. Inspect the UID, GID and mode independently for every directory.
- [ ] **Step 3.** Follow the two isolated offline builders in `docs/image-channels.md`. Set `OP_REVISION` to the reviewed complete source commit. Build all five installer candidates in independently populated Cargo homes. Compare payload bytes and manifests. Reject any unexplained difference. Update trusted pins only from matching reviewed outputs. Never generate pins inside the verification path.

```bash
cargo test --locked -p xtask --test oci --test bootstrap
cargo run --offline --locked -p xtask -- installers --candidate
(cd dist/installers && sha256sum --strict --check ../installer.sha256)
```

- [ ] **Step 4.** Require five successful digest checks in both builders. In the linked verifier tests check rejection of corrupted inputs, unchanged default user and proxy entry point, service binaries and assets on both platforms. Repeat production verification on the final candidate in Task 14.
- [ ] **Step 5.** Commit `build: package and verify the optional gateway and panel assets`.

### Task 13. Build repeatable acceptance checks with two real peers

**Closes R2–R6.** Prove the route, isolation and recovery from actual client and destination observations.

**Files**

Create `crates/xtask/src/{gateway,gateway_lab}.rs`, `crates/xtask/tests/gateway.rs` and `crates/xtask/fixtures/site-gateway.yaml`. Modify `crates/xtask/src/{lib,main,browser,rehearsal,smoke}.rs` and `docs/container-acceptance.md`. Reuse `crates/xtask/fixtures/site-compose.yaml`.

**Interfaces**

Provide `xtask gateway LAYOUT PHASE` for `connect`, `recover`, `resume`, `site` and `site-resume` on disposable native Linux AMD64 guests. Bind redacted evidence to revision, index digest, actual image ID, phase, probe counts and test peer IDs. Reject missing or unrelated checkpoints. Provision WireGuard tools, a local QR decoder and packet observation in the guests only.

- [ ] **Step 1.** Extend the existing marker, clean-daemon and exact-image checks. Feed the evidence reader an empty run, a mocked handshake, a live direct-egress counter, stale revision, missing negative controls and a leaked disposable key. Require rejection. Check that the argument parser refuses unknown phases and non-lab hosts before mutation.

```rust
assert_eq!(authenticated_clients, 2);
assert!(ordinary_exit == first_exit && first_exit != second_exit);
assert_eq!((direct_tcp, direct_dns, direct_ipv6, protected_successes), (0, 0, 0, 0));
assert_eq!((revoked_successes, survivor_failures, secret_matches), (0, 0, 0));
```

- [ ] **Step 2.** Use two independent kernel WireGuard clients in isolated Linux namespaces or guests. Keep outer UDP reachability separate. Add devices through the local browser. Decode the QR locally, compare bytes with the downloaded file and verify public-key correspondence. Import the profile with a standard client. Keep temporary profile files private and remove them on every exit. Never print keys or full client configuration.
- [ ] **Step 3.** Use observable HTTPS upstreams with distinct origin identities, verified test trust, a controlled inner DNS responder and live allowed and denied targets. Use synthetic public IPs confined to an isolated test network behind the upstream. Capture transport metadata at both containers and upstreams. Verify the observer detects a controlled positive event before trusting zero counts. Distinguish upstream setup and health traffic from client questions. Exercise HTTP, HTTPS, allowed non-HTTP TCP, denied CONNECT, invalid certificates, UDP DNS, TCP DNS and truncation.
- [ ] **Step 4.** With the same profile test manual cutover, failed selection, failover on and off, forwarding off, upstream outage, IPC loss and reconnect. Verify the observed origin for every replacement. Exercise IPv6, QUIC, external DNS, altered routes, spoofing, peers, host public and LAN addresses, panel and Docker services. Verify positive reachability of each target independently. Keep the second device active across disable, enable, rekey and delete of the first device. Check handshake age, both counters and queued work after revocation.
- [ ] **Step 5.** Use the site fixture for upgrade from the existing Rust image. Exercise port and subnet conflicts, backup refusal, loss of a writer, pending journal, application rollback, both service restarts and guest reboot. Persist a private checkpoint and exit 75 only for a planned guest reboot. Resume with the same client profiles and verify flags, revoked keys and stable identity. Collect latency and bytes per second for the same payload, origin and upstream through both paths. Preserve evidence of actual workloads without packet contents. Also reject devices with missing, extra or invalid profile fields. Verify standard syntax for Android, iOS, Windows, macOS and Linux. Record actual client platforms separately from syntax compatibility.
- [ ] **Step 6.** Require negative evidence tests to pass, complete phase definitions and a documented disposable setup. Ensure the helper cannot run on MiniPC. Commit `test: exercise WireGuard enrollment routing isolation and recovery`.

```bash
cargo test --locked -p xtask --test gateway --test enrollment --test rehearsal
```

### Task 14. Qualify an immutable release in isolation

**Closes R1–R6.** Obtain reproducible build and network evidence for the exact release before touching MiniPC.

**Files**

Read `docs/{image-channels,container-acceptance}.md`, `.github/workflows/pr-image.yml` and `scripts/installer.sha256`. Keep generated `dist/` and private lab evidence outside Git. Record only redacted results in the ledger.

**Interfaces**

Use the Task 12 verifier and Task 13 driver. Supply the actual full source revision as `OP_REVISION` and verified OCI index identity as `OP_INDEX_DIGEST`. Require Linux AMD64 runtime evidence and static Linux ARM64 verification. Identify untested client operating systems explicitly.

- [ ] **Step 1.** Freeze the clean reviewed candidate. Confirm all focused checks first. Run the workspace suite once for this stable fingerprint. Require exit 0, reviewed licenses, no unaccepted advisories, clean formatting, no compiler warnings, and no retired runtime.

```bash
git status --porcelain
git rev-parse HEAD
cargo fmt --all -- --check
cargo clippy --workspace --locked --all-targets -- -D warnings
cargo test --workspace --locked
cargo run --locked -p xtask -- check-retirement
cargo audit -D warnings
cargo deny --locked check
```

- [ ] **Step 2.** Verify installer hashes in both independent builders under the pinned environment of Task 12. Compare all five payloads. In one builder create a fresh OCI archive and verify into an unused layout. Inspect both platforms, paths, build ID, architecture, rootfs and public assets. Record archive digest, index, platform manifests and configurations. Reject missing verification before import.

```bash
cargo run --offline --locked -p xtask -- installers
(cd dist/installers && sha256sum --strict --check /src/scripts/installer.sha256)
cargo run --offline --locked -p xtask -- image
target/debug/xtask verify-oci dist/image.oci.tar dist/layout "$OP_REVISION"
sha256sum dist/image.oci.tar
```

- [ ] **Step 3.** In separate clean KVM guests with the documented marker and local Docker Engine, run ordinary smoke, then the two gateway scenarios. Verify the loaded AMD64 identity before exercising the panel. Keep these guests disconnected from production networks. Require smoke and connect to exit 0. Require recover to return 75 with a matching private checkpoint. Abort on any other status.

```bash
target/debug/xtask smoke dist/layout
target/debug/xtask gateway dist/layout connect
target/debug/xtask gateway dist/layout recover
```

- [ ] **Step 4.** Reboot only the disposable recovery guest after checking its checkpoint. Reuse its exact image, binary, layout and clients. Require exit 0, a valid original profile, identical public server identity and zero access with disabled or superseded keys.

```bash
target/debug/xtask gateway dist/layout resume
```

- [ ] **Step 5.** Review the Task 13 observations against all rows of R6. Require two actual handshakes, browser enrollment equivalence, real stream transfer and route-specific origins, observation controls, zero bypass, zero secrets and unchanged existing paths in all three modes. Record comparable throughput and latency, including units and sample count. Separately verify an actual internet exit through a controlled HTTPS upstream on a test network with internet access. Check the same HTTPS origin through an ordinary proxied request. Record the observed exit and ensure direct traffic from the VPN path remains absent. Do not equate an isolated origin with internet reachability. If inputs change, invalidate affected evidence and qualify the replacement before deployment.

### Task 15. Rehearse site replacement and review the integration

**Closes R4–R6.** Prove the existing site can recover without changing the old VPN, boot rules, catalog or client network.

**Files**

Use `crates/xtask/fixtures/{site-compose,site-gateway}.yaml`, `docs/legacy-minipc.md` and the verified release. Retain the rehearsal record outside the working tree.

**Interfaces**

Use the Task 13 site phases and a separate isolated peer. Keep the previous Rust release as the baseline. Its qualified code revision is `98fa81269f7f4fd9165040ca21d1197e35d00586`. Verify its image ID and real site identity independently.

- [ ] **Step 1.** Recreate the current managed layout with a private synthetic catalog, inventory, ingress, host, permitted LAN, denied routed peer and attached client. Install an unrelated UDP listener on 51820 as a preservation control. Exercise the exact owned override, candidate image and maintenance sequence in the disposable site. Follow the temporary IP and bridge deny, boot interruption and restoration checks from `docs/legacy-minipc.md`. Keep the old image and stopped-volume snapshot independently verified. Check that the ordinary Compose invocation after restart includes the override.
- [ ] **Step 2.** Test refusal before replacement, interruption during replacement, activation, rollback to the Rust proxy and reattachment of current device state. Confirm no stale publisher, restored proxy access, working inventory and absence of restored revoked keys. Require the site phase to stop with exit 75 and its own protected checkpoint.

```bash
target/debug/xtask gateway dist/layout site
```

- [ ] **Step 3.** Reboot only this disposable site guest and check the matching continuation. Require exit 0, restored access controls, unchanged 51820, preserved identity, operational enabled gateway and no unauthorized path.

```bash
target/debug/xtask gateway dist/layout site-resume
```

- [ ] **Step 4.** Obtain independent final integration review of the diff, negative controls and recovery evidence. Include IPC authentication, cancellation, key lifecycle, DNS, UI secrets, installation, image verification and production compatibility. Require no unresolved blocking issues. Reproduce and correct confirmed findings in their owning tasks. Repeat affected checks on the final candidate. Record the review against its exact revision.
- [ ] **Step 5.** **HUMAN CHECKPOINT**. Confirm that the rehearsed controls are authorized for the site. The baseline runbook uses a temporary deny during replacement. If it requires a live firewall change outside existing permission, request explicit authorization for that scoped change before deployment. Never weaken the controls to proceed. Use authorized LAN checks only. Verify a second machine can perform them before taking the site lock.

### Task 16. Deploy and activate the verified gateway on MiniPC

**Closes R3–R6.** Deliver the panel and operational single-profile connection on the requested host. The parent performs every production change.

**Files**

Inspect `/opt/minipc-outbound-proxy/compose.yaml` and the protected site environment. Add only a verified site-owned `compose.override.yaml` and protected identity and recovery records. Never overwrite an unrelated override or previous backup. Keep the original Compose file, environment bytes, rules, units, project and external catalog intact.

**Interfaces**

Use the existing deployment owner and the verified Docker Compose plugin for project `minipc-outbound`. Use the reviewed local AMD64 image and the existing loopback session API. Publish `LAN_IP:51821/udp` and set `PUBLIC_IP:51821` in profiles after verifying that endpoint. Reserve `10.83.0.1` for virtual DNS. Recheck the private transport subnet and `10.83.0.0/24`. Keep the existing VPN on 51820.

- [ ] **Step 1.** Recheck the locked site, boot policy, existing deployment owner, previous running and rendered IDs, inventory, sole writer, upstream health, ports, public endpoint, routes, available disk and authorized peers. Verify a positive proxy request, CONNECT with HTTP 200, panel locally and denial remotely while listeners are live. Check existing Docker clients and excluded routed paths. Use a LAN peer only within its authorization for HTTP, CONNECT and panel denial. If that authorization does not cover this release, use an independently available permitted client or obtain scoped permission. Stop before service changes on drift or failed baseline. Keep raw status private.

```bash
cd /opt/minipc-outbound-proxy
sudo -n -H /usr/bin/docker compose config --images
sudo -n -H /usr/bin/docker inspect --format '{{.Image}} {{.State.Running}}' minipc-outbound-proxy-1
curl -q -fsS --max-time 15 --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18890/
curl -q -fsS --max-time 15 --noproxy "" --proxy http://127.0.0.1:18888 -o /dev/null -w '%{http_code}\n' http://example.com/
curl -q -fsS --max-time 15 --noproxy "" --proxy http://127.0.0.1:18888 -o /dev/null -w '%{http_connect} %{http_code}\n' https://example.com/
```

- [ ] **Step 2.** Transfer the qualified AMD64 image privately and compare its full local ID, label and architecture. Preserve the previous verified image, exact files, metadata and pending record under the site lock. Stage rollback before interruption. Apply only authorized rehearsed maintenance controls. Verify their effective coverage. Stop affected writers, verify none remains and take independent offline snapshots using the reviewed commands in Tasks 11–12 and the site runbook. Check digests and private permissions. Never replace a service after an unverified snapshot.
- [ ] **Step 3.** Provision a fresh identity only for new empty gateway storage. Preserve the public expectation in the protected override. Set the exact local image ID and matching proxy `OP_IMAGE` in that override. Validate both merged services, all mounts and only the intended ports. Use the already verified plugin without pulling or building. Confirm the gateway starts disabled, no handshake succeeds, and the old forwarding, inventory, session and management checks still pass locally.

```bash
sudo -n -H /usr/bin/docker compose config --quiet
sudo -n -H /usr/bin/docker compose config --services
sudo -n -H /usr/bin/docker compose up -d --no-deps --pull never proxy gateway
sudo -n -H /usr/bin/docker compose ps --services --status running
```

- [ ] **Step 4.** Enable through the local panel. Enroll a temporary real client in an isolated environment. Verify the profile uses the approved external address. For LAN verification change only the disposable copy's endpoint to the MiniPC LAN address. From that client use no application proxy. Verify DNS, HTTPS, selected public internet exit against an ordinary proxied control, peer statistics, WAN endpoint exclusion, management denial and absence of direct traffic. Delete the test peer and verify old credentials fail. Clear disposable keys, profiles and sessions.
- [ ] **Step 5.** Restore the verified normal access policy. Repeat the site baseline probes from Step 1 and compare network membership, boot policy, catalog, upstream, 51820 and 51821. Confirm the saved enabled state and no leftover test devices. Leave the new VPN enabled on success. Clear pending state only after validation. If authorized forwarding and an external client are available, verify a fresh remote handshake and internet exit using the unmodified profile. Otherwise record WAN access as unverified. Report the exact router dependency UDP 51821 to `LAN_IP:51821`. Do not modify the router or reboot MiniPC.
- [ ] **Step 6.** On any deployment failure restore maintenance isolation, stop and remove only the owned gateway publisher, restore prior settings and restart the previous local proxy image with the current catalog. Verify the previous identity and Step 1 access checks before reopening. Preserve current gateway state for recovery. Never restore older peers automatically. Keep the pending record on incomplete recovery. Report unsuccessful delivery even if rollback succeeds.

### Task 17. Publish verified operating guidance and reconcile the result

**Closes R1–R6.** Give the operator a procedure that matches measured behavior and distinguish missing evidence from successful delivery.

**Files**

Modify `README.md`, `docs/{container-install,operations,legacy-minipc,container-acceptance,image-channels}.md` and `docs/security/rust-dependencies.md` where the verified behavior changes their instructions. Use the bound wiki and existing task page. Update only the plan review metadata allowed by the result procedure.

**Interfaces**

Use `git-workflow` and `check-chain result` with the reviewed plan and Rust baseline `40228b9e2eb634444783f0d73a804de208db680b`. Preserve the selected PR target and all publication limits.

- [ ] **Step 1.** Document installation, activation, local panel actions, lost-file recovery, traffic limits, Cloudflare DNS, router dependency, endpoint changes, safe upgrades, private backups, application rollback and failure recovery. Record release identities, isolation observations, performance figures and tested environments with redacted evidence. Distinguish the existing Rust release, candidate, installed version and WAN test. Validate links and diff, then commit `docs: record WireGuard operations and verified delivery`.

```bash
git diff --check
git diff --stat 40228b9e2eb634444783f0d73a804de208db680b HEAD
cargo run --locked -p xtask -- check-retirement
```

- [ ] **Step 2.** Update the corresponding current architecture, installation, operations, site and acceptance wiki pages. Record the new observable scenarios with tests and valid selectors. Compare current source and graph availability, preserve unavailable binding evidence and lint the touched pages. Recover pending ledger events before claiming durable completion.
- [ ] **Step 3.** Compare all 17 tasks, design requirements and intent criteria with the exact source diff, test and build fingerprints, review and delivery evidence. Run the guarded repository sweep through `git-workflow` and preserve unverified tips. Require an empty spool, current task evidence and clean task lint before closure. Report failed checks, pending approvals, external verification, untested platforms and publication separately. Do not claim completion on missing required evidence.
