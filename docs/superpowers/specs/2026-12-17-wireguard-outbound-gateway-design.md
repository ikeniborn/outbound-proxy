---
topic: wireguard-outbound-gateway
chain:
  intent: docs/superpowers/intents/2026-12-16-wireguard-outbound-gateway-intent.md
review:
  spec_hash: 'bde4bce78953e438'
  last_run: '2026-12-17'
  phases:
    structure: {status: passed}
    coverage: {status: passed}
    clarity: {status: passed}
    consistency: {status: passed}
  findings: []
---
# WireGuard gateway for Outbound Proxy

**Date:** 2026-12-17

**Status:** Proposed for approval.

The [approved intent](../intents/2026-12-16-wireguard-outbound-gateway-intent.md) defines the remote access contract.
Use the [Rust Docker edition](2026-12-16-outbound-proxy-rust-rewrite-design.md) at `40228b9` as the implementation baseline.
Its deployed code comes from `98fa812`. The references to Tinyproxy and stunnel in the earlier context are historical.
Keep one shared Cargo workspace, one catalog owner and one upstream choice.

A user imports a single profile into WireGuard. Applications use their normal network settings.
The gateway accepts authenticated packets, terminates supported TCP flows and sends them to the selected HTTPS proxy through Outbound Proxy.
The user's device needs no HTTP proxy configuration.

## R1. Separate the gateway from the proxy

On Linux Docker Engine, offer an optional second Compose service named `gateway` during installation and upgrade.
Keep the existing single-service installation by default. Preserve proxy-only operation on Linux, Windows and macOS.
Build both services into the same verified multi-platform image. Override only the gateway entry point.
The existing proxy remains the only member of the management ingress network.

| Owner | Responsibility | Access |
|---|---|---|
| Rust proxy | Local panel, authenticated device actions, route admission, destination checks, upstream TLS, CONNECT, protected DNS and failover | Existing catalog, two private socket directories and existing network interfaces |
| Rust gateway | WireGuard UDP endpoint, peer state, virtual IP processing, per-device traffic and revocation | Its own network, private state volume and two private socket directories |
| Inventory helper | Existing optional Docker client membership projection | Existing restricted interface to the daemon. No VPN permissions |
| Browser | Device key generation, profile assembly, QR display and file download | Existing local panel session |

Use a dedicated bridge for the WireGuard transport. Publish only one IPv4 UDP binding on the selected host address.
Keep the gateway off the ingress bridge and the Docker client bridge. Do not mount the catalog, CLI socket, host network namespace, TUN device or Docker socket.
Use an unprivileged gateway UID distinct from the service and inventory UIDs, a read-only root, private temporary space, no capabilities and no new privileges.
Keep the proxy's existing identity separation. No host routing, IP forwarding, VPN masquerading or privileged container is required for inner packets.

Use [GotaTun](https://github.com/mullvad/gotatun) in userspace with in-memory IP transport and [smoltcp](https://github.com/smoltcp-rs/smoltcp) directly.
The server uses a UDP socket for WireGuard transport only. Decrypted traffic enters bounded in-memory queues.
Use a TCP socket set with bounded buffers, admission limits and backpressure. Exclude the adapter that logs malformed payloads and uses unbounded queues.
Use the pinned Rust toolchain. Review versions, features, licenses, cryptographic provider and advisories for the complete resolved graph.
Keep the gateway's compiler requirement explicit. Record the review before adopting dependencies. Do not implement custom cryptography.

### Private service interfaces

Use two filesystem Unix stream sockets in separate named volumes. The listener owns its directory.
Mount each directory read-only in the connecting container. Set directory and socket permissions for the two services only.
Check ownership, file type and Linux peer credentials in both directions. Only the owner may remove a stale socket after acquiring exclusive ownership.
Reject symlinks, foreign sockets, unknown operations, oversized messages and unsupported protocol versions.
Use bounded requests, one request per connection and finite setup deadlines. Never send private keys, passwords or arbitrary upstream headers over these sockets.

- The gateway listens for control requests from the proxy. Permit only status, gateway enable or disable and the device actions in R3.
- The proxy listens for data requests from the gateway. Permit only a public IPv4 TCP destination and port, or a bounded DNS message.
  For TCP, acknowledge a successful upstream tunnel before relaying bytes. Keep tunnel bytes separate from the control frame.
- Use explicit message types and a length prefix. Carry protocol version and device identity on the data path. Reject mismatched framing before making any upstream request.
- Exclude generic HTTP forwarding, filesystem operations, arbitrary host connections and the existing CLI dispatcher from both interfaces.

Check that the gateway has enabled the current peer instance before admitting a stream or DNS query.
Closing a peer cancels its pending and established work on both sides, including a pending TLS connection.
Do not hold the catalog lock while waiting for the gateway. A failed or slow gateway must not block proxy operations.

The local sockets avoid a shared IP listener between the two services. A network bridge would require an additional address and peer policy.
Running both roles inside the proxy would let the public packet handler share the process that owns upstream credentials.
The additional service instead requires explicit recovery for socket loss and version mismatch.

## R2. Route VPN traffic and protect DNS

Give each active peer exactly one assigned IPv4 source address. Check the source against WireGuard's authenticated peer mapping.
Reject spoofed sources and malformed, fragmented or unsupported packets before allocating connection state.
Check the inner destination independently at the gateway and the proxy. Never install an inner route into a host or container forwarding table.

| Inner destination | Action |
|---|---|
| Gateway virtual DNS address, UDP or TCP port 53 | Handle bounded DNS messages through the protected resolver below. Reject all other services on this address. |
| Public unicast IPv4 TCP | Request CONNECT to the numeric destination and port under the selected route. Reject port zero and external plaintext DNS on port 53. |
| Host, public VPN endpoint, LAN, Docker, peer, private, loopback, link-local, multicast, broadcast, reserved or other non-public addresses | Deny before CONNECT. Include host addresses and locally routed subnets even if globally numbered. |
| IPv6, other UDP including QUIC, ICMP and other protocols | Drop. Provide no direct forwarding or host DNS fallback. |

Recognize the single virtual DNS service first. Apply all exclusions before the public TCP rule.
Use the [IANA special-purpose registry](https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml) and explicit deployment exclusions.
Collect host addresses and connected subnets during provisioning. Supply the same exclusions to both services and check them again on reconfiguration.
Require an unambiguous IPv4 endpoint for this release. Keep endpoint access for the outer WireGuard connection separate from tunneled application traffic.
Use only the original numeric address in CONNECT. Never accept a client-supplied hostname or proxy headers in the gateway request.
Encrypted application protocols over allowed public TCP still follow the upstream. The gateway does not inspect application TLS.

### Route lifetime and failure handling

Integrate VPN admissions into the existing Rust route owner in `crates/proxy/src/runtime.rs`.
Use the committed active entry and the existing verified TLS transport, authentication and CONNECT response handling.
Give VPN requests their own bounded allowance so disabled Docker client access never disables VPN and VPN load cannot occupy all ordinary listener slots.
Reuse the existing 15-second setup and 600-second idle limits for tunnels. Preserve half-close and buffered data after successful CONNECT.
Reject refused tunnels, invalid certificates, host mismatches, timeouts and malformed responses. Do not replay an interrupted application request.

1. Pause new VPN admissions while a route is being prepared or recovery cannot verify the current state.
2. On rejected selection, retain the previous committed route. On cutover, cancel its VPN streams and DNS connections before accepting work on the replacement.
3. On stop, loss of a usable route or disconnected data socket, refuse affected traffic. Close stale streams. Do not create a direct socket to the destination.
4. Resume new requests only through the available committed route. Leave the existing automatic failover setting, probes, ordering and schedule unchanged.
5. Keep device administration available when forwarding is off. A successful WireGuard handshake alone does not establish internet availability.

### DNS over HTTPS

The supplied profile sets the virtual gateway as its DNS server. Accept standard DNS wire queries over UDP and length-framed TCP.
Check message lengths and framing, bound concurrency and validate the response ID, question and response type.
Use DNS truncation and TCP retry for oversized UDP answers. Return a failure or drop an invalid request on error.

Within the route owner, establish a tunnel to `1.1.1.1:443` via the selected authenticated upstream.
Verify inner TLS for `cloudflare-dns.com`. Send [DNS wire-format POST requests](https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/make-api-requests/dns-wireformat/) to `/dns-query`.
Require HTTP 200 and `application/dns-message`. Disable redirects. Never resolve a client question through the host resolver.
Reuse verified HTTP/1.1 connections within the same active route. Invalidate them on failure, disable or route replacement.
A DNS answer does not authorize a destination. Apply the address policy to every subsequent TCP request.
The resolver sees the submitted DNS questions. Protect this path as part of the selected upstream, including during recovery.

## R3. Local panel and one-time enrollment

Add a WireGuard card immediately after the forwarding status on the existing local panel when the deployment includes the gateway.
Keep the existing panel language, keyboard navigation and responsive layout. Keep ordinary controls usable when the gateway is unavailable.
Show the gateway switch, effective state, endpoint, selected route and a distinct forwarding availability indicator.
Use the proxy's actual running, enabled and recovery state. Distinguish an unavailable route from an unverified destination.
Show stale or unavailable readings explicitly. Avoid claiming a working internet path from a recent handshake.

Display the device name, tunnel address, enabled state, latest successful handshake or never, and received and sent bytes from the gateway's perspective.
Read counters from the current WireGuard peer. Label them as current peer counters that can reset after restart or peer replacement.
Refresh while visible and after actions. Show disabled, never connected, recent handshake or last handshake time. Use a three-minute window for recent handshakes.
Provide add, disable, re-enable, replace key and delete actions. Confirm replacement and deletion by device name. Leave unrelated devices running.

Use authenticated `GET /api/wireguard` for status and `POST /api/wireguard` for mutations.
Require the existing exact Host, session cookie and CSRF checks. Require the exact Origin, bounded JSON and strict fields for POST.
Keep credentials out of URLs. Use fixed errors, no-store responses and the existing Content Security Policy.
Keep `/api/state`, `/api/health`, `/api/action`, CLI output and the ordinary session contract compatible.
An absent installation must be distinguishable from a failed gateway. Return no secrets in status or diagnostics.
Use stable device identifiers and a revision precondition on mutations. Reject conflicting updates and duplicate names or public keys.
Return a distinct conflict response for stale edits. Refresh before allowing the operator to submit a new action.
Use plain text rendering for names. Reject blank names, controls, line breaks and overlong input. Never interpolate a display name into profile directives or a filesystem path.

### Profile issuance

1. On add or confirmed replacement, verify browser support for [Web Crypto X25519](https://developer.chrome.com/release-notes/133) and local QR rendering before making any change.
2. Generate a fresh private and public key pair in browser memory. Use the standard 32-byte WireGuard key representation and Base64 encoding.
3. Send only the public key and required action metadata. The gateway commits the device record. Return its addresses, the server public key, public endpoint and virtual DNS address.
4. Assemble a single standard WireGuard profile locally. Render the same bytes as a QR code and a downloadable `.conf` in one dialog.
   Serve a reviewed, pinned QR encoder with the panel. Keep its license and include it in package and image verification. Use no external service or script.
5. On close, panel session expiry, navigation or session loss, clear the rendered QR, revoke the download URL and release private material.
   Do not use the legacy pairing key store, local storage, clipboard automation, telemetry or a server-side copy.
6. If delivery fails after a commit, refresh device state. Never retry a mutation automatically. Replace the key to issue a fresh profile.
   Explain that a downloaded file or captured QR remains a credential until revoked.

Use a unique tunnel IPv4 address with a host prefix, the gateway DNS address and one server peer.
Set `AllowedIPs = 0.0.0.0/0, ::/0` to capture both internet address families. Assign a unique private IPv6 host address to enable client IPv6 capture and discard IPv6 at the gateway.
Set `PersistentKeepalive = 25` for [NAT traversal](https://www.wireguard.com/quickstart/).
Keep the file importable by standard clients on Android, iOS, Windows, macOS and Linux. Include no scripts or application-specific proxy settings.
The gateway can enforce policy only on packets received through the tunnel. A disconnected client, local route override or application excluded by the operating system remains outside its control.

## R4. Identity, persistence and recovery

The gateway owns a separate private volume. Persist its server key, enabled flag, allocation state and ordered device records.
Each record contains a stable ID, display name, device public key, assigned addresses and enabled state.
Generate the server key once from operating system randomness through the reviewed WireGuard library.
Keep the private directory at mode 0700 and state at 0600 under the gateway UID. Never put secrets in environment variables, arguments or deployment labels.
Store neither client private keys nor upstream credentials. Keep persistent device state separate from transient handshakes and traffic counters.

Start a fresh installation disabled. The control socket is available while disabled. Do not accept WireGuard handshakes until enabled.
Allow initial identity creation only during explicit provisioning of a new, empty volume. Save the expected public identity outside the volume.
On later starts, reject missing, mismatched or invalid identity data. Never silently replace a lost server key.
Serialize writes under exclusive ownership. Reject unsafe paths, symlinks, malformed versions, invalid keys and duplicate assignments.
Use a private temporary file, file sync, atomic replacement and directory sync. On an uncertain write, reread and reconcile from durable state.
Report success only after durable and effective settings agree. On ambiguity, refuse traffic for the affected identity until recovery.
If identity or global policy cannot be established, keep the gateway closed and report the failure through the panel.

### Revocation and restart

- For disable, deletion or replacement, stop admission for the affected device before applying the change.
  Remove its WireGuard session, close its TCP and DNS work and discard queued packets and replies. Recheck peer ownership when accepting and delivering packets.
- Bind pending work to the peer instance. Avoid reassigning a retired address while earlier packets can still be queued.
  Use a fresh address for a replacement key when queued packets cannot be distinguished. Reject exhaustion without disturbing another peer.
- Re-enable an unchanged device with its original key and profile. Disabled devices stay disabled across gateway restarts.
  Delete removes the peer. Key replacement invalidates the old profile even after reboot. Other devices keep their existing sessions.
- Gateway disable closes all VPN sessions and stops WireGuard activity. Ordinary proxy traffic continues.
  Re-enable restores only enabled devices. Never change the proxy's forwarding preference through a VPN action.
- After an upgrade or reboot, load the same server identity and verified persisted state. Resume an enabled gateway automatically.
  Reconnect to the private service interfaces after a sibling restart. Never treat missing control or forwarding services as permission for direct traffic.
  Fail closed on incompatible protocols. Preserve the local panel, catalog and existing proxy listeners when the gateway alone fails.

## R5. Installation and delivery

### Linux deployment contract

Extend the existing host installer with `--wireguard`, `--wg-bind` for the local IPv4 address, `--wg-endpoint` for the public IPv4 address and `--wg-port` for UDP.
Require both addresses on first provisioning. Use matching external and local ports, defaulting to 51821. Reject conflicting options and occupied bindings.
Use `--no-wireguard` to remove the gateway service. Keep the saved peer records. Warn that changing the public endpoint requires updating client profiles.
Retain existing settings on upgrades that omit the option. Reject gateway provisioning on unsupported hosts before modifying the deployment.
Preserve existing wrappers, no-image reconfiguration, status, rollback and removal. Read older records lacking gateway settings as proxy-only.
Never create a gateway merely because the new binary exists. Removing it must preserve the private volume for recovery.

Use the same Compose project and immutable image for both services. Keep management ingress and existing client membership unchanged.
Check endpoint ownership, address validity, UDP availability, route overlap, storage type and ownership before service changes.
Treat template IP ranges as candidates. Recheck them against the deployment and reject any conflicting network before activation.
Verify the exact service identity, network membership, mounts and published ports for each owned service.
Exclude unrelated containers and do not weaken the existing sole-proxy check on the management bridge.

Extend the installer journal, boot checks, offline snapshots and rollback to cover both service layouts.
Before modifying an existing gateway, stop its writer and verify the private backup independently of the catalog.
Keep both volumes on normal rollback. Never restore an older device snapshot during application rollback because it could reactivate a revoked key.
Refuse incompatible state instead. Retain the previous verified image, owner, configuration and a private recovery record until final verification.
On interrupted installation, keep unverified access closed. Reconcile the pending operation before accepting a new one.
Ensure rollback from a two-service deployment cannot leave an orphan UDP publisher.

### MiniPC rollout

Use the [site procedure](../../legacy-minipc.md) as the proxy baseline. Extend it for this release.
Leave the standalone installer outside the site project. Keep the existing Compose file and add an owned Compose override for the gateway and private socket mounts.
Use the existing project `minipc-outbound`, deployment owner and the verified local Compose plugin.
Retain the original environment, file permissions, external catalog volume, client network, ingress rules, boot service and existing WireGuard interface.

| Resource | MiniPC setting |
|---|---|
| Proxy and management | Existing LAN and local proxy port 18888. Keep panel at `127.0.0.1:18890`. |
| Existing VPN | Leave UDP 51820 and its routes untouched. |
| New WireGuard | Publish `LAN_IP:51821/udp`. Use `PUBLIC_IP:51821` in the profile after confirming the public endpoint. |
| Address allocation | Site-specific Docker bridge with a /28 prefix and tunnel `10.83.0.0/24`. Reserve `10.83.0.1` for virtual DNS. |
| Router dependency | External use requires UDP 51821 forwarded to the MiniPC. Never publish the TCP proxy or panel to solve remote access. |

1. Require the isolated checks and independent review in R6 on the exact candidate. Check the deployed owner, running ID, rollback image, clients, policy, route and non-overlapping addresses again.
2. Under the site lock, preserve current files and private recovery material. Prepare recovery before interrupting traffic.
   Use only authorized maintenance controls. Verify the stopped writers and take offline backups before replacing services.
3. Stage the verified local image and dedicated override. Render and check both services before starting them.
   Check the initial disabled gateway, local panel, absence of unintended handshakes and unchanged proxy behavior.
4. The user selected activation on MiniPC. Enable the gateway through the local panel after local verification.
   Verify the UDP binding, peer management and actual tunnel from an isolated client. For a LAN-only check, change just the disposable client's endpoint to the host LAN address.
   Remove temporary test peers and secret files. Verify their credentials no longer work.
5. Restore the verified normal access policy. Recheck the existing host, LAN and Docker clients, protected management and persisted gateway settings.
   Leave the gateway enabled on success. Clear pending state only after the required site checks succeed.
6. On failure, isolate the failed gateway, withdraw its UDP publication, restore prior settings and restart the previous proxy against the current catalog.
   Verify access and isolation before reopening. Preserve recovery evidence if restoration is incomplete.

Keep live firewall changes, router administration and PR or image publication subject to separate explicit authorization.
Do not reboot the production host to test recovery. Test from outside the LAN when the router path and a remote peer are available.
A local tunnel test proves the host path only. Report external reachability separately. Do not report a mobile connection without an external test.

## R6. Verification and acceptance

Use isolated Linux Docker Engine hosts with synthetic identities, controlled HTTPS proxies and observable destinations.
Run two independent real WireGuard clients in isolated Linux network namespaces or guests. Keep one client active while changing the other.
Use standard client software to exercise the generated keys and routing. Do not substitute a mocked handshake for an authenticated tunnel.

| Boundary | Required evidence |
|---|---|
| Packaging and installation | Locked Cargo tests and dependency review. Reproducible installer pins. Verified AMD64 and ARM64 OCI contents, gateway executable, panel assets and absence of secrets. Exercise Linux installation with and without the option and upgrade an existing proxy. Check unsupported-host rejection and ordinary platform contracts. |
| Enrollment | Use a browser to add named devices, read status and switch the gateway. Decode the QR locally and compare with the downloaded file. Check importability and test a real client without application proxy settings. Reject invalid sessions, cross-origin requests, duplicate fields and stale updates. |
| Secret handling | Check browser storage, API traffic, server volumes, backups, logs, errors and diagnostics with disposable test keys. No client secret retained by the application after the dialog closes. No server secret or upstream password in public results. |
| Forwarding | Verify the actual internet exit through the selected upstream. Compare with an ordinary proxied request to the same destination. Check HTTP, HTTPS, a permitted TCP application, refused CONNECT, invalid upstream trust and invalid resolver trust. |
| Routing and availability | Keep the same imported profile across manual selection, failed selection, configured failover and disable or restart. Verify the observed exit and stale-session cancellation. With failover off, never select another entry. |
| Isolation | Observe both transport interfaces and the controlled upstream. Require zero direct client TCP, DNS or IPv6 egress during normal use, switch, outage and recovery. Reject spoofed addresses, altered client routes, peer traffic, local or public host services, LAN, Docker, panel, QUIC and non-DNS UDP. Verify denials against live targets. |
| Devices | Match recent handshakes and both byte counters to traffic. Disable, enable, rekey and delete one peer while observing the other. Test existing and new flows, delayed packets and old keys across restart. Require zero successful revoked traffic and no interruption to the other peer. |
| Recovery | Exercise interrupted persistence, lost IPC, upgrade, host reboot, backup failure, port conflict, pending changes and rollback, including return to the proxy-only release. Verify server identity, disabled devices and revoked keys. Reconnect unchanged clients after reboot and upgrade. |
| Compatibility and cost | Repeat permitted and denied proxy paths with VPN absent, disabled and enabled. Check selection, health, failover, CLI, panel and Docker inventory. Measure latency and throughput for the same workload, destination and upstream through both paths. Record results without a performance threshold. |
| Delivery | Record revision, qualified OCI identity, local image IDs, before and after probes, private backup location and recovery outcome. Distinguish isolated, MiniPC, external and untested client-platform results. |

Block rollout on isolation failure, unverified recovery, a direct fallback, leaked secrets, unexpected privileges or an existing proxy regression.
Use an independent integration review for the deployment changes. Recheck affected behavior after fixes.
Update the installer, site, operations and acceptance documents and the corresponding wiki pages with verified behavior.
Use executable tests for new observable scenarios. Preserve existing behavior and record any unavailable graph or host evidence.

### Traceability to the approved intent

| Intent outcomes in order | Design | Acceptance observations |
|---|---|---|
| 1–2. Optional installation and switch | R1, R3, R5 | Single-service default, new disabled state, authorized activation and repeatable disable |
| 3–5. Enrollment, activity and individual control | R3, R4 | One-time profile, handshake and traffic counters, targeted revocation without collateral disruption |
| 6–8. One client, shared route and protected DNS | R1, R2, R3 | Real profile, verified origin, route change, failover, DNS, IPv6 and negative tests |
| 9. Persistence | R4, R5 | Reboot, upgrade, reconnect and rollback with the correct state |

All six health metrics apply to the scenarios above. Report any unmet completion criterion explicitly.
