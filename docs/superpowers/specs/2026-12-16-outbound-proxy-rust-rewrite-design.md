---
topic: outbound-proxy-rust-rewrite
chain:
  intent: docs/superpowers/intents/2026-12-16-outbound-proxy-rust-rewrite-intent.md
review:
  spec_hash: '66290ee615a15dfb'
  last_run: '2026-12-16'
  phases:
    structure: {status: passed}
    coverage: {status: passed}
    clarity: {status: passed}
    consistency: {status: passed}
  findings: []
---
# Outbound Proxy Docker edition in Rust

**Date:** 2026-12-16
**Status:** Proposed for approval.

The [approved intent](../intents/2026-12-16-outbound-proxy-rust-rewrite-intent.md) defines the first release.
The compatibility baseline is the Docker edition at `da8d281d48caf390423ad6db776f12a4c65eb51e`.
Use its shipped behavior, fixtures and operator documentation to compare both versions.
Treat previous images as external fixtures. Keep their historical runtimes inside those images.

## R1. Delivery and host access

Publish one GHCR image index for `linux/amd64` and `linux/arm64` through the existing release process.
Each image contains the service, container CLI, optional inventory helper and Rust installer payloads for all supported hosts.
Keep the existing browser assets, CA bundle, unprivileged ICMP support and tools required by documented offline recovery.
Exclude compilers, Cargo, Python, Tinyproxy, stunnel and test programs.
Retire native-only distribution, migration commands and new native service installation.
Leave existing native installations, recovery material and data untouched.

### Trusted installer bootstrap

Retain `scripts/docker-proxy.sh` and `scripts/docker-proxy.ps1` with the current syntax, validation, exit behavior and privilege model.
Support `install`, `reconfigure`, `status`, `rollback` and `remove`.
Preserve image, port, LAN, subnet, local-only, clients and inventory options, including their negative forms.
Use the reviewed checkout matching the release. Retain the current minimum Docker Engine and Compose versions. Operators need Docker and host administration tools without a language toolchain.

1. Pin each host installer SHA-256 in the reviewed checkout beside the wrappers. Never read the expected hash from the candidate image.
2. Build each installer from locked inputs with fixed toolchains, paths and build metadata. Exclude the pin file and image revision from installer inputs.
3. When installer inputs change, regenerate the pins for review. Require independent CI builds to match before delivery.
4. Require the operator's local Docker context with Linux containers. Resolve an approved repository tag once to its digest. Honor an explicit digest or full local ID.
5. For a local ID, verify the exact local image without a pull. Use the same immutable identity throughout the operation.
6. Use [Docker create](https://docs.docker.com/reference/cli/docker/container/create/) and [Docker cp](https://docs.docker.com/reference/cli/docker/container/cp/) on a stopped container without host resources.
7. Extract only the fixed host payload into private staging. Reject links, unexpected file types, unsafe ownership and hash mismatches before execution.
8. Pass the original arguments and resolved identity to the verified Rust installer. Remove staging resources on every exit.

The wrappers handle only bootstrap and argument transport. Use platform hash tools and fixed executable paths.
Keep a validated installer in private host storage for commands without an image argument.
Check its pin on every use. Keep the matching checkout and helper through rollback and removal.
On the first upgrade, bootstrap from the new image before stopping the old service.
Retain that verified image locally for isolated preflight utilities even when restoring an older image without those utilities.
A missing trusted helper or mismatched pin stops the operation before service changes.
Pinning authenticates the host tool only. Retain the operator trust decision for the selected release, channel or offline image. Verify its resolved identity before mounting the catalog.
Keep the bootstrap independent of network access for local IDs and cached recovery.

### Network boundaries

Retain Compose project `outbound-proxy`, service `proxy`, existing overlays, ownership labels, `OP_*` inputs and restart behavior.
Use one service by default. Keep the read-only root, private temporary storage, dropped capabilities and no-new-privileges policy.
Match management and forwarding by interface, destination and permitted peer addresses. Reject invalid or overlapping assignments before activation.

| Path | Policy |
|---|---|
| Local management | Publish `127.0.0.1:18890`. Bind management to its configured interface. Accept only configured single-host sources. |
| Host forwarding | Publish `127.0.0.1:18888` by default. Map the chosen host port to container port `18888`. Show the effective host port. |
| Default ingress | Keep the proxy alone on `outbound-proxy-ingress` at `172.29.240.2`. Test host gateway isolation before mounting secrets. |
| Docker clients | Require the deployment option and runtime preference. Use the distinct internal bridge at `172.29.241.2:18888` by default. Exclude management. |
| Linux LAN | Require a local IPv4 address and attached source subnet. Match the interface, original destination, port and source before nftables DNAT. Reject direct ingress bypass. |
| Windows LAN | Preserve the elevated Desktop workflow. Verify effective Defender allow and complementary block rules, adapter, publisher ownership and container isolation. |
| macOS LAN | Use Docker Desktop as the operator. Elevate only existing PF administration. Verify the managed anchor, active hook, interface and effective redirect. |

Keep LAN opt-in. Preserve foreign firewall state. Reject conflicting resources, routes, port bindings and ineffective filtering.
Use a Rust disposable listener and peer checks for preflight. Keep LAN closed until local verification and policy checks pass.
On Windows, stage a blocking rule before LAN binding. Release it only after verification. Withdraw the binding before removing protective rules.
On Linux, retain `outbound-proxy-lan.service` with a verified Rust boot helper under the deployment lock.
Retain the optional managed PF boot fragment on macOS and persistent Windows rules.
Verify reboot behavior per backend. Refuse LAN recovery on pending deployment, changed interfaces, invalid policy or an unverified enabled route.
Remove owned LAN resources on local-only operation or removal.

## R2. Workspace and management

Use a single Cargo workspace with one `Cargo.lock`.

| Package | Responsibility and boundary |
|---|---|
| `proxy` | Own forwarding, catalog transactions, scheduling, monitoring and the local panel. Build the `outbound-proxy` CLI as another binary. |
| `installer` | Own deployment, Compose invocation, host checks, boot recovery, backup and rollback. Run only on the host. |
| `inventory` | Inspect only the configured client network. Return the existing membership projection through private IPC. |
| `xtask` | Provide Rust verification, browser, installation, image and workload drivers for maintainers. Exclude this package from the shipped runtime. |

Review Tokio, hyper, axum, rustls, tokio-rustls, serde, clap, tracing and secret-handling libraries before adoption.
Record direct and transitive advisories, maintenance, cryptographic provider, root selection, build dependencies and enabled features.
Use established TLS and random-number implementations. Exclude dependencies that require Python or weaken privilege boundaries.

Only the optional inventory helper may access the Docker socket during normal service operation.
Require client access and explicit inventory opt-in. Read the fixed network name at startup, including `OP_INVENTORY_NETWORK`.
Keep the existing bootstrap identity separation and limited SETUID/SETGID exception confined to that overlay.
Retain service UID 10001 and helper UID 10002 for compatibility with the volume. Drop privileges before opening management or forwarding. Verify that the service cannot open the socket and the helper cannot read the catalog.
Report unavailable inventory on failure. Expose no general daemon API.

### Operator contract

Use one state owner for the panel, CLI and scheduler. Serialize their mutations under the same lock.
Connect the CLI through the private Unix socket at `/tmp/outbound-proxy/control.sock`.
Preserve JSON shapes, errors, exit codes, credential prompts and protected standard input.
Retain `status`, `list`, `enable`, `disable`, `recover`, `tick`, `ui`, `add`, `update`, `use`, `remove`, `check`, `docker` and `failover`.
Keep the `port` refusal directing operators to the host installer.
Preserve the selection on failed validation. Reject deletion of the selected entry.

Keep the HTML, CSS and JavaScript layout and local browser session without pairing.
Serve the panel while forwarding is off. Preserve `POST /api/session`, `GET /api/state`, `GET /api/health` and `POST /api/action`.
Check exact Host and POST Origin. Require one session cookie and one CSRF token for authenticated reads and actions.
Retain the 1800-second session lifetime and 256-session bound.
Retain the 16 KiB JSON limit, duplicate-key rejection, strict action fields, security headers and redacted errors.
Expose neither credentials nor shared last-check data in responses, diagnostics, telemetry or process arguments.

The second release may connect a separate WireGuard service to a restricted forwarding path.
Keep upstream selection, credentials and failover inside the proxy. Give the gateway no catalog, management or Docker socket access.
Defer gateway code, configuration and publication to the separate approved intent.

## R3. Forwarding, route changes and measurements

### HTTP and CONNECT

Use bounded asynchronous tasks with backpressure, a 100-connection limit per forwarding frontend and a 600-second idle timeout.
Bound headers, buffers and connection setup. Cancel work on disconnect or shutdown. Spawn no process per connection.
Stream large bodies and tunnel bytes in both directions. Preserve half-close behavior.

1. Enforce the listener policy before upstream work. Reject malformed or ambiguous framing before relaying a request.
2. Connect exclusively to the selected authenticated HTTPS proxy. Verify its chain and DNS identity against the configured CA roots with SNI.
3. Strip client proxy authorization and connection-specific fields. Construct fresh forwarding headers. Inject upstream credentials only on the verified TLS hop.
4. Send ordinary HTTP requests in absolute form. Preserve origin authorization, body framing and response semantics without forwarding proxy credentials to the origin.
5. For CONNECT, forward the target authority. Open the tunnel only after an upstream 2xx response. Preserve buffered tunnel bytes and end-to-end client TLS.
6. On refusal, timeout or TLS failure, fail the request without direct fallback or replay. Redact upstream and client secrets.

Use [HTTP semantics](https://www.rfc-editor.org/rfc/rfc9110) and [HTTP/1.1 framing](https://www.rfc-editor.org/rfc/rfc9112) for parsing and relay behavior.

### Selection and failover

A route probe requires CONNECT 200 and HTTPS 200 for `https://example.com/` within 15 seconds.
Use the same verified transport and forwarding behavior for candidate checks.
Verify `use` and `enable` before activation. Verify changes to active credentials and Docker access while forwarding is enabled.
The CLI `check` verifies a named candidate without changing selection.

Run automatic failover only when forwarding and failover are enabled.
Preserve the configured interval, initially 60 seconds. Probe the active forwarding path.
On failure, wait three seconds and retry once. After two failures, test the other entries in catalog order.
Choose the first verified candidate. Retain the current route if none passes or activation fails.
Keep a working alternate selected until manual selection or another failure.

Tie every probe to the source generation. Discard stale results after concurrent changes.
After candidate verification, pause admissions and prepare the new route under the transaction in R4.
At successful cutover, terminate sessions on the prior route and resume admissions on the committed route immediately.
Never replay an interrupted request. A schedule-only change preserves running sessions.

### Panel measurements

Keep per-entry measurements in memory. Measure on startup, addition, credential change and hourly while the service runs.
Continue with forwarding disabled and the browser closed.
A manual check refreshes one row or all rows without shifting the next hourly deadline.
Discard removed or changed entries and stale completions. Preserve row order, checking state, missing values, errors and millisecond units.

| Signal | Measurement |
|---|---|
| TCP | Measure socket connection time without DNS or TLS. |
| CONNECT | Time the authenticated request for `example.com:443` through receipt of headers after verified TLS. A 2xx response indicates availability. |
| ICMP | Report echo round-trip time, timeout or missing data independently. Use unprivileged ping support. |

Keep the five-second per-address TCP and CONNECT measurement limits and three-second ping limit.
Only CONNECT determines panel availability. Measurement never changes selection or triggers failover.

## R4. Catalog integrity and deployment recovery

### Catalog commit point

Preserve `outbound-proxy-catalog` at `/var/lib/outbound-proxy` and the configured volume on custom installations.
Keep `generation-<32 lowercase hexadecimal digits>/state.json` and the JSON string pointer `current`.
Retain ordered `upstreams` entries with `name` and `uri`, plus `selected`, `port`, `enabled`, `docker`, `failover` and `interval`.
Preserve URI encoding, default HTTPS port 443, duplicate checks, reserved ports and conditional validation.
Initialize defaults only for fresh storage. Preserve unrelated historical files.

Use the existing exclusive lock, private ownership, directory mode 0700 and file mode 0600.
Reject symlinks, unsafe links, wrong owners and invalid state. Fail closed on ambiguous or corrupt recovery data.
Write temporary files in the destination directory. Sync file contents, rename atomically and sync the directory.

1. Validate and stage a complete generation. For a runtime effect, persist `pending` with `previous`, `candidate` and `effect`.
2. Apply the prepared `forwarding` or `schedule` effect with conflicting admissions blocked. Commit by replacing `current`.
3. On interruption or uncertain sync, reread `current`. Reconcile only the referenced generation and effect before admitting traffic.
4. Keep recovery pending on failure. Allow an explicit disable of a broken route from a valid committed state.
5. Clear the transaction after reconciliation. Prune only obsolete generations with no live references.

### Host transaction and backup

Keep the existing per-platform `deployment.json` paths and representations of `owner`, `active`, `previous` and `pending`.
Keep upstream credentials out of the deployment record. Lock host operations separately from catalog operations.
Report pending recovery through status. Recover an interrupted replacement before the next modifying operation.

1. Check resource ownership, immutable images, cached recovery inputs, ports, network policy and rendered Compose configuration.
2. Compare the previous CLI view and verify any running enabled route. Abort a failed preflight without changing the service.
3. Journal the proposed replacement. Withdraw LAN access. Stop catalog writers before taking an upgrade snapshot.
4. Mount the volume read-only in a network-isolated utility container from the verified release. Validate the offline archive against the committed generation and source files.
5. Keep one verified pre-upgrade backup outside the live volume in private host storage. Replace the previous backup atomically only after successful validation.
6. On backup failure, abort replacement and recover the original service. Keep the existing backup intact.
7. Start the selected image on the existing volume. Verify its identity, local session, CLI state, isolation and mapping. For enabled forwarding, require the route probe through the published host port.
8. Compare catalog content, ordering, selection, preferences and endpoints. Allow a selection change only with evidence of a valid automatic failover.
9. Restore the requested LAN policy after local checks. Verify effective rules and boot configuration. Commit the deployment record only after successful checks.

The catalog and backup contain readable credentials. Restrict access to the owning account and administrators with private POSIX modes or Windows ACLs.
Keep both out of logs, working trees and CI artifacts. Limit the offline interruption to snapshot, replacement and verification.
An application rollback reuses the latest live catalog, including edits committed after upgrade.
Restore the previous image and host settings on replacement failure. Verify them before reopening LAN.
If only upstream verification fails, retain isolated local management and keep LAN closed.
Stop an unsafe service if management isolation fails. Retain recovery evidence for retry.
Restore a backup only by explicit offline operator action after preserving the current volume and checking for newer changes.
Never restore a stale archive automatically. Retain the catalog across repeated removal and reinstall.

### MiniPC delivery

The requested MiniPC deployment follows isolated acceptance and independent integration review.
The last recorded deployment uses a site Compose project. Recheck the live owner, platform, image, mount, selected route and network policy before replacement.
Preserve its Compose project, addresses, client attachments, source restrictions, restart policy and volume.
Use the site deployment procedure with the same backup, verification and rollback guarantees.
Do not adopt the site into the default installer project or change router publication.
Stop on unexpected ownership, a native installation, missing recovery inputs or a failed baseline.
Keep the prior image and configuration locally. Compare redacted state and HTTP and HTTPS behavior before and after deployment.
Check authorized host, LAN and Docker clients, denied access and panel health. Roll back on failure.

## R5. Verification and release

Run Rust tests through Cargo. Compare the old external Docker fixture with the Rust candidate using the same inputs.
Port the behavioral coverage of replaced tests. Remove Python files, embedded programs and dependencies across the repository, automation and images.
Keep Shell and PowerShell compatibility wrappers and workflow orchestration. Move product logic, assertions and image verification into Rust.

### Acceptance matrix

Outcome numbers refer to the nine bullets under Desired outcomes in order. The five completion criteria apply together.
Run the full functional, integration, recovery and load checks on Linux AMD64.
For Linux ARM64, require a build and static OCI verification only. Exclude runtime smoke tests, emulated execution and benchmarks from its acceptance claims.

| Coverage | Required evidence |
|---|---|
| R1, outcomes 1, 4, 8 | Exercise both wrappers and every installer action. Test offline IDs, changed tags, invalid pins, hostile payloads, ownership conflicts and interruption. Verify accepted and denied paths before and after restart and reboot. |
| R2, outcomes 2, 5 | Compare CLI outputs, API payloads, status codes and failure exits. Drive Chromium with a Rust WebDriver client. Test session expiration, Host, Origin, CSRF, invalid input, editing and disabled forwarding. Inspect socket and volume permissions under both identities. |
| R3, outcomes 4, 5, 6 | Use controlled TLS proxies and origins. Test HTTP streaming, CONNECT, concurrency, half-close, timeout, invalid certificates, wrong hostnames, refusal and disconnect. Count direct requests and duplicate submissions. Check logs for synthetic secrets. |
| R3, outcomes 5, 6 | Control time and probe responses. Check retry timing, candidate order, no eligible route, competing edits, session termination and manual versus hourly measurements. Simulate missing ICMP. |
| R4, outcomes 3, 7, 8 | Interrupt both sides of each commit point. Exercise failed backup, damaged state, disk errors, reboot, reinstall and offline rollback after a new edit. Read the resulting catalog with both versions. Verify a separate offline restore. Confirm that existing native services remain untouched. |
| R4, MiniPC goal | Rehearse the custom Compose layout separately. Record the deployed image identity, retained rollback reference, redacted comparisons and actual client results. |
| R5, outcome 9 | Run formatting, Clippy, locked workspace tests, Cargo advisory and dependency policy checks. Inspect repository inputs, build requirements and both image filesystems. Verify the absence of the retired dependencies and gateway. |

Test Linux Engine in isolated hosts with permitted and excluded peers.
Exercise Windows and macOS installer logic with platform tests, including the existing PowerShell entry point.
Record real Desktop networking and reboot evidence separately. Mark unavailable host checks as pending. Simulations cannot qualify a real backend.

Require zero lost committed entries, unauthorized connections, direct bypasses, invalid TLS acceptances, exposed secrets and measurement-driven route changes.
Require zero dedicated forwarding child processes. Block release on a failed safety or compatibility check.
Compare CPU, memory, latency, throughput and concurrent connections on the same native AMD64 host.
Match request mix, concurrency, duration, upstreams and network conditions. Record image identities, errors and results without performance thresholds.
Use Criterion for focused measurements and the end-to-end driver for the five comparative metrics.

### Delivery controls

Preserve the producer and trusted publisher split in `pr-image.yml` and `publish-image.yml`.
Verify the exact PR head or eligible push. Check the index, platform set, configuration, revision, layer contents, sizes and digests before smoke testing.
Validate host payload pins in both images. Exercise installation from the verified AMD64 artifact.
Reject unexpected archive paths and digest mismatches. Keep fork artifacts isolated from publication secrets.

Run publisher checks from trusted `master` sources. Check repository, workflow identity and content, event, PR association, commit, run attempt, artifact ID and checksum.
Treat candidate artifacts solely as data in the privileged job. Verify the destination index digest.
Preserve `pr-<number>-<full-head-sha>`, `test-<full-sha>`, `test` and the reviewed `test` to `master` promotion.
Use the qualified tagged promotion for a release. Advance `stable` only for the approved latest release.
Require reviewed producer changes on `master` before enabling previews under the new rules.

### Human decisions and completion

Obtain approval for changes to architecture, contracts, formats or privileges. Stop on any loss of data, rollback capability, isolation or TLS guarantees.
Require independent final integration review of the critical migration. Resolve findings before deploying the verified build.
The user requested MiniPC deployment. Obtain separate authorization to publish a PR or image.
Update repository and wiki instructions with verified compatibility, recovery procedures, evidence and untested environments.
Keep WireGuard delivery separate from this release.

## Acceptance (from intent)

### Desired outcomes

- Operators can install and manage the proxy on Linux Docker Engine and Docker Desktop for Windows and macOS without installing Python, Rust or Cargo.
- Existing Docker installation commands, options, container CLI commands, exit codes, API contracts and web panel workflows remain compatible.
- An upgrade preserves the catalog format, credentials, entry order, selection, forwarding and failover preferences, published ports and network settings.
- Authorized local, LAN and Docker clients can send HTTP requests and establish CONNECT tunnels through the selected authenticated HTTPS upstream with unchanged client settings.
- The panel remains accessible locally while forwarding is disabled. Upstream editing, selection, optional Docker inventory and automatic failover retain their existing behavior.
- Operators see separate CONNECT, ICMP and TCP measurements. Startup, catalog changes, hourly checks and manual checks retain their current scope and timing.
- A failed replacement leaves the previous deployment recoverable. Operators can roll back to the previous Docker version without re-entering credentials or losing committed configuration.
- After a reboot, the proxy restores the saved settings and enforces the configured access policy. Removal and reinstallation preserve the private Docker catalog.
- Maintainers can run the Rust tests, verify images and exercise an installation in CI without Python. The first release contains only the proxy product.

### Completion criteria

- Done when: both target images build and pass image verification. The repository and CI contain no Python code or Python dependency. The new images run without Python, Tinyproxy or stunnel.
- Done when: Rust functional and integration tests demonstrate the existing Docker CLI, API, browser, HTTP, CONNECT, TLS, monitoring, failover and access behavior.
- Done when: isolated installation, upgrade, interruption, reboot, rollback and reinstall checks demonstrate the expected state and recovery without manual reconfiguration.
- Done when: the comparative load test records all five metrics and the critical migration has passed an independent final integration review.
- Done when: repository documentation and the project wiki describe the verified Docker release, its compatibility limits and recovery steps.
