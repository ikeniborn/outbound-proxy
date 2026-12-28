# Container acceptance

## Release scope

Qualify a specific commit and OCI index. Keep the Git revision, index digest, both platform manifests and configurations, host details and redacted results together.
The results below apply to the listed artifacts. Repeat qualification for each new release.
Earlier MiniPC results include private builds made before publication. Use the private deployment record for site addresses and recovery paths.

| Platform or channel | Required evidence |
|---|---|
| Linux AMD64 | Native functional, integration, recovery, browser, isolation and comparison runs with the selected candidate. |
| Linux ARM64 | Successful build and static OCI verification only. No execution, emulation or performance claim. |
| Windows and macOS | Rust policy tests and the matching wrapper on each host. Actual Desktop networking, firewall, reboot and peer checks remain separate and pending. |
| MiniPC | Independent integration review, custom site rehearsal and [authorized site verification](legacy-minipc.md). A successful rehearsal alone leaves delivery pending. |
| GitHub and GHCR | Live branch rules, workflow events, artifact retrieval, publication, pull and promotion require separate authorization and verification. |

## Proxy panel and automatic failover in v0.20.0

[Release v0.20.0](https://github.com/ikeniborn/outbound-proxy/releases/tag/v0.20.0) pairs the [source archive](https://github.com/ikeniborn/outbound-proxy/archive/refs/tags/v0.20.0.zip) with the following image. Use the [quick start](../README.md#docker-quick-start) for a new installation.

| Evidence | Verified identity |
|---|---|
| [Promotion PR #73](https://github.com/ikeniborn/outbound-proxy/pull/73) | `32e25d2a2444370abb8dc0ee346f2f6fea88d6d3` |
| [Master build](https://github.com/ikeniborn/outbound-proxy/actions/runs/52246007929) | Artifact `18031098146`. All five installer checksums matched. |
| [Published index](https://github.com/ikeniborn/outbound-proxy/actions/runs/52250293760) | `ghcr.io/ikeniborn/outbound-proxy@sha256:c1a401a2ff7df3039eb05f9c2b162c19d74077527ec2347c9fbbdfa147b73d84` |
| Linux AMD64 manifest | `sha256:cc01beaefa48a2b056f504df98dcaf148f170e23d2f3ad87a4c991eb59eabaef` |
| Linux ARM64 manifest | `sha256:c6ce26ea3ddfe379eda86adf707a31a0197c94422bf577bb0dfd3354e5aa55d8` |

Both Linux runtime layers matched the accepted test build. ARM64 verification was static. Windows and macOS checks covered installer policy and wrappers.

In isolation, standalone forwarding switched to a backup with the legacy preference disabled. The release rehearsal verified the proxy and gateway upgrade and return to v0.19.0 with a suspended account and existing routing rules.

On 2026-12-28 the MiniPC ran both services on v0.20.0. English and Russian browser checks confirmed the simplified header, Docker subnet, proxy addresses and Sapics statistics. Active profiles kept their own server choices. A temporary WireGuard client reconnected and passed DNS and HTTPS checks. No permanent VPN client was active at the start. The 612-second observation completed without restarts or rollback.

## Upstream management in v0.5.0

The [v0.5.0 release](https://github.com/ikeniborn/outbound-proxy/releases/tag/v0.5.0) includes priority changes, rename without a new URI, VLESS over TCP and per-upstream traffic graphs. See the [architecture](architecture.md) for the routing and recovery rules.

| Evidence | Result on 2026-12-18 |
| --- | --- |
| Revision | [Promotion PR #26](https://github.com/ikeniborn/outbound-proxy/pull/26) merged at `60ec1c6a5571d17c139265047a1144e8de2cfc96`. Both runtime layers matched the accepted build from [PR #25](https://github.com/ikeniborn/outbound-proxy/pull/25). |
| [Release CI](https://github.com/ikeniborn/outbound-proxy/actions/runs/50316690046) | Linux passed 456 tests with 17 ignored. Windows passed 51 and macOS passed 49. ARM64 coverage was static. |
| [Published image](https://github.com/ikeniborn/outbound-proxy/actions/runs/50321626662) | `ghcr.io/ikeniborn/outbound-proxy@sha256:eb6e8da7861c6bdfdb7d7562112de0dc32486cd189e1ccd7d20e89606b03fd87`. Anonymous reads confirmed both manifests. This release left `stable` unchanged. |
| Isolated upstream checks | Three Xray fixtures passed 60 HTTP and CONNECT requests each over TCP with TLS, REALITY and REALITY with Vision. The browser retained credentials on rename. With two preferred routes unavailable, the scheduler selected the third and kept it after recovery. |
| Release rehearsal | Linux AMD64 guests passed smoke, gateway connection, recovery and site checks across reboots. The two-service upgrade and rollback to v0.4.0 preserved the original clients. |
| Managed MiniPC | Both services ran the verified AMD64 image. Checks covered the original devices, DNS and HTTPS through a temporary peer, LAN and Docker clients, panel access restrictions and six graphs for three upstreams. |

During the site check, the selected route changed while all other catalog fields remained intact. The original observer treated this as a failed integrity check and temporarily restricted access again. The operator verified the selected route and preserved it. The repeated checks passed at zero, five and ten minutes. See the [site verification procedure](legacy-minipc.md#upgrade-both-services).

The isolated VLESS results do not establish compatibility with a specific provider. The [historical standalone migration](https://github.com/ikeniborn/outbound-proxy/issues/27) remains unverified.

## WireGuard internet check on 2026-12-17

This release added the manual server check (now [per profile](operations.md#check-internet-for-a-profile)) to the [existing gateway](#wireguard-release-on-2026-12-17).

The first installation used `4eb4650a3071` with AMD64 image `sha256:715220c2c019f0888d0ae4b481af8eb0f76a0621926c982de3e325f1f857ae73`. Chrome measured the selected upstream in 1,597 ms and a separate proxied trace matched the reported IP.
Final review found that the old IP could remain visible during a delayed status read after an upstream edit or a device revision conflict.
The release below clears the observation immediately and rejects late replies.

The identifiers cover the corrected implementation before the final documentation edits. Both MiniPC services use the AMD64 configuration below.

| Object | Revision or SHA-256 |
|---|---|
| Implementation | `33e5140af272bfef34ce675080e137f728decbb6` |
| Git tree | `b627f6e8dff31bc6b099a1076dca0d572989b536` |
| Cargo.lock | `847e6e5a4f7ee81d7c59def9cdde2130b9c87fae55dcdfaeff0be37160aa22be` |
| Installer checksum file | `c805e5343adbd27742aa7e4567b5484de164579a37f3b1af112a1b7b299c3a6b` |
| OCI archive | `f91bb23896259c4ddfcff83e2407dbc78bd4721de04d6d3ba7b4379302c5b1a5` |
| OCI index | `sha256:22072a22470f9db705b842653d404092268bb716e92042def2fef4f3dc1f01b3` |
| AMD64 manifest | `sha256:742d5de616e41dbd5fec36b5e49531cd461cbe81d8fa5fca93e647441df14ce4` |
| AMD64 configuration and classic ID | `sha256:23c29b00149a4fcbc7d2831b978c062431b13d682c89ac79a91759877fb758e9` |
| ARM64 manifest | `sha256:6ce358ddee364e75b524e87218aea4f384a62e725290ed9dd23f4750c8f79285` |
| ARM64 configuration | `sha256:d10b08e853846ffd24d397be5cf8dfe0f752c311ae31da9dca327f06ff104c9f` |
| AMD64 Docker archive | `b0e14085ca4247e57f5b9d68b83e5ed2b81bced6c63e15bafd7e6420248d5187` |
| Native verification and snapshot driver | `470430d48e3f142475d1ecfb08dc3b98b9425f279b86cfb1398988b3cdd6f64f` |

Rust 1.96.1 passed formatting, Clippy, retirement and audit checks. The locked workspace passed 434 regular tests with `RUST_TEST_THREADS=1`.
The first parallel run failed two routing tests. In a private loopback namespace, both tests reused the same ephemeral port.
The two failures reproduced together. All 17 routing tests passed serially before the complete serial run.
Dependency policy passed with nine duplicate-version warnings in the unchanged lockfile.
All ten opt-in tests passed, including socket isolation, the gateway model and eight Chrome tests with QR and public-key verification.
Two clean offline builds reproduced all five reviewed installer payloads after the shared gateway API changed.
Both OCI platforms passed static inspection. Runtime qualification used Linux AMD64 KVM guests with Ubuntu 24.04.5, Docker 29.10.2, Compose 5.8.1 and Chrome 159.0.8154.107.

| Test | Observed result |
|---|---|
| Panel | A manual click tested the selected route. Status refreshes started no checks. A switch, stop, same-name endpoint update or device revision conflict suppressed late replies. The result fit at six tested widths from 360 to 1280 pixels. |
| Private origins | The proxy used two authenticated tunnels through the same upstream. Invalid resolver TLS cleared the previous IP and prevented a trace request. The browser contacted only the local service. |
| Isolation | Two kernel peers passed traffic. The gateway blocked all 14 protected access attempts and three attempts after revocation. The unaffected peer completed 79 of 79 requests. The observers recorded zero direct TCP, DNS, other UDP or IPv6 connections and no secret matches. |
| Recovery | Proxy-only smoke passed. Both recovery scenarios stopped with exit 75. After guest reboots both continuations exited 0. Device identities and revocations persisted. |
| Paired rollback | A separate site upgraded both services and restored the prior images and override. Chrome rendered both versions. The first HTTPS request after each restart timed out at 10 seconds. The same kernel peer then resumed HTTPS with its original profile. |

The final site guest verified the SSH alias and peer key across an extra reboot before qualification.
A separate paired preflight stopped before maintenance because its test certificate was missing.
After certificate verification on both hosts, a fresh isolated site completed the upgrade and rollback.

**MiniPC delivery.** Chrome issued one authenticated check through the selected upstream in 1,705 ms.
The displayed route, exit IPv4 and elapsed time matched the API response.
The browser's local completion time fell within the observed request interval.
A separate proxied HTTPS request to the same Cloudflare target observed the same IPv4. The address was discarded.
This observation covers the server route. No mobile client test was part of this update.

The host, a LAN peer and three Docker clients passed HTTP and CONNECT before and after replacement. Remote panel access stayed closed.
The catalog generation, server identity and both enabled devices' keys, permissions and addresses matched the baseline.
One device showed a new handshake and bidirectional traffic after restart. Both services used their existing volumes. Port mappings, UDP 51820, boot policy and router settings stayed unchanged.
The temporary nftables rules and systemd drop-in were removed. The host was not rebooted.
Keep the recovery directory for this build accessible only to root. It contains verified stopped snapshots, the previous image and override for [pair recovery](legacy-minipc.md#recover-the-site-pair).
No pending marker remains. No branch or image was published.

## WireGuard release on 2026-12-17

For the current MiniPC service pair and recovery procedure, see the [WireGuard internet check](#wireguard-internet-check-on-2026-12-17).

The gateway release extends the [earlier Rust proxy](#linux-qualification-on-2026-12-17) at source baseline `40228b9e2eb634444783f0d73a804de208db680b`.
The identifiers below refer to the tested code, before operating guide edits. No registry publication or promotion took place.

| Object | Revision or SHA-256 |
|---|---|
| Implementation | `c8cd20eb7d5ed319becda12f23f53ad5f53ef0c3` |
| Git tree | `eceb1bc66bcaac09013a659cddbfb1317d6c2332` |
| Cargo.lock | `847e6e5a4f7ee81d7c59def9cdde2130b9c87fae55dcdfaeff0be37160aa22be` |
| Installer checksum file | `b5bcb5c07097855c32292c16686ee52f5fbc26e5c09f6dfc19a2239aa73acbc7` |
| OCI archive | `6a759c262a3d6477c692a8d58b2d7d10596d1cadde79d0ebb0ce661788fa8ae6` |
| OCI index | `sha256:0d19d01900d8a2810f6de85d7c726a410b062209e9a92e13f641fc09d3003c4f` |
| AMD64 manifest | `sha256:12d96c3783e8f7ab2868fedcfd910bcf0cc0fdb5d919dea31e6e008311caa394` |
| AMD64 configuration and classic ID | `sha256:91a774de66244603c13c1c4df47e1540aa060639874784a8f12798f77f7787cc` |
| ARM64 manifest | `sha256:b95dad54646a238e149e00cf39d31ccb316e4eb2fb8e8a03b8a26ff1842b0f9f` |
| ARM64 configuration | `sha256:d892a9c35e41262eabf2683b9af0b701c93150a99184c17fcec79160e452d290` |
| AMD64 Docker archive | `e039ec75c90e3923c42d2a490824e1c4882bbb6eda0eb58ef778c631e0271df2` |
| Native verification and snapshot driver | `a5810b6054aad2703131a09beb6c382c83e2a00ec2b0c2c19af9f0c2b98f4349` |

Rust 1.96.1 passed formatting, Clippy, retirement, audit and dependency policy checks. The locked workspace passed 417 regular tests.
All four opt-in tests passed in isolated guests. Two independent builders reproduced all five installer pins.
Both OCI platforms passed static inspection. Runtime tests used Linux AMD64 KVM, Ubuntu 24.04.5, Docker 29.10.2 and Compose 5.8.1.
Chrome 159.0.8154.58 exercised narrow and wide layouts. Two profiles matched their locally decoded QR codes byte for byte.
Native Linux WireGuard clients verified DNS, HTTPS, counters and revocation. No other client OS or ARM64 runtime was exercised.

| Test | Result |
|---|---|
| Installation | Proxy-only smoke and gateway installation passed. After proxy-only rollback, adding the gateway to the older image failed before changing the journal, service or storage. Explicit upgrade succeeded. |
| Route | Both clients used the selected upstream. Manual changes, rejected selection, TLS errors, opt-in failover, outage, disable and private socket loss exercised route changes and cancellation. The browser-issued profile reached the same public exit as ordinary HTTPS through a controlled upstream. |
| Isolation | 14 protected access attempts and 3 revoked attempts produced no successes. The other peer completed 78 requests without failure. The observers detected no direct client TCP, UDP, DNS or IPv6 traffic. Disposable secret checks found no matches. |
| Recovery | Both standard and site rehearsals paused with exit 75. After separate guest reboots, the matching continuations returned 0. Backup refusal, rollback, server identity, disabled and deleted peers, reattachment and preservation of UDP 51820 passed. |

One 65,536-byte transfer per path used the same target and upstream. Elapsed times include curl startup, setup and transfer. They do not predict mobile performance.

| Path | Elapsed | Bytes per second |
|---|---:|---:|
| Ordinary proxy | 54.764 ms | 1,196,698 |
| WireGuard | 57.087 ms | 1,148,002 |

### WireGuard delivery on MiniPC

The first activation stopped on two unclassified packets. The site returned to the previous proxy image.
The automatic rollback retained the maintenance hold when its final access check stopped. The operator reacquired the locks, verified the original service and repeated all peer checks before clearing recovery.
An isolated reproduction identified two kernel ICMP port-unreachable replies to UDP probes while the gateway was off.
A separate injected outbound packet still failed the observer. On retry each kernel reply matched a preceding inbound IP and UDP header.

The [site update](legacy-minipc.md#operate-the-wireguard-deployment) then passed with the same AMD64 configuration, retained identity and a new pair of verified offline backups.
The previous local ID was `sha256:4da1bcdeed0d2e966128465a451703ced2e75fcb16405357987efabd3a07a14d`.
The original recovery directory records the rollback. The successful run used a separate recovery directory. Keep both root-only. Neither has a pending operation.

- The local panel returned HTTP 200. It showed **WireGuard** on with zero devices after cleanup. The saved revision was 7.
- The Linux test client used the generated profile with only its public endpoint replaced by the LAN address. It used no application proxy.
- With WireGuard off the handshake failed. After activation DNS over UDP and TCP and an HTTPS public exit check passed. The exit matched a proxied request to the same target. Six attempts to reach host or management services failed.
- Gateway counters showed RX 2,932 and TX 5,144 bytes. After deletion the same client could no longer establish a handshake.
- The gateway observer saw 18 outgoing WireGuard packets and the two matched kernel replies. Neither observer reported unclassified traffic or dropped observations.
- Before and after the change the host, permitted LAN peer and all three existing Docker clients passed HTTP, CONNECT and HTTPS. Remote panel access remained closed. All three upstreams returned CONNECT measurements.
- The committed catalog, original Compose file, environment, client membership, boot policy and existing VPN on UDP 51820 matched the baseline. The temporary rules and boot override were removed.

The gateway publishes only UDP 51821 on the approved LAN address. Four external address checks matched the configured public address. Two destinations reported different addresses.
The router was unchanged. No mobile or other WAN handshake was tested. Verify forwarding and the router's WAN address independently. The production host was not rebooted.

The following Linux qualification, comparison and MiniPC delivery sections describe the earlier proxy-only release.

## Linux qualification on 2026-12-17

The review covered the change from `da8d281d48caf390423ad6db776f12a4c65eb51e` to the implementation below.
The evidence commit does not change the image. Compare the ID reported by the host with the descriptor for its image store.

| Object | Revision or SHA-256 |
|---|---|
| Implementation | `98fa81269f7f4fd9165040ca21d1197e35d00586` |
| Git tree | `4d2559868ee57f03276e6985bedcc45b930c6c06` |
| Cargo.lock | `694f8042ec0ef4d25dffdbd7f5a8e3d7a0d0bd1c2705124d1ce5dd6ae5bd59e8` |
| Installer checksum file | `b79325c605d2429f7892f407661c7c4359c2233e4ce5e4b43be91c9ccebd2579` |
| OCI archive | `46b61aed7e2b2db1a118d043b48f2469aefb7642052531aaf4bc73108909bcef` |
| OCI index | `sha256:4c804dea26e0d6008c1e390bbf211d9a9dfe747dc1b746efb06c33659c5d6a7c` |
| Linux AMD64 manifest and containerd ID | `sha256:cdb15dfacd3444847729e6eefdb6a1055b7fedd29c532f9d230a4b865e116095` |
| Linux AMD64 configuration and classic ID | `sha256:4da1bcdeed0d2e966128465a451703ced2e75fcb16405357987efabd3a07a14d` |
| Linux ARM64 manifest | `sha256:ea6584922c0902a7ab844478972770b93117eb93165ed7777616c82fd472a789` |
| Linux ARM64 configuration | `sha256:4a5313664c9ab83a157cca10224dca5da22cc7abb9e1356b6ac14323d728e0ea` |
| Single-platform AMD64 export | `429110bcc6dff2262ba76b2904a91955e3fd6dc49b124490b6fe31d5ba55d621` |
| Native verification and snapshot driver | `ac7622bad3005bc54e27369db784ec7d1d7b8ceebb53ff0ee5cc8c07edc5ec62` |

Rust and Cargo 1.96.1 on native Linux x86_64 passed formatting, Clippy, retirement, audit and dependency policy checks.
The locked workspace passed 289 tests with zero failures and zero ignored. The advisory database revision was `6ec1da01`.
Actionlint, Bash and ShellCheck passed. Two isolated builders reproduced the five pinned installers.
The verifier checked the platform set, revisions, layers, installed files, certificates and installer hashes.
An offline Skopeo copy preserved the index and blobs. The AMD64 export retained the configuration and uncompressed layer.

The comparisons used the [previous Docker image](#historical-comparison-and-rehearsal).
Disposable Ubuntu 24.04.5 AMD64 KVM hosts ran Docker Engine 29.10.2 and Compose 5.8.1.
Each service guest had three virtual CPUs and 2560 MiB of RAM.

| Check | Observed result |
|---|---|
| Installation | A clean installation passed smoke checks. A second installation without an image retained its ID and changed the port. Removal preserved the volume. |
| Management | Chrome and ChromeDriver 159.0.8154.107 exercised both images. CLI, API, editing, CSRF, session renewal, inventory and health updates passed. |
| Forwarding | Controlled origins and TLS fixtures exercised HTTP and CONNECT, invalid certificates, host mismatch, interruptions, route changes and failover. No direct fallback, duplicate submission or credential disclosure was observed. |
| Measurements | With the panel closed, each image made one startup check and one scheduled check. Intervals were 3600 and 3599 seconds. Neither check changed the route. |
| Standard installation | A forced interruption returned 75. After reboot, publication remained closed until recovery. The resumed check returned 0. Rollback, a separate restore and reinstallation preserved committed entries. |
| Site rehearsal | The temporary deny survived reboot. The origin received 18 authorized requests after reboot. The previous image read all three entries after a later edit and rollback. |
| Failure drills | A failed offline snapshot and a failed verification after reopening ingress each restored the prior image, settings, current catalog and original policy. Independent checks passed. |
| Boot conflict | With another container attached to the ingress bridge, the real boot helper withdrew LAN and stopped only its own publisher. The unrelated container kept running. |
| Client recovery | A forced status failure during client removal restored the old preference after a generation check. Forwarding remained disabled. The [exclusive recovery procedure](container-install.md#recover-or-roll-back-offline) still applies. |
| Process isolation | The service ran as UID 10001 and inventory as UID 10002 without effective capabilities. The service ran as PID 1 and stopped cleanly with inventory enabled. |

The ARM64 checks covered only the build and static contents.
Windows GNU and both Apple targets passed cross-compilation checks for installer and verification code.
Linux fixtures exercised the wrappers with PowerShell 7.7.1 and simulated platform policy.
Windows PowerShell 5.1, the signed-in macOS user path, live Docker Desktop networking, firewall, reboot and rollback remain pending on native hosts.
No live GitHub workflow, registry publication or promotion was performed.

## AMD64 comparison on 2026-12-17

One guest ran the previous image first and the Rust image second.
Four workers issued paired HTTP GET and HTTPS GET through CONNECT for 15 seconds per image.
The controlled origin delayed each nine-byte response by 100 ms. The driver allowed outstanding requests to finish.

| Measurement | Previous | Rust |
|---|---:|---:|
| Completed requests | 376 | 456 |
| Errors | 0 | 0 |
| CPU time (s) | 4.338042 | 0.454942 |
| Peak sampled cgroup memory (bytes) | 59924480 | 2617344 |
| Mean latency (ms) | 160.96 | 133.65 |
| Throughput (requests/s) | 24.63 | 29.88 |
| Peak simultaneous origin requests | 4 | 4 |
| Processes at the observation point | 7 | 1 |

The process samples caught two requests in flight on the previous image and four on Rust. Both reached a peak of four.
These measurements describe this workload only. The Rust process served all four simultaneous requests. No performance threshold applied.
Criterion measured request preparation separately at 537.47 ns for GET and 552.01 ns for CONNECT.

## MiniPC delivery on 2026-12-17

Independent reviewer `final_integration` approved the corrected revision subject to a successful site preflight.
The review covered emergency shutdown, Linux policy recovery, uncertain journal writes, client preference recovery and post-commit diagnostics.

The site operation ran from 03:32:54 to 03:33:56 UTC. The Rust service started at 03:33:08 UTC.
These times include verification before and after the interruption.
The deployment used the verified local AMD64 export and the [site procedure](legacy-minipc.md).
Only the proxy container was recreated. Only `OP_IMAGE` changed in the site settings.
The Compose file, ingress policy, boot unit, external volume, attached clients and router settings stayed unchanged.

| Path or check | Before and after |
|---|---|
| Host and permitted LAN peer | HTTP 200, CONNECT 200 and HTTPS 200 on port 18888. The LAN peer could not establish a connection to the panel. |
| Three existing Docker clients | Each returned 200 for HTTP, CONNECT and HTTPS through the gateway and the client address. Management, direct ingress and the LAN address stayed inaccessible from these clients. |
| Local management | Local session established on port 18890. Inventory matched the proxy and three attached clients. |
| Persistent state | Three entries in the same order. The committed state bytes, credentials, selection, enabled forwarding, Docker access and automatic failover matched the private backup. |

The temporary maintenance rules blocked a permitted LAN peer and both Docker paths before the writer stopped.
After replacement, single and bulk checks completed. All three upstreams returned CONNECT measurements.
The selection did not change. The final check showed no pending recovery, no remaining temporary rules and zero container restarts.

The previous AMD64 configuration `sha256:f7a0a87f00597a4c59ac5e93248083e47380f24ca8bb54310ab5ef6f77341d1b` remained available locally.
The root-only recovery directory holds the original settings in `env.previous`, the image IDs and the verified `snapshot/catalog.tar.gz` with mode 0600.
Keep the directory private. For [application rollback](legacy-minipc.md#recover-after-failure), restore the previous image and settings against the latest live volume.
The private snapshot is for separate offline recovery. The live host was neither rebooted nor rolled back.

## Run the checks

Use a clean checkout, the pinned toolchain and the [build environment](image-channels.md#build-and-check-the-image).
For Linux CI provide PowerShell, zip and unzip, the pinned cargo-audit and cargo-deny tools, and current advisory data.
The [producer](../.github/workflows/pr-image.yml) records the exact tools and archive checksums.

```bash
cargo fmt --all -- --check
cargo clippy --workspace --locked --all-targets -- -D warnings
cargo test --workspace --locked
cargo run --locked -p xtask -- check-retirement
cargo audit -D warnings
cargo deny --locked check
```

On native Desktop runners exercise the installer policy and wrapper with synthetic host responses.
For live checks use the [host procedures](container-install.md) and [Windows acceptance steps](windows-lan.md).

On macOS, resolve the temporary directory first. The journal rejects symbolic links in any parent directory.

```bash
TMPDIR=$(cd -P "${TMPDIR:-/tmp}" && pwd -P)
export TMPDIR
```

Run the Desktop checks in the same shell.

```bash
cargo test --locked -p installer --lib --test policy
cargo test --locked -p xtask --test bootstrap
```

### Disposable Linux AMD64 smoke

Use a new guest under exclusive control. Never run these commands or provision the disposable marker on an existing installation.
Use the reviewed checkout root and verified layout from the same commit.
Keep a rootful local Engine 28+ at `/var/run/docker.sock`, Compose 2.33.1+, default networks only, no containers, no volumes and no previous deployment state.
Provide GNU coreutils, sh, tar, curl, ip, nft, runuser and Docker CLI. Include Skopeo for a classic image store.
Install matching sandboxed Chrome and ChromeDriver on the trusted system path. Reserve loopback ports 9515, 18888 and 18890.
Follow the producer to provision an unprivileged `lab` account with a writable home and no Docker access.
Require the root-owned 0600 disposable marker from trusted guest setup.

Set `OP_REVISION` to the approved full revision and `OP_INDEX_DIGEST` to the independently verified index.
Run as root in the guest. Keep the wrapper, manifests and Compose file at their checkout paths.

```bash
unset OP_REHEARSAL_PHASE
export OP_REVISION="${OP_REVISION:?}" OP_INDEX_DIGEST="${OP_INDEX_DIGEST:?}"
target/debug/xtask smoke dist/layout
```

Require exit 0 and `dist/evidence/smoke.json`. Check the local ID, management publication, initial disabled state, hidden login,
CSRF rejection, authenticated legacy preference change through the API, changed CLI status, removal and retained catalog. No historical image is needed.

### Historical comparison and rehearsal

The external Docker fixture has Git revision `138c95e9c407013848d623b81dfb2396e48fb616`.
Use these exact identities from [the compatibility contract](../crates/xtask/src/contract.rs).

| Object | Expected value |
|---|---|
| Registry index | `ghcr.io/ikeniborn/outbound-proxy@sha256:37861a4b564322d041ebfb663c75e36dc82bb3ce39340356c9a98ac7eb2c9c3b` |
| AMD64 manifest and containerd ID | `sha256:e7ab6d831f315aa4ecada95739d562aaf48e48c7142f9b34662b98b8d7d85f3a` |
| AMD64 configuration and classic ID | `sha256:f7a0a87f00597a4c59ac5e93248083e47380f24ca8bb54310ab5ef6f77341d1b` |

Preload the previous image offline only in isolated guests. Never install its runtime on the host.
For **each** initial command, start a separate guest with the smoke prerequisites, same exported variables and no Internet or production routes.
Provide cgroup v2, OpenSSL 3, util-linux, systemd, OpenBSD nc, iproute2 and nftables.
Configure `enp0s3` at `192.0.2.10/24`. Reserve ports 443, 26080, 26443–26445, 18888, 18890, 18988 and 19188.
Use batch SSH with verified host keys to an isolated peer named `op-guest-peer` with ip, curl and nc.
Give the peer `192.0.2.20` and `192.0.2.99`. Keep routes for `172.22.240.2/32` and `172.29.240.2/32` via the service guest through reboot.

```bash
target/debug/xtask rehearse dist/layout
OP_REHEARSAL_PHASE=site target/debug/xtask rehearse dist/layout
OP_REHEARSAL_PHASE=browser target/debug/xtask rehearse dist/layout
OP_REHEARSAL_PHASE=hourly target/debug/xtask rehearse dist/layout
target/debug/xtask compare dist/layout
```

Only the initial default and site runs must stop with exit 75 and a private checkpoint at `/opt/qa-outbound-proxy/pending.json`.
Verify the checkpoint before rebooting that disposable guest externally. Wait for Docker and the startup units.
Use the same VM, engine, binary, images, environment and layout for the matching continuation.

```bash
OP_REHEARSAL_PHASE=resume target/debug/xtask rehearse dist/layout
OP_REHEARSAL_PHASE=site-resume target/debug/xtask rehearse dist/layout
```

Require exit 0 for each completed phase. Keep keys, volumes and private evidence in the guests.
Check authentication, direct and duplicate requests, streaming and tunnels, preserved edits, offline restore and rollback,
client and LAN restrictions, credential isolation, inventory and real hourly checks.
Review the comparison measurements from both versions under identical conditions. Only record results for the tested revision.

### WireGuard qualification on disposable guests

Use a fresh native AMD64 KVM guest for each initial phase.
Use the [smoke prerequisites](#disposable-linux-amd64-smoke) and the isolated LAN from the [historical rehearsal](#historical-comparison-and-rehearsal).
Keep the guests disconnected from production and the Internet. Never create the disposable marker on MiniPC.
Require the root-owned 0600 file `/etc/outbound-proxy-disposable` to contain `outbound-proxy-disposable-vm`.
Require `enp0s3` at `192.0.2.10/24`. Reserve UDP 51820 and 51821 in each guest.
Install WireGuard kernel support, wireguard-tools, zbar-tools, dnsutils, nftables, tcpdump, OpenBSD nc, OpenSSL and util-linux in these guests.
Keep the unprivileged Chrome user, ChromeDriver, Compose and rootful Docker setup from smoke.

Use the reviewed checkout and verified OCI layout for every phase.
Set `OP_REVISION` and `OP_INDEX_DIGEST` to the approved candidate.
For `recover` and `site`, preload the [prior Rust AMD64 image](#linux-qualification-on-2026-12-17) at revision `98fa81269f7f4fd9165040ca21d1197e35d00586`.
For `recover`, copy that revision's `compose.yaml`, `scripts/docker-proxy.sh` and `scripts/installer.sha256` under `/root/baseline`. Preserve their relative paths.
For `site`, provide the SSH guest `op-guest-peer` and both source addresses from the historical rehearsal.
Verify that the guest name still resolves after reboot and that SSH verifies its host key.
If cloud-init manages `/etc/hosts`, add the alias to the disposable guest's source template before the test.
A failed SSH connection cannot establish that the maintenance rules blocked a port.

| Initial phase | Required observations | Exit | After a guest reboot |
|---|---|---|---|
| `connect` | Two enrolled clients, matching QR and file, route changes, protected DNS, isolation, revocation and IPC recovery | 0 | None |
| `recover` | Standalone upgrade, port and network conflicts, backup refusal, rollback, reattachment and interruption with a pending journal | 75 | Run `resume`. Require exit 0. |
| `site` | Managed deployment, a separate 51820 listener, permitted and denied clients, service restarts, rollback and reattachment under temporary access restrictions | 75 | Run `site-resume`. Require exit 0. |

Run each initial command on its own guest from the candidate checkout.

```bash
target/debug/xtask gateway dist/layout connect
target/debug/xtask gateway dist/layout recover
target/debug/xtask gateway dist/layout site
```

For each exit 75, check the permissions of `/opt/qa-outbound-proxy/pending.json` without printing its contents.
The root-only checkpoint contains the disposable client credentials required after reboot.
Keep the directory at 0700 and the file at 0600. Reboot only that test guest.
Wait for Docker and the startup units. Use the same binary, engine, checkout, layout and environment.
Run only the matching continuation on each guest.

```bash
target/debug/xtask gateway dist/layout resume
target/debug/xtask gateway dist/layout site-resume
```

Read the redacted `dist/evidence/gateway-<phase>.json` files.
Compare revision, index, image ID, phase, peer IDs, positive observations and denial counts.
For `connect`, require `probes.internet_check=1` in addition to the ten peer DNS questions.
In Chrome, verify one manual success through the selected upstream and a second attempt with an invalid resolver certificate.
The first attempt must send DNS before the trace. The second must clear the exit IP and stop before the trace.
Require the same route identifier, upstream and gateway revision after both attempts.
Keep the private keys, backups and checkpoint inside the guest. The driver removes the checkpoint after a successful continuation.
Destroy the disposable guests after collecting the approved results. Discard a failed guest without reusing its partial state.

The clients import the standard profile with `wg-quick` and the Linux kernel WireGuard driver.
Only the outer endpoint changes to the isolated LAN address. Each client owns a separate network namespace.
The checked fields cover the common profile syntax for Android, iOS, Windows, macOS and Linux.
Record Linux as the tested client. Report native imports on other platforms only after separate tests.

The fixture uses a private CA and fixed synthetic destinations. It never dials a requested Internet address.
The HTTPS origin identifies the upstream by listener port. Each path transfers the same 65,536-byte payload once.
The driver records elapsed microseconds and payload bytes per second, including client startup and TLS setup.
Use the values for comparison without a pass threshold. Verify the actual Internet exit separately.
The standalone installer retains its original trust roots and disabled forwarding during recovery.
Both clients must authenticate again. The site phases additionally require complete HTTPS requests after recovery.

The driver verifies observer controls in both service namespaces before interpreting zero egress counts.
Before enabling profiles and WireGuard, expect two loopback connections to the active listener during standalone failover.
With profiles enabled, a global failover tick must preserve the saved choice and make zero loopback probes.
After moving the VPN route to the working member, remove the saved upstream. Verify HTTPS and DNS through the remaining member.
Unexpected direct TCP, DNS, IPv6 or other UDP, successful revoked or protected traffic, and secret exposure block acceptance.
Review the local packet metadata if a control fails. Never export packet contents or raw credentials.

## Replacement coverage

The reference files are under `tests/` in Git revision `da8d281d48caf390423ad6db776f12a4c65eb51e`.
The map covers 143 historical test functions and 67 Windows assertion and failure locations.
The table groups the 148 locations with Docker behavior, including the shared parts of mixed native and Docker tests. Names identify Cargo tests or the guest operations above.
For example, to inspect replacement preflight behavior in isolation, run the focused test.

```bash
cargo test --locked -p installer --test recovery rollback_preflight_preserves_the_active_service
```

The previous host controller could detect an occupied port before image selection.
The bootstrap now resolves an explicit registry reference once to obtain a verified installer.
Port conflicts must leave the active service and journal untouched. Full local IDs must never pull.
The isolation tests verify reachable targets and denied paths, including DNS failures, independently of probe counts.
The browser driver checks both versions' CLI examples, hidden controls, refresh persistence, editing, CSRF, forwarding, row and bulk actions.
The browser phase checks exact row updates using controlled timing fields in authenticated responses. It waits for the page's polling timer to show failure.
It removes the session cookie from the disposable profile, verifies HTTP 403, then checks automatic sign-in, a timeout and restored live data.
The site continuation checks member names and IPs against the service. One browser response projects an empty list without detaching clients.
It checks the zero count and removal of stale rows. A second refresh must restore the live inventory.

<details>
<summary>Historical line numbers and executable checks</summary>

| Historical source and lines | Behavior | Executable checks |
|---|---|---|
| `test_activation.py` 51 | Public view and redaction | `check_preserves_selection_generation_and_the_complete_public_view`, `cli_replays_the_docker_sequence_including_synchronous_failed_checks`, `catalog_actions_are_serialized_redacted_and_notify_committed_entry_changes` |
| `test_activation.py` 68, 83, 95 | Route validation, replacement, port inheritance and scheduling | `failed_prepare_restores_the_original_credentials_and_retains_failed_recovery`, `failed_candidate_or_prepare_and_schedule_edits_keep_tunnel_until_real_cutover`, `verified_active_credential_edit_replaces_the_tunnel_only_after_success`, `wrapper_syntax_inheritance_and_disabled_settings`, `reject_foreign_project_volume_bridge_route_or_occupied_port`, `automatic_failover_waits_for_interval_and_retries_before_ordered_selection`, `a_successful_retry_or_a_concurrent_manual_change_prevents_failover`, `due_only_at_or_after_the_interval_on_opted_in_running_routes` |
| `test_activation.py` 113, 132, 146 | Prepared, committed and failed disk state | `failed_prepare_restores_the_original_credentials_and_retains_failed_recovery`, `interruption_before_commit_recovers_only_the_previous_generation`, `interruption_after_commit_recovers_the_candidate_without_a_second_probe`, `disk_faults_keep_a_single_authoritative_side_and_recoverable_journal`, `catalog_only_faults_leave_the_runtime_untouched` |
| `test_activation.py` 175, 184, 195, 206 | Boot normalization, tunnel cutover and recovery | `boot_restores_unreachable_route_and_normalizes_deployment_settings`, `forwarding_filters_peers_and_requires_both_docker_opt_ins`, `failed_candidate_or_prepare_and_schedule_edits_keep_tunnel_until_real_cutover`, `verified_active_credential_edit_replaces_the_tunnel_only_after_success`, `interrupted_boot_preserves_the_legacy_equal_ids`, `legacy_boot_journal_restores_operational_settings_without_preparing_a_new_route`, `failed_prepare_restores_the_original_credentials_and_retains_failed_recovery` |
| `test_activation.py` 224, 242, 261 | Pointer reconciliation and uninterrupted schedule changes | `pointer_selects_one_side_including_legacy_boot_records`, `current_directory_sync_failure_reconciles_the_renamed_candidate`, `disk_faults_keep_a_single_authoritative_side_and_recoverable_journal`, `schedule_recovery_does_not_replace_a_live_listener_and_boot_restores_it` |
| `test_apply.py` 10, 16, 33 | Ordering, duplicate keys and URI validation | `disabled_and_ordered_states_round_trip_without_rewriting_credentials`, `rejects_normalized_duplicates_but_allows_distinct_credentials_on_the_same_host`, `rejects_invalid_uri_components_and_percent_encodings`, `parser_failures_do_not_disclose_unknown_keys_or_credentials` |
| `test_apply.py` 125, 156, 201 | Ordered failover and failed alternates | `automatic_failover_waits_for_interval_and_retries_before_ordered_selection`, `a_successful_retry_or_a_concurrent_manual_change_prevents_failover`, `two_rejected_alternates_leave_the_old_route_and_tunnel_intact` |
| `test_cli.py` 13, 26, 39, 46 | CLI arguments, Unix actions, stdin and blank updates | `binary_help_ui_and_invalid_arguments_are_local_and_redacted`, `cli_replays_the_docker_sequence_including_synchronous_failed_checks`, `cli_sends_the_original_unix_fields_without_the_uri_on_a_blank_update`, `cli_checks_stdin_permissions_and_bounds_before_contacting_the_owner` |
| `test_container_deploy.py` 38, 56, 64 | Default topology and immutable selection | `compose_overlays_never_grant_socket_or_lan_by_default_and_retain_clients`, `live_identity_ports_environment_mounts_and_ingress_are_verified_before_boot_lan`, `xtask smoke`, `follows_the_digest_of_the_pull_even_if_the_tag_moves`, `inspect_only_immutable_selection_and_never_resolve_a_moved_tag_again`, `uses_local_id_without_pull_and_revalidates_recovery` |
| `test_container_deploy.py` 73, 87, 92, 99, 117 | Rules, ownership, boot order and helper integrity | `linux_scopes_dnat_and_verifies_guard_and_foreign_table_before_writing`, `reject_foreign_project_volume_bridge_route_or_occupied_port`, `pending_moved_and_unverified_restorations_leave_lan_closed`, `boot_withdraws_before_docker_and_honors_pending`, `systemd_checks_binary_before_installing_and_removes_only_marker_owned_files`, `boot_rejects_an_unpinned_or_traversing_installer_cache`, `linux_boot_preserves_the_local_daemon_and_refuses_unsafe_or_inaccessible_paths` |
| `test_container_deploy.py` 139, 149, 155 | Ownership, platform requirements, conflict and retained data | `reject_foreign_project_volume_bridge_route_or_occupied_port`, `remove_when_interrupted_never_restarts_service_or_deletes_catalog`, `default_catalog_preserves_credentials_and_preferences_after_reinstall`, `rejects_remote_or_unsupported_engines_before_pulling_or_creating_anything`, `desktop_requires_signed_in_mac_active_lan_and_effective_pf_hook`, `failed_preflight_keeps_active_and_never_takes_backup`, `uses_local_id_without_pull_and_revalidates_recovery` |
| `test_container_deploy.py` 162, 182, 198, 209 | Preflight, canary, rollback, CLI and failover | `failed_replacement_recovers_original_mapping_and_catalog`, `failed_publication_restores_the_previous_boot_service`, `failed_commit_rechecks_the_prior_image_before_publication`, `preflight_rejects_bad_canary_without_touching_the_previous_service_or_lan`, `failed_preflight_keeps_active_and_never_takes_backup`, `cli_failure_after_panel_success_rejects_replacement`, `only_a_verified_new_failover_generation_can_change_selection` |
| `test_container_deploy.py` 228, 240, 257, 276, 296, 327 | Removal and recovery under policy, route and isolation failure | `remove_when_interrupted_never_restarts_service_or_deletes_catalog`, `pending_remove_discards_private_client_recovery_before_reinstall`, `rollback_preflight_preserves_the_active_service`, `linux_scopes_dnat_and_verifies_guard_and_foreign_table_before_writing`, `reject_foreign_project_volume_bridge_route_or_occupied_port`, `failed_preflight_keeps_active_and_never_takes_backup`, `macos_only_loads_its_private_nat_anchor_and_owned_opt_in_fragment`, `recovery_commit_failure_keeps_lan_closed_and_pending_recoverable`, `macos_stops_its_service_on_unreadable_or_foreign_post_write_anchor_and_on_retry`, `interrupted_recovery_keeps_local_panel_only_on_route_failure`, `unsafe_panel_stops_even_when_policy_withdrawal_fails`, `rejects_partial_removal_and_missing_catalog` |
| `test_container_runtime.py` 49, 71, 91 | Sessions, management and isolation | `local_assets_and_session_do_not_expose_pairing_or_private_state`, `duplicate_headers_invalid_lengths_and_json_never_mutate_state`, `authentication_requires_one_matching_pair_and_expires_and_evicts_old_sessions`, `management_requires_the_configured_interface_destination_and_source`, `panel_and_cli_share_views_but_browser_checks_are_queued`, `xtask smoke`, `reject_ambiguous_destinations_and_broad_management_sources` |
| `test_container_runtime.py` 98 | End-to-end admission, authentication, process tree and cutover | `active_probe_crosses_the_admitted_frontend_and_never_authenticates_the_origin`, `forwarding_filters_peers_and_requires_both_docker_opt_ins`, `boot_restores_unreachable_route_and_normalizes_deployment_settings`, `automatic_failover_waits_for_interval_and_retries_before_ordered_selection`, `failed_candidate_or_prepare_and_schedule_edits_keep_tunnel_until_real_cutover`, `rejects_unexpected_processes`, `xtask rehearse` |
| `test_container_runtime.py` 176, 184 | Fixed inventory protocol and errors | `inventory_requires_both_options_and_validates_the_fixed_name`, `rejects_other_paths_and_non_ascii_names`, `channel_cannot_select_another_network_and_only_exports_sorted_members`, `reports_missing_empty_conflict_and_unavailable_without_leaks` |
| `test_container_runtime.py` 214, 251 | CLI credentials, privilege separation and emergency stop | `cli_replays_the_docker_sequence_including_synchronous_failed_checks`, `cli_checks_stdin_permissions_and_bounds_before_contacting_the_owner`, `rejects_supplementary_socket_groups_and_capabilities`, `xtask rehearse`, `explicit_disable_clears_failed_recovery_without_rebinding`, `emergency_disable_commits_only_the_stop_before_trying_to_withdraw_a_broken_route` |
| `test_docker_access.py` 90, 106 | Client membership and inventory errors | `channel_cannot_select_another_network_and_only_exports_sorted_members`, `clients_require_the_owned_internal_bridge_and_preserve_external_attachments`, `reports_missing_empty_conflict_and_unavailable_without_leaks` |
| `test_macos_pf.py` 25, 33, 41, 58, 71 | Signed-in operator, translation hook, private anchor and boot fragment | `desktop_requires_signed_in_mac_active_lan_and_effective_pf_hook`, `macos_only_loads_its_private_nat_anchor_and_owned_opt_in_fragment`, `macos_recovers_transient_read_failure_by_removing_only_the_confirmed_translation` |
| `test_native_tls.py` 136 | TLS and authenticated CONNECT remain part of the Docker contract | `cert_or_name_failure_never_receives_authentication_and_cannot_bypass`, `probe_needs_both_verified_tls_hops_and_exact_200_statuses`, `refusal_is_returned_without_opening_a_tunnel_or_leaking_credentials` |
| `test_native.py` 272, 329 | Reject reserved panel port 18890 in saved settings and new generations. Native import and uninstall are retired. | `rejects_missing_unknown_duplicate_mistyped_and_positional_fields` |
| `test_store.py` 38, 61 | Catalog formats, credentials and redaction | `fresh_volume_has_private_legacy_files_and_a_stable_json_pointer`, `disabled_and_ordered_states_round_trip_without_rewriting_credentials`, `disabled_status_matches_an_empty_catalog`, `catalog_actions_are_serialized_redacted_and_notify_committed_entry_changes`, `invalid_changes_leave_the_committed_catalog_untouched`, `rejects_normalized_duplicates_but_allows_distinct_credentials_on_the_same_host`, `cli_sends_the_original_unix_fields_without_the_uri_on_a_blank_update` |
| `test_store.py` 88, 101 | Concurrent edits and private file access | `concurrent_writers_preserve_each_others_committed_edits`, `operation_lock_serializes_independent_writers`, `rejects_symlinks_hardlinks_and_unsafe_permissions_at_every_level` |
| `test_ui.py` 110, 173 | Local session, request shape and switch validation | `local_assets_and_session_do_not_expose_pairing_or_private_state`, `management_requires_the_configured_interface_destination_and_source`, `duplicate_headers_invalid_lengths_and_json_never_mutate_state`, `authentication_requires_one_matching_pair_and_expires_and_evicts_old_sessions`, `missing_switch_values_never_modify_preferences` |
| `test_ui.py` 140 | Expire local sessions and refuse stale access. Native signed challenges and key revocation are retired. | `authentication_requires_one_matching_pair_and_expires_and_evicts_old_sessions` |
| `test_ui.py` 190, 237, 251, 340 | Browser actions, permissions, redaction and expiry | `panel_and_cli_share_views_but_browser_checks_are_queued`, `cli_replays_the_docker_sequence_including_synchronous_failed_checks`, `catalog_actions_are_serialized_redacted_and_notify_committed_entry_changes`, `xtask rehearse`, `diagnostics_redact_private_values_even_before_validation`, `parser_failures_do_not_disclose_unknown_keys_or_credentials`, `rejects_credentials_even_when_both_sides_leak`, `authentication_requires_one_matching_pair_and_expires_and_evicts_old_sessions`, `a_request_cannot_finish_an_action_after_session_expiry` |
| `test_ui.py` 291 | Default bridge preference, reload, member IPs, empty count, cleared rows and restored inventory. Native pairing and key storage are retired. | `rendered_inventory_rejects_wrong_ips_and_stale_or_hidden_rows`, `active_site_measurements_must_keep_the_selected_route_and_peer`, `xtask rehearse` (browser and site-resume) |
| `test_ui.py` 370 | Manual and scheduled updates, missing ICMP, failure, timeout, stale results and automatic local sign-in | `rendered_health_rejects_stale_incomplete_or_misplaced_measurements`, `disabled_boot_manual_and_hourly_checks_preserve_route_and_row_order`, `edits_and_removal_invalidate_outstanding_results_even_for_the_same_name`, `rejects_stale_health_wrong_order_and_wrong_measurement_scope`, `hour_requires_one_new_probe_on_each_unchanged_route`, `xtask rehearse` |
| `test_upstream_health.py` 13, 28, 37 | TLS, latency scope, timeout and missing ICMP | `measurement_accepts_204_and_excludes_tls_time`, `connect_timeout_and_wrong_tls_identity_preserve_tcp`, `cert_or_name_failure_never_receives_authentication_and_cannot_bypass`, `connect_measurement_timeout_is_distinct_from_refusal`, `tcp_timeout_still_reports_numeric_icmp`, `missing_or_blocked_ping_keeps_verified_connect_available`, `echo_timeout_is_distinct_from_missing_data` |
| `test_upstream_health.py` 51, 87 | Manual, hourly and changed-route results | `manual_checks_preserve_the_original_deadline`, `disabled_boot_manual_and_hourly_checks_preserve_route_and_row_order`, `edits_and_removal_invalidate_outstanding_results_even_for_the_same_name`, `connect_timeout_and_wrong_tls_identity_preserve_tcp` |
| `windows-deploy.ps1` 8, 45, 48, 50, 51, 52, 53, 54 | Failure handling, engine mode, image pin and bootstrap | `failed_replacement_recovers_original_mapping_and_catalog`, `powershell_rejects_remote_windows_engine_foreign_image_and_pull_failure`, `rejects_remote_or_unsupported_engines_before_pulling_or_creating_anything`, `powershell_runs_verified_payload_then_rechecks_offline`, `desktop_reconfiguration_keeps_the_digest_after_tag_change`, `full_lowercase_local_ids_and_reviewed_references_only` |
| `windows-deploy.ps1` 68, 70, 71, 73, 74, 75, 79, 80, 81, 85, 94 | Peer canary, DNS, access overlays and ownership | `disposable_listener_checks_gateway_and_direct_paths_before_catalog_access`, `unresolved_targets_never_count_as_isolation`, `compose_overlays_never_grant_socket_or_lan_by_default_and_retain_clients`, `reject_foreign_project_volume_bridge_route_or_occupied_port` |
| `windows-deploy.ps1` 109, 111, 114, 116, 118, 120, 122, 124 | Recovery probes and CLI failure | `disabled_service_skips_forwarding_and_missing_listener_stops_recovery`, `failed_replacement_recovers_original_mapping_and_catalog`, `failed_preflight_keeps_active_and_never_takes_backup`, `interrupted_recovery_keeps_local_panel_only_on_route_failure`, `cli_failure_after_panel_success_rejects_replacement` |
| `windows-deploy.ps1` 155, 156, 158, 159 | Route failure versus unsafe panel | `interrupted_recovery_keeps_local_panel_only_on_route_failure`, `disabled_service_skips_forwarding_and_missing_listener_stops_recovery`, `unsafe_panel_stops_even_when_policy_withdrawal_fails` |
| `windows-deploy.ps1` 167, 168, 170, 172, 186, 206, 207, 209, 211, 213, 215, 216, 219 | Persistent policy, effective rules and owned cleanup | `windows_blocks_before_lan_binding_and_releases_only_after_effective_verification`, `old_records_preserve_nulls_and_invalid_scope_never_reaches_a_command`, `windows_requires_one_physical_adapter_and_enforcing_profiles_without_bypass`, `linux_scopes_dnat_and_verifies_guard_and_foreign_table_before_writing`, `windows_never_deletes_foreign_rules_or_unprotects_a_running_publisher` |
| `windows-deploy.ps1` 261, 263, 266, 267, 268, 271, 272, 273 | Preflight, pull and endpoint failures | `reject_foreign_project_volume_bridge_route_or_occupied_port`, `failed_preflight_keeps_active_and_never_takes_backup`, `powershell_rejects_remote_windows_engine_foreign_image_and_pull_failure`, `preflight_rejects_bad_canary_without_touching_the_previous_service_or_lan` |
| `windows-deploy.ps1` 275, 277, 278, 280, 281, 282, 290, 295, 298 | Commit failure, unsafe recovery, rollback and removal | `failed_replacement_recovers_original_mapping_and_catalog`, `failed_commit_rechecks_the_prior_image_before_publication`, `interrupted_recovery_keeps_local_panel_only_on_route_failure`, `unsafe_panel_stops_even_when_policy_withdrawal_fails`, `rollback_uses_newer_live_edits_and_never_restores_the_archive`, `remove_when_interrupted_never_restarts_service_or_deletes_catalog`, `recovery_commit_failure_keeps_lan_closed_and_pending_recoverable` |
| `windows-deploy.ps1` 300, 301, 306, 309, 312, 314 | Publisher ownership, final release and option handling | `windows_blocks_before_lan_binding_and_releases_only_after_effective_verification`, `desktop_backend_must_own_the_exact_lan_address_and_no_wildcard`, `failed_replacement_recovers_original_mapping_and_catalog`, `windows_probes_final_rules_from_all_peers_and_verifies_guard_after_failure`, `windows_never_deletes_foreign_rules_or_unprotects_a_running_publisher`, `remove_when_interrupted_never_restarts_service_or_deletes_catalog`, `wrapper_syntax_inheritance_and_disabled_settings` |

The other 62 locators cover retired native installation, migration, access, maintenance and pairing behavior. No Docker equivalents are required for these cases.

| Native-only source | Lines |
|---|---|
| `test_activation.py` | 159, 275, 290 |
| `test_apply.py` | 40, 76, 92, 144, 177 |
| `test_cli.py` | 55 |
| `test_docker_access.py` | 46, 52, 65, 79 |
| `test_migration.py` | 21, 30, 37, 44, 74, 91, 132 |
| `test_native.py` | 11, 21, 57, 71, 78, 85, 101, 114, 135, 142, 149, 160, 176, 186, 196, 204, 215, 236, 249, 267, 278, 292, 306, 319, 344, 361, 377, 389, 407 |
| `test_ui.py` | 120, 263 |
| `test_uninstall.py` | 87, 116, 128, 145, 155, 170, 184, 216, 241, 258, 273 |

</details>

The historical workflow helpers had additional acceptance responsibilities.

| Previous helper or boundary | Replacement evidence |
|---|---|
| OCI archive and filesystem verification | `complete_single_layer_images_are_verified_before_publishing_the_layout`, `tampering_is_rejected_without_exposing_a_partial_layout`, `both_platforms_require_the_reviewed_trust_roots`, `platforms_must_be_exactly_the_two_linux_targets`, `positional_objects_and_duplicate_keys_are_rejected` |
| OCI installation smoke | Native `xtask smoke`, `rejects_nonempty_docker_even_with_a_guest_marker`, `rejects_another_image_or_architecture_after_loading`, `rejects_partial_removal_and_missing_catalog` |
| Event and release eligibility | `publisher_entry_only_runs_the_checked_master_qualifier`, `only_eligible_channels_receive_the_qualified_index`, `documentation_only_pull_has_no_publication_outputs`, `provenance_failures_stop_before_transfer` |
| Archive and immutable tag rules | `matching_zip_checksum_does_not_authorize_untrusted_content`, `publishing_checks_qualification_again_and_rejects_collisions`, `destination_index_and_each_tag_are_checked_after_copy` |

## Historical acceptance on 2026-11-27

The standalone checkout at d77993ad19bb6725b9eb487e696e4130a90d55f8 produced a single OCI index for linux/amd64 and linux/arm64. Its digest is `sha256:50f1bb130ac44c8939f08e29c715f5efabbc1e4b9c7a4610ab5cad52d03d5a05`. The OCI tar file has SHA-256 `15e3b74d7d4ce8386af713ec3347d5e9f8afa3f29f905ea8a9dc59879bb8cffa`. The verifier checked both platform manifests, configurations, revision labels and layers.

On Docker Engine 29.1.3 with the containerd store the operator loaded the archive and installed the full local index ID with the matching checkout.

| Scope | Observed result |
|---|---|
| Standalone import | The clean extraction passed all 129 original tests with the MiniPC checkout hidden. |
| Final service tests | 162 pytest tests and 2 subtests passed, including browser and TLS coverage. The later OCI smoke-only change did not modify the service or its tests. |
| Actual product archive | Installed into Ubuntu 24.04.5 with Docker Engine 29.1.3. Chromium opened a fresh loopback session without pairing. A tokenless write was rejected. A signed change was visible through the CLI. The service was removed and its catalog retained. |
| Linux LAN and HTTPS | Two Ubuntu KVM machines shared a separate LAN. An isolated test upstream required TLS and authentication. A fixture image added only its private test CA. Host, permitted peer and opted-in Docker client completed CONNECT and HTTPS requests. The excluded source and direct LAN access to the panel were denied. |
| Maintenance with a saved catalog | Verified port change, occupied-port rejection, rollback, local-only configuration, two removals and reinstall with the selection retained. An unavailable upstream stopped replacement before the previous container was disturbed. |
| Linux host reboot | The host restored its scoped nftables rules and Compose service. The permitted peer again completed an HTTPS request. The excluded peer address and LAN management remained blocked. |
| ARM64 | Docker ran the ARM64 runtime module under QEMU emulation from the final multi-platform index. |
| Windows and macOS | PowerShell installer logic and simulated Firewall/PF tests passed. Real Desktop networking and reboot checks on these platforms remain open. |
| Delivery | Local archive and version-matched scripts available. Remote branch protection, PR preview publication, registry pull and promotion require repository-owner configuration and live acceptance. |

At that time the MiniPC used the native installation. For subsequent Docker site operations see the [site runbook](legacy-minipc.md).
