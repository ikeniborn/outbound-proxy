---
topic: outbound-proxy-rust-rewrite
workflow:
  route: chain
  continuation: full
review:
  intent_hash: 'ca760ac90faaea83'
  last_run: '2026-12-16'
  phases:
    structure: {status: passed}
    completeness: {status: passed}
    clarity: {status: passed}
    consistency: {status: passed}
    alignment: {status: passed}
  findings: []
---
# Intent: Rewrite Outbound Proxy in Rust for Docker

**Date:** 2026-12-16
**Status:** approved

## Objective

Replace the complete Docker edition of Outbound Proxy with Rust in one release.
Remove Python from the repository and eliminate the Tinyproxy and stunnel runtime dependencies.
Keep existing Docker installations usable without reconfiguration.
Use a shared Cargo workspace to prepare for the separately approved WireGuard gateway in a later release.

## Desired Outcomes

- Operators can install and manage the proxy on Linux Docker Engine and Docker Desktop for Windows and macOS without installing Python, Rust or Cargo.
- Existing Docker installation commands, options, container CLI commands, exit codes, API contracts and web panel workflows remain compatible.
- An upgrade preserves the catalog format, credentials, entry order, selection, forwarding and failover preferences, published ports and network settings.
- Authorized local, LAN and Docker clients can send HTTP requests and establish CONNECT tunnels through the selected authenticated HTTPS upstream with unchanged client settings.
- The panel remains accessible locally while forwarding is disabled. Upstream editing, selection, optional Docker inventory and automatic failover retain their existing behavior.
- Operators see separate CONNECT, ICMP and TCP measurements. Startup, catalog changes, hourly checks and manual checks retain their current scope and timing.
- A failed replacement leaves the previous deployment recoverable. Operators can roll back to the previous Docker version without re-entering credentials or losing committed configuration.
- After a reboot, the proxy restores the saved settings and enforces the configured access policy. Removal and reinstallation preserve the private Docker catalog.
- Maintainers can run the Rust tests, verify images and exercise an installation in CI without Python. The first release contains only the proxy product.

## Health Metrics

- Require zero lost or corrupted committed catalog entries across upgrade, interruption, recovery, rollback and reinstall.
- Require zero unauthorized connections to forwarding or management endpoints. Require zero direct client requests that bypass the upstream during failures.
- Require zero accepted upstream connections with an untrusted certificate or a hostname mismatch. Expose no credentials in logs, status, errors or health results.
- Require zero route changes caused by measurement alone. A missing ICMP reply must not invalidate a successful CONNECT check.
- Require zero child processes dedicated to individual forwarded connections.
- Compare CPU use, memory use, latency, throughput and concurrent connections against the previous Docker version under the same workload. Record the results without performance thresholds.

## Strategic Context

- Interacts with: operators, existing Docker clients, the browser panel, CLI and API consumers, upstream proxies, Docker Compose, host network policy and image delivery through GHCR.
- Priority trade-off: protect credentials, data integrity, compatibility and service stability before optimizing performance or delivery speed.
- Design the shared interfaces with the optional Rust WireGuard gateway in mind. The second release adds that gateway after the proxy passes compatibility checks.

## Constraints

### Steering

- Retain the current panel layout and operator workflows.
- Exclude build tools from the runtime image. Share components where the proxy and gateway have the same requirements.

### Hard

- Distribute the proxy only as Docker images for linux/amd64 and linux/arm64. Retain the current Docker host platforms and installation entry points.
- Implement forwarding, TLS integration, management, CLI, monitoring, failover, deployment logic and tests in Rust. Use Cargo to run the test suites.
- Remove Python source, embedded Python and Python dependencies from the repository, including tests, installers, boot recovery, image checks and CI.
- Treat the previous Docker image as an external compatibility fixture for upgrade and rollback. Its historical runtime stays inside that image.
- Preserve shell and PowerShell entry points as compatibility wrappers. Keep the existing browser frontend technology.
- Remove native-only service and installer code. Exclude native-to-Docker migration. Leave existing native installations and their data untouched.
- Preserve Docker configuration and deployment formats, existing access controls, local-only management, explicit LAN and Docker access, and opt-in failover.
- Verify upstream TLS certificates and hostnames. Use established cryptographic libraries. Never fall back to direct forwarding.
- Preserve the previous working configuration on failure. Keep LAN access closed when recovery cannot verify the intended policy or forwarding path.
- Keep WireGuard implementation and publication outside the first release. Preserve the separate gateway intent.

## Autonomy Zones

- Full autonomy: implement the approved design, remove replaced Python and native-only code, port tests and CI, and run isolated Docker checks and benchmarks.
- Guarded: select Rust libraries after a security review. Record the review and proceed only when the agreed trust and privilege boundaries hold.
- Proposal-first: obtain approval before changing the agreed architecture, API contracts, configuration formats or system privileges.
- No autonomy: obtain separate explicit authorization for changes to the working MiniPC, production deployment, image publication or PR publication.

## Stop Rules

- Halt if a change risks data loss, prevents rollback or breaks an existing Docker contract.
- Halt if credentials or traffic can leak, network isolation weakens or TLS verification fails to reject an invalid upstream.
- Escalate if a remedy requires a contract change, additional privileges or a change to the agreed scope.
- Done when: both target images build and pass image verification. The repository and CI contain no Python code or Python dependency. The new images run without Python, Tinyproxy or stunnel.
- Done when: Rust functional and integration tests demonstrate the existing Docker CLI, API, browser, HTTP, CONNECT, TLS, monitoring, failover and access behavior.
- Done when: isolated installation, upgrade, interruption, reboot, rollback and reinstall checks demonstrate the expected state and recovery without manual reconfiguration.
- Done when: the comparative load test records all five metrics and the critical migration has passed an independent final integration review.
- Done when: repository documentation and the project wiki describe the verified Docker release, its compatibility limits and recovery steps.
