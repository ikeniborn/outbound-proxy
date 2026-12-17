---
topic: wireguard-outbound-gateway
workflow:
  route: chain
  continuation: full
review:
  intent_hash: '163c189ac1df4ba6'
  last_run: '2026-12-16'
  phases:
    structure: {status: passed}
    completeness: {status: passed}
    clarity: {status: passed}
    consistency: {status: passed}
    alignment: {status: passed}
  findings: []
---
# Intent: WireGuard outbound gateway

**Date:** 2026-12-16
**Status:** approved

## Objective

Let remote users reach the internet through the selected Outbound Proxy upstream with one WireGuard connection.
Users should not need a second client or per-application proxy settings.
The existing LAN listener rejects external addresses. Keep that protection when adding remote access.

## Desired Outcomes

- An operator can add the optional WireGuard gateway during installation or upgrade on Linux Docker Engine.
- The operator can enable and disable the installed gateway from the local web panel. WireGuard starts disabled on first installation.
- The operator can name a device and provide its WireGuard profile as a QR code or a downloadable `.conf` file.
- The panel shows each device's status, latest handshake, received bytes and sent bytes.
- The operator can disable, re-enable, delete or rekey one device without interrupting other devices. Disabled, deleted and replaced keys cannot pass traffic.
- A user imports one profile into a WireGuard client on Android, iOS, Windows, macOS or Linux. Connecting enables web browsing and supported TCP applications without application changes.
- Every device shares the active upstream. New connections follow manual upstream changes and the existing automatic failover policy without profile changes.
- The gateway provides DNS through the selected upstream. Unsupported traffic is blocked. A failed upstream or disabled forwarding cannot cause direct internet access through the gateway.
- After an update or server reboot, devices, keys, settings and disabled states survive. An enabled gateway resumes service automatically. An active client can reconnect with its existing profile.

## Health Metrics

- Existing local, LAN and Docker clients require zero configuration changes. Their permitted requests still succeed and their denied paths stay closed.
- With WireGuard disabled, proxy forwarding, upstream selection, health checks and failover retain their existing behavior.
- Observe zero direct outbound connections for VPN client traffic, including DNS and IPv6, during normal use, switching, outages and recovery.
- Observe zero successful VPN connections to the management panel, other host services, LAN resources or other VPN devices.
- Observe zero private keys or passwords in logs and diagnostics.
- Record throughput and latency for the same destination and upstream through the ordinary proxy and through WireGuard. No performance threshold applies.

## Strategic Context

- Interacts with: remote users, the operator, WireGuard clients, the router, Linux Docker Engine, Docker Compose, the local panel, Tinyproxy, stunnel and the upstream catalog.
- Priority trade-off: protect traffic and preserve existing service before optimizing speed or cost. Block unsupported traffic even when this prevents an application from working.

## Constraints

### Steering

- Keep device management in the existing panel. Make enrollment a single profile import.
- Reuse the existing upstream selection, monitoring and failover controls.

### Hard

- Limit the gateway server to Linux Docker Engine. Preserve ordinary proxy support on all existing platforms.
- Keep the existing single-service deployment by default. When selected, add the gateway as a second service in the same Docker Compose deployment.
- Isolate gateway network privileges from the proxy service. Keep the gateway outside the management network.
- Expose only one UDP port for remote WireGuard access. Keep the proxy port closed to the internet and the management panel local to the host.
- Route internet traffic from the supplied profiles into the tunnel while connected. Allow only gateway DNS and supported internet TCP traffic through the selected upstream.
- Deny access from VPN devices to one another, the LAN and host services. Enforce isolation even when a client changes its routes.
- Send client DNS through a protected resolver path via the upstream. Proxy IPv6 through the same policy or block it. Block general UDP, including QUIC.
- Limit TCP support to destinations the proxy chain permits. Preserve upstream TLS verification and explicit failover settings.
- Enforce the gateway kill switch whenever the upstream path is unavailable. The gateway cannot control traffic outside the tunnel after a user disconnects.

## Autonomy Zones

- Full autonomy: implement the approved design, panel and tests. Run tests in isolated containers.
- Guarded: select libraries and internal components after a security review. Record the review and proceed only if the approved boundaries hold.
- Proposal-first: obtain approval before changing the agreed architecture or expanding network privileges.
- No autonomy: obtain separate explicit authorization for production firewall changes, deployment on the working MiniPC, image publication or PR publication.

## Stop Rules

- Halt if a client can bypass the upstream, leak traffic or reach a protected service.
- Halt if a change risks disclosing keys or passwords, disrupts an existing proxy mode or needs unplanned system privileges.
- Escalate if restoring isolation or compatibility requires a change to the approved architecture or permissions.
- Done when: an operator enrolls a real WireGuard client and verifies its internet exit through the selected upstream without application proxy settings.
- Done when: the same profile follows upstream changes and configured failover and works again after a server reboot and upgrade.
- Done when: device controls and displayed activity match observed traffic. Disabled, deleted and superseded keys fail while other devices retain access.
- Done when: outage, isolation, DNS and IPv6 checks show no bypass. Existing access checks pass, logs contain no secrets and performance measurements are recorded.
