---
topic: wireguard-internet-check
workflow:
  route: chain
  continuation: full
review:
  intent_hash: 'bb90eb1b48883a67'
  last_run: '2026-12-17'
  phases:
    structure: {status: passed}
    completeness: {status: passed}
    clarity: {status: passed}
    consistency: {status: passed}
    alignment: {status: passed}
  findings: []
---
# Intent: Check internet access from the WireGuard card

**Date:** 2026-12-17
**Status:** approved

## Objective

Let the operator check the WireGuard server's internet route from the local panel.
The working phone connection still leaves the card showing “Available · destination unverified”.
Separate forwarding readiness from an actual DNS and HTTPS result. Remove the repeated upstream field.

## Desired Outcomes

- Forwarding shows the selected upstream. WireGuard shows the upstream name only in the result of a specific check.
- The operator can select **Check internet** in the WireGuard card only when WireGuard is on and forwarding is ready.
- The card distinguishes an untested route, a check in progress and a completed check. It sends no background internet checks.
- A successful result identifies the tested upstream, the external IP observed by Cloudflare, the total elapsed time and the check time.
- A failed check identifies the failed stage or a timeout. It does not claim that every internet destination is unreachable.
- A route change clears the result. A late reply cannot describe a replacement route.
- The card identifies this as a server test. The operator can distinguish it from a phone's handshake or internet access.
- The updated panel works on the MiniPC. Existing WireGuard devices retain their settings and keys.

## Health Metrics

- Admit at most one internet check at a time. Apply one 15-second deadline to the entire server check.
- Observe zero direct destination or DNS connections from the check. Observe zero browser connections to the external test service.
- A check causes zero VPN session interruptions, route changes, failover decisions or edits to devices and configuration.
- Existing HTTP, CONNECT, local management restrictions, protected DNS and manual and automatic route switching continue to pass their checks.
- Preserve the server identity and every existing device's public identity, address and enabled state across delivery.

## Strategic Context

- Interacts with: the local operator, the web panel, the WireGuard gateway, the Rust proxy, the selected upstream and Cloudflare.
- Priority trade-off: prefer a trustworthy result and one provider over probing more sites. A failure at that provider limits the conclusion.
- Review Clash Verge Rev for useful patterns. Keep unrelated ideas as recommendations.

## Constraints

### Steering

- Keep the existing panel layout and device workflow. Use plain status text and make the last measurement clear.
- Keep the check independent of the upstream list's health display.

### Hard

- Require the authenticated local panel and an enabled gateway with a committed forwarding route.
- Use only fixed Cloudflare DNS and HTTPS requests through the same selected upstream. Verify TLS and the actual replies.
- Never accept an operator-supplied target or fall back to a direct connection. Preserve destination exclusions.
- Keep the result transient. Do not expose credentials, private keys or raw third-party responses.
- Keep the current device profiles, access boundaries, port mappings and recovery policy.

## Autonomy Zones

- Full autonomy: implement the approved design, run isolated tests and document the results.
- Guarded: after review and successful checks, the parent may update both MiniPC services during a brief interruption. Use verified private backups, temporary nftables controls for TCP 18888 and UDP 51821, systemd startup protection and a rehearsed rollback. Remove temporary controls after verification or safe recovery.
- Proposal-first: obtain approval for a different provider, broader network access or changes to the agreed delivery procedure.
- No autonomy: do not change the router, reboot the MiniPC, publish images or branches, open a pull request or replace existing device keys.

## Stop Rules

- Halt if the check can bypass the selected route, report a stale success, expose secrets or change forwarding behavior.
- Halt delivery if review, isolation, backups, rollback or the baseline cannot be verified. Recover the prior pair on a failed update.
- Escalate if recovery could change existing identities, restore revoked access or require new privileges.
- Done when: the MiniPC card shows a successful manual check through the selected upstream and its exit IP matches an independent request through that route.
- Done when: disabled, unavailable, failed, timed-out, concurrent and switched-route checks produce the expected states without an obsolete success or direct fallback.
- Done when: regression checks pass, the original devices and server identity are preserved, temporary controls are removed and the Clash Verge Rev recommendations are recorded.
