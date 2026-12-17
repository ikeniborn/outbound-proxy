---
topic: wireguard-internet-check
chain:
  intent: docs/superpowers/intents/2026-12-17-wireguard-internet-check-intent.md
review:
  spec_hash: '8f50051693d82ec9'
  last_run: '2026-12-17'
  phases:
    structure: {status: passed}
    coverage: {status: passed}
    clarity: {status: passed}
    consistency: {status: passed}
  findings: []
---
# WireGuard internet check

**Date:** 2026-12-17
**Intent:** [Check internet access from the WireGuard card](../intents/2026-12-17-wireguard-internet-check-intent.md)

## Decision

Check the server route inside the Rust proxy. The local panel starts one operation and presents its result.
The proxy already owns the active route, deployment policy, authenticated CONNECT and protected DNS.
This approach preserves the gateway protocol, device state and service privileges.

A temporary client would exercise the tunnel but would require a key and a device lifecycle for every click.
Calling a site from the browser would measure the operator's own route.
The server check cannot establish whether a particular phone, router or mobile network passes packets.

## R1. Authenticated manual operation

Add `POST /api/wireguard/check` to the loopback panel. Apply the existing Host, Origin, content type, size, session cookie and CSRF checks.
Authenticate before and after reading the body. Reject non-objects, extra fields, duplicates and malformed values.
Require only the current opaque `route_id` string and gateway `revision` integer from the displayed status.
Neither field selects a target or an upstream. Preserve the current status and mutation contracts. Add a nullable `route_id` to WireGuard views.
Status polling, page load and visibility changes cannot initiate a check.

Use one non-queuing permit shared across panel connections. Release it on every exit.
Start the single 15-second server deadline after authenticating the command. Include status checks, network I/O and final validation.
Honor earlier session expiry. Do not retain an upstream connection or a diagnostic task past cancellation.
Keep gateway control capacity available during external I/O. Use no health-monitor slots.

| Response | Meaning |
|---|---|
| 200 | Completed observation with `route_id`, `revision`, `upstream`, `elapsed_ms` and `result` equal to `passed`, `dns`, `https` or `exit_ip`. Only `passed` contains `exit_ip`. |
| 400 or 403 | Invalid command or existing authorization rejection. An expired session discards pending results. |
| 409 | The displayed route or revision changed. Refresh the card and discard the measurement. |
| 429 | Another check is running. Do not queue or retry automatically. |
| 503 | Gateway or forwarding unavailable. No success can survive this response. |
| 504 | The server deadline elapsed. Discard any previous IP. |

Return only fixed error text. Use the existing no-store and same-origin policies.
Do not record addresses, third-party responses or credentials in logs, browser storage or durable state.

**Acceptance.** Reject a forged or stale request before sending a test. During a stalled check, reject a second check immediately.
Ordinary status and device actions remain available. Expiry, errors and cancellation release capacity without disclosing an IP.

## R2. Route ownership and cancellation

Read validated gateway status through the existing control channel. Require an installed, enabled gateway and matching revision.
Obtain the committed route from the catalog owner after normal recovery checks.
Require a bound VPN listener and active admission with no pending journal. Do not use the configured name alone.

The VPN admission state owns an identifier for each active period. Ordinary status reads preserve it.
Pausing or replacing an active route retires it. Resuming creates a new identifier even for the same upstream name.
Use the existing cancellation signal and a private snapshot of the route's entry, transport and policy.
A public identifier carries no URI, credential, pointer or device identity. Keep private input out of serialized status and diagnostic output.
Release catalog, session and admission locks before network I/O.

Watch route cancellation throughout both stages. Drop in-flight work on cancellation.
Before returning a measurement, recheck the current gateway and route and reject a disabled gateway, changed revision or retired route.
Do not modify the selection, recovery journal, failover scheduler, upstream measurements, peer list or VPN traffic counters.
The check uses no artificial peer and does not acquire an existing device's grant.

**Acceptance.** Exercise a manual switch, failover, a pause followed by the same name, a missing listener and pending recovery.
A late reply from an old route cannot produce a success on its replacement. Probing alone leaves an existing tunnel usable.

## R3. Positive DNS and HTTPS evidence

Use the deployed Cloudflare service only. Use the same verified upstream and numeric target policy for both exchanges.
Do not use the host resolver for the test name, follow redirects, retry another destination or fall back to direct traffic.

1. Through a fresh gateway resolver, send one standard IN A query for `one.one.one.one`.
   Use [DNS over HTTPS](https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/make-api-requests/dns-wireformat/) at `1.1.1.1:443` with TLS for `cloudflare-dns.com`.
   Require the existing matching, fully parsed response. Require an untruncated successful answer for the exact name containing its [public IPv4 address](https://developers.cloudflare.com/1.1.1.1/ip-addresses/) `1.1.1.1`.
   Do not count authority records, additional records or unrelated addresses as answers. Do not connect to any address supplied by an arbitrary reply.
2. Check the policy for `1.1.1.1:443`. Use a new authenticated CONNECT through the same entry.
   Verify the inner TLS identity for `1.1.1.1`. Request only `GET /cdn-cgi/trace` with Host `1.1.1.1`.
   Keep credentials on the outer connection. Require HTTP 200, the existing header bounds and a completely framed body of at most 4096 bytes.
3. Accept exactly one valid public IPv4 `ip=` field in the [Cloudflare diagnostic response](https://developers.cloudflare.com/fundamentals/reference/cdn-cgi-endpoint/).
   Reuse the special-address classification separately from deployment-specific destination exclusions.
   Discard all other fields. Report failure at DNS, HTTPS or exit IP as appropriate.

Use a monotonic timer across the operation. A timeout takes precedence over an incomplete observation.
The total duration includes DNS, establishment and response handling. It is separate from the upstream list's CONNECT timing.

**Acceptance.** Controlled TLS origins must see the required requests through the same upstream, in order.
Reject wrong certificates, mismatched questions, negative or truncated answers, redirects, incomplete or oversized bodies, duplicate, invalid and private IP values.
Stop on DNS failure before the trace request. Observe zero direct destination and DNS connections.

## R4. WireGuard card

Keep the selected upstream in **Forwarding**. Remove the second **Selected upstream** field.
Retain the public endpoint and proxy forwarding readiness. Replace “Available · destination unverified” with a clear readiness label.
Put **Check internet** and its result in the freed space. Explain that the server checks Cloudflare and that devices require their own tests.

| State | Behavior |
|---|---|
| Absent, unavailable, off or forwarding stopped | Follow the card's visibility rules. Disable the check and clear transient data. Give the applicable reason. |
| Ready | Show an untested state until a click. Refreshing unchanged status preserves an observation. |
| Checking | Clear the previous IP. Indicate progress and disable repeated checks. Preserve device controls. |
| Passed | Show the tested upstream, external IP, elapsed time and local completion time. Label the observation as a past check. |
| Failed or interrupted | Distinguish DNS, HTTPS, IP, timeout, busy and unavailable states. Never infer a general internet outage from one endpoint. |

Use text content and a polite live status region. Use existing styles and fit narrow and wide viewports.
Tie display to the session, route identifier, gateway revision and latest local request.
Clear the result when the card observes a change or loses a valid session. Ignore late responses, including after page restoration.
Keep the existing polling interval. Polls refresh the gateway state only.
A change made elsewhere is observed on the next successful refresh. Do not retain a result on a failed status read.

**Acceptance.** Check the actual browser at 360, 390 and 1280 pixels. Observe a single manual request, each state, retained unchanged results and stale reply rejection.
Verify the existing enrollment and one-time profile workflow, management controls and the absence of external browser requests and persistent data.

## R5. Verification and MiniPC delivery

Record the relevant [Clash Verge Rev patterns](https://github.com/clash-verge-rev/clash-verge-rev/tree/v2.6.0) in the project wiki.
Take the separation of measured states and the timestamp from that comparison. Keep rates, filtering and backup UI outside this delivery.

Run focused tests, related regressions and one full locked workspace suite on the final stable inputs.
Exercise actual HTTP, DNS and TLS with controlled origins, and a browser with the real panel.
Review the implementation and verify the candidate image against the [image procedure](../../image-channels.md#build-and-check-the-image).
Follow the [isolated gateway checks](../../container-acceptance.md#wireguard-qualification-on-disposable-guests).
Rehearse upgrading a working two-service site and returning to the previous pair. Preserve live volumes through rollback.
Block delivery on a failed check, an unverified baseline or any bypass.

Only the parent updates the MiniPC. Follow the [two-service procedure](../../legacy-minipc.md#upgrade-both-services).
Verify both current images and the saved server identity. Record private comparisons of current device settings and keys.
Cover TCP 18888 and UDP 51821 with the authorized temporary nftables and startup protection.
Keep the existing UDP 51820 service, router, endpoint and persistent access rules unchanged.
Back up both stopped writers privately. Replace the pinned image for both services, preserving the catalog and gateway volumes.
On failure, recover the prior verified pair using the current volumes and revocations. Never restore old peer permissions from a snapshot.
Verify the prior state or keep the hold and escalate. Remove temporary controls after verified recovery or successful release.

**Acceptance.** Verify the real panel and compare its exit with an independent HTTPS request through the same selected upstream.
Recheck LAN and Docker forwarding, management denials, enabled state, every original device, server identity and startup policy.
Confirm the temporary rules and startup protection are gone. Record the deployment evidence without secrets.
Report the limits of the server check. No router change, publication, host reboot or new client profile is required for the panel check.

## Acceptance (from intent)

- Forwarding shows the selected upstream. WireGuard shows the upstream name only in the result of a specific check.
- The operator can select **Check internet** in the WireGuard card only when WireGuard is on and forwarding is ready.
- The card distinguishes an untested route, a check in progress and a completed check. It sends no background internet checks.
- A successful result identifies the tested upstream, the external IP observed by Cloudflare, the total elapsed time and the check time.
- A failed check identifies the failed stage or a timeout. It does not claim that every internet destination is unreachable.
- A route change clears the result. A late reply cannot describe a replacement route.
- The card identifies this as a server test. The operator can distinguish it from a phone's handshake or internet access.
- The updated panel works on the MiniPC. Existing WireGuard devices retain their settings and keys.

- Done when: the MiniPC card shows a successful manual check through the selected upstream and its exit IP matches an independent request through that route.
- Done when: disabled, unavailable, failed, timed-out, concurrent and switched-route checks produce the expected states without an obsolete success or direct fallback.
- Done when: regression checks pass, the original devices and server identity are preserved, temporary controls are removed and the Clash Verge Rev recommendations are recorded.
