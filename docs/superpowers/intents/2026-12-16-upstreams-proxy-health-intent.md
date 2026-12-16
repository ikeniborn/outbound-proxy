---
topic: upstreams-proxy-health
workflow:
  route: chain
  continuation: execute
review:
  intent_hash: '145c743378df8e74'
  last_run: '2026-12-16'
  phases:
    structure:
      status: passed
    completeness:
      status: passed
    clarity:
      status: passed
    consistency:
      status: passed
    alignment:
      status: passed
  findings: []
result_check:
  verdict: OK
  source: intent
  intent_hash: '145c743378df8e74'
  last_run: '2026-12-16'
  reviewed: true
  docs_checked: true
---
# Intent: Hourly upstream proxy health

**Date:** 2026-12-16
**Status:** approved

## Objective

Let operators compare proxy availability and latency in Upstreams without running manual checks for each proxy.

## Desired Outcomes

- Each configured upstream has one health column with an availability label and separate HTTP CONNECT, ICMP and TCP results in milliseconds.
- A successful HTTP CONNECT tunnel response means available. A failed or timed-out CONNECT means unavailable.
- The CONNECT timing covers the request through the tunnel response. ICMP measures round-trip time to the proxy host. TCP measures connection time to the proxy port.
- The column distinguishes pending results, missing measurements and timeouts from measured values. Blocked ICMP leaves a successful proxy available.
- While the management service runs, measurements refresh every hour even with the browser closed. An open panel shows updated results without a manual reload.
- The Check button immediately left of Add upstream requests an extra measurement for every configured upstream. The hourly schedule continues independently.
- Forwarding and CLI output omit Last check. Stop recording the shared result. Preserve the CLI check command.
- A row Check measures only that proxy and updates its Availability cell. Other rows and the hourly schedule remain unchanged.

## Health Metrics

- Monitoring causes zero changes to upstream selection, forwarding or failover settings.
- A missing ICMP reply causes zero false outages for successful CONNECT checks.
- No proxy credentials appear in health results or diagnostic messages.

## Strategic Context

- Interacts with: operators, the Upstreams table, the configured upstream catalog and the existing proxy checks.
- Priority trade-off: report missing measurements explicitly to preserve trust in the availability label.

## Constraints

### Steering

- Keep the three timings together so operators can compare rows.

### Hard

- Keep monitoring independent of failover decisions.
- Preserve the existing access controls and credential protections.

## Autonomy Zones

- Full autonomy: choose reversible display details and local tests.
- Guarded: verify the timing and scheduling choices with controlled success and failure cases.
- Proposal-first: request approval for changes to privileges or routing behavior.
- No autonomy: do not publish or deploy without explicit authorization.

## Stop Rules

- Halt if monitoring changes the active route or exposes credentials.
- Escalate if a measurement requires broader privileges.
- Done when: an operator sees separate timings and correct availability for working and failed proxies, including blocked ICMP, across an hourly refresh.
- Done when: checks confirm unchanged selection, forwarding and failover settings and no credential disclosure.
- Done when: one click on Check refreshes all upstream results before the next scheduled check.
