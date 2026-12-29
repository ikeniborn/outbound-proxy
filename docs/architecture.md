# Outbound Proxy architecture

Applications keep one HTTP proxy address while the operator changes the route behind it. The Rust proxy owns the upstream catalog and chooses a route for each connection. The optional Linux WireGuard gateway sends permitted device traffic to the proxy for routing.

The [v0.20.0 release](container-acceptance.md#proxy-panel-and-automatic-failover-in-v0200) supports standalone forwarding and routing profiles. For installation and the first request, start with the [user guide](../README.md#docker-quick-start).

## Request paths

```mermaid
flowchart TD
    host["Host application"] -->|"Loopback"| proxy
    lan["Allowed LAN client"] -->|"LAN rule"| proxy
    client["Container"] -->|"Client bridge"| proxy
    device["Remote device"] -->|"WireGuard UDP"| wg["Linux gateway"]
    wg -->|"TCP or DNS over Unix socket"| proxy
    proxy["Rust proxy"] --> profile{"Routing rules?"}
    profile -->|"Off or internal probe"| selected["Selected upstream"]
    selected --> route{"Upstream type?"}
    profile -->|"Matching domain, subnet, country or *"| pool{"Profile member available?"}
    pool -->|"Yes"| route
    pool -->|"No"| failure["Fail and record error"]
    profile -->|"Disabled match or no applicable rule"| origin["DIRECT to public destination"]
    route -->|"VLESS"| helper["Private Xray process"]
    route -->|"HTTPS"| https["HTTPS proxy"]
    helper -->|"TCP with TLS or REALITY"| vless["VLESS server"]
    https --> destination["Destination or DNS resolver"]
    vless --> destination
```

The forwarding listener checks the source address before accepting a request. Each admitted session handles one HTTP transaction or one CONNECT tunnel. The [relay](../crates/proxy/src/forward.rs) validates HTTP framing. The [transport](../crates/proxy/src/transport.rs) opens the selected path.

- **HTTPS proxy.** The service verifies the provider certificate before sending proxy credentials. For a [fixed IPv4 link](operations.md#add-an-upstream-and-verify-the-route), the numeric host controls the TCP destination. An optional `sni` name controls both TLS SNI and certificate verification. HTTP requests use absolute URLs. CONNECT creates a tunnel for the client's encrypted traffic.
- **VLESS.** The service starts [Xray](../crates/proxy/src/upstream.rs) on demand. It passes settings on standard input and speaks HTTP proxy protocol over a private Unix socket. Xray connects to the VLESS server over TCP with TLS or REALITY. Vision is optional with REALITY.

Xray runs inside the proxy container. The Unix socket keeps its HTTP listener private and avoids publishing another port. Overlapping connections for one VLESS link share the helper. The process exits when the last stream closes. A new connection can incur startup time. The image includes the [pinned executable and license](image-channels.md#vless-runtime).

If setup fails, the request fails. The relay never replays an interrupted request or switches to DIRECT on upstream failure.

## Optional authenticated HTTPS ingress

The [secure listeners](secure-proxy.md) bind independently when forwarding and routing are enabled.
Standalone listeners use the forwarding interface. The [Traefik deployment](https-proxy-deployment.md#share-tcp-443-with-traefik) binds both sockets only on the dedicated backend interface.
The service loads each TLS identity after dropping bootstrap privileges. The private HTTP source list does not authorize either socket.

- TCP 18443 requires the client certificate chain and an exact allowed leaf before reading HTTP. A failed handshake cannot switch authentication methods.
- TCP 18444 requires Basic proxy credentials inside TLS. The [password verifier](../crates/proxy/src/password.rs) checks the account before resolution. A grant covers setup and relay. Each account snapshot preserves the permits of unchanged users. Changing a record cancels its grants.

The [optional account manager](../crates/proxy/src/password/management.rs) shares this grant set with the private panel, including across forwarding restarts.
Authenticated GET and POST requests to `/api/access` require the panel cookie and CSRF token. Writes also require the exact panel origin and the current account revision.
The manager serializes writes, locks the directory, compares the approved file and replaces it atomically before publishing grants.
Each refresh checks the file against the accepted bytes. An unsafe or inconsistent snapshot withdraws all password grants.
Disconnect replaces only the selected grant in memory. Catalog changes and rollbacks leave the [account store](secure-proxy.md#manage-passwords-in-the-panel) untouched.

The [installer](../crates/installer/src/https.rs) sets `OP_HTTPS_BACKEND_IP` and `OP_HTTPS_PEER_IP` together for Traefik.
Both sockets require the edge source address on this bridge. The password socket also requires a service certificate.
The device socket verifies the original client over TLS passthrough. The two trust stores must have disjoint CA keys.
The [edge configuration](../crates/installer/src/https/traefik.rs) reserves two exact SNI names and advertises HTTP/1.1 on the password route.
The proxy gains no Docker access from these settings. The optional inventory helper keeps its existing privilege boundary.

Each listener serves one CONNECT on port 443 per TLS connection. It takes only matching profile members with numeric IPv4 endpoints. For a hostname each attempt uses the member’s encrypted resolver through that member and pins an allowed IPv4 answer for the data tunnel. A literal public IPv4 address requires an enabled subnet, country or wildcard profile and passes the same destination policy without a DNS lookup. No route means refusal. Neither listener selects DIRECT or the global upstream. DNS and route changes withdraw the secure sessions. The panel displays the `Secure` input as HTTPS in the route reports.

## Optional routing profiles

The private catalog holds [routing profiles and members](operations.md#configure-routing-profiles). The panel reads the configuration and recent failures at `/api/routing`. Each profile has a separate editor. Its save sends the complete catalog of profiles, including any confirmed membership transfer. A write requires an authenticated session and the current generation. Enabling, disabling or editing active rules during forwarding uses the forwarding journal and retires sessions. Disabled profiles stay in the catalog. A disabled suffix resolves to DIRECT before wildcard fallback. A disabled wildcard contributes no route. The startup migration never replaces explicitly disabled profiles with a legacy wildcard. The installer includes routing settings in restore checks. CLI status omits them.

With rules disabled, published endpoints and Docker clients use the selected upstream. WireGuard activation requires enabled rules and an enabled profile with a member and a domain, subnet, country or wildcard. When enabled, each upstream belongs to one profile. A whole-label suffix belongs to at most one rule. The [validator](../crates/gateway-api/src/routing.rs) rejects duplicates and ancestors independently of input order. Both the catalog and backup verifier check the same invariants.

A profile can add `subnets` (up to 128 public IPv4 CIDRs) and `countries` (unique ISO 3166-1 alpha-2 codes). Empty fields are omitted for older catalogs. The validator rejects host bits, special ranges and overlapping manual networks. Numeric targets try manual networks, then the [local country database](operations.md#route-ipv4-addresses-without-a-hostname), then `*`. Sapics supplies the estimated server country. With MaxMind, location takes priority over network registration regardless of profile order. Paused matches reserve their targets. A name uses only domain rules, even if its resolved IP would select a different profile.

The [proxy reader](../crates/proxy/src/geoip.rs) shares one verified, immutable memory snapshot across listeners. A [host timer](operations.md#automate-daily-updates) checks one source daily. It verifies the published SHA-256 for Sapics or uses GeoIP Update for MaxMind. The host validates staged bytes through the running proxy and publishes by atomic rename. The service checks for changes every 30 seconds. It verifies the replacement outside the reader lock and keeps the previous snapshot on failure. New requests use the latest verified snapshot. The authenticated routing response includes the active source, build epoch, verified snapshot size (`geoip_bytes`), accepted country codes, last host check and local reload status. Without a verified snapshot, required country lookups fail closed. A successful lookup without a matching country uses the normal fallback. The installer validates the catalog independently of the site database.

The transport orders members by observed availability, then catalog priority. It splits the remaining setup time among remaining candidates. Connection errors and upstream CONNECT 5xx responses can try another member before client data flows. A refusal such as 403 or 429 ends the CONNECT attempt and appears in the routing log. Once an HTTP request starts, a failure can affect only later connections. Exhausting a profile fails the request. A bounded in-memory log retains the last 100 routing failures.

Published endpoints and the Docker bridge retain their source checks. The HTTP proxy matches the request authority. An unmatched name or IP uses the single optional `*` profile. Without that rule, DIRECT resolves the name and pins a permitted public IPv4 address. HTTP uses the origin path and query. CONNECT uses a raw socket. Neither sends proxy credentials or increments upstream counters.

The gateway and proxy authorize the numeric VPN destination. With rules enabled the proxy acknowledges the authorized stream and inspects up to 32 KiB for up to one second. The [parser](../crates/proxy/src/hostname.rs) reads a visible TLS server name or HTTP Host. The relay preserves consumed bytes and connects to the original address. An absent name or numeric Host uses the authorized destination for subnet and country matching. The VPN resolver matches the question independently. It preserves wire label boundaries and uses the same profile priority as TCP. A later connection can use a different member if availability changes.

The proxy matches validated DNS questions against complete labels, independent of the question type. An enabled match restricts retries to that profile. Each attempted member uses its own provider from `member_dns` or inherits the saved profile policy. A miss without `*` uses direct, verified Cloudflare DoH from the service. The deployment policy still excludes forbidden destinations. The service never sends a failed profile query through DIRECT.

Only the built-in DoH resolver can reuse a connection. Each immutable route keeps one idle slot and checks the upstream name or DIRECT before checkout. The previous grant owns the slot until a fresh authorized query takes it. A committed DNS policy change drains VPN sessions and replaces the snapshot. The HTTP listeners stay open.

The authenticated comparison endpoint `POST /api/routing/dns` accepts a saved member name and catalog generation. It uses two batches of three fixed resolver addresses with a five-second limit per batch. Only a verified reply with a permitted IPv4 answer qualifies. The comparison shares the manual check slot and deadline, releases the catalog lock before network work and rejects a superseded generation. It leaves availability and priority unchanged.

The [manual profile check](operations.md#check-internet-for-a-profile) uses authenticated POST `/api/routing/check`.
The browser sends the profile name and catalog generation. The service selects the first active member and applies its effective DNS policy.
It releases both locks before testing DNS and Cloudflare HTTPS. Route retirement cancels the probe.
The service rechecks the generation and member before reporting the result. The legacy WireGuard API shares the concurrency limit and deadline.

The internal loopback listener retains the standalone route for legacy probes. With rules enabled, a published HTTPS probe can use DIRECT. The installer also checks members of enabled profiles with domain, subnet or country rules in catalog order until one passes. It rejects a deployment if all candidates fail or the published probe fails. It rechecks the committed generation.

## Listeners and management

The [base Compose file](../compose.yaml) starts the proxy with a read-only root filesystem and a writable catalog volume. The installer adds the requested networks and services. These addresses apply to the standalone defaults.

| Caller | Path | Access boundary |
| --- | --- | --- |
| Host application | `127.0.0.1:18888` → `172.29.240.2:18888` | The host port can change. The container port stays fixed. |
| Host browser | `127.0.0.1:18890` → `172.29.240.2:18890` | The panel can change routes and reveal provider credentials. Keep it on loopback. |
| Container CLI | `/tmp/outbound-proxy/control.sock` | Private socket inside the proxy container. |
| LAN client | Host LAN address and configured forwarding port | Optional host policy restricts the source subnet. |
| Docker client | `172.29.241.2:18888` on `outbound-proxy-clients` | Requires the deployment option, attachment to the internal bridge and enabled Docker forwarding. |
| WireGuard client | Configured host IPv4 address, UDP 51821 by default | Optional gateway on native Linux Engine. Only its UDP endpoint needs router forwarding. |

The browser opens a local session with an HTTP-only cookie and a CSRF token. The [panel](../crates/proxy/src/panel.rs), [CLI](../crates/proxy/src/control.rs) and automatic checks share an [operation owner](../crates/proxy/src/operations.rs). This gives all three paths the same validation and commit rules. Public views omit provider credentials.

The local session grants access to saved links. **Show** sends a same-origin `POST /api/upstream/uri` with the upstream name and catalog generation.
The owner checks the committed generation under the catalog lock and rejects pending recovery. Only this request returns one full URI in a no-store response.
The editor discards stale replies and excludes the read-only preview from updates. The language selector stores only `en` or `ru` under `panel-language` in local storage.

The base proxy runs as UID 10001 without a Docker socket. Optional [inventory](container-install.md#docker-clients-and-inventory) starts a separate helper as UID 10002. The bootstrap process drops privileges before starting the panel. The helper inspects the configured network. Access to the Docker socket is privileged even with a read-only mount.

The [managed MiniPC](legacy-minipc.md) has its own Compose override, external volumes, ingress policy and client bridge. Use its deployment record for the actual endpoints.

## Selection and failover

The [catalog](../crates/proxy/src/catalog.rs) stores entries in priority order and records the selected name separately. An entry's position is its priority, so two entries cannot tie. Reordering changes the next search and refreshes active domain routes.

A rename updates the selected name when necessary. Leaving the URI blank preserves the credentials and per-entry DNS settings. During forwarding, an edited URI must pass its own probe if it belongs to an active profile or the selected standalone entry.

With rules on, forwarding activation probes eligible profile members using their own DNS and test domains. It prefers members without known failures and preserves catalog priority within each group. One success permits activation. The operation checks the original generation again before publication.

Older readers require a valid `selected` name while forwarding is enabled. First activation without a name stores the first passing member. Removing that entry stores another member of the same active profile, then a member of another active profile, then any remaining entry, in catalog order. Removing the last entry stops forwarding. The journal commits the reference, membership and member DNS changes together. The panel reads the return route and generation together from `/api/routing`.

Authenticated `/api/state` and `/api/action` responses that return a catalog view carry its generation in `X-Catalog-Generation`. The JSON format stays unchanged. During pending recovery, the service omits the header. Each removal uses the displayed row's generation. If it is missing or differs from the routing snapshot, the panel asks for a refresh before confirmation.

Running views also carry `X-Proxy-Listeners` from the live HTTP and HTTPS listener tasks. The panel uses this header for the HTTPS inactivity warning on **Proxy**. The page header shows service status without a protocol list.
Authenticated GET `/api/proxy/connections` returns the configured password and device addresses and the Docker listener.
A null address means the listener is absent. An empty string means the installer supplied no address for an installed listener.
The panel obtains the host and LAN addresses from the existing deployment endpoints. It never uses request headers to infer a public hostname.

```mermaid
flowchart TD
    probe["Probe the active listener"] --> failed{"Probe result?"}
    failed -->|"First failure"| retry["Wait three seconds"]
    retry --> probe
    failed -->|"Probe passed"| keep["Keep current selection"]
    failed -->|"Second failure"| scan["Try eligible entries in priority order"]
    scan -->|"None passed"| keep
    scan -->|"First success"| fresh{"Catalog unchanged?"}
    fresh -->|No| discard["Discard stale result"]
    fresh -->|Yes| commit["Activate the verified route"]
```

The [scheduler](../crates/proxy/src/failover.rs) checks every running standalone route. Both scheduled and manual checks skip profile mode. The compatibility field `failover` remains in the catalog and status for older readers. Startup requires no catalog rewrite. The default interval is 60 seconds. It checks the active local listener, then tries alternatives from position 1 after two failures. It skips the current entry. With WireGuard installed, it also skips entries whose saved DNS policy differs, even when the gateway is off.

The first passing eligible candidate wins. If no candidate passes, the current selection remains. Recovery of a preferred route leaves a healthy reserve selected. Each active profile independently orders its members for TCP and VPN DNS. For controls and examples, see [automatic failover](operations.md#automatic-failover).

## Measurements and traffic

Authenticated POST `/api/routing/health` accepts the saved generation and profile name. The owner checks both and queues all members on the existing worker. The panel polls `/api/health` for individual results. With active rules, the owner reads the catalog generation and measurements under the same lock. During a write, a poll can return byte counters without a verified generation. The panel only shows profile measurements and choices for the displayed generation. A changed endpoint, profile, DNS policy or test domain invalidates the old measurement. A test-domain change preserves live sessions and byte totals.

The [HTTPS upstream resolver](../crates/proxy/src/upstream_dns.rs) returns numeric IPv4 endpoints directly for forwarding and TCP health measurements. Only hostnames enter the blocking pool.
When Linux reports no IPv6 address outside loopback in `/proc/net/if_inet6`, the resolver requests IPv4 addresses only.
This prevents a lost AAAA reply from delaying a usable A record. An unreadable interface list or another IPv6 address preserves system address selection.
Each lookup checks the current namespace. The service tries the returned addresses in order and keeps the original TLS name.

The [availability check](operations.md#check-profile-upstream-availability) pins each attempt to one upstream. It resolves the test name through that member with its effective DNS policy. It accepts A records only for the question name or its validated CNAME chain. The deployment policy filters addresses before numeric CONNECT. TLS and HTTP keep the original name. Profile checks use the member directly without applying domain rules again or following redirects. With rules off, automatic failover tests the current upstream through the private listener.

For an active profile the health worker limits each DNS and HTTPS probe to five seconds. The resolver divides this budget equally among the configured DNS addresses. The outer deadline also covers HTTPS. On the first failure the worker schedules one retry for the same target after three seconds. Other targets can run during the delay. Only the final result updates the measurement and member priority. Replacing or removing the target discards the pending retry.

| Signal | Producer | Effect |
| --- | --- | --- |
| [Availability](operations.md#read-upstream-availability) | The health worker measures each entry at startup, after relevant edits, hourly and on request. Profile members use encrypted DNS and end-to-end HTTPS. Outside profiles, HTTPS measures CONNECT and VLESS probes the site. | Updates the panel and informs profile priority. It preserves the global selection. |
| Route validation | Selection, activation and the failover scheduler check the member’s profile site or the legacy `example.com` target outside active profiles. | Can reject a candidate or commit a verified replacement. |
| Profile choices | The authenticated health response uses the live routing snapshot and the same candidate ordering as forwarding. | Shows the first candidate for each active profile, including a retry warning if all members previously failed. |
| [Domain analytics](operations.md#read-domain-analytics) | The proxy records individual setup outcomes for VPN, Published, Docker and authenticated HTTPS. A retry records the preceding failure. | Shows attempts by destination, input, profile and actual exit. DNS and private probes are excluded. |
| [Connection quality](operations.md#compare-connection-quality) | The proxy records retries and terminal outcomes by input and observed exit. | Reports setup and transfer failures independently of routing decisions. |
| [Upstream traffic](operations.md#read-upstream-traffic) | The proxy counts stream bytes per saved URI, including gateway traffic and checks using that stream. The browser samples totals about every 15 seconds. | Shows rates over five minutes. No bandwidth test is generated. |
| [Proxy traffic](operations.md#read-proxy-traffic) | Two process-wide counters measure client reads and writes for published HTTP, Docker HTTP and authenticated HTTPS tunnels. Authenticated GET `/api/proxy/traffic` returns only `rx_bytes` and `tx_bytes`. | Proxy shows both totals, their sum and rates from consecutive readings. It never polls login records for traffic. |
| [Docker clients](operations.md#read-docker-client-traffic) | Authenticated GET `/api/docker/traffic` reads the configured listener and up to 500 [bridge peers](../crates/proxy/src/docker.rs). The listener ACL precedes socket address collection. | The browser prefers the last optional inventory. A [host snapshot](legacy-minipc.md#show-container-names-without-the-docker-socket) can also supply names or a gateway label for observed peers. Traffic polling queries neither Docker nor DNS. |
| [Device traffic](operations.md#read-wireguard-traffic) | The gateway counts bytes for individual WireGuard peers. | Shows device usage. Its measurement point differs from the upstream stream counters. |

A rename keeps the same link counters. Restarting the process, removing an entry or replacing its link resets the corresponding totals. A hidden panel or a gap in readings can reset the graph while the service continues counting.

[Domain analytics](../crates/proxy/src/analytics.rs) uses a shared in-memory list of at most 500 routes ordered by last use.
Per-minute counters expire after 24 hours on reads, writes and an idle timer. A clock rollback across a minute boundary clears the list.
The authenticated panel reads a summary through GET `/api/analytics`. An explicit same-origin POST with `{"clear":true}` clears it independently of routing errors.
Authenticated GET `/api/analytics/clients` reads a separate list of up to 500 VPN, Published, Docker and Secure client routes with the same expiry rules.
Both lists update under one lock. Eviction from one list leaves the other intact. The aggregate response omits client IDs and labels.
The separate Docker table keeps IPs in memory on the proxy. Its latest request records the method and resolved profile and exit without retaining destinations.
Newer requests supersede earlier ones per IP. A missing route differs from a completed DIRECT request. Live connections keep their counters during eviction.
VPN uses the admitted device ID. The panel joins names by ID from the authenticated WireGuard status and falls back to numbers.
Published and Docker use separate 64-bit aliases for the TCP peer address. Ports and forwarding headers do not affect them.
For Secure, each attempt carries the alias of the authenticated password grant or the verified device leaf. The edge IP cannot identify these clients.
The client object uses `published`, `docker`, `account` or `device` for these temporary hexadecimal strings. The process randomizes aliases on startup.
Only the authenticated client report populates the optional row field `label` on response copies.
For Docker rows, it checks the selected bridge through the live inventory helper when configured. Otherwise it reads the optional [host snapshot](legacy-minipc.md#show-container-names-without-the-docker-socket) up to 30 seconds old.
The proxy computes aliases for current members and the gateway using the same process seed. Missing or ambiguous matches leave the label absent.
The reserved label `Bridge gateway` identifies the host path. Member names describe current membership, which can differ from historical ownership.
For HTTPS, the panel joins labels to active managed grants after the Docker lookup. An edit holding the account lock can temporarily hide labels.
The history retains no account name, label or certificate. A replaced grant has a new identity even when its login is reused.
Shared addresses and possible hash collisions make the alias unsuitable for authentication or access control.
The panel polls the selected analytics report only while visible. It persists no analytics data.

Authenticated GET `/api/quality` returns the [connection summary](../crates/proxy/src/quality.rs).
The analytics clear action resets the client, domain and quality reports. The **Errors** view reads the independent log from GET `/api/routing`. Its DIRECT shortcut opens the profile editor with the same profile order and generation as the displayed log.
The quality list holds the 500 most recently updated input and exit pairs in memory.
Domain eviction and the rolling 24-hour window do not affect these counters.
Each observed socket contributes one final setup error or one terminal relay result, even if its task is cancelled.
The HTTP listener starts observation after its source check. VPN observation starts after the proxy identifies a TCP frame.
Unclassified frames, earlier listener rejections, DNS requests and private failover probes are excluded.
The proxy stores no client identity, destination, credentials, payload or raw error text in this summary.
The summary never changes candidate order, deadlines or retry eligibility.

Authenticated GET `/api/quality/details` returns the same snapshot with additional counters when available.
For HTTPS, the optional `setup_error_details` map subdivides `setup_errors.setup_error` by the last attempted member.
Its keys are `dns_no_ipv4`, `dns_nxdomain`, `dns_failure`, `address_blocked`, `tunnel_failed`, `timeout` and `no_candidate`.
A timeout inside an exhausted member loop retains its existing `setup_error` total. A top-level `setup_errors.timeout` stays separate.
Earlier attempts keep their retry counts. Consumers must count only `setup_errors` for totals and rollback checks.
The optional `exit_io_details` map breaks down `relay.exit_io` by `read`, `write`, `shutdown`, `tls_eof` and `tls_shutdown`.
Only the first terminal outcome counts. A client-side error recorded first suppresses exit details.
GET `/api/quality` preserves the original fields and totals. The panel accepts rows without details.
The routing log keeps its five fields. A setup future tracks its current phase across nested timeouts and retries.
A local timeout uses a fixed phase label in `reason`. Remote HTTP errors keep their status.
The panel uses the existing profile choice and retry flag to show unavailability without changing selection.

## Optional WireGuard gateway

The [gateway](../crates/gateway/src/) uses the same immutable image as the proxy with a separate entry point and UID 10003. It processes WireGuard in userspace on a dedicated transport bridge. It has no host tunnel interface, provider catalog or Docker socket. Two [Unix sockets](../crates/gateway-api/src/ipc.rs) separate control from traffic. Each endpoint verifies its peer's identity.

| Socket | Listener | Client and purpose |
| --- | --- | --- |
| `/run/op-control/gateway.sock` | Gateway | The proxy reads status and manages peers for the local panel. |
| `/run/op-data/proxy.sock` | Proxy | The gateway requests permitted TCP connections and DNS resolution. |

The proxy serializes WireGuard activation with edits that could remove the final usable profile. It reads gateway status outside the catalog lock. The panel stops the gateway by revision after confirmation, then retries the rejected edit with the original catalog generation. The proxy checks that generation under the catalog lock, including for upstream removal. A conflicting catalog edit leaves the gateway off. The data listener requires a usable committed profile even when an older gateway restores its enabled state first.

On startup, an enabled gateway without a usable profile needs a catalog upgrade. With upstreams available, the proxy archives inactive profiles privately and commits a single `Default` profile for `*` through the usual activation journal. Existing usable profiles take precedence. An unavailable gateway delays migration. An empty catalog cannot authorize device data.

The gateway accepts permitted public IPv4 TCP traffic and DNS over TCP or UDP at `10.83.0.1:53`. It blocks IPv6, ICMP and other UDP, including QUIC. The destination policy excludes peers, host and local networks. The proxy selects [encrypted DNS](operations.md#configure-vpn-dns) by profile. Ordinary HTTP proxy applications retain their own DNS behavior.

The [gateway TCP stack](../crates/gateway/src/stack.rs) admits up to 32 flows per device and 256 in total.
Each [forwarded TCP flow](../crates/gateway/src/flow.rs) reserves 128 KiB for uploads and 32 KiB for downloads.
DNS over TCP keeps 32 KiB in each direction. At full admission, socket buffers account for at most 40 MiB, excluding queues and other runtime memory.
The larger receive window lets clients send more data before waiting for acknowledgments. Device rate limits still apply.

The browser generates each device key pair locally. The gateway stores the device public key and its own private server state. Keep the downloaded profile private. The server cannot recreate a lost device private key.

## State and recovery

| Owner | Persistent state | Recovery rule |
| --- | --- | --- |
| Proxy | `/var/lib/outbound-proxy` contains private catalog generations, provider links, selection and preferences. | The `current` pointer identifies the committed generation. |
| Gateway | `/var/lib/outbound-gateway` holds the server key, device records and limits. | Preserve current keys and revocations during image rollback. |
| Host installer | A private host directory holds deployment settings and an interrupted installation journal. | Use the matching wrapper and verified local images to recover the deployment. |

The proxy can run a slow network probe outside the catalog lock. Before activation, the owner checks the original generation again. A stale probe cannot overwrite a newer edit.

For changes that affect the runtime, [activation](../crates/proxy/src/activation.rs) stages the candidate and records a pending operation. It prepares the runtime, commits the pointer and reconciles the running service with the committed generation. Recovery reads the pointer before clearing the pending record. An error after a pointer replacement can therefore require recovery even if the new settings are already visible.

Use [catalog recovery](operations.md#recover-the-service) for a pending proxy operation. Use [installer recovery](container-install.md#recover-or-roll-back-offline) for a host deployment. An image rollback retains the current volumes. Check VLESS and DNS compatibility before a downgrade. Never restore an older device list to undo an image change.

## Source map

| Area | Implementation |
| --- | --- |
| HTTP forwarding and route lifecycle | [proxy](../crates/proxy/src/), [runtime](../crates/proxy/src/runtime.rs), [store](../crates/proxy/src/store.rs) |
| Panel and traffic sampling | [browser assets](../scripts/outbound_proxy/web/), [health worker](../crates/proxy/src/health.rs) |
| VPN traffic and policy | [gateway](../crates/gateway/src/), [shared protocol and validation](../crates/gateway-api/src/), [proxy VPN handler](../crates/proxy/src/vpn.rs) |
| Host deployment and inventory | [installer](../crates/installer/src/), [inventory helper](../crates/inventory/src/) |
| Image assembly and verification | [xtask](../crates/xtask/src/), [image channels](image-channels.md), [acceptance procedures](container-acceptance.md) |
