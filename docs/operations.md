# Configure forwarding

Open [the local panel](http://127.0.0.1:18890/) on the Docker host or use the container CLI.
Both act on the same live catalog. Keep management private to the host.
**Local access can change routes and reveal saved credentials.** Do not expose the panel through a reverse proxy or shared port.

## Add an upstream and verify the route

Use a distinct name and an authenticated HTTPS URI or a [VLESS link](#use-vless-over-tcp).
Start the name with an ASCII letter or digit. Use up to 64 characters from `A–Z`, `a–z`, `0–9`, `_`, `.` and `-`.
The HTTPS port defaults to 443. Supply a nondefault port explicitly.
Use the editor or the CLI's hidden prompt. For automation, pass one line on protected standard input.
Keep the URI out of arguments, logs and shell history.

To connect to a fixed IPv4 address with a DNS certificate, use a link such as
`https://user:password@192.0.2.10:443?sni=proxy.example`. Replace the example values in the private editor.
Use exactly one `sni` parameter with the provider's DNS name. Supply a literal IPv4 address before it.
The proxy sends the name in TLS SNI and verifies the certificate against that name.
Forwarding, background checks and retries use the saved IP without resolving the TLS name.
An invalid certificate or an unreachable address fails that attempt. Update the link if the provider moves.
An IP link without `sni` still requires a certificate valid for the IP. A hostname link still uses system DNS.

This setting does not enable the optional HTTPS listener or change how clients resolve destinations.
Before downgrading, replace all links containing `?sni=` with compatible links or restore a compatible catalog.
Older proxy and installer versions reject this format.

These commands use the default Compose project on Linux Engine.
Use Docker as the Desktop operator on macOS and Windows. Omit `sudo` there.
If you changed the Compose container naming convention, select the single running service by its project and service labels.

```bash
sudo docker exec -it outbound-proxy-proxy-1 outbound-proxy add office
sudo docker exec outbound-proxy-proxy-1 outbound-proxy check office
sudo docker exec outbound-proxy-proxy-1 outbound-proxy use office
sudo docker exec outbound-proxy-proxy-1 outbound-proxy enable
sudo docker exec outbound-proxy-proxy-1 outbound-proxy status
```

The CLI check waits for validation. A failed operation returns 1. Invalid syntax returns 2.
Verify `running`, `recovery_pending` and `deployment.endpoints`. With rules off, check the selected name. With rules on, check the matching profile in **Overview**. Test the [published path](../README.md#enable-forwarding).
A rejected selection leaves the previous route intact. A successful switch can close existing tunnels.

| Operation | Effect |
| --- | --- |
| `list`, `status`, `ui` | Read the redacted view or print the local panel URL. |
| `add NAME`, `update NAME` | With [routing rules](#configure-routing-profiles) on, supply `--profile PROFILE` when adding. Enter the URI interactively. Leave an update blank to keep the saved URI. |
| `update NAME --new-name NEW_NAME` | Rename the entry. Submit a blank line at the URI prompt to keep credentials. |
| `priority NAME POSITION` | Move an entry to a one-based position in the saved order. |
| `check NAME`, `use NAME`, `remove NAME` | Validate an upstream, set the standalone selection or remove an entry. Only standalone mode protects the selected entry. |
| `enable`, `disable` | Start or stop forwarding and save the boot preference. With rules on, activation requires a successful probe of an active profile member. |
| `docker on`, `docker off` | Set the runtime preference for an authorized [client bridge](container-install.md#docker-clients-and-inventory). |
| `tick` | Check the selected upstream now. Global checks are suspended while rules are on. |
| `recover` | Reconcile interrupted catalog activation. Use the host installer for a pending deployment. |
| `port` | Refused by the container. Change the mapping through the [host installer](container-install.md#change-the-host-port-or-image). |

## Open the browser panel

Use the exact loopback URL. Reload after a session expires or the service restarts.
The panel uses an HTTP-only cookie and a CSRF token. Sessions expire after 1,800 seconds.
A new session can evict an older one at the 256-session limit.
The panel remains available when forwarding is disabled. The upstream list's **Check** buttons queue health measurements without selecting a route.

Use **Overview** for forwarding controls and the first upstream choice per profile.
Service status and **Refresh status** remain available across screens.
**Running** describes service health. Open **Proxy** to check configured addresses and the HTTPS inactivity warning. Test external reachability separately.
Open **Routing** for profiles and DNS, **Upstreams** for the catalog, and **VPN** for WireGuard devices.
Open **Proxy** for [connection addresses](#find-a-proxy-address), [total proxy traffic](#read-proxy-traffic) and [HTTPS proxy logins](secure-proxy.md#manage-passwords-in-the-panel). Only a server with a separate managed account directory allows login changes.
Open **Docker** for [bridge access, clients and traffic](#read-docker-client-traffic). Open **Analytics** for client routes, totals or connection quality.
Use Tab and Enter or Space to switch screens. Changing screens does not apply settings.

In **Upstreams**, each row offers **Check** and **Edit**. The routing rules determine how to start forwarding and remove entries.

| Routing rules | Start forwarding | Remove an upstream |
| --- | --- | --- |
| On | Configure a profile with a member and at least one domain, subnet, country or `*`. Click **Enable forwarding**. The service tests active members until one passes. | Click **Remove** on any row. You can remove the saved standalone choice without a manual switch. |
| Off | In **Overview**, choose an upstream, click **Select**, then click **Enable forwarding**. | To remove the selected entry, first select a replacement. Other rows offer **Remove** immediately. |

Review the remaining members before confirming removal. Active sessions can close. The service removes the member's DNS override and preserves the other members' settings.
An empty profile retains its rules and rejects matching requests. Removing the last catalog entry stops forwarding. Losing the last usable VPN profile requires [stopping WireGuard](#configure-routing-profiles).
On v0.15.0 the saved selection is still protected in both modes. The profile behavior above applies to builds with profile-based removal.

The separate [profile internet check](#check-internet-for-a-profile) uses the first choice of one active profile.

Select **English** or **Русский** in the header. The browser stores only the language preference for this feature.
The default is English. The language setting leaves catalog values and WireGuard configuration files unchanged.

Select **Edit** to rename an entry. The dots indicate a saved link. Change only the name to preserve it.
Select **Show** to request the full HTTPS or VLESS URI. Anyone with local panel access can read the credentials.
Avoid screen sharing and browser network captures. The saved preview is read-only. **Hide**, closing the dialog, hiding the tab or waiting 30 seconds clears it.
To replace the URI, hide the preview and paste a new value. The button then shows the replacement.
The saved selection, priority and VPN DNS policy follow the new name. An active VPN route refresh can reconnect device flows.
A duplicate name rejects the entire edit. While forwarding, replacing the URI of an active profile member or the selected standalone entry requires a successful check of that entry.

After a change from the CLI or another tab, choose **Refresh status** before selecting or editing an upstream.
If the panel detects a catalog change when you click **Select**, it reloads the settings without applying your choice.
The automatic measurements refresh independently of the saved list order.

## Use VLESS over TCP

Paste the complete provider link into **HTTPS or VLESS URI**. Treat the link as a password.
The link must include a UUID, a DNS hostname or IPv4 address, an explicit port, and a security mode.
The optional fragment after `#` does not set the panel name.

| Mode | Link parameters |
| --- | --- |
| TLS | Use `security=tls`. Set `sni` to the certificate hostname when it differs from the endpoint. |
| REALITY | Use `security=reality` with `pbk`, the provider's `sni` and its short ID in `sid` if configured. |
| REALITY with Vision | Add `flow=xtls-rprx-vision` to the REALITY parameters. |

Use `type=tcp` or `type=raw` and `encryption=none`. The default fingerprint is `chrome`.
Custom ALPN values apply to TLS only. The REALITY adapter does not forward them to Xray.
The panel rejects unencrypted transport, disabled certificate verification and unsupported options.
VLESS carries the existing HTTP, CONNECT and gateway TCP paths. It adds no UDP listener or system VPN interface.

Xray receives the settings on standard input. Concurrent streams for one link share a private Unix socket and process.
The process ends after its last stream closes. A new process adds setup time to the next connection.
If the helper fails, the PROXY request fails without a direct retry.

Before downgrading to an HTTPS-only build, select an HTTPS route and remove VLESS entries.
Keep a private pre-change catalog backup. Older builds reject catalogs containing VLESS links.

## Configure routing profiles

New installations start with routing rules off. Published endpoints and Docker clients use the selected upstream until you enable rules. All inputs then use the same profiles. WireGuard requires enabled rules and at least one enabled profile with an upstream and a domain, subnet, country or `*`. A temporary outage does not remove a configured member.

1. In **Routing profiles**, select **Add profile**. Give the profile a unique name of up to 64 UTF-8 bytes.
2. Separate domains with commas or new lines. For example, enter `example.org` in **Work**. Select one or more upstreams. Set [Profile DNS](#configure-vpn-dns) in the same editor. Choose **Save profile**.
3. Save **Regional** separately with `*.ru`. Assign every remaining upstream to a profile. To transfer an upstream, edit its destination profile, select the upstream and confirm the move. A profile without members retains its rules and fails matching requests.
4. Click **Routing rules off** to turn the rules on. Confirm the change. Enabling, disabling or changing active rules closes forwarding sessions. Reconnect applications. Drafts saved while rules are off keep connections open. After a conflict, cancel the edit and select **Refresh profiles** before retrying.
5. If forwarding is stopped, choose **Enable forwarding** in **Overview**. Test a matching site and a site outside the profiles from each input. Verify the source addresses at destinations you control.

The table shows HTTP, Docker and WireGuard with the two domain profiles above and no subnets, countries or wildcard.
The [HTTPS proxy](secure-proxy.md) always requires an enabled matching profile. A permitted IPv4 target on port 443 can match a [subnet, country or the wildcard](#route-ipv4-addresses-without-a-hostname). The proxy forwards that address without DNS.

| Destination | Route with these rules enabled |
| --- | --- |
| `example.org`, `api.example.org` | An available member of Work |
| `home.ru` | An available member of Regional |
| `badexample.org`, an IP address or an unreadable VPN name | DIRECT from the service |

Use the switch on a profile card to pause its rules. Its domains, subnets, countries, DNS choices and upstream assignments remain reserved. With routing rules on, a visible suffix of a disabled profile goes DIRECT from the server, even if an enabled profile has `*`. A disabled `*` leaves unmatched traffic DIRECT. If the last usable profile would disappear, confirm stopping WireGuard or cancel the change. Switching a profile while routing is active closes current forwarding sessions.

To proxy all remaining traffic, add `*` on its own line to one profile. Use `*` as the only rule to send all permitted forwarding traffic through that profile. Do not enter `*.*`.

For example, add a third profile named **Default** with `*`. Work and Regional keep their domains. Default handles unmatched names and addresses. Without `*`, these use DIRECT. An unavailable Work profile still fails its requests. The service never retries those requests through Default.

### Route IPv4 addresses without a hostname

The shared rules apply to published HTTP, Docker, authenticated HTTPS and WireGuard TCP.
A visible name always uses domain rules. A DNS answer never redirects that connection to an IP profile.
For WireGuard, a missing name or numeric Host selects the destination IP authorized by the gateway.
VPN DNS questions still follow domain rules.

#### Connect the local database

For a site-managed Compose deployment, use the following procedure. The standard installer does not provision this optional mount.
Manual networks and domain rules work without a database.

The v0.18.0 reader supports only MaxMind. Sapics requires v0.19.0 or later and the matching host updater.
The updater uses one source per check. It never switches sources on failure.

1. Prepare the selected source on the Docker host.
   - **Sapics** is the default for new sites. Install curl and allow HTTPS downloads and redirects from [Sapics IP Location DB releases](https://github.com/sapics/ip-location-db/releases). The updater fetches `server-country-ipv4.mmdb` and its SHA-256 file. No account, key or configuration file is required.
   - **MaxMind** remains the default if `/etc/outbound-proxy/GeoIP.conf` contains an uncommented `AccountID` or `LicenseKey` directive. Install [GeoIP Update](https://dev.maxmind.com/geoip/updating-databases/). Set both directives and only `EditionIDs GeoLite2-Country` in this root-owned file with mode 0600. Allow MaxMind HTTPS download redirects.
2. Keep the key outside the mount. Keep the database out of images, source control and catalog backups. Create a persistent directory that only the host can write.

```bash
sudo install -d -o 0 -g 10001 -m 0750 /var/lib/outbound-proxy-geoip
```

3. During an approved maintenance window, mount this directory read-only on the proxy service. Retain the existing mounts. Bind the directory so atomic file replacements remain visible.

```yaml
services:
  proxy:
    volumes:
      - /var/lib/outbound-proxy-geoip:/run/op-geoip:ro
```

4. Both sources use the existing filename `GeoLite2-Country.mmdb` inside the directory. The reader identifies the source from database metadata. Recreate the proxy once with the updated configuration. Keep country rules off until the first database loads. For an existing catalog with country rules, provision a verified `GeoLite2-Country.mmdb` with owner `0:10001` and mode `0640` before startup.

#### Automate daily updates

1. On a Linux host with Docker, systemd, GNU coreutils, cmp and flock, install the updater and units from the same revision as the proxy. Use the repository root.

```bash
sudo install -m 0755 scripts/update-geoip.sh /usr/local/sbin/outbound-proxy-update-geoip
sudo install -m 0644 scripts/systemd/outbound-proxy-geoip.{service,timer} /etc/systemd/system/
sudo systemctl daemon-reload
```

2. Check the proxy container name. If it differs from `outbound-proxy-proxy-1`, set `Environment=PROXY_CONTAINER=<actual-name>` in a `[Service]` drop-in for `outbound-proxy-geoip.service`. To select a source explicitly, set `Environment=GEOIP_SOURCE=sapics` or `Environment=GEOIP_SOURCE=maxmind` in the same drop-in. A commented template alone selects Sapics. Reload systemd after the edit.
3. Run the initial update. In **Routing profiles**, use **Refresh profiles** after 30 seconds. Check the active source, database date and last check result before enabling country rules.

```bash
sudo systemctl start outbound-proxy-geoip.service
```

4. Enable the daily check. The timer runs within an hour after local midnight and catches up after downtime.

```bash
sudo systemctl enable --now outbound-proxy-geoip.timer
sudo systemctl list-timers outbound-proxy-geoip.timer
```

The host stages the download privately. For Sapics it compares the file with the publisher’s SHA-256. This checks integrity but provides no independent signature. The running proxy verifies the selected source and candidate as UID 10001 through the read-only mount. The host compares the digest and atomically publishes changed bytes only. A failed download or validation leaves the live file intact. The status file contains only the check time and result.

The service checks the local directory every 30 seconds. It verifies the file type, edition, structure and size (64 MiB maximum) before adopting a replacement. Existing connections keep their routes.

In **Routing**, choose **Refresh profiles**. The database card appears when a database is loaded, a host check is recorded, a reload failed or active rules require country data.

| Field | What it tells you |
|---|---|
| **Database date**, **Database age**, **Database size** | The active edition's UTC build date, age in full days according to the browser clock and verified size. A failed local reload leaves the last verified edition in use. |
| **Last check**, **Check result** | The host updater's last attempt in browser local time and its result. A successful check can find the same edition. **No automatic check recorded** means the panel has no check result. |

If a check fails or the time stops advancing, inspect the timer and service journal on the host. Check the mount, container name, source and network access. For MaxMind, check the account configuration. Retry the service after correction. Follow the site agreement for updates and removal of old copies.

When returning from v0.20.0 to v0.19.0, keep the same source, mount and timer. Both versions support Sapics.

Before downgrading to v0.18.0 or earlier, disable the timer and wait for any active update to finish. This leaves the current database in place.

```bash
sudo systemctl disable --now outbound-proxy-geoip.timer
sudo systemctl status outbound-proxy-geoip.service
```

Before returning to v0.18.0, restore its updater and a verified MaxMind database. If MaxMind is unavailable, remove country assignments with the newer panel first. Move the Sapics file outside the mount and leave the timer disabled. Verify the older reader before restoring traffic.

Lookups stay local. [Sapics server-country](https://github.com/sapics/ip-location-db#user-country-vs-server-country) estimates the destination server's country. It has no separate network registration field. MaxMind can report different [location and registration countries](https://dev.maxmind.com/geoip/docs/databases/city-and-country/country-binary/).

#### Assign countries and networks

1. Open **Routing profiles** and edit a profile. Preserve existing domain entries and upstream assignments.
2. In **Countries**, select one or more countries or enter two-letter ISO codes. Assign each code to one profile, including paused profiles.
3. For example, assign `RU` to **Regional**, `DE, AT` to a separate profile with a different proxy and `*` to **notru**. Use only the countries required at the site. Give each enabled profile a usable member.
4. For exceptions, enter up to 128 public networks per profile under **IPv4 subnets**. Separate entries with commas or new lines. Use a network address such as `8.8.8.0/24`. Use `8.8.8.8/32` for one address. Keep manual networks disjoint across all profiles.
5. Save, enable rules and reconnect. Verify the matched profiles in **Analytics** and the container route under **Docker**.

| First applicable rule for an allowed numeric IPv4 | Example |
| --- | --- |
| Manual subnet | A matching /32 overrides country rules. |
| IP location (`country.iso_code`) | A GB address registered in FR uses the GB profile when both are assigned. |
| Network registration (MaxMind `registered_country.iso_code`) | With only FR assigned, that address uses the FR profile. |
| Wildcard `*` | Unassigned or unknown countries use **notru** when it owns the wildcard. |

A paused match reserves its addresses and stops the search. HTTP, Docker and WireGuard use DIRECT for that range. HTTPS refuses it.
The same behavior applies when no rule matches. An explicitly matched profile without a usable member fails without switching profiles.
All destination restrictions still apply.

Without a verified snapshot, the panel blocks initial activation of country rules.
If previously enabled country rules need a lookup and the database cannot answer due to an error, the service refuses that connection.
A valid lookup with no country record can use the wildcard. Explicit subnets and named requests remain independent.
If an external change deletes or damages the file, the running service retains its last verified snapshot and reports a warning.
Restore a valid file before restarting. A cold start requires a valid file on disk. Check the displayed date before admitting traffic.

Switching sources can change numeric routes. Check representative IPs before restoring traffic. Before downgrading to a version older than v0.18.0, remove manual networks and countries with the current panel.
Keep a usable domain profile if VPN must stay on. Verify the saved catalog with both readers.
Turning off rules retains the fields. Older readers reject them.

### Edit domain and upstream assignments

You can paste `*.com, *.ai` into one field. Use `*.telegram.org` with a dot after the star.
The editor also displays previously saved bare suffixes with a leading `*.`. The single rule `*` stays distinct.

The panel allows up to 32 profiles. Each accepts 128 ASCII or Punycode domains and up to 8,192 domain bytes. Case, a trailing dot and a leading `*.` do not change the match. A rule includes the name and its subdomains. Adding `home.ru` and `*.ru` together fails in either order, even in different profiles.

When rules are enabled, choose a profile in **Add upstream**. The service saves the new upstream and its membership together. The equivalent CLI command for a profile named Work is

```bash
sudo docker exec -it outbound-proxy-proxy-1 outbound-proxy add reserve --profile Work
```

A rename preserves membership. Removing the last member leaves the rule in place. An empty or unreachable profile fails matching requests. The service tries only members of that profile. It prefers entries without known failures in catalog order. Setup can retry before application data is sent. The service never replays an HTTP request or falls back to DIRECT on proxy failure.

The arrows on each profile show catalog priority. Use **Priority** in **Upstreams** to change it.
With three members, the service tries those without known failures first, in catalog order. It tries the others last.
A recovered first choice regains priority for new connections. The service does not migrate open streams.
With one member, there is no backup. A failure cannot select another profile. Global [automatic failover](#automatic-failover) runs only with rules off.

With rules and forwarding on, check **First choice for new connections** under **Forwarding** or on the profile itself.
**Overview** shows **Selected upstream** only when routing rules are off.
If another tab enables rules, the next profile health update hides the previous selection. Click **Refresh status** to load the new choices.
The panel refreshes the choice with availability data. It uses the service's current ordering, including failures since the last scheduled check.
**Unavailable** in Overview and Routing means every member of that profile has a known failure.
**Retry via** names the first member the service will try. The warning clears when a member recovers and the panel refreshes.
A failed primary with a usable backup shows the backup as the first choice.
**No upstream** means the profile has no members. **No data** means a current choice is unavailable.
VPN DNS uses this order for every matching question. Use **Check upstreams** for all members. Use **Check internet** for the first choice and its exit IP. Use [Domain analytics](#read-domain-analytics) to see which upstream handled a connection.

To investigate a failed route or add a failed DIRECT domain to a profile, open [**Analytics → Errors**](#read-domain-analytics).

**DIRECT exposes the service address to the destination.** The VPN path reads the first visible TLS server name or HTTP Host per TCP connection. Encrypted client hello can expose only an outer name. Missing, late or unreadable names use [IP rules](#route-ipv4-addresses-without-a-hostname). Applications can supply a different name or reuse a connection. These rules select routes and cannot enforce site access restrictions.

DIRECT uses permitted public IPv4 TCP from the service. The device still sends traffic through WireGuard. Configure any tunnel bypass on the device. An unmatched VPN DNS query goes directly to Cloudflare over HTTPS unless a profile includes `*`. The HTTP proxy resolves DIRECT names from the service network.

**Before upgrading**, back up the private catalog. Versions through v0.7.0 reject saved profile DNS fields. Disabling routing rules preserves these fields. Versions through v0.10.0 reject the new disabled flag and individual DNS selections. Before a downgrade, check catalog compatibility and preserve current credentials and device data. Restore a compatible snapshot only after reconciling later changes.

If an older installation has WireGuard on without a usable profile, startup creates **Default** with `*` and every upstream in catalog order. It keeps existing usable profiles unchanged. Before replacing inactive profiles it saves their rules in the private catalog as `routing-before-generation-<id>.json`. Keep that file private. If the catalog is empty, device traffic stays blocked. Add an upstream, save a profile and enable the rules.

For compatibility with older versions, the catalog keeps a standalone name while forwarding is on. After removal, the service prefers another member of the same active profile, then another active profile, then any remaining entry. Catalog priority breaks ties. This name does not override domain matches or establish availability.

To turn off rules, click **Routing rules on**. Check the upstream named in the confirmation before switching published endpoints and Docker clients to it. Removing a profile that turns rules off shows the same warning. If no name is saved, choose an upstream in **Overview** before starting forwarding.

If WireGuard is on, disabling rules or removing the last usable profile requires confirmation. Cancel to leave both settings unchanged. Confirm to disconnect every device before saving. If the catalog changes during confirmation, refresh the status and review the upstream or profile before retrying. CLI users must stop WireGuard from the panel first. If the save then fails, check both settings before retrying. WireGuard stays off until you enable it again. Before downgrading to a build without routing support, remove all profiles after disabling the rules. Select **Refresh profiles** to confirm the list is empty.

## Read domain analytics

1. Open **Analytics**. In **By client**, select a VPN, Published, Docker or HTTPS client. Search by label, temporary ID or domain.
2. Select **Domain attempts** for independent route totals across all four inputs. Use the search field for a domain, input, profile or upstream.
3. Compare **Actual exit**, **Success**, **Errors** and **Last seen**. The totals reflect visible rows. Unknown names do not increase the domain count.
4. Select **Errors** to inspect up to 100 recent routing failures since restart, including VPN DNS failures. Each entry shows the time, input, visible host, profile or DIRECT, and reason. A refused CONNECT shows the response status, such as 429.
5. For a failed DIRECT domain, choose a profile in the row, review the domain in the editor and save. For a failed profile, check its members and their availability in **Routing**.

For a local timeout, **Reason** identifies the operation in progress when the setup budget expired.
Possible stages include address lookup, TCP, TLS, VLESS setup, proxy CONNECT, DNS resolver TLS, DNS query and HTTP response headers.
A VPN DNS entry can show a TLS timeout while opening the proxy connection, before the resolver receives a question.
The log preserves a final HTTP error from CONNECT or DNS over HTTPS even when the client receives a generic failure.
For example, a remote 504 appears as **504 Gateway Timeout**. The phase alone cannot identify the device that caused a delay.

**Clear analytics** is available in the three statistical reports. It clears client data, domain attempts and connection quality, including hidden rows, after confirmation. The separate error log survives this action. A service restart clears the log.

VPN labels show the current device name and its numeric ID. If the device was removed or the gateway is unavailable, use the number.
Replacing a key on the same device preserves its ID. Recreating a device with the same name assigns a new ID.
Published and Docker group connections by source address within each input. A shared or reassigned address can represent multiple devices or containers.
In the table and client picker, look for **Docker · telegram-bot (current) · ID** or **Docker · Bridge gateway · ID**.
The name identifies the container at that address now. Another container may have made earlier requests.
A gateway can represent several clients. If membership is missing, stale or ambiguous, the report shows **Docker · ID**.
Open **Docker** to check current bridge addresses and [inventory](container-install.md#docker-clients-and-inventory).

HTTPS groups connections by authenticated account or allowed device certificate. Two accounts behind the same gateway have separate IDs.
For an active managed account, the table and client picker show **HTTPS · iPhone · ID** when the label is **iPhone**.
To set a name, open **Proxy → HTTPS password access → Edit**. Enter a non-sensitive **Label** different from the login.
Save the change and refresh **Analytics**. Devices using one account share its label. Certificate connections retain their certificate indicator and ID.
An empty label, a label matching the login or an unavailable account list leaves only the temporary ID.
Renaming a label updates existing rows on refresh. Replacing or withdrawing a grant removes its label from those rows.
Resetting a password, disconnecting the account or recreating a login starts a separate group on the next successful connection.
Rejected authentication attempts have no route to report. Restarting clears the reports and changes temporary IDs.
An unavailable source appears as **Unknown client**. A label cannot identify a person.

The panel refreshes the selected report every 15 seconds while visible. Choose **Refresh** for an immediate update. Screen changes preserve the filter within the session.
In **Errors**, the panel keeps the focused DIRECT selector in place while the profile list is current. Move focus out of the selector to see new rows on the next refresh.
The client and route lists can evict different rows. Use **Domain attempts** for the overall picture.

Each row groups a destination name, input, profile and actual exit. **By client** also groups by client ID.
If setup fails through one upstream and succeeds through a backup, the first row records an error and the backup records a success.
**DIRECT** identifies an attempt from the service. **No upstream** identifies a failed match to an empty profile.
**Global selection** identifies traffic with routing rules off. Names reflect each attempt, so renames can produce separate rows.

Counts cover completed setup attempts for VPN TCP and CONNECT, and responses or forwarding errors for ordinary HTTP.
A refused tunnel, a setup failure or HTTP 403, 407 or 5xx counts as an error. Success does not guarantee a completed download.
Attempt counts exclude DNS, health checks and internal probes. Hidden or missing VPN names appear as **Unknown name**.

**Anyone with panel access can see recent destinations and client labels.** Keep access private.
Collection continues when the panel is closed. Each domain report holds up to 500 recently used combinations in memory for a rolling 24 hours.
Counts expire by minute, including on active routes. New routes can evict older ones sooner. A service restart clears all rows.
Analytics excludes request paths, query strings, credentials, headers, payloads, client IP addresses and WireGuard keys.

## Compare connection quality

Open **Analytics → Connection quality**. Compare exits for the same input and similar traffic volumes.
Switch back to **Domain attempts** to inspect individual destinations. Both domain views share the search field.

| Signal | Interpretation |
|---|---|
| Setup failures | The connection ended before a tunnel opened or HTTP response headers arrived. Check refusals, timeouts, admission limits and client events separately. |
| Retry details | The previous exit counts a failed attempt when another member is tried. The final exit counts a recovered setup when that connection ends. |
| Transfer results | Each established connection has one outcome. HTTP 403, 407 and 5xx are an overlapping subset. A complete error response can have a normal end. |
| Transfer errors | The numerator includes client I/O errors, exit I/O errors and interrupted transfers with an unknown side. The denominator includes all ended transfers. |
| Mean duration | The elapsed time from setup success to termination, averaged over ended transfers. It includes idle time. |

For HTTPS, read the **Last attempt** counts in parentheses beside **Setup error**.
Each count is already included in the total. If three exits fail, the first two contribute retries.
Only the final exit contributes a setup error. A successful retry contributes no setup error.

| Last attempt | What to check |
|---|---|
| No IPv4 address | The DNS reply supplied no matching A record. This alone cannot establish that the name is IPv6-only. |
| Domain not found | The resolver returned NXDOMAIN for this name. |
| DNS failure | Check the encrypted resolver path and the reply. A failed query or unusable response can produce this result. |
| Address blocked by policy | The reply contained IPv4 addresses but none passed the destination rules. |
| Tunnel setup failed | Check the exit connection and the tunnel to the selected IPv4 address. |
| Timeout | The last member ran out of time during setup. |
| No eligible exit | Check the profile and whether its members have eligible numeric endpoints. |

These counts describe the failed step. They do not identify which party caused the failure.
Compare client byte counts or digests to check completion. A tunnel can carry an encrypted HTTP error that the proxy cannot see.

Read the breakdown beside **Exit I/O**. Each detail is part of the total.
Read and write identify the failed operation on the exit stream. Write includes flushing buffered bytes.
**Unexpected TLS end** means the service saw an unexpected end while reading the outer TLS stream.
This can occur after a complete response if the peer omits the TLS close notification.
**TLS shutdown** identifies a failure while closing the local TLS write channel.
**Exit shutdown** covers shutdown of a direct socket or a local helper connection.
Check the client result before concluding that a transfer failed.

A timeout on the first member followed by a working backup contributes one retry and one transfer.
Idle expiry, observed VPN client closure and cancellation during route changes are separate from transfer errors.
The observed side identifies where the proxy saw a failure. The network, the destination or another peer can be responsible.
A normal stream end cannot prove that the application received the complete document.

For a [failed HTTPS connection test](secure-proxy.md#diagnose-a-failed-connection-test), record the time, input, target port and client error.
For a transfer that started, compare the expected and received bytes or verify the upload at the receiver.
An encrypted response can end early even when CONNECT and the response status both indicate success.
Save setup errors, HTTP errors and transfer results separately before a restart.

For slow uploads, compare the same payload and destination with and without the proxy.
Keep the client, delay and number of connections constant. Record setup time separately.
If the sender spends time waiting for the receive window, check the first TCP peer.
With TLS passthrough via Traefik, that peer is Traefik. For a direct connection to the published port, it is the proxy.
Check retransmissions and downstream backpressure before changing buffer sizes.

The proxy holds up to 500 recently updated input and exit pairs since restart or **Clear analytics**.
The counters use upstream names. Renaming a link can split rows. Reusing a name can combine observations.
**No upstream** includes connections that ended before exit selection. **DIRECT** requires an actual direct attempt.
A connection still open at clear time contributes its result when it ends. Compare similar observation windows before changing priorities.

## Find a proxy address

Open **Proxy** and check **Proxy addresses**. Select the address text to copy it. Use the protocol shown in the URL.

| Client | Address |
|---|---|
| External | Use the HTTPS password address or the separate device certificate address. Supply credentials in the client. |
| Application on the host | Use the loopback HTTP address. |
| Permitted LAN client | Use the published LAN address and host port. |
| Attached Docker container | Use the bridge HTTP address and its container port. Open **Docker** to check the subnet and enable access. |

An address describes the configuration even when forwarding is stopped. Check **Running** before connecting.
An absent LAN or Docker configuration has no URL. An older installation can have an HTTPS listener without a [public address](https-proxy-deployment.md#display-the-client-addresses).
A manually managed installation can supply its verified public address. Never copy a backend address or a password into that field.

## Read proxy traffic

Open **Proxy** to see bytes received from clients, bytes sent to clients and their sum since the service started.
Each value shows the average rate over the last two readings. The panel samples every five seconds while this screen is visible.
A dash means there is no reliable rate yet. Zero means no bytes moved during the interval.

The totals include published and Docker HTTP streams, including their proxy headers and DIRECT routes, plus authenticated HTTPS tunnel data.
They exclude TLS setup, HTTPS authentication, internal checks and separate WireGuard traffic.
Removing an upstream or clearing analytics keeps these totals. Restarting the process resets them.

## Read Docker client traffic

Open **Docker** to check the [configured bridge](container-install.md#docker-clients-and-inventory) and its clients. The **Subnet** field uses the listener network or the available bridge inventory. Find the HTTP address under **Proxy**.
Check both **Docker bridge access** and the running status before using that address.

The proxy lists each client IP it has seen on the bridge. **Active connections** includes open sockets waiting for a request.
**Last request** distinguishes HTTP forwarding from CONNECT. **Last route** shows the profile and actual upstream after retries, the global upstream with rules off, or DIRECT.
A dash means there is no route to report, for example during setup or after a connection failure. The row follows the latest request even if an earlier one finishes later.

The byte totals and rates cover only traffic through this proxy. Direction and sampling match [Proxy](#read-proxy-traffic).
The service retains up to 500 IPs in memory, evicting the oldest inactive address first. Restarting clears the list.
If inventory is available, **Refresh status** updates the container names and lists attached containers with no observed requests.
On a site with a [host snapshot](legacy-minipc.md#show-container-names-without-the-docker-socket), each traffic sample checks the latest membership.
**Bridge gateway** identifies the host path. Source NAT can combine multiple clients under this address. **Unknown** means there is no current match.
Names refer to current membership. A reused IP can include traffic from its previous owner.

## Read upstream traffic

The **Traffic** column shows incoming **RX** and outgoing **TX** rates and totals per link.
Keep the panel visible for two readings, normally 15 seconds apart. Each graph covers up to five minutes.
A dash means the panel lacks two reliable samples. Zero means no bytes moved during the interval.
Hiding the tab, a failed read, a counter decrease or a 30-second gap resets the rate history.

Upstream counters include proxy headers, tunnel data and route checks that use the forwarding stream. DIRECT traffic bypasses upstream counters.
They exclude outer transport overhead. They measure actual use, including gateway traffic.
The graphs generate no speed-test traffic. Totals reset after restart, removal or link replacement.

## Connect one WireGuard device

1. On the host, open [the local panel](http://127.0.0.1:18890/). Reload an older tab after an upgrade.
2. [Configure a routing profile](#configure-routing-profiles) with an upstream and a domain, subnet or country. Enable routing rules. Select **Enable forwarding** if needed. Under **WireGuard**, verify the public endpoint and turn the gateway on.
3. Choose **Add device**. Enter a unique name of 1–64 characters and confirm. Use a separate device record for each client.
4. In the WireGuard app, scan the QR code or import `outbound.conf` from **Download .conf**. Both contain the same private key.
5. To display the QR code again, save the file in private storage. Close the dialog and remove unneeded copies securely. Connect with application proxy settings off.
6. From a different network, test a new DNS lookup and HTTPS request. Compare the observed exit with the routing profile for that destination.

The card follows **Forwarding** when the [Linux gateway](container-install.md#install-the-optional-wireguard-gateway) is installed.
For the managed site, follow the [MiniPC procedure](legacy-minipc.md#operate-the-wireguard-deployment).
If the card reports an unavailable gateway, check the service and its private sockets before changing devices.
A handshake within three minutes is **Recent**. Test the [profile](#check-internet-for-a-profile) and the device separately. RX and TX count bytes at the gateway and can reset on peer or service restart.

The browser needs Web Crypto X25519 and local QR support. It sends only the device public key and action metadata to the service.
The server never stores the device private key. Closing the dialog, ending the session or leaving the page clears the browser's output.
If delivery was interrupted, refresh the list before trying again. Treat a captured QR or downloaded file as a credential.

| Action | Effect |
|---|---|
| **Speed limits** | Set or clear [download and upload limits](#set-device-speed-limits) for this device. |
| **QR & .conf** | [Open a saved file locally](#reopen-a-saved-profile) and use the same key with the current settings. |
| **Disable** and **Enable** | Disconnect one device. The original profile works again after enabling it. |
| **Replace key** | Confirm the device name. Import the new profile. Use this after a lost file or suspected disclosure. The old profile stops working. |
| **Delete** | Confirm the name to revoke the device. Other devices keep their sessions. |
| Gateway **Off** | End all VPN sessions. Ordinary proxy forwarding keeps its own setting. Turning the gateway back on respects each device's enabled state. |

### Set device speed limits

1. Select **Speed limits** on the device row.
2. Set **Download** for traffic to the device and **Upload** for traffic from it.
   Enter whole numbers from 1 to 10,000 in decimal Mbps. Leave either field blank to remove that limit.
3. Select **Save limits**. Check the values under the device name. To remove both limits, select **Clear both limits** and save.

New and existing devices start without limits. Each direction has one shared allowance across the device's connections.
Changes apply to active traffic without replacing the key, changing the addresses or reconnecting the tunnel.
Settings survive a restart, disabling the device and replacing its key. A deleted device leaves no speed settings for a new one.
If another session changes the settings, refresh the list and review the current values before saving again.

Limits count inner IPv4 packets, including headers and DNS. They allow brief bursts and can drop packets when a device's queue fills.
The [gateway counters](#read-wireguard-traffic) include tunnel overhead and count incoming packets before the upload limit.
For example, 8 Mbps allows 1,000,000 inner bytes per second on average. Measure a sustained transfer on the device.
Saving a change starts a new graph history. Other devices keep their connections and limits.

### Reopen a saved profile

1. Select **QR & .conf** for the original device. Choose its saved `outbound.conf` file (up to 16 KiB).
2. Select **Show QR & .conf**. The browser checks the server key and matches the local private key to the current device.
3. Scan the code or select **Download .conf**. Close the dialog when finished. Keep the file and QR code private.

Only a status read reaches the server. The browser rebuilds the profile with the original device key and current addresses, endpoint, DNS and routes.
It ignores custom directives in the input. Recovery does not enable a disabled device. Give each additional device its own profile.

If verification fails, check the selected device, the file and browser support for X25519. A replaced key no longer matches.
If the file is lost or compromised, choose **Replace key…** and confirm **Replace key** only when ready.
The previous profile stops working immediately. Import the new profile on the device.

### Read WireGuard traffic

Read each device from the gateway's perspective. **RX** comes from the device. **TX** goes to the device.
The bold value is the average speed over the latest interval. The smaller value is the current peer's byte total.
Hover over a total for its exact byte count when the browser can represent it precisely. One KiB is 1,024 bytes.

Keep the tab visible for two status readings, normally about ten seconds apart.
Each graph shows up to five minutes of rates, with the newest reading on the right. Hover over the graph for its peak.
Each direction uses its own vertical scale. Compare the numbers when comparing speeds.

- **0 B/s** means the counter did not increase between two valid readings. A dash means no reliable rate is available.
- Speeds require an enabled gateway, an enabled device and a handshake within three minutes.
- A counter decrease or a gap of at least 20 seconds starts a new measurement. Rapid refreshes under one second do not produce new points.
- The panel clears the history when the tab is hidden or reloaded, the session ends, a status read fails or the gateway configuration changes.
- History stays in the tab's memory. Graphs reuse existing status requests. They never start an internet check or generate test traffic.

### Configure VPN DNS

Use **Routing profiles → Edit → Profile DNS**. Select a member under **Upstream**. Each member can use a different encrypted resolver for VPN DNS, availability checks and **Check internet**. The editor also works without WireGuard.

1. Choose **Compare and choose** and click **Compare DNS**. Check the results for this upstream. Click a successful row to select it.
2. Alternatively choose **Enter manually**. Enter the TLS hostname and one to three distinct public IPv4 addresses for the provider. Select DNS over HTTPS on port 443 at `/dns-query` or DNS over TLS on port 853. Use no URL, token or password. A Smart DNS provider may require registration of this member’s exit IP.
3. Repeat for other members. Click **Save profile** to apply the choices together. Cancel to discard them. After a catalog conflict, reopen the editor and repeat the comparison.
4. Optionally block device TCP connections to port 853 for the whole profile. Hidden names inherit a block from any enabled profile. The proxy can still contact its own DoT provider.

The comparison sends one A query for `example.com` to each address through the selected upstream. The time includes the upstream connection, TLS and a validated DNS reply. Results reflect this request only. An unavailable address cannot be selected from the results. The service never automatically applies a recommendation or changes member priority during comparison.

| Provider | Protocol | TLS name | Tested addresses |
|---|---|---|---|
| [Yandex Basic](https://dns.yandex.ru/) | DoT | `common.dot.dns.yandex.net` | `77.88.8.8`, `77.88.8.1` |
| [Cloudflare](https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/make-api-requests/) | DoH | `cloudflare-dns.com` | `1.1.1.1`, `1.0.0.1` |
| [Google](https://developers.google.com/speed/public-dns/docs/doh) | DoH | `dns.google` | `8.8.8.8`, `8.8.4.4` |

The upstream must permit CONNECT to the provider address and port. The service verifies the provider certificate. The DoH client uses HTTP/1.1. A provider requiring HTTP/2 can fail despite a successful TCP connection.

Existing members without an individual selection keep the saved profile policy, including legacy Smart or Split settings. New profiles start with the inherited resolver, typically Cloudflare. The editor offers no new Split option. An explicit selection replaces the inherited policy for all names on that member. An individual choice follows a rename or a transfer in the editor. Removing the member removes its choice.

| Routing rules | Query | Resolver path |
|---|---|---|
| `ru` contains `*.ru`, `notru` contains `*` | `home.ru` | Use the selected member of `ru` and its DNS. |
| Same profiles | `example.com` | Use the selected member of `notru` and its DNS. |
| `ru` switched off, `notru` contains `*` | `home.ru` | Use Cloudflare DoH directly from the service. |
| No matching suffix and no enabled `*` | Any unmatched name | Use Cloudflare DoH directly from the service. |
| Routing rules off | Any name | WireGuard cannot start. |

VPN DNS and the later TCP connection make separate decisions. Availability changes can select different members. A hidden or different TLS name can select a different profile.

An empty or exhausted active profile fails the query. A refused CONNECT stops the attempt. Check **Analytics → Errors** for VPN DNS failures. Domain attempts exclude DNS queries.
Changing active DNS settings closes VPN streams and pooled DNS connections. Ordinary HTTP proxy connections stay open. Devices keep their existing keys and VPN DNS address.

Provider requests use fresh encrypted connections. On transport or verification failure the proxy can try another listed address in order.
A matching DNS reply, including a negative answer, ends the attempt. Neither group retries through the other or connects directly.
Selecting another global upstream leaves profile policies unchanged.
With WireGuard installed, [automatic failover](#automatic-failover) requires identical policies, including address and domain order.

### Check profile upstream availability

1. Open **Routing profiles** and add or edit a profile.
2. Set **Test domain** to a stable site reachable through those upstreams. Enter a single ASCII or Punycode hostname such as `www.example.org`. Omit the scheme, path, wildcard, IP address and port. Existing and new profiles default to `example.com`.
3. Set **Profile DNS** and save. Changing only the test domain refreshes the affected measurements and keeps existing connections open.
4. With rules enabled, choose **Check upstreams** on the card. Read each member's result and elapsed time. The service tests members in turn, even with forwarding or WireGuard off.

If another tab edits the catalog, the next health poll discards outdated profile results and exit IPs. Choose **Refresh profiles** to reload the settings, upstreams and measurements together.

The test domain does not add a routing rule. Each check uses just that member for both DNS and HTTPS, even if the name matches another profile. A saved legacy Split policy still applies to the test name until the member receives its own provider. The service requests an A record and selects the first permitted public IPv4 address. Only HTTPS upstreams configured by hostname need system DNS for the proxy connection.

The service requests a tunnel to that IP on port 443, validates the site's certificate against the test name and sends an HTTPS GET for `/` with that host. A 2xx or 3xx response passes. The check stops at the headers and never follows a redirect. A DNS error, excluded destination, refused tunnel, invalid certificate, 4xx, 5xx or timeout fails the attempt.

For active profiles, each automatic or manual availability attempt allows five seconds for DNS and HTTPS combined. TCP and ICMP timings are separate. After the first failure, the panel shows **Checking…** and the previous priority remains in effect. The worker can check other members during the three-second wait. It retries the same member once when the worker is free. A successful retry marks the member **Available**. Two failed attempts mark it **Unavailable** and lower its priority. A profile with one member still tries that member for new connections.

This retry applies only to availability measurements. Client connections, selection, automatic failover and **Check internet** keep their existing deadlines. A real traffic failure can still affect the next connection immediately.

A site outage or a block on automated requests can mark every member unavailable. Check the site's response and DNS before replacing upstreams. Individual, bulk and scheduled checks, URI replacement and forwarding activation use each member's own DNS and profile test site. A failed member cannot borrow another member's result.

**Before downgrading to v0.8.0**, back up the current catalog. Use the newer panel to reset every custom test domain to `example.com`, including drafts. Save and verify the catalog with both versions on a copy. The default is omitted on disk. The old service and backup reader reject the new `check_domain` field.

### Check internet for a profile

Use this separate Cloudflare check to verify the exit IP of the first choice shown on a routing profile. The configured test domain does not change this diagnostic. It works independently of WireGuard.
The server tests the profile directly, even when the diagnostic name would normally match another profile.

1. Open **Routing profiles**. Enable forwarding and routing rules. The saved profile needs an upstream and a domain, subnet, country or `*`.
2. Select **Check internet** on that profile. Allow up to 15 seconds. The panel runs one check at a time.
3. Read **Last check** on that card. A pass shows the tested upstream, DNS and HTTPS results, public exit IPv4 address, elapsed time and local completion time.

The browser contacts only the local panel. The server resolves `one.one.one.one` with the active rules and requires an A record for `1.1.1.1`.
A provider that rewrites this name can fail the test. The HTTPS step separately verifies [Cloudflare Trace](https://developers.cloudflare.com/fundamentals/reference/cdn-cgi-endpoint/) at `1.1.1.1:443`.
Both steps use the same profile member and its DNS settings. The service uses the same priority order as new connections.
The diagnostic stops on failure. It never switches to a reserve, a different profile or DIRECT during the test.

A saved legacy Split policy tests both groups concurrently with up to eight seconds for each within the overall deadline.
The second question requests an A record for the first listed domain. If the list covers `one.one.one.one`, the ordinary question requests root name servers instead.
The panel reports each group separately. An empty, truncated or failed reply fails the extra check.
An apex without an answer may fail even when a subdomain works. A DNS failure skips the HTTPS step.

| Panel result | What to check |
|---|---|
| No result | Start a manual check. Loading the page and refreshing status do not run it. |
| **DNS lookup failed** | Verify that the upstream permits CONNECT to the resolver and that the selected provider returns the expected answer. |
| **HTTPS request failed** | Check TLS and the HTTP response from Cloudflare Trace. A failure at this endpoint does not establish a general outage. |
| **Could not verify the exit IP** | The response did not contain exactly one public IPv4 address. The panel discards the previous address. |
| **Server check timed out** or **Another check is running** | Wait for the active check to end. Try again manually. |
| Settings changed or profile unavailable | Refresh the profiles. Verify forwarding, routing rules, domains and membership before retrying. |

Starting a check clears the old IP on that card. A reported change of first choice clears the affected result.
Results stay in the current page. Refreshing profiles, leaving the page or losing the session clears them.
The check leaves forwarding, health measurements and devices unchanged. It creates no domain analytics entries.

To test a phone, enable its tunnel on mobile data and make a fresh DNS lookup and HTTPS request.
Check the phone’s exit address against the route for that destination. DIRECT or another profile can use a different exit address. A recent handshake alone cannot establish that the phone can reach a website.

### Check a device for DNS leaks

A successful server check cannot establish which resolver a phone used. A resolver IP can differ from the HTTPS exit IP.

1. With mobile data and the tunnel on, make fresh requests in the browser and through the system resolver.
   Use unique names under a domain you control. For Split use separate names inside and outside the list.
2. Correlate the authoritative DNS logs with the provider and an observation of traffic outside the client tunnel.
   Check the source resolver and any client subnet information. DNS extensions supplied by the device pass through.
   Disable browser secure DNS temporarily to isolate the system path. Repeat with the normal browser settings.
3. In an isolated test, make the Smart provider unavailable. A fresh protected lookup must fail.
   Verify no retry via the ordinary resolver and no direct request from the device. Confirm that ordinary names still work.
4. Test HTTPS separately. An upstream that replaces a numeric destination using a TLS hostname can resolve the name again.
   Check that the actual upstream preserves the intended destination before relying on a Smart DNS answer.

Apps using their own encrypted DNS can bypass the VPN resolver inside the tunnel. Blocking port 853 cannot identify DNS over HTTPS on port 443.
For ordinary HTTP and CONNECT clients the upstream normally resolves hostnames it receives.
Local resolution by clients and system resolution of the upstream's own hostname are separate from VPN DNS.
On Linux with only loopback IPv6 or an empty IPv6 address list, the proxy [looks up IPv4 addresses](../crates/proxy/src/upstream_dns.rs) for named HTTPS upstream connections and TCP health checks.
The host IPv6 settings, client DNS questions and VLESS connections stay unchanged.

### Traffic through the profile

The profile requests both default routes and a 25-second keepalive. Only permitted public IPv4 TCP destinations and the virtual DNS service work.
The gateway drops IPv6, ICMP and other UDP including QUIC. Applications that require UDP can fail. Try HTTPS over TCP for testing.
The gateway denies access to peers, the host, its public endpoint, LAN, Docker services and external TCP port 53.

The virtual resolver at `10.83.0.1` accepts DNS over UDP or TCP port 53.
The built-in resolver verifies TLS for `cloudflare-dns.com` at `1.1.1.1:443`. The chosen route determines whether the service uses CONNECT or DIRECT.
[VPN DNS settings](#configure-vpn-dns) can select a different encrypted resolver. Deployment exclusions apply to both groups.

New TCP connections follow the [shared routing rules](#configure-routing-profiles) when enabled. Route changes can close existing streams. Keep the same WireGuard configuration.
If forwarding or its verified route is unavailable, tunneled requests fail without a direct fallback.
The gateway cannot enforce policy on a disconnected client or traffic the client OS excludes from the tunnel.

After an interrupted transfer, the client must reconnect. The proxy does not replay a request or resume a stream.
To check video recovery, record the stall time and playback position. Check whether playback resumes without a manual retry.
In **Analytics**, compare **Errors** with **Domain attempts** and **Connection quality** for VPN before restarting the service.
A successful new connection alone cannot confirm that playback resumed.

## Read upstream availability

The management service checks each configured proxy on startup, after a catalog addition or edit, and every hour. Checks continue with the browser closed and forwarding disabled. The service keeps results in memory until it restarts.

In **Upstreams**, click **Check** to the left of **Add upstream** to measure all proxies now. The next hourly check stays scheduled. The open panel reads the latest results automatically. Click **Check** in a row to refresh only that proxy. Read its results in the same row.

The **Availability** column shows three measurements in milliseconds.

| Measurement | Meaning |
| --- | --- |
| CONNECT | With active rules, elapsed time for profile DNS, tunnel setup, certificate validation and HTTPS response headers for the [test domain](#check-profile-upstream-availability). |
| ICMP | Echo round-trip time to the proxy host. |
| TCP | Time to establish the connection to the proxy port, excluding DNS resolution and TLS negotiation. |

Outside active profiles the legacy target remains `example.com:443`. HTTPS measures the authenticated CONNECT response. VLESS requires a complete HTTPS probe. Selection and failover require a complete HTTPS probe with HTTP 200 on this legacy path.

A passing measurement marks the proxy **Available**. A failed connection, TLS error, refusal or timeout marks it **Unavailable** after the [profile retry](#check-profile-upstream-availability) or immediately outside active profiles. An ICMP timeout or missing measurement (`—`) does not change availability. **Pending** indicates that no check has completed yet. **No data** indicates that the panel could not retrieve results.

The image supplies unprivileged ping where the kernel permits it. A blocked or missing echo result does not invalidate CONNECT.
Monitoring informs profile member selection. The saved global selection stays unchanged. Results stay in memory and disappear at restart.

## Automatic failover

Use the **Priority** arrows to move existing entries. Position 1 has the highest priority.
New entries go last. Reordering preserves the saved selection. With routing rules enabled, it can close active connections.
With routing rules off, forwarding always checks the selected upstream, even on installations that previously disabled failover.
Before upgrading, check the priority order and remove any unwanted backups. Enabling rules suspends global checks. Profiles independently choose among their own members for TCP and DNS.
The scheduler probes the active path at the saved interval, initially 60 seconds.
After a failure it waits three seconds and probes again. Two failures trigger a search in catalog order.
With WireGuard installed, the search skips entries whose saved VPN DNS settings differ from the active entry, even when the gateway is off.
The first compatible verified alternate becomes active. If none qualify, the saved selection remains. A recovered higher-priority entry never preempts a healthy route. With routing rules off, use **Overview** to switch back manually.
Disabling forwarding suspends automatic checks. Hourly measurements and manual checks remain independent.

For example, arrange `office`, `backup` and `travel` in that order. If `travel` is selected and fails twice, the search starts at `office`. A healthy `backup` wins if `office` fails or has incompatible VPN DNS settings. See the [selection diagram](architecture.md#selection-and-failover).

The status field `failover` records the legacy preference for installer comparisons and rollback. The compatibility commands `failover on` and `failover off` change that stored preference only. The current scheduler ignores it. A downgrade restores the older behavior.

Use the installer shipped with the new image. During an upgrade or recovery, it checks the pinned image label `io.github.ikeniborn.outbound-proxy.standalone-failover=automatic` when the saved preference is off. A changed selection requires enabled standalone forwarding, a new catalog generation, a failed check of the previous upstream and a successful check of the replacement. The installer also verifies the published route. An older installer can reject this switch.

## Recover the service

If the CLI reports pending catalog recovery, stop concurrent edits and preserve the volume.
Resolve the reported storage or route problem before retrying.

```bash
sudo docker exec outbound-proxy-proxy-1 outbound-proxy recover
sudo docker exec outbound-proxy-proxy-1 outbound-proxy status
```

If the wrapper reports `recovery_required`, follow [deployment recovery](container-install.md#recover-or-roll-back-offline).
Use [site recovery](legacy-minipc.md) for the MiniPC. No native migration, pairing or uninstall action is included.
