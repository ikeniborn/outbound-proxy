# Configure forwarding

Open [the local panel](http://127.0.0.1:18890/) on the Docker host or use the container CLI.
Both act on the same live catalog. Keep management private to the host.
Local access can change routes. Do not expose the panel through a reverse proxy or shared port.

## Add an upstream and verify the route

Use a short, distinct name and an authenticated HTTPS URI with a DNS hostname.
The upstream port defaults to 443. Supply a nondefault port explicitly.
Use the editor or the CLI's hidden prompt. For automation, pass one line on protected standard input.
Keep the URI out of arguments, logs and shell history.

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
Verify the selected name, `running`, `recovery_pending` and `deployment.endpoints`. Test the [published path](../README.md#enable-forwarding).
A rejected selection leaves the previous route intact. A successful switch can close existing tunnels.

| Operation | Effect |
| --- | --- |
| `list`, `status`, `ui` | Read the redacted view or print the local panel URL. |
| `add NAME`, `update NAME` | Enter the URI interactively. Leave an update blank to keep the saved URI. |
| `check NAME`, `use NAME`, `remove NAME` | Validate a route, select it or remove a nonselected entry. Select a replacement before removing the current entry. |
| `enable`, `disable` | Start or stop forwarding and save the boot preference. Preserve the selection and failover preference. |
| `docker on`, `docker off` | Set the runtime preference for an authorized [client bridge](container-install.md#docker-clients-and-inventory). |
| `failover on`, `failover off`, `tick` | Opt into automatic route changes, opt out or run the failover check. |
| `recover` | Reconcile interrupted catalog activation. Use the host installer for a pending deployment. |
| `port` | Refused by the container. Change the mapping through the [host installer](container-install.md#change-the-host-port-or-image). |

## Open the browser panel

Use the exact loopback URL. Reload after a session expires or the service restarts.
The panel uses an HTTP-only cookie and a CSRF token. Sessions expire after 1,800 seconds.
A new session can evict an older one at the 256-session limit.
The panel remains available when forwarding is disabled. The upstream list's **Check** buttons queue health measurements without selecting a route.

The separate [WireGuard internet check](#check-internet-from-the-wireguard-card) requires an active route.

## Connect one WireGuard device

1. On the host, open [the local panel](http://127.0.0.1:18890/). Reload an older tab after an upgrade.
2. Check the selected upstream and select **Enable forwarding** if needed. Under **WireGuard**, verify the public endpoint and turn the gateway on.
3. Choose **Add device**. Enter a unique name of 1–64 characters and confirm. Use a separate device record for each client.
4. In the WireGuard app, scan the QR code or import `outbound.conf` from **Download .conf**. Both contain the same private key.
5. To display the QR code again, save the file in private storage. Close the dialog and remove unneeded copies securely. Connect with application proxy settings off.
6. From a different network, test a new DNS lookup and HTTPS request. Compare the public address with a request through the selected proxy to the same destination.

The card follows **Forwarding** when the [Linux gateway](container-install.md#install-the-optional-wireguard-gateway) is installed.
For the managed site, follow the [MiniPC procedure](legacy-minipc.md#operate-the-wireguard-deployment).
If the card reports an unavailable gateway, check the service and its private sockets before changing devices.
A handshake within three minutes is **Recent**. Test the [server route](#check-internet-from-the-wireguard-card) and the device separately. RX and TX count bytes at the gateway and can reset on peer or service restart.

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

### Check internet from the WireGuard card

This check measures the server route to Cloudflare. Test each device separately.

1. Open the [local panel](#open-the-browser-panel). Read **Selected upstream** under **Forwarding**.
2. Check that WireGuard is **On** and **Proxy forwarding** is **Ready**. Ready means the proxy has a committed forwarding route.
3. Select **Check internet** once. **Checking…** clears the previous IP. Allow up to 15 seconds for the server check. Device controls remain available.
4. Read **Last check**. A pass shows the tested upstream, the public exit IPv4 address, elapsed milliseconds and local completion time.

The browser contacts the local panel only. The server asks Cloudflare for the IPv4 address of `one.one.one.one` over HTTPS.
It requires the expected answer and verifies a separate HTTPS response from [Cloudflare Trace](https://developers.cloudflare.com/fundamentals/reference/cdn-cgi-endpoint/).
Both requests use separate connections through the same selected upstream to reach `1.1.1.1:443`. The proxy never retries directly or selects another route for this check.

| Panel result | What to check |
|---|---|
| **Not checked yet** | Start a manual check. Loading the page and refreshing status do not run it. |
| **DNS lookup failed** | Verify that the upstream permits CONNECT to the resolver and that DNS over HTTPS returns the expected answer. |
| **HTTPS request failed** | Check TLS and the HTTP response from Cloudflare Trace. A failure at this endpoint does not establish a general outage. |
| **Could not verify the exit IP** | The response did not contain exactly one public IPv4 address. The panel discards the previous address. |
| **Server check timed out** or **Another check is running** | Wait for the active check to end. Try again manually. |
| Settings changed, forwarding unavailable or gateway off | Refresh status. Check the gateway and the selected upstream. Run a new check when both are ready. |

The result stays in the open page across unchanged status refreshes. Reloading the page clears it.
A route or gateway revision change, failed status read or expired session also clears it.
When you save a nonempty URI for the active upstream, the panel clears the result even if the address looks unchanged.
A credential change can leave the same host and port. A blank edit keeps the result.
A device change conflict or an uncertain response clears the old IP before the next status read.
If a CLI action or failover selects another upstream, the next successful status refresh updates **Forwarding**.
The check does not change automatic failover, the upstream list's health measurements or the device configuration.

To test a phone, enable its tunnel on mobile data and make a fresh DNS lookup and HTTPS request.
Compare the phone's exit address with the server result at the same destination. A recent handshake alone cannot establish that the phone can reach a website.

### Traffic through the profile

The profile requests both default routes and a 25-second keepalive. Only permitted public IPv4 TCP destinations and the virtual DNS service work.
The gateway drops IPv6, ICMP and other UDP including QUIC. Applications that require UDP can fail. Try HTTPS over TCP for testing.
The gateway denies access to peers, the host, its public endpoint, LAN, Docker services and external TCP port 53.

The virtual resolver at `10.83.0.1` accepts DNS over UDP or TCP port 53.
The proxy requests CONNECT to `1.1.1.1:443` through the selected upstream and verifies TLS for `cloudflare-dns.com`.
Cloudflare receives those queries over HTTPS. The upstream must permit this numeric target and the intended public TCP destinations.

New requests follow the committed upstream and configured failover policy. A switch can close existing streams. Keep the same profile.
If forwarding or its verified route is unavailable, tunneled requests fail without a direct fallback.
The gateway cannot enforce policy on a disconnected client or traffic the client OS excludes from the tunnel.

## Read upstream availability

The management service checks each configured proxy on startup, after a catalog addition or edit, and every hour. Checks continue with the browser closed and forwarding disabled. The service keeps results in memory until it restarts.

In **Upstreams**, click **Check** to the left of **Add upstream** to measure all proxies now. The next hourly check stays scheduled. The open panel reads the latest results automatically. Click **Check** in a row to refresh only that proxy. Read its results in the same row.

The **Availability** column shows three measurements in milliseconds.

| Measurement | Meaning |
| --- | --- |
| CONNECT | Time from sending an authenticated HTTP CONNECT request through the verified TLS connection to receiving the response headers for `example.com:443`. |
| ICMP | Echo round-trip time to the proxy host. |
| TCP | Time to establish the connection to the proxy port, excluding DNS resolution and TLS negotiation. |

A successful CONNECT response marks the proxy **Available**. A failed connection, TLS error, refusal or timeout marks it **Unavailable**. An ICMP timeout or missing measurement (`—`) does not change availability. **Pending** indicates that no check has completed yet. **No data** indicates that the panel could not retrieve results.

The image supplies unprivileged ping where the kernel permits it. A blocked or missing echo result does not invalidate CONNECT.
Monitoring never changes the selected route. Results stay in memory and disappear at restart.

## Automatic failover

Enable **Automatic failover** only if a route change is acceptable.
On a running opted-in route, the scheduler probes the active path at the saved interval, initially 60 seconds.
After a failure it waits three seconds and probes again. Two failures trigger a search in catalog order.
The first verified alternate becomes active. If all fail, the saved selection remains.
Disabling forwarding suspends automatic checks. Hourly measurements and manual checks remain independent.

```bash
sudo docker exec outbound-proxy-proxy-1 outbound-proxy failover on
sudo docker exec outbound-proxy-proxy-1 outbound-proxy failover off
```

## Recover the service

If the CLI reports pending catalog recovery, stop concurrent edits and preserve the volume.
Resolve the reported storage or route problem before retrying.

```bash
sudo docker exec outbound-proxy-proxy-1 outbound-proxy recover
sudo docker exec outbound-proxy-proxy-1 outbound-proxy status
```

If the wrapper reports `recovery_required`, follow [deployment recovery](container-install.md#recover-or-roll-back-offline).
Use [site recovery](legacy-minipc.md) for the MiniPC. No native migration, pairing or uninstall action is included.
