# Outbound Proxy

Give your browser, CLI tools and other applications one HTTP proxy address. Save your provider links in the local panel, then switch providers without changing each application. You can use an authenticated HTTPS proxy or a VLESS link over TCP.

| On the Docker host | Default address | Purpose |
| --- | --- | --- |
| Application proxy | `http://127.0.0.1:18888` | Route HTTP and HTTPS requests using the selected upstream or shared routing rules. |
| [Management panel](http://127.0.0.1:18890/) | `http://127.0.0.1:18890/` | Manage links, check availability and see live traffic. |

Both addresses stay local by default. **Anyone who can reach the panel locally can change routes and reveal saved upstream credentials.** Keep it private.
If you already have the service running, [add your first upstream](#enable-forwarding).

## Docker quick start

For a new installation, use a local Docker Engine 28+ or Docker Desktop with Linux containers and Compose 2.33.1+.
Reserve TCP ports 18888 and 18890 and Docker subnet `172.29.240.0/28`. Check the [host tools and permissions](docs/container-install.md).
For the existing managed MiniPC, use the [site runbook](docs/legacy-minipc.md) instead.

1. Download and extract the [v0.20.0 source archive](https://github.com/ikeniborn/outbound-proxy/archive/refs/tags/v0.20.0.zip). Open a terminal in the folder containing `compose.yaml`.
2. Run the commands for your platform below. They use the [verified v0.20.0 image](https://github.com/ikeniborn/outbound-proxy/actions/runs/52250293760). The wrapper checks the installer against the source archive. No Rust toolchain is required.
3. Keep the matching source folder and image for updates and [offline recovery](docs/container-install.md#recover-or-roll-back-offline).

These commands pin the [v0.20.0 release](docs/container-acceptance.md#proxy-panel-and-automatic-failover-in-v0200). The `stable` tag can move. For a different version, use its matching [source revision and image digest](docs/image-channels.md).

### Linux Engine

```bash
IMAGE='ghcr.io/ikeniborn/outbound-proxy@sha256:c1a401a2ff7df3039eb05f9c2b162c19d74077527ec2347c9fbbdfa147b73d84'
sudo sh scripts/docker-proxy.sh install --image "$IMAGE"
sudo sh scripts/docker-proxy.sh status
```

### macOS Desktop

Run as the signed-in Docker Desktop user.

```bash
IMAGE='ghcr.io/ikeniborn/outbound-proxy@sha256:c1a401a2ff7df3039eb05f9c2b162c19d74077527ec2347c9fbbdfa147b73d84'
sh scripts/docker-proxy.sh install --image "$IMAGE"
sh scripts/docker-proxy.sh status
```

### Windows Desktop

Use Windows PowerShell 5.1 or later under the Docker Desktop account. Local-only installation uses a regular session.

```powershell
$Image = 'ghcr.io/ikeniborn/outbound-proxy@sha256:c1a401a2ff7df3039eb05f9c2b162c19d74077527ec2347c9fbbdfa147b73d84'
.\scripts\docker-proxy.ps1 install -Image $Image
.\scripts\docker-proxy.ps1 status
```

## Enable forwarding

1. Open the [local panel](http://127.0.0.1:18890/) on the Docker host. It opens a local session without pairing.
2. In **Upstreams**, choose **Add upstream**. Enter a short name such as `office` and paste the complete provider link. Choose **Save upstream**.
   - **HTTPS** uses a link like `https://user:password@proxy.example:443`. Replace the example with your provider's actual URI.
   - **VLESS** supports TCP with TLS, REALITY or REALITY with Vision. Check the [required link parameters](docs/operations.md#use-vless-over-tcp).
3. Click **Check** in the new row. Wait for **Available**.
4. Open **Overview**. With routing rules off, choose `office` and click **Select**. With [active profiles](docs/operations.md#configure-routing-profiles), skip manual selection. Click **Enable forwarding**.
5. Set the application's HTTP proxy to `http://127.0.0.1:18888`. Use the same address for HTTPS traffic. Keep your existing bypass settings.

Treat provider links as passwords. Keep them out of terminal arguments, logs and screenshots.

### Test from the host

On Linux or macOS, run the following command.

```bash
curl -q --noproxy unused.invalid --proxy http://127.0.0.1:18888 --max-time 15 -sS -o /dev/null -w '%{http_connect} %{http_code}\n' https://example.com/
```

On Windows, run this command in PowerShell.

```powershell
curl.exe -q --noproxy unused.invalid --proxy http://127.0.0.1:18888 --max-time 15 -sS -o NUL -w '%{http_connect} %{http_code}\n' https://example.com/
```

Expect `200 200`. The first status confirms the CONNECT tunnel. The second confirms the HTTPS response.
If the test fails, check **Forwarding**, the published port and the matching profile's first choice. With rules off, check **Selected upstream**. [Availability](docs/operations.md#read-upstream-availability) and forwarding are separate checks.
**Disable forwarding** stops forwarding and leaves the panel available.

## Find addresses and check status

**Running** shows the service state. Test the connection from the intended client to confirm reachability.

| Panel tab | What to check |
| --- | --- |
| [Proxy](docs/operations.md#find-a-proxy-address) | Copy the address for the host, LAN, Docker containers or external HTTPS clients. Check for an inactive HTTPS listener before connecting. |
| [Docker](docs/operations.md#read-docker-client-traffic) | Check **Subnet**, enable bridge access and see which containers use the proxy. The HTTP address is on **Proxy**. |
| [Routing](docs/operations.md#automate-daily-updates) | For a configured country database such as **Sapics server-country**, compare the build date, age and size with **Last check** and **Check result**. A successful check can leave the edition unchanged. |
| [Overview](docs/operations.md#automatic-failover) | With routing rules off, failover runs automatically, even if you disabled it before upgrading. With rules on, each profile chooses its own server. |

## Manage upstreams

Choose **English** or **Русский** in the top bar. The browser remembers the choice on this site.

| Goal | What to do in the panel |
| --- | --- |
| Rename a link | Choose **Edit** and change only the name. The masked URI, priority and VPN DNS policy stay in place. |
| Inspect a saved link | Choose **Edit** and **Show**. The complete link includes credentials. **Hide** clears the preview. |
| Save one routing profile | Use **Routing → Add profile** or **Edit**. Enter domains separated by commas or new lines, select upstreams and choose **Save profile**. |
| Check each profile | When rules are active, see **First choice for new connections** under **Forwarding**. VPN DNS follows the same profile order. Compare DNS or enter a provider for each upstream in **Routing → Edit → Profile DNS**. |
| Trace a domain | Open [**Analytics**](docs/operations.md#read-domain-analytics). Choose **By client** to filter by client or **Domain attempts** for totals across clients. Search for the domain to see the actual exit. |
| Investigate interruptions | Open [**Connection quality**](docs/operations.md#compare-connection-quality) in **Domain analytics**. Compare setup failures, retries and transfer outcomes by input and exit. |
| Set the backup order | Use the **Priority** arrows. Position 1 comes first. Reordering keeps the global selection. Active domain routes can reconnect. |
| Change the global selection | With routing rules off, choose another upstream in **Overview** and click **Select**. A route change can close existing connections. |
| Remove an upstream | With rules on, choose **Remove** on any row. Check the [remaining members and VPN impact](docs/operations.md#open-the-browser-panel). With rules off, select a replacement before removing the selected entry. |
| Read actual speed | Keep the panel visible for two readings, normally 15 seconds apart. **Traffic** shows five minutes of RX and TX history. A dash means insufficient samples. Zero means no transfer. |

For example, arrange `office`, `backup` and `travel` in that order. If `office` fails twice and `backup` is unavailable, the service tries `travel`. With routing rules off, you can switch back to `office` in **Overview** after it recovers.
With WireGuard installed, [automatic failover](docs/operations.md#automatic-failover) skips entries with different per-upstream DNS settings for the global selection. Each profile member can use a separate resolver.

## Connect other clients

- **Linux applications without VPN privileges** can use the optional [HTTPS proxy](docs/secure-proxy.md) with a password or a device certificate. Each entrance requires an active routing profile and a numeric provider. The [Linux installer guide](docs/https-proxy-deployment.md) covers standalone ports and shared TCP 443 through Traefik on builds that support these modes.
  Enable [private panel access management](docs/secure-proxy.md#manage-passwords-in-the-panel) to issue, suspend or revoke individual logins without restarting the proxy. The read-only account file remains the default.
- **Docker containers** use the [dedicated client bridge](docs/container-install.md#docker-clients-and-inventory). Use **Proxy → Docker containers** for the actual address. The standard address is `http://172.29.241.2:18888`. Inside a client container, `127.0.0.1` points to that container.
- **Other computers** can use a permitted LAN address after you configure forwarding on [Linux](docs/container-install.md#lan-forwarding-on-linux-engine), [Windows](docs/windows-lan.md) or [macOS](docs/container-install.md#lan-forwarding-on-macos-desktop).
- **Remote devices** can use the optional [WireGuard gateway](docs/container-install.md#install-the-optional-wireguard-gateway) on Linux Engine. Enable routing rules with at least one profile containing an upstream and a domain, subnet, country or `*`. [Enroll each device](docs/operations.md#connect-one-wireguard-device) with a QR code or profile. Forward only the gateway's UDP port at the router. Keep TCP 18888 and 18890 private.

WireGuard carries permitted public IPv4 TCP and protected DNS. IPv6, ICMP and other UDP traffic, including QUIC, are blocked.
[VPN DNS policies](docs/operations.md#configure-vpn-dns) apply to WireGuard clients. Ordinary HTTP proxy applications can still resolve names locally.

## How a request reaches its destination

By default, every request uses the selected provider. Enable [routing profiles](docs/operations.md#configure-routing-profiles) to send matching domains through specific groups of upstreams. For connections without a hostname, configure [IPv4 subnets and local country rules with Sapics or MaxMind](docs/operations.md#route-ipv4-addresses-without-a-hostname). Add `*` to one profile to proxy all remaining destinations. Without a match, HTTP, Docker and VPN use DIRECT. A paused profile reserves its domains, subnets and countries for DIRECT even with an active wildcard. The authenticated HTTPS proxy refuses both cases. WireGuard devices still use the tunnel to reach the service.

A failed PROXY request never retries directly. A later request can use a new provider after failover.

- [Architecture and data flow](docs/architecture.md) covers the components, routing decisions and recovery boundaries.
- [Operations](docs/operations.md) covers the CLI, [traffic counters](docs/operations.md#read-upstream-traffic), [device speed limits](docs/operations.md#set-device-speed-limits) and [saved profiles](docs/operations.md#reopen-a-saved-profile).
- [Installation and recovery](docs/container-install.md) covers updates, backups and rollback. Before returning to an HTTPS-only version, select HTTPS and remove VLESS entries.
- [Image verification](docs/image-channels.md) and [acceptance results](docs/container-acceptance.md) describe the checks and platform limitations.
