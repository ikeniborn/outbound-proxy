# Standalone outbound proxy

Outbound Proxy gives applications on one host a single HTTP proxy address. It forwards their requests through an authenticated HTTPS proxy or [VLESS over TCP](docs/operations.md#use-vless-over-tcp). Configure the upstream credentials once, then point each application at `http://127.0.0.1:18888`. When you switch upstreams, the applications keep the same settings.

For remote access, the optional [WireGuard gateway](docs/container-install.md#install-the-optional-wireguard-gateway) runs alongside the proxy on Linux Docker Engine.
[Add a device](docs/operations.md#connect-one-wireguard-device) in the host panel and import one QR code or file in WireGuard. No application proxy setting is required.
The selected upstream carries supported public IPv4 TCP and protected DNS. IPv6 and general UDP, including QUIC, are blocked.
Forward only the gateway's UDP port at the router. Keep the proxy and panel private.

In the WireGuard card, [configure VPN DNS per upstream](docs/operations.md#configure-vpn-dns).
Keep Cloudflare or choose an encrypted provider for all names or selected domains. Test the server route and phone separately.
HTTP proxy clients keep their existing name resolution behavior.

In the same card, [limit download and upload speeds per device](docs/operations.md#set-device-speed-limits) without changing its profile.
Keep a private copy of `outbound.conf` to [display the QR code or download the profile again](docs/operations.md#reopen-a-saved-profile).

## Who it is for

- **Developers** can send requests from a browser, CLI tool or other proxy-aware application through a chosen upstream without copying its credentials into each tool.
- **Host administrators** can check several named upstreams, monitor traffic, rename entries and [set failover priority](docs/operations.md#automatic-failover) in the local panel.
- **Operators of shared development hosts** can grant selected Docker containers or a permitted LAN subnet access to forwarding. With the default Docker installation, both forwarding and management are local to the host.

## How a request reaches its destination

On the Docker host, applications use the loopback forwarding address. Other PCs can use the host's LAN address when LAN forwarding is enabled. For Docker clients, the diagram shows two alternative deployments. Each client uses the proxy address on its own bridge. The management panel stays on host loopback.

```mermaid
flowchart TD
    remote["Remote device"] -->|"WireGuard over UDP"| gateway["Optional Linux gateway"]
    gateway -->|"Private socket for TCP and DNS"| proxy
    app["Application on the Docker host"] -->|"127.0.0.1:18888"| proxy
    pc["Other PC in the allowed LAN subnet"] -->|"Host LAN IP and forwarding port"| lan["Host LAN rule"]
    lan --> proxy
    subgraph clients["Docker client access by deployment"]
        standard["Client on installer bridge"] --> bridge["outbound-proxy-clients (172.29.241.0/28)"]
        minipc["Client on MiniPC bridge"] --> miniBridge["MiniPC client network"]
    end
    bridge -->|"172.29.241.2:18888"| proxy
    miniBridge -->|"Configured client address, port 18888"| proxy
    operator["Operator's browser on the host"] -->|"127.0.0.1:18890"| panel
    subgraph service["Outbound Proxy container"]
        panel["Management panel"] -. enables forwarding .-> proxy["Rust HTTP and CONNECT proxy"]
    end
    proxy -->|"HTTPS or VLESS over TCP"| upstream["Selected upstream"]
    upstream --> site["Destination site"]
```

HTTPS verifies the upstream certificate and hostname before sending credentials. VLESS uses TLS or REALITY.
If that path fails, the request fails. The proxy never connects directly to the destination or retries the request.
Automatic failover can change the route for later requests.

## Docker quick start

Use a reviewed release with a successful **Publish verified image** run, or a separately verified local build.
The [image guide](docs/image-channels.md) explains how to select a matching source revision and immutable image.
Older releases can contain a different runtime. A moving tag such as `stable` can still point to an older release.

1. Extract the matching trusted source archive. Open a terminal in the directory containing `compose.yaml`.
2. Select a local Docker Engine 28+ or Docker Desktop with Linux containers and Compose 2.33.1+.
3. Reserve ports 18888 and 18890 and subnet `172.29.240.0/28`. Check [host tools and permissions](docs/container-install.md) first.
4. Sign in to GHCR in the installing account's Docker context if the package is private.
5. Copy the full image reference ending in `@sha256:` and 64 hexadecimal digits from the publisher summary.

The image provides the Rust installer. The wrapper checks its digest against `scripts/installer.sha256` before running it.
No language toolchain is required on the Docker host. Keep each reviewed checkout and image available for offline recovery.
Existing native installations are outside this workflow. Leave their services and data intact.
For a site-owned deployment, follow [MiniPC operations](docs/legacy-minipc.md) instead of the quick start.

### Linux Engine

```bash
read -r -p 'Reviewed image reference: ' IMAGE
sudo sh scripts/docker-proxy.sh install --image "$IMAGE"
sudo sh scripts/docker-proxy.sh status
```

### macOS Desktop

Run as the signed-in Desktop user.

```bash
read -r -p 'Reviewed image reference: ' IMAGE
sh scripts/docker-proxy.sh install --image "$IMAGE"
sh scripts/docker-proxy.sh status
```

### Windows Desktop

Use Windows PowerShell 5.1 or later under the Desktop account. Local-only installation uses a regular session.

```powershell
$Image = Read-Host 'Reviewed image reference'
.\scripts\docker-proxy.ps1 install -Image $Image
.\scripts\docker-proxy.ps1 status
```

### Enable forwarding

Open [the local panel](http://127.0.0.1:18890/). Add an HTTPS or VLESS upstream, check it, select it and enable forwarding.
The browser opens a local session without pairing. Disable forwarding to stop new connections while keeping the panel available.

Test from the host. A successful request prints `200 200` for CONNECT and the HTTPS response.
Set your application's HTTP proxy to `http://127.0.0.1:18888` and preserve its bypass settings.

```bash
curl -q --noproxy unused.invalid --proxy http://127.0.0.1:18888 --max-time 15 -sS -o /dev/null -w '%{http_connect} %{http_code}\n' https://example.com/
```

```powershell
curl.exe -q --noproxy unused.invalid --proxy http://127.0.0.1:18888 --max-time 15 -sS -o NUL -w '%{http_connect} %{http_code}\n' https://example.com/
```

## Operator guides

- [Manage the catalog, CLI, panel and availability measurements](docs/operations.md)
- [Install, change host access, recover an interrupted update or roll back offline](docs/container-install.md)
- [Check Windows LAN policy](docs/windows-lan.md)
- [Select an image, maintain installer pins or review a build](docs/image-channels.md)
- [Review platform coverage, historical evidence and pending qualification](docs/container-acceptance.md)
