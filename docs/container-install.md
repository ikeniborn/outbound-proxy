# Install the container edition

Use the trusted checkout from the same reviewed revision as the image.
Select a local Docker context with Linux containers, Engine 28 or newer and Compose 2.33.1 or newer.
The wrapper extracts one installer from a stopped container. It checks the executable against the checkout's `scripts/installer.sha256`.
Keep the checkout, including the wrapper and manifest, protected from other users. No host language toolchain is required.

| Host | Operator and tools |
|---|---|
| Linux AMD64 or ARM64 | Use the administrative account with local Engine, GNU stat, sha256sum, tar, curl, iproute2 and nftables. Use systemd for LAN restoration at boot. |
| macOS Intel or Apple silicon | Use the signed-in Docker Desktop account with BSD stat, shasum, tar and curl. Allow elevation for PF administration only. |
| Windows AMD64 | Use Windows PowerShell 5.1 or later with tar.exe, curl.exe and Get-FileHash. Use the Docker Desktop account. Elevate that account for LAN changes. |

Reserve host loopback port 18890 for management and 18888 for forwarding, or select another forwarding port during installation. Reserve Docker subnet 172.29.240.0/28 for host ingress. Enabling Docker clients also requires 172.29.241.0/28. Check host and VPN routes before installing. Use the separate [MiniPC runbook](legacy-minipc.md) for the existing site.

## Install a pinned revision

For a first installation, the [quick start](../README.md#docker-quick-start) pairs the v0.20.0 source archive with its [verified image](container-acceptance.md#proxy-panel-and-automatic-failover-in-v0200). The [architecture guide](architecture.md#listeners-and-management) lists the default listeners and optional networks.

Copy the complete image reference from the passing PR or release check, including the registry name and index digest. Private images require Docker registry read access. Run the following commands from the reviewed checkout. An explicit channel tag is also accepted. The installer pulls that tag and records its immutable digest before replacing the current container.

On Linux, use the administrative Docker context. Set the image value in the shell before running the command.

```bash
IMAGE='ghcr.io/ikeniborn/outbound-proxy@sha256:REPLACE_WITH_INDEX_DIGEST'
sudo sh scripts/docker-proxy.sh install --image "$IMAGE"
```

On macOS, use the Desktop context as the signed-in operator.

```bash
IMAGE='ghcr.io/ikeniborn/outbound-proxy@sha256:REPLACE_WITH_INDEX_DIGEST'
sh scripts/docker-proxy.sh install --image "$IMAGE"
```

On Windows, open PowerShell in the reviewed checkout.

```powershell
$Image = 'ghcr.io/ikeniborn/outbound-proxy@sha256:REPLACE_WITH_INDEX_DIGEST'
.\scripts\docker-proxy.ps1 install -Image $Image
```

For offline use, [load the verified platform image](image-channels.md#review-an-offline-image) first. Pass its full local ID as `--image sha256:<64 hex digits>` or `-Image sha256:<64 hex digits>` on Windows. The installer verifies that exact ID locally and skips registry pulls. A local image ID identifies one platform. A registry index digest identifies the release across platforms.

Open [the local panel](http://127.0.0.1:18890/). The panel starts a local session without pairing. Add and check an HTTPS or [VLESS](operations.md#use-vless-over-tcp) upstream. Select it in **Overview** or [enable routing profiles](operations.md#configure-routing-profiles). Enable forwarding. Point the client at the displayed host port. Disabling forwarding leaves management available. With routing rules off, [automatic failover](operations.md#automatic-failover) runs even if it was previously disabled.

## Install the optional HTTPS proxy

On a native Linux Engine build with HTTPS support, follow the [deployment guide](https-proxy-deployment.md).
The installer can publish explicit standalone ports or connect to Traefik over a private bridge.
Both entrances start disabled. Omit the HTTPS options during upgrades to retain the selected settings.
Use the matching installer and image. Older release wrappers lack these options.

## Install the optional WireGuard gateway

Use a native Linux Docker Engine host with a local system socket, systemd and nftables.
The default remains proxy-only. Docker Desktop supports the ordinary proxy.
Keep `10.83.0.0/24` free for tunnel addresses and `172.29.242.0/28` for the standalone transport bridge.
Check host routes and Docker networks. Reserve one IPv4 UDP port on the chosen local address.

For first provisioning, supply the host's local IPv4 address and the public IPv4 address reachable by clients.
Use the matching verified image explicitly when upgrading from a proxy-only release.
The following example uses the default UDP port 51821. Set `IMAGE` to the verified reference or local ID first.

```bash
read -r -p 'Host IPv4 address: ' wg_bind
read -r -p 'Public IPv4 address: ' wg_endpoint
sudo sh scripts/docker-proxy.sh install --image "${IMAGE:?}" --wireguard --wg-bind "${wg_bind:?}" --wg-endpoint "${wg_endpoint:?}" --wg-port 51821
sudo sh scripts/docker-proxy.sh status
```

The two services use the same immutable image. The gateway runs on its own bridge without a host tunnel device, the catalog or Docker socket.
A new gateway starts **Off**. Enable [routing rules](operations.md#configure-routing-profiles) with a profile containing an upstream and a domain, subnet or country. Follow [device enrollment](operations.md#connect-one-wireguard-device) to activate it.
If the host is behind NAT, forward the same UDP port to the local address. Keep TCP 18888 and 18890 private.
A local test cannot establish external reachability. Verify the unchanged profile from outside the LAN.

Omit gateway options on an ordinary upgrade to keep its settings. Recheck the local addresses and exclusions after network changes.
To change the public endpoint on an installed gateway, supply the new address. Update the router and every existing client's `Endpoint` if the address or port changes.

```bash
read -r -p 'New public IPv4 address: ' wg_endpoint
sudo sh scripts/docker-proxy.sh reconfigure --wireguard --wg-endpoint "${wg_endpoint:?}"
```

To remove the gateway service and UDP publication while retaining the private volume, use the following command.
To restore the service, select the gateway again with both addresses. Check the saved state before allowing inbound access.

```bash
sudo sh scripts/docker-proxy.sh reconfigure --no-wireguard
```

## Change the host port or image

Select a forwarding port from 1024 through 65535, excluding 18889 and 18890. Use the installer to change the host mapping. The panel displays the configured host port. Change the client proxy URL after a successful port change. Choose one action at a time. For an image change, set the image variable to the new reference and use its matching checkout. These POSIX commands use Linux privileges. On macOS omit the leading sudo.

```bash
sudo sh scripts/docker-proxy.sh reconfigure --port 19999
sudo sh scripts/docker-proxy.sh reconfigure --image "$IMAGE"
sudo sh scripts/docker-proxy.sh status
sudo sh scripts/docker-proxy.sh rollback
```

```powershell
.\scripts\docker-proxy.ps1 reconfigure -Port 19999
.\scripts\docker-proxy.ps1 reconfigure -Image $Image
.\scripts\docker-proxy.ps1 status
.\scripts\docker-proxy.ps1 rollback
```

Before upgrading to v0.20.0, review the upstream priority order. With routing rules off, [automatic failover](operations.md#automatic-failover) runs even if the previous installation disabled it. Use the installer from the matching release so it can verify a change of upstream during upgrade or recovery.

Explicit registry digests are pulled and verified too. An explicit image can be fetched before an occupied port is discovered.
The installer checks image availability, settings, ports, resource ownership and Compose configuration before replacing the service.
It checks the running CLI and tests a new HTTPS request to https://example.com/ when forwarding is enabled.
Fix a failing active route before retrying. A preflight failure preserves the running service.

Admission tests use an empty HTTP listener before attaching the private catalog.
They check the host publication and management isolation from ordinary containers.
Before committing, the installer checks the image, management response, CLI, isolation, live catalog and enabled route.
Check the panel, client port and forwarding after each change.
With profiles enabled, the installer requires a working member of an enabled profile with domains, subnets or countries and a successful published HTTPS request.
Test each required route separately. With rules off, check the selected upstream after a verified automatic failover.

## Recover or roll back offline

Before a downgrade to a reader without [subnet and country support](operations.md#route-ipv4-addresses-without-a-hostname), clear the subnet and country fields. Verify catalog compatibility before switching images.

Before returning to v0.8.0, [reset custom profile test domains](operations.md#check-profile-upstream-availability) with the newer version. Verify both catalog readers on a copy.

Keep the same operator, Docker endpoint and private state directory for every action.

**Before returning to an HTTPS-only build**, make a private catalog backup. Use the current version to select a working HTTPS route and remove all VLESS entries with the operator's approval. An older reader rejects a catalog containing even an inactive VLESS entry. If you cannot verify compatibility, keep the current version.

**Before returning to v0.10.0 or earlier**, check for disabled profiles and per-member DNS overrides. Older readers reject these fields. Preserve a compatible backup and reconcile later catalog edits before a rollback.

**Before returning to v0.7.0 or earlier**, check [profile DNS compatibility](operations.md#configure-routing-profiles). Older builds reject the new profile DNS fields. Keep a compatible private catalog backup and reconcile subsequent edits. Preserve current gateway keys and device revocations.

**Before a downgrade to v0.3.0 or earlier**, check legacy per-upstream DNS settings with a compatible reader.
Older readers reject nondefault DNS settings in the proxy catalog. Keep a verified private backup with the current tools.
If the operator accepts the loss of legacy DNS rules, stop VPN traffic. Use a compatible earlier panel to select **Default** and clear the port 853 block on every entry.
Verify the committed catalog with the intended older reader before switching images. Keep VPN traffic stopped until the intended DNS policy is safe.
If you cannot clear or verify the settings, keep the compatible version. Never replace current device state with an old snapshot.

Reserve exclusive access to settings before changing the deployment or recovering an interrupted change.
Pause panel edits, CLI writes and automation until the action finishes and you check status.
If recovery is pending, keep this restriction through recovery.
After a failed client removal, the installer may restore the previous Docker opt-in.
It checks the catalog generation immediately before enabling access, even when forwarding is disabled.
The older CLI cannot check that generation atomically with the write.
A concurrent on/off change in this interval can be overwritten.

| Host | Default state directory |
|---|---|
| Linux | `/var/lib/outbound-proxy-deployment` |
| macOS | `~/Library/Application Support/outbound-proxy` |
| Windows | `%LOCALAPPDATA%\outbound-proxy`. If you selected `-StateDir`, pass that same path each time. |

On POSIX keep private directories at 0700, executables at 0700 and private data at 0600.
On Windows keep access restricted to the operator, Administrators and SYSTEM. Avoid shared paths, links and redirected state.
Do not edit `deployment.json`. It records the active, previous and pending deployment settings.
The catalog volume holds the upstream credentials. Keep HTTPS account and certificate directories separately.
Retain the current grants during rollback. Check the [owned route and recovery rules](https-proxy-deployment.md#upgrade-rotate-and-recover).

1. Before an upgrade, save the active settings privately. Retain the active and previous images locally. Retain the new reviewed image and checkout too.
2. Keep the private `installer-<host-sha256>` directory intact. It contains the verified executable and the `utility-image` receipt. The Linux boot unit uses the matching checksum file.
3. For status, rollback, removal or a change without an explicit image, use the matching wrapper. It rechecks the cached executable and requires its recorded utility image locally.
4. Before reverting to a gateway without speed limit support, including v0.2.0, [clear both limits](operations.md#set-device-speed-limits) on every device. Include disabled devices.
5. To undo the last settings change, run the rollback command above from the verified upgrade checkout. It uses the previous local image and mapping with the **current** catalog. The older application image need not contain an installer.
6. Check status and the panel. Repeat the host, client and LAN probes applicable to the restored configuration. Resolve stale addresses or occupied ports before retrying.

An initial cache includes a utility receipt for recovery. After a successful explicit selection the wrapper atomically updates the receipt.
If marker cleanup or receipt replacement fails after commit, the command returns an error and reports that settings were applied.
Check status and the active image before retrying. Repeating a committed rollback can switch back to the other image.

**Before rolling back HTTPS settings**, save the newer image ID, installation options and complete HTTPS configuration privately.
Older installers read every entry in `deployment.json`. A successful rollback to a different image clears `previous` in two cases.

| Settings being replaced | Restored settings |
|---|---|
| An `https` section | No `https` section |
| HTTPS with `accounts_dir` | HTTPS without `accounts_dir` |

This rule uses the recorded settings even if the other image supports both formats.
The installer reports when it omits the reverse entry. Another rollback then has no target.
To switch back, [reinstall the newer image](https-proxy-deployment.md#upgrade-rotate-and-recover) with its saved settings and current grants.
Same-image rollbacks and compatible changes retain their usual history.

If a previous upgrade already left a journal that the restored installer cannot read, check status with the verified upgrade wrapper.
Confirm the active image and check for pending recovery before any further change. Never edit the journal by hand.
During an approved maintenance window, install the corrected build with the intended settings before using its rollback procedure.

If interruption left a stale or missing receipt, supply the reviewed image's full local ID explicitly.
Use reconfiguration for an active deployment or installation for an interrupted first install.
If the cache fails integrity checks, stop and investigate the checkout, permissions and files. Never bypass verification.

A failed replacement attempts to restore the previous settings. If HTTPS alone fails, keep LAN closed and repair or disable forwarding locally.
If the installer reports an uncertain `deployment.json` update, automatic rollback stops.
Preserve the record and private `.outbound-proxy-recovery-*` files. Resolve the storage error before making changes.
Check status and compare the running image and port with the recorded settings.
A visible active record can reflect the new settings. A visible pending record requires recovery.
If management isolation fails, keep the service stopped.
Wrapper status reports `recovery_required` for a pending transaction. The application CLI reports its own `recovery_pending` separately.
The next installation, reconfiguration or rollback first attempts recovery.
If an interrupted upgrade disabled Docker clients, recovery can restore their previous access setting even after automatic creation of the **Default** VPN profile.
If the catalog no longer matches either expected version, recovery skips this repair. Check Docker access and review later edits before changing it. Removal can stop a pending deployment without restarting it.
A hard interruption can leave private bootstrap staging files. Preserve them for inspection.
For a failed cleanup, retry on the same daemon. Cleanup checks the recorded container identity, label, image and stopped state.
Do not remove unrelated containers.

On Linux the boot helper also covers the gateway, even with LAN off. If the external HTTPS check alone fails, LAN stays closed.
A healthy gateway retains its setting. A failed local gateway readiness check stops the gateway.
Resolve the reported problem before retrying. Check both the saved setting and a new connection.

## LAN forwarding on Linux Engine

Enable IPv4 forwarding on a rootful Engine host. Choose the LAN IPv4 address actually configured on this host and a permitted source CIDR on the same interface. Both values are required. The example uses documentation addresses. Replace them with local values.

```bash
sudo sh scripts/docker-proxy.sh reconfigure --lan 192.0.2.10 --subnet 192.0.2.0/26
sudo sh scripts/docker-proxy.sh reconfigure --local-only
```

Compose publishes both ports on IPv4 loopback. The Linux installer installs an owned nftables prerouting rule for LAN forwarding. It matches the ingress interface, original destination, destination port and original source address before translating the forwarding connection to the container. A separate raw filter rejects packets addressed directly to the ingress container and packets outside the LAN rule. The manager has no LAN mapping. A different installer-owned table identifier or a failed host rule check stops deployment.

The kernel retains the LAN rule across a Docker daemon restart. On systemd Linux hosts the installer enables a deployment-owned oneshot unit, `outbound-proxy-lan.service`. At boot it verifies the pinned installer, locks the record and checks the committed interface and service before restoring the owned LAN rules. An interrupted transaction or a changed interface leaves LAN publication closed.

Use `--local-only` to withdraw LAN forwarding. It leaves the WireGuard UDP publication in place.
Use `--no-wireguard` to withdraw the gateway. This preserves the LAN setting.
The boot unit remains while either service needs it. Removing the deployment stops both services and removes the unit. The verified installer cache remains available.

After an independent firewall reload, reapply committed settings with the reconfigure action. Confirm forwarding from an authorized second PC and rejection from an excluded subnet. Confirm LAN management denial.

If ingress isolation or the installed rules cannot be verified at boot, the installer attempts to stop the owned proxy.
The emergency stop checks the full container ID and the owner, project and service labels independently of Compose.
It verifies the stopped state and preserves other containers and foreign firewall rules.
If Docker cannot confirm the stop, check the service and firewall directly before restoring access.

## LAN forwarding on Windows Desktop

Use the elevated PowerShell installer to select the adapter address and permitted source CIDR. See [Windows LAN setup and acceptance](windows-lan.md).

## LAN forwarding on macOS Desktop

Run the installer as the signed-in Docker Desktop user. This keeps Docker commands on the user's configured socket. The installer requests sudo for PF administration and, when configured, the private boot fragment. Start with a loopback installation. Read the per-installation PF anchor name from status.

```bash
sh scripts/docker-proxy.sh status
```

Have the Mac firewall administrator enable PF through the host's existing policy. In the translation section of the managed main PF rules, install the following unrestricted anchor reference. Place it where the intended ingress packets reach it. Activate the change through the host's normal firewall management procedure. Keep the selected LAN interface under PF filtering.

```pf
rdr-anchor "outbound-proxy/*"
```

With the hook active, set the Mac's LAN IPv4 address and an allowed CIDR on that interface. Replace the documentation values with your local values.

```bash
sh scripts/docker-proxy.sh reconfigure --lan 192.0.2.10 --subnet 192.0.2.0/26
```

PF redirects TCP packets matching that interface, source CIDR, destination address and forwarding port to the published loopback forwarding port. The manager remains on loopback. The script verifies the live hook, checks the isolated rule before loading it and reads it back. A disabled PF, skipped interface, missing hook, foreign anchor contents or failed isolation check stops deployment. Local-only operation needs no PF hook.

**Optional boot restoration.** To reload the rule with the Mac's existing PF policy, substitute the UUID from the reported `pf_anchor` in these two entries. First create the root-owned, mode 0644 regular file `/etc/pf.anchors/outbound-proxy-UUID` with this single line.

```pf
# outbound-proxy/UUID
```

Add the matching load declaration to the managed `/etc/pf.conf`. Retain the translation hook above.

```pf
load anchor "outbound-proxy/UUID" from "/etc/pf.anchors/outbound-proxy-UUID"
```

Reapply the desired settings. The installer atomically saves the verified rule in this private fragment. Switching to local-only or removing the deployment empties the fragment and preserves its ownership marker. This leaves the administrator's load declaration valid. After removing that declaration, the administrator can delete its empty fragment. With runtime-only configuration a PF reset or Mac reboot closes LAN publication until reconfiguration. With the load declaration, PF can restore the scoped rule when the host reloads its policy. Desktop must also be running. An absent root hook leaves the child rule inactive. Confirm permitted and excluded LAN clients, management denial and restoration after reboot on the target Mac. Only simulated PF fixtures have been run in this checkout. [macOS pfctl(8)](https://man.freebsd.org/cgi/man.cgi?manpath=macOS+26.7&query=pfctl&sektion=8) · [Apple PF ruleset implementation](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/net/pf_ioctl.c)

## Docker clients and inventory

Use the dedicated internal bridge only for authorized client containers. Enable the deployment network, attach the intended client, then enable Docker forwarding in the panel. Disabling the deployment option disconnects the proxy from that bridge. Existing client attachments remain available for reinstallation.

```bash
sudo sh scripts/docker-proxy.sh reconfigure --clients
sudo docker network connect outbound-proxy-clients my-client
sudo docker exec outbound-proxy-proxy-1 outbound-proxy docker on
```

Set the attached client's HTTP proxy to http://172.29.241.2:18888. Docker clients use the fixed container port. The optional inventory reports membership of this named network. It requires an explicit deployment flag as well as Docker client access.

Open [Docker in the panel](operations.md#read-docker-client-traffic) to check the actual network, client IPs, routes and proxy traffic.
Read **Subnet** on **Docker**. Find the HTTP address under [Proxy](operations.md#find-a-proxy-address). These counters work without Docker daemon access.
The installer inventory includes idle members. Independently managed Linux sites can supply [a host snapshot](legacy-minipc.md#show-container-names-without-the-docker-socket) for observed clients.

```bash
sudo sh scripts/docker-proxy.sh reconfigure --clients --inventory
sudo sh scripts/docker-proxy.sh reconfigure --no-inventory --no-clients
```

On PowerShell use `-Clients -Inventory` to opt in and `-NoInventory -NoClients` to withdraw both. Recheck attached clients before re-enabling access.

With inventory enabled, the bootstrap process starts a separate unprivileged inventory helper with access to the Unix daemon socket and drops the panel's privileges. The helper projects member information from the fixed network inspection. A site Compose file may select an existing internal bridge with OP_INVENTORY_NETWORK. The helper accepts this name at process startup. By default the socket is absent. A read-only mount of a daemon socket still confers privileged API access on processes that can open it.

Docker selects one IPv4 endpoint for published ports. The host ingress bridge therefore carries both the local panel and host forwarding listeners at 172.29.240.2. The installer requires the proxy to be the sole member. Docker clients use a distinct proxy-only interface and cannot join ingress through the panel. Test the actual host gateway path on each supported Desktop backend. Docker users who control the daemon are trusted host operators. [Docker port publishing](https://docs.docker.com/engine/network/port-publishing/) · [Docker Desktop networking](https://docs.docker.com/desktop/features/networking/)

## Remove, back up and restore

Before removal, record the immutable images, port, access settings and operator privately.
Removal clears active and previous settings, stops the owned services and removes the managed ingress network.
It retains the catalog, installer state and external client bridge with its attachments. Repeating removal is safe.
On macOS omit `sudo`.

```bash
sudo sh scripts/docker-proxy.sh remove
```

```powershell
.\scripts\docker-proxy.ps1 remove
```

Removal does not refresh the backup. When replacing an existing catalog, the installer stops writers and snapshots the volume read-only.
It checks the saved generation and file digests against a second read before publishing `catalog.tar.gz` in the private state directory.
A later replacement can overwrite that file. Keep a separate verified copy outside the checkout.
If publication is uncertain, preserve the recovery files and resolve the storage error before another change.
The archive contains credentials. Never attach it to a report.

For a current offline snapshot after removal, use the reviewed Linux maintainer tool from [image channels](image-channels.md#build-and-check-the-image).
Run as the deployment owner on that host. Verify the retained volume's ownership and absence of writers first.
Select the verified, locally available utility image by full ID. Choose an absolute private directory outside the checkout.

```bash
read -r -p 'Local utility image ID: ' utility
read -r -p 'Private backup directory: ' backup_directory
sudo env OP_UTILITY_IMAGE="${utility:?}" target/debug/xtask snapshot outbound-proxy-catalog "${backup_directory:?}"
```

For a gateway installation keep the deployment journal and the separate `outbound-proxy-gateway` volume.
The latter holds the server private key, the saved switch and the device records. It contains no client private keys.
On replacement the installer verifies the stopped gateway independently and saves `gateway.tar.gz`.
After removal, use the same verified tool with a stopped gateway volume for a current offline backup.

```bash
sudo env OP_UTILITY_IMAGE="${utility:?}" target/debug/xtask snapshot-gateway outbound-proxy-gateway "${backup_directory:?}"
```

Protect both archives and their SHA-256 digests in private offline storage. Keep the expected public identity separately.
Application rollback retains current data. Never extract an earlier peer archive during rollback. That can restore a revoked key.
After a return to the proxy-only release, check that its UDP publisher is gone.
Before reattaching gateway state, verify volume ownership, the expected server identity and current device revocations.
If any check fails, keep the gateway closed. Do not initialize a replacement identity in the existing volume.

Test catalog restoration into a **new, empty** volume on an isolated Linux test host.
Use a trusted private archive whose integrity you checked against your offline copy.
Preload the matching utility image. The example creates a fresh volume without touching a running installation.

```bash
set -eu
read -r -p 'Local utility image ID: ' utility
read -r -p 'Absolute path to the verified archive: ' backup
volume=$(sudo docker volume create)
sudo docker run --rm -i --log-driver none --pull never --network none --read-only --cap-drop ALL --user 10001:10001 --security-opt no-new-privileges --mount "type=volume,src=$volume,dst=/var/lib/outbound-proxy" --entrypoint /usr/bin/tar "${utility:?}" -C /var/lib/outbound-proxy -xzf - < "${backup:?}"
```

Use the snapshot tool with the new volume name and a separate private directory. Compare the restored generation and file contents privately.
For disaster recovery, keep the source untouched. Prepare a clean host with the same reviewed image.
Install locally and remove the service before adding upstreams. Verify that only the fresh installation owns `outbound-proxy-catalog` and that no writers remain.
Restore the checked archive to that fresh installation's catalog volume while stopped. Reinstall locally and verify the restored routes before re-enabling external access.
Never extract a snapshot over a live or newer catalog. Ordinary rollback leaves current data in place.
