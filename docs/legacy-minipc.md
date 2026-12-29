# MiniPC Docker site

This runbook applies only to the independently managed Docker project in `/opt/minipc-outbound-proxy`.
The historical native transfer is recorded in [source transfer](source-transfer.md).
Leave native installations and their backups untouched. If a native service is active, stop this procedure.
Never run the standalone installer, CI smoke or rehearsal driver on this site.

For a deployment with a gateway or retained gateway state, follow [the two-service procedure](#operate-the-wireguard-deployment).
Use the proxy-only replacement and recovery sections only for the historical base with no gateway.

## Establish the baseline

Use the deployed owner, normal local Docker client and existing plugins.
Require an authorized change window, a qualified AMD64 candidate and successful isolated recovery evidence.
Hold the existing exclusive site maintenance lock for the entire operation.
Stop if ownership, privileges, topology, policy, recovery arrangements or available peers differ from the approved installation.

Start a clean Bash session. Remove inherited Compose overrides, including environment files and profiles.
Keep status, rendered settings and membership evidence in private storage.

```bash
set -eu
umask 077
unset OP_IMAGE HOST_PROXY_PORT HOST_PANEL_PORT COMPOSE_PROJECT_NAME COMPOSE_FILE COMPOSE_ENV_FILES COMPOSE_PROFILES COMPOSE_PROJECT_DIRECTORY COMPOSE_DISABLE_ENV_FILE
site=/opt/minipc-outbound-proxy
service=minipc-outbound-proxy-1
cd "$site"
previous=$(docker inspect --format '{{.Image}}' "$service")
docker image inspect --format '{{.Id}} {{.Os}} {{.Architecture}}' "$previous"
docker compose --project-directory "$site" config --images
docker inspect --format '{{index .Config.Labels "com.docker.compose.project"}} {{.State.Running}} {{range .Mounts}}{{println .Name .Destination}}{{end}}' "$service"
docker network inspect minipc-outbound_ingress minipc-outbound-proxy --format '{{.Name}} {{.Internal}} {{range .Containers}}{{println .Name .IPv4Address}}{{end}}'
docker exec "$service" outbound-proxy status
```

Check the following against the approved site record.

- Require a native Linux AMD64 host, project `minipc-outbound`, service `proxy` and the same immutable running and rendered image.
- Confirm the external volume `minipc-outbound-catalog` at `/var/lib/outbound-proxy` and exactly one writer.
- Check the ingress address, internal client bridge gateway, proxy address and host ports 18888 and 18890.
- Compare the ingress unit, `ingress.nft` and effective rules, including interface, port, address, priority and translation.
- Verify UID separation, inventory, member identities and actual catalog preferences. Never assume a fixed entry count or name.

Check loopback management. With forwarding enabled require HTTP success and a fresh CONNECT and HTTPS response of `200 200`.

```bash
curl -q -sS --max-time 15 --noproxy "" --proxy http://127.0.0.1:18888 -o /dev/null -w '%{http_code}\n' http://example.com/
curl -q -sS --max-time 15 --noproxy "" --proxy http://127.0.0.1:18888 -o /dev/null -w '%{http_connect} %{http_code}\n' https://example.com/
```

Repeat through the configured addresses from the permitted LAN peer and attached clients.
Verify denial from an excluded routed peer and denial of direct ingress and remote management while the endpoints are live.
If baseline probes fail, defer the change.

## Show container names without the Docker socket

Use this option only for an independently managed Linux site. The proxy uses its existing UID 10001.
The host needs Docker, jq, GNU coreutils and systemd. The [export script](../scripts/export-docker-clients.sh) inspects one internal bridge.
It publishes only the network name, subnet, gateway and IP-to-name mapping. The directory must be dedicated to this service.

1. Install the reviewed script on the host. Run it once for the verified client bridge. Check the output permissions.

```bash
sudo install -o root -g root -m 0755 scripts/export-docker-clients.sh /usr/local/sbin/export-docker-clients
sudo /usr/local/sbin/export-docker-clients minipc-outbound-proxy
sudo stat -c '%u:%g %a' /var/lib/outbound-proxy-inventory/clients.json
```

2. Expect `0:10001 640`. Save this unit as `/etc/systemd/system/outbound-proxy-inventory.service`.

```ini
[Unit]
Description=Publish the outbound proxy bridge membership
After=docker.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/export-docker-clients minipc-outbound-proxy
TimeoutStartSec=10s
```

3. Save this timer as `/etc/systemd/system/outbound-proxy-inventory.timer`.

```ini
[Unit]
Description=Refresh the outbound proxy client list

[Timer]
OnBootSec=10s
OnUnitInactiveSec=10s
AccuracySec=1s

[Install]
WantedBy=timers.target
```

4. Start the timer. Verify successful refreshes before changing the proxy.

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now outbound-proxy-inventory.timer
sudo systemctl list-timers outbound-proxy-inventory.timer
```

5. During the approved upgrade, merge these keys into the existing proxy service. Preserve all other mounts and environment settings.
   Mount the directory so atomic file replacements reach the reader. Include the [verified HTTPS address](https-proxy-deployment.md#display-the-client-addresses) separately.

```yaml
services:
  proxy:
    environment:
      OP_INVENTORY_NETWORK: minipc-outbound-proxy
    volumes:
      - /var/lib/outbound-proxy-inventory:/run/op-inventory:ro
```

6. Compare **Docker** rows with current membership and a request from each test container. Verify that the gateway has its own label.
   A missing, invalid or mismatched file supplies no names. The reader rejects files older than 30 seconds or larger than 64 KiB.
   Traffic remains grouped by socket IP. Names describe a recent snapshot and can lag a reassignment.
7. To withdraw this option, remove the added mount and environment entry during maintenance. Disable the timer and stop the service.
   Preserve any pre-existing network selection. No catalog restoration is required.

## Operate the WireGuard deployment

The site uses the existing `minipc-outbound` project. Run ordinary Compose from the site directory as the deployment owner.
For initial setup, [mount the local country database directory](operations.md#connect-the-local-database) on the proxy service and [set up the daily host update](operations.md#automate-daily-updates).
Use a proxy build with Sapics support and its matching host updater. The v0.18.0 reader accepts only MaxMind.
Set the service override to the actual MiniPC proxy container name and `Environment=GEOIP_SOURCE=sapics`.
Verify **Sapics server-country**, the active database date and the last check. Follow the [downgrade procedure](operations.md#automate-daily-updates) before reverting.
For initial country routing, [configure RU and notru](operations.md#route-ipv4-addresses-without-a-hostname) only after confirming the actual profile assignments.
Keep the wildcard active on notru. Verify regional and other numeric destinations separately from named traffic.
Before reverting to a reader without subnet and country support, clear those fields with the new panel and verify both readers on a copy.

Before returning to v0.8.0, [reset custom profile test domains](operations.md#check-profile-upstream-availability) with the newer version. Verify both catalog readers on a copy.

Before an upgrade, verify both readers against the current catalog. During the rollback window keep the prior DNS policy unchanged.
Before returning to an older image after any DNS edits, follow the [catalog compatibility procedure](container-install.md#recover-or-roll-back-offline).
A downgrade that needs a DNS reset requires operator approval. Preserve current keys and revocations.

Keep the original `compose.yaml` and `.env` as the proxy-only rollback base.
The root-owned `compose.override.yaml` (0600) pins the same local ID for both services and the proxy's `OP_IMAGE`.
An explicit base file alone omits the override. Never use it to update the running pair.
Use the [v0.20.0 release record](container-acceptance.md#proxy-panel-and-automatic-failover-in-v0200) to identify the tested build. Get recovery paths and site addresses from the private deployment record.

```bash
cd /opt/minipc-outbound-proxy
sudo -n -H /usr/bin/docker compose config --quiet
sudo -n -H /usr/bin/docker compose config --images
sudo -n -H /usr/bin/docker compose ps --services --status running
sudo -n -H /usr/bin/docker port minipc-outbound-gateway-1 51821/udp
```

Check for two identical image IDs, services `proxy` and `gateway` and one UDP publication on port 51821 at the approved LAN address.
Check the isolated transport subnet against the private deployment record. The tunnel uses `10.83.0.0/24`. Leave the existing VPN on UDP 51820 untouched.
For external access the router must forward **UDP 51821** from the verified public IPv4 address to the MiniPC LAN address on the same port.
Do not forward TCP 18888 or 18890. Router changes require separate authorization.
Follow [device enrollment](operations.md#connect-one-wireguard-device) and use the unchanged profile on a separate internet connection to test WAN access.
A LAN test may change only the endpoint in a disposable copy to the MiniPC LAN address on UDP 51821.

### Rehearse a larger TCP receive buffer

Use this experiment only for [slow uploads](operations.md#compare-connection-quality) with evidence of a receive-window limit on the client connection.
It does not change CONNECT permissions, DNS or the WireGuard TCP window.

Check the listening network namespace and its current `net.ipv4.tcp_rmem` values first.
For the published port, test the proxy service. For HTTPS through Traefik, test the Traefik service in its own project.
This setting affects every TCP listener in that namespace. Check the other users of a shared edge before any change.

The following fragments assume the original values are `4096 131072 6291456`.
They raise the initial receive buffer size to 512 KiB and preserve both ends of the automatic tuning range.
If the original values or service names differ, adapt and requalify the experiment on an isolated replica.
Keep each fragment separate from the installed files.

Proxy project only

```yaml
services:
  proxy:
    sysctls:
      net.ipv4.tcp_rmem: "4096 524288 6291456"
```

Edge project only

```yaml
services:
  traefik:
    sysctls:
      net.ipv4.tcp_rmem: "4096 524288 6291456"
```

1. Record the original service definitions, image IDs, network settings, memory limits and TCP values.
2. Compare the rendered configurations. Require the receive setting to be the only difference.
3. Recreate the test listeners. Check the effective setting and repeat the same transfers with one, four and sixteen connections.
4. Verify received bytes, throughput, memory peaks, restart counts, unrelated edge routes and access controls.
5. Remove the fragments, recreate the original listeners and verify the original values and connectivity.

Keep the site configuration unchanged until a separate maintenance window and recovery procedure cover both owners.
Do not install these fragments as automatic overrides or apply them to the host or gateway.

### Upgrade both services

1. Rehearse the exact pair and rollback in an isolated site. Obtain approval for the maintenance window and temporary firewall controls.
2. Lock the site directory, `compose.yaml` and `.env` exclusively. Verify the [baseline](#establish-the-baseline) and both running IDs. Stop on any unknown override or pending operation.
3. Check public IPv4 ownership, UDP availability and overlap. Include local routes and public host addresses in both services' exclusions. Update client endpoints if the public address or port changes.
4. Save the verified prior override, base files, metadata, previous images and recovery instructions in a new root-only directory. Make the pending record durable.
5. Apply the rehearsed temporary nftables hold before stopping any writer. Cover the proxy's IP and bridge paths and the gateway UDP publication. Protect startup before Docker with the temporary ingress unit drop-in. Verify live denial from the permitted LAN peer and attached clients.
6. Stop both owned writers. Verify no remaining writers for either volume. With the reviewed tool and verified local ID, create independent backups in a new private directory outside the checkout.

```bash
read -r -p 'Verified local image ID: ' candidate
read -r -p 'Absolute path to reviewed xtask: ' tool
read -r -p 'Private snapshot directory: ' snapshots
sudo -n env OP_UTILITY_IMAGE="${candidate:?}" "${tool:?}" snapshot minipc-outbound-catalog "${snapshots:?}"
sudo -n env OP_UTILITY_IMAGE="${candidate:?}" "${tool:?}" snapshot-gateway minipc-outbound-gateway "${snapshots:?}"
```

7. Verify both private archives (0600), their digests, the catalog generation and expected server identity. Retain the current volumes. Provision a key only on the first installation into verified new empty storage.
8. Render the proposed override with the original base. Verify the image IDs, gateway public identity, address exclusions, networks, mounts and single UDP publication. Install the owned override atomically.
9. Start both services under the hold without pulling an image. Confirm the ordinary merged configuration and running IDs again.

```bash
sudo -n -H /usr/bin/docker compose config --quiet
sudo -n -H /usr/bin/docker compose up -d --no-deps --pull never proxy gateway
```

10. Check the local panel, current catalog, inventory and real client traffic. A new gateway must reject handshakes until enabled through the panel. Remove temporary devices and verify revocation.
    Compare the selected route separately from the other catalog fields. With [automatic failover](operations.md#automatic-failover) enabled, the selection can change during observation. Verify that the selected entry belonged to the saved list and serves traffic. Confirm that link contents, order, DNS rules and original device records match the stopped snapshots. Investigate any unexplained difference before reopening access.
11. Withdraw the temporary hold. Repeat the host, permitted LAN and Docker probes, management denials and both VPN checks. Remove only the verified maintenance drop-in and reload systemd. Verify normal boot policy before clearing pending state.

### Recover the site pair

For an authorized return from v0.20.0 to v0.19.0, keep the Sapics and Docker inventory timers, read-only mounts and country assignments. Both versions support them. Verify the last successful check and the next daily window. A systemd reload can change the scheduled minute within that window. Check the saved standalone failover preference because v0.19.0 honors it.

Before returning to an HTTPS-only image, follow the [catalog compatibility procedure](container-install.md#recover-or-roll-back-offline). The original device volume must retain current keys and revocations.

Before a planned downgrade to v0.2.0, [clear both speed limits](operations.md#set-device-speed-limits) on every device, including disabled devices.
The older gateway rejects records that contain limits. Verify the stopped volume with the target gateway before starting it.
If verification fails, keep ingress closed and use a compatible gateway to inspect the current state. Never edit the private state file by hand.

On failure or interruption, acquire the same locks and restore maintenance isolation first.
Check the private pending record, saved file hashes and exact container ownership. Stop and remove only the owned gateway publisher.
Check UDP 51821 is free before returning to proxy-only operation.
Withdraw only the matching override for a return to the original base. For a previous gateway release restore the verified prior override instead.
Require the previous local IDs in the merged settings. Start only the expected services with pulls disabled.
Keep the current catalog and gateway volume. Restoring an old peer snapshot can reauthorize revoked keys.
Check the saved public identity and current revocations before restoring a gateway. Keep it closed on mismatch.
Recheck local access, policy and permitted peers in the same order as during upgrade. If a probe fails, restore the hold and keep the pending record.

## Replace only the proxy

1. Transfer the [verified AMD64 platform](image-channels.md#review-an-offline-image) with a unique staging reference. Verify the approved configuration digest, revision and local ID. Keep the previous image locally.
2. In private storage, save the previous ID, original `.env` bytes and metadata, baseline and durable pending record. Prepare restoration before stopping writers.
3. Apply the rehearsed, temporary deny for both IP and bridge forwarding paths. Cover LAN, ingress, the gateway and the client address. Preserve the existing site rules.
4. Verify the exact effective deny and restoration before Docker startup after interruption. Check denial from a previously permitted peer and client while the proxy is still live.
5. Stop only the proxy. Require `false` and an empty running-writer list before continuing.

```bash
docker compose --project-directory "$site" stop proxy
docker inspect --format '{{.State.Running}}' "$service"
docker ps --filter volume=minipc-outbound-catalog --format '{{.ID}}'
```

Use the prebuilt [reviewed snapshot tool](image-channels.md#build-and-check-the-image) on this host.
Use an absolute, operator-owned 0700 directory outside the checkout. Retain the previous verified backup separately.
Supply the candidate's **full local ID**. Check the archive's private permissions, SHA-256 and generation before replacement.
The tool rejects unresolved transactions and compares member digests with the stopped source.

```bash
read -r -p 'Verified local candidate ID: ' candidate
read -r -p 'Absolute path to the reviewed xtask binary: ' tool
read -r -p 'Private backup directory: ' backup_directory
OP_UTILITY_IMAGE="${candidate:?}" "${tool:?}" snapshot minipc-outbound-catalog "${backup_directory:?}"
```

If any check fails, follow recovery below. If interrupted, recheck the lock, pending record, deny, ownership and backup integrity before resuming.
Atomically replace only the single existing `OP_IMAGE` value in `.env` with the verified local ID.
Preserve ownership, permissions and all other bytes. Leave Compose, ingress files and deployment scripts unchanged.

```bash
docker compose --project-directory "$site" config --quiet
test "$(docker compose --project-directory "$site" config --images)" = "$candidate"
docker compose --project-directory "$site" up -d --no-deps --pull never proxy
test "$(docker inspect --format '{{.Image}} {{.State.Running}}' "$service")" = "$candidate true"
docker exec "$service" outbound-proxy status
```

Confirm completed recovery, unchanged mounts, addresses, privileges, protected management and local forwarding.
Compare ordered catalog entries and credentials privately. Accept selection changes only with verified automatic failover evidence.
Compare inventory with actual membership. Exercise row and bulk checks without changing the route.
Only after local success, withdraw the temporary deny and verify the original site policy.
Repeat the baseline probes on live endpoints. Clear the pending record only after success.
No router change or production reboot is part of this procedure.

## Recover after failure

Restore and verify the temporary deny immediately. Atomically restore the original settings and metadata.
Keep the latest live catalog. If the snapshot failed, restart the original service under the same protections.
After restoring the settings, require the cached previous image.

```bash
test "$(docker compose --project-directory "$site" config --images)" = "${previous:?}"
docker compose --project-directory "$site" up -d --no-deps --pull never proxy
test "$(docker inspect --format '{{.Image}} {{.State.Running}}' "$service")" = "$previous true"
docker exec "$service" outbound-proxy status
```

Repeat local verification before restoring access, then repeat all peer checks.
If only upstream access fails, keep management isolated locally and leave external access blocked.
If management isolation fails, stop the proxy. Preserve the pending record on incomplete recovery.
A live rollback leaves the release undelivered. Never roll back a successful live deployment for test coverage.
