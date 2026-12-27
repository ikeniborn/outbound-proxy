# Deploy the HTTPS proxy on Linux

Use a reviewed checkout and an immutable image that both support `--https-config`.
Use native Linux Docker Engine, the [standard host tools](container-install.md), OpenSSL 3 and GNU timeout.
Keep the panel and ordinary forwarding private. The installer never issues certificates or edits DNS.

| Mode | Client connection | Server connection |
|---|---|---|
| Standalone | A password over TLS on one address and port. Optionally use a second port for devices. | The proxy terminates both TLS sessions. |
| Traefik | Two exact names can share TCP 443 with other sites. | Traefik terminates the password connection and authenticates to the backend with mTLS. The device connection uses TLS passthrough. |

The password entrance is required in these managed modes. To omit device access, omit both `device_dir` and the corresponding `device_port` or `device_host`.
The [device-only Compose example](secure-proxy.md#prepare-a-device-certificate-entrance) remains independent.

## Display the client addresses

The installer supplies the published IPv4 address and ports for standalone listeners.
For Traefik it supplies each configured SNI name on port 443. The private panel lists these under **Proxy**.
Existing deployments without these fields retain their current listeners. Apply the reviewed installer configuration during the next maintenance window to populate the addresses.

For independently managed Compose sites, set `OP_HTTPS_PASSWORD_ADDRESS` to the verified client address such as `proxy.example.org:443`.
Set `OP_HTTPS_DEVICE_ADDRESS` only for an installed certificate listener. Use a DNS name or IPv4 address and a port.
Omit the scheme, paths and credentials. These display values do not change the listener, DNS, certificate or port mapping.
Verify the advertised endpoint from a permitted external client before distributing it.

## Check wildcard access before upgrading

With routing enabled, an existing active `*` profile now authorizes public IPv4 targets on TCP 443 for password and certificate clients.
An active [subnet or country rule](operations.md#route-ipv4-addresses-without-a-hostname) can authorize a matching address without a wildcard. This also applies through Traefik. Address exclusions still apply. A numeric request carries no domain for a more specific rule to match.
If clients must provide a hostname, review the [shared routing rules](operations.md#configure-routing-profiles) and clear subnet and country rules and replace the wildcard with explicit names before upgrading.
After installation, check the selected profile and exit in Analytics. Verify the client upload and confirm that the destination received the entire file.

## Prepare private inputs

1. Install the [pinned image](container-install.md#install-a-pinned-revision). Keep inbound access closed during setup.
2. Select a numeric IPv4 provider and an enabled routing profile for each destination. Check its encrypted DNS path.
3. Create separate directories on a local filesystem. Use absolute paths containing only letters, digits, dots, underscores, hyphens and slashes.
4. Set each directory owner to UID 10001 and mode to 0700. Use root-owned ancestors without group or public write access. Avoid links and nested input directories.
5. Give UID 10001 ownership of every required regular file. Use mode 0600. Store only the required material in each directory.
6. Save one JSON configuration below as a protected root-owned file, for example `/etc/outbound-proxy/https.json`. Replace the documentation addresses and names. Keep secrets out of the JSON.

| Directory | Required files |
|---|---|
| `password_dir` | `server.pem` with the server leaf and chain, matching `server.key`, and [accounts.jsonl](secure-proxy.md#issue-and-revoke-passwords). An empty file denies access in the default file mode. |
| `password_dir` with Traefik | Also supply `client-ca.pem` for the dedicated service CA that signs the Traefik client certificate. |
| Optional `accounts_dir` | Supply only [accounts.json](secure-proxy.md#manage-passwords-in-the-panel). Keep `accounts.jsonl` in `password_dir` empty. |
| `device_dir` | Supply its own `server.pem`, `server.key`, dedicated device `client-ca.pem` and authorized client leaves in `devices.pem`. Keep device private keys on the devices. |

Never share a CA signing key between service and device authentication. Keep signing keys offline.
The installer tests the selected binary, permissions and identities in a temporary container without network access.
The installer records public settings and paths. It keeps both TLS directories read-only and never creates missing paths.

For panel management in either mode, add `"accounts_dir": "/srv/proxy/accounts"` alongside `password_dir` in the selected JSON.
Use a matching installer and proxy image. The preflight mounts every input read-only and requires the image to report `https-accounts-v1`.
Only the running proxy receives write access to `/run/op-accounts`. Reconfiguring other settings preserves that selection.
Keep the account directory outside the catalog, TLS directories and Traefik configuration.

## Select standalone ports

Choose a concrete local IPv4 address. Use distinct free TCP ports. Exclude the current forwarding port, 18889 and 18890.
Use server certificates trusted by the clients and valid for their configured DNS names or IP addresses.
Limit inbound sources at the host or perimeter firewall. Do not rely on a host firewall rule that Docker publication can bypass.

```json
{
  "password_dir": "/srv/proxy/password",
  "device_dir": "/srv/proxy/devices",
  "ingress": {
    "mode": "standalone",
    "bind": "192.0.2.10",
    "password_port": 8443,
    "device_port": 9443
  }
}
```

The installer maps the selected ports to TCP 18444 and 18443 respectively.
Each TLS listener starts only when forwarding and profile routing are both enabled.

## Share TCP 443 with Traefik

Use Traefik v3 with a working certificate resolver, an existing `websecure` entry point on TCP 443 and a complete route inventory.
Use lower-case DNS names. Reserve the exact names across all providers, including HTTP routes.
[Traefik TCP routers](https://doc.traefik.io/traefik/v3.3/routing/routers/) take precedence over HTTP routers.

1. Reserve an unused internal Docker bridge on the same host. Verify host, VPN, LAN and Docker routes before creation.
2. Attach only the selected Traefik container at `172.29.243.3`. Persist that attachment in the site's deployment configuration before recreating Traefik.
3. Leave `172.29.243.2` free for the proxy. The installer checks the bridge and membership. It never publishes either backend port.
4. Configure Traefik to watch a dedicated read-only directory mount for dynamic files. Mount the directory itself so file replacement is visible.
5. Mount a separate root-owned directory read-only at `/etc/outbound-proxy/edge` inside Traefik. Supply `backend-ca.pem`, `client.pem` and `client.key`. Keep the key at 0600. Make all three regular files root-owned. Keep private CA keys out of this mount.
6. Use a backend server certificate valid for `password_host` and trusted by `backend-ca.pem`. The client-facing password certificate comes from the existing resolver. The device server certificate must be valid for `device_host` and trusted by the device.
7. Save the settings below. Use the actual host path of the watched directory and the Docker container name. Preserve the existing site and resolver configuration.

For a new bridge on an approved host, replace `traefik` with the selected container name. Skip each existing resource after verifying it.

```bash
sudo docker network create --driver bridge --internal --subnet 172.29.243.0/28 --gateway 172.29.243.1 --ip-range 172.29.243.8/29 outbound-proxy-https
sudo docker network connect --ip 172.29.243.3 outbound-proxy-https traefik
```

```json
{
  "password_dir": "/srv/proxy/backend",
  "device_dir": "/srv/proxy/devices",
  "ingress": {
    "mode": "traefik",
    "container": "traefik",
    "resolver": "letsencrypt",
    "password_host": "proxy.example.com",
    "device_host": "mtls.example.com",
    "dynamic_dir": "/etc/traefik/dynamic"
  }
}
```

### Select a provider

The installer inspects Traefik's container arguments, read-only bind mounts, ports and network membership.
For automatic management, supply the existing entry point, ACME resolver and File Provider directory through Traefik flags.
Use a flat, root-owned watched directory. Protect the directory, its ancestors and files against untrusted writes.
Keep the container and resolver names to lower-case letters, digits and interior hyphens.
If Docker discovery is enabled, set `exposedByDefault=false`.

| `ingress.provider` | Installation behavior |
|---|---|
| `file` (default) | Write the exact routers, services, TLS option and transport to `outbound-proxy.yml`. No Docker provider is needed. |
| `docker` | Use existing Docker discovery and Compose labels for routers and services. Stage the TLS option and [TCP transport](https://doc.traefik.io/traefik/v3.3/routing/providers/docker/) in the watched file first. Use Traefik v3.6.1 or later in the v3 series with [Docker API negotiation](https://github.com/traefik/traefik/pull/12256). The installer checks the running binary. |
| `manual` | Omit `dynamic_dir`. The installer manages the private backend only. Obtain `manual_routes` from installer status. Verify and apply that object through the site's approved provider. Withdraw it separately before switching modes or removing the service. |

Managed providers reserve `op-password`, `op-devices`, `op-http1` and `op-mtls`.
The installer checks literal names and refuses ambiguous input such as templates, wildcard rules, escaped content, subdirectories or competing providers.
The scan can reject a name inside a comment. Check all active routes before use.
For an unsupported static configuration or an externally managed transport, use manual mode after an independent collision check.
Keep HTTP/1.1 on the password route and require verified service mTLS. Preserve device passthrough. Never enable plaintext fallback.
Leave Docker socket access out of the proxy. Traefik clients share the edge IP's [password verification budget](secure-proxy.md#prepare-a-standalone-password-entrance).

## Apply and verify

Use the matching wrapper and cache. For the initial installation, pass the same HTTPS option with the reviewed image selection.
For an existing installation with a compatible image, run the following commands.

```bash
sudo sh scripts/docker-proxy.sh reconfigure --https-config /etc/outbound-proxy/https.json
sudo sh scripts/docker-proxy.sh status
```

1. Check the addresses and ports. Keep management on loopback. With Traefik, verify the absence of public backend ports.
2. Enable forwarding and routing profiles. When both are already active, the installer waits for an unauthenticated HTTPS CONNECT challenge on managed routes. The edge check requires a trusted public certificate on the host. The standalone check pins the local server chain. Disabled forwarding and manual handoff require a separate live check.
3. Test an anonymous request and a wrong password. Expect HTTP 407 for a valid target. Test a valid password and an authorized device against a profile destination.
4. Test an untrusted device with a valid password. Require TLS rejection without a password challenge. Confirm a denied target causes no provider lookup.
5. Verify the unrelated sites. In isolation, stop Traefik and confirm neither entrance is reachable through a fallback port. Restore it and repeat the probes.

These examples use the Traefik names above. Use the selected address and ports for standalone access. Enter the password at the prompt.

```bash
curl -q --noproxy "" --proxy https://proxy.example.com:443 --proxy-anyauth --proxy-user alice --max-time 20 https://example.com/
curl -q --noproxy "" --proxy https://mtls.example.com:443 --proxy-cert ./device.pem --proxy-key ./device.key --proxy-cacert ./device-server-ca.pem --max-time 20 https://example.com/
```

## Upgrade, rotate and recover

- Omit both HTTPS options to retain the selected settings. Use a complete new JSON file to replace them. The file is read on selection. Subsequent runs use the recorded settings.
- Renew the public password certificate through the existing resolver. Renew the backend, service and device certificates separately. Stage matching keys and chains under the same protections. Keep a recoverable, unexpired pair. Reload Traefik's transport when the service material changes. Reconfigure the proxy and retest both names.
- Serialize site edits with deployment. If the managed file changed, preserve it and reconcile ownership before retrying. The installer compares the recorded directory, owner and exact rendered bytes before removal.
- On interruption, inspect status. A pending operation requires recovery with the matching installer. Follow the [offline procedure](container-install.md#recover-or-roll-back-offline). Restore missing local images and required current inputs first.
- Withdrawal and removal retain private inputs, the external bridge, Traefik attachment, resolver state, unrelated routes and the catalog. Keep current account and device revocations. A settings rollback cannot undo a certificate or account file edit.
- Before reverting to a release without panel management, follow [account recovery](secure-proxy.md#manage-passwords-in-the-panel). An empty legacy file keeps the password entrance closed to all logins on that release.

To withdraw both entrances, keep the current service and remove the managed routes.

```bash
sudo sh scripts/docker-proxy.sh reconfigure --no-https
```

To return to the previous verified image and settings, check status first.
Save the current image ID, options and complete HTTPS configuration privately. Run rollback once from the verified upgrade checkout.
Verify the restored image, ports, credential rejection, active routes and unrelated sites.

```bash
sudo sh scripts/docker-proxy.sh rollback
sudo sh scripts/docker-proxy.sh status
```

When rollback crosses an [incompatible HTTPS format](container-install.md#recover-or-roll-back-offline), the installer omits the reverse entry.
Check status with the restored version's wrapper if its verified utility is available. The account files remain in place.
To return to the newer version, verify the current grants and use its matching checkout.
Supply the saved local image ID and the absolute path to the HTTPS configuration.
If you also changed other settings, add the corresponding saved options to the install command.
Keep the legacy list empty for panel-managed access. Retest a retained login and a revoked login before reopening access.

```bash
read -r -p 'Verified local image ID > ' image
read -r -p 'Absolute path to the saved HTTPS configuration > ' config
sudo sh scripts/docker-proxy.sh install --image "$image" --https-config "$config"
sudo sh scripts/docker-proxy.sh status
```
