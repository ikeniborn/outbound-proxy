# HTTPS access for Linux applications

Use a dedicated application profile. Both entrances protect requests sent through the proxy. Neither controls other processes, extensions, WebRTC or system services. Keep WireGuard for device-wide traffic.

For installer-managed Linux Engine services, use [standalone ports or Traefik](https-proxy-deployment.md).
The Compose examples below apply to independently managed test installations. Keep them separate from the installer.

## Prepare a standalone password entrance

Use a dedicated Linux test environment. Keep both entrances off unless explicitly required.
The password entrance needs no device certificate or helper. A password identifies a login, not a physical device.
Use a trusted server certificate. Basic credentials depend on TLS for confidentiality.

1. Enable forwarding and routing profiles. Assign the test domain to an enabled profile with a numeric IPv4 provider.
2. Prepare a private directory outside the repository. Use a local filesystem with atomic rename. Restrict its parent directories to trusted administrators.
3. Put the server chain in `server.pem` and the matching private key in `server.key`. Use the proxy name or IP in the certificate's subject alternative names.
4. Create `accounts.jsonl` as described below. Set the owner of the directory, key and account file to the runtime UID (normally 10001). Use mode 0700 for the directory and 0600 for the key and account file. Use regular files without hard links. Avoid symlinks in every path component. Mount the directory so atomic replacements remain visible.
5. Mount the directory read-only. Set `OP_PASSWORD_DIR` to its absolute container path. This isolated example publishes only on host loopback.

```yaml
services:
  proxy:
    environment:
      OP_PASSWORD_DIR: /run/password-proxy
    volumes:
      - /srv/password-proxy:/run/password-proxy:ro
    ports:
      - "127.0.0.1:18444:18444/tcp"
```

6. Verify that only the intended interface accepts connections. Keep management and ordinary forwarding private. An invalid initial configuration can prevent startup.
7. Test a valid login, a wrong password and a disabled route. Check that the denial produces no target DNS or provider traffic.
8. To disable this entrance, remove its port, mounts and environment settings, including any managed account directory. Recreate the service with the last verified configuration. Check both the closed port and any retained clients.

For a loopback certificate valid for 127.0.0.1, use a curl build with HTTPS proxy support. Replace the test destination with a routed name.
Enter the password at the prompt. Never put it in a URL, argument, environment variable or trace.

```bash
curl -q --noproxy "" --proxy https://127.0.0.1:18444 --proxy-cacert ./server-ca.pem --proxy-anyauth --proxy-user alice --proto '=https' --max-time 20 https://example.com/
```

A valid CONNECT without acceptable credentials receives HTTP 407 and a Basic challenge. Retry over a new TLS connection.
The proxy rejects malformed targets and ordinary HTTP with 403. Admission limits can return 503.
The server accepts up to 100 sessions per entrance. It checks up to two passwords concurrently.
A failed password check holds one of two slots for the connecting IP for one extra second. Clients behind a shared address share that limit.
No forwarded header can override the peer address. Behind Traefik, all clients share the edge address and its failed-login budget.

### Issue and revoke passwords

Use these file operations only in the default mode. If you enabled [panel management](#manage-passwords-in-the-panel), use **Proxy** instead.

Use the matching Linux `proxy` binary in a private, unrecorded terminal. Run it outside the service.
The following example assumes a trusted binary on PATH and a private staging directory on the same filesystem as the account file.

```bash
umask 077
record=$(mktemp ./account.XXXXXXXX)
proxy password-record alice > "$record"
```

The command writes one JSON record to standard output. It displays the generated password once on the controlling terminal.
Transfer the password securely. If disclosure fails, generate a fresh record. Never reuse the discarded record.
Choose a unique, case-sensitive login of 1–64 ASCII letters, digits, dots, underscores or hyphens.

- Keep one record per line. Preserve the generated salt and Argon2id hash. Never store plaintext. The complete file must fit within 1 MiB.
- Set `limit` to a positive integer up to 65535. The default is 16. The listener limit still applies.
- Set `expires` to a Unix timestamp in seconds or `null` for no expiry. Keep the server clock synchronized.
- For creation, add the generated line to a private copy. For a reset, replace the previous line for that login. For revocation, remove the line. An empty file denies all password access.
- Check ownership and permissions before atomically renaming the complete copy to `accounts.jsonl`. Never truncate the active file. Serialize administrator changes.
- The listener reads the file about once per second. Changing or removing a record closes that user's pending and established tunnels on reload. Expiry closes them even when the next file read stalls. Check the old credential and a retained user before the next change. Changes reversed between reads can go unnoticed.
- A missing, unsafe or malformed file during operation revokes all password grants. Correct the current approved account list. Do not restore a superseded file that could re-enable revoked logins.
- Keep this directory separate from the catalog. No catalog migration occurs. Protect backups separately. Server certificates still require a service restart.

## Manage passwords in the panel

The private **Proxy** screen shows whether password access is off, file-managed or panel-managed. On v0.15.0 this screen is called **Access**.
Only the last mode permits edits. Anyone with access to the local panel can issue or revoke logins.
Keep the panel on the Docker host. Never expose it through the public HTTPS entrance.

### Enable management once

1. Schedule the change with the service operator. Close inbound access and stop edits to the current account list.
2. Create a dedicated directory on a local filesystem with file locking, atomic rename and durable sync.
   Keep it separate from the catalog, TLS keys and backups. Use the same ownership and path protections as for the password directory.
3. For a new installation, create `accounts.json` containing exactly `{"revision":0,"accounts":[]}`.
   For an existing installation, convert the current approved JSON lines offline. Preserve every salt, hash, limit and expiry.
   A missing legacy `expires` field means no expiry. Make that value explicit as `null`.
   In a private staging directory with an approved copy of `accounts.jsonl`, use the following command.

```bash
(umask 077 && set -C && jq -cs '{revision:0, accounts:map({label:.login, suspended:false, record:({expires:null} + .)})}' accounts.jsonl > accounts.json)
```

4. Check the conversion result and login count. Discard any failed output. The entire managed file must fit within 1 MiB.
   Install only `accounts.json` in the new directory. Use UID 10001, mode 0700 for the directory and 0600 for the file.
5. Keep an empty, private, zero-byte `accounts.jsonl` in the read-only password directory. Never run two sources of password grants.
6. Select [accounts_dir in the installer](https-proxy-deployment.md#prepare-private-inputs) or add the following settings to the standalone Compose example.
   Retain the read-only password mount and `OP_PASSWORD_DIR`. Recreate the service once with the matching build.

```yaml
services:
  proxy:
    environment:
      OP_PASSWORD_DIR: /run/password-proxy
      OP_PASSWORD_ACCOUNTS_DIR: /run/op-accounts
    volumes:
      - /srv/password-proxy:/run/password-proxy:ro
      - type: bind
        source: /srv/proxy/accounts
        target: /run/op-accounts
        bind:
          create_host_path: false
```

7. Open [the private panel](operations.md#open-the-browser-panel). Confirm the expected logins and limits in **Proxy**.
   Test a retained login and a denied login before reopening inbound access. Forwarding and profile routing still control the listener.

### Issue and change access

- Select **Add login**. Enter a unique login, optional label, connection limit and optional UTC expiry. Keep the server clock synchronized.
- Save the generated password immediately and share it through a secure channel. Avoid screen sharing and network captures.
  The dialog clears on close, tab hiding or after 30 seconds. Only creation and **Reset password** return a new secret.
  If the response is lost, refresh status and check the login before resetting. The panel cannot recover an earlier password.
- **Edit** can change the label, limit or expiry. A label change preserves connections. A limit or expiry change closes this login's connections.
  Expiry uses whole UTC seconds from 1970 through 9999. Set a past time to expire access immediately.
- **Disconnect** closes pending and established tunnels. The same password can reconnect. **Suspend** also blocks new connections.
  **Enable** preserves the password and expiry. **Reset password** keeps the suspension, limit and expiry.
- **Delete** removes the login. Reset, suspension, expiry and deletion close the affected tunnels. Other logins and device certificates retain their grants.
- Select **Refresh status** to update counts, including pending tunnels. A stale edit requires a fresh view.
  Password issuance and verification share the two hash workers. If they are busy, retry later.

### Recover account access

Use one running writer. Never edit the mounted snapshot by hand. Missing, unsafe or changed input withdraws all password grants.
If the panel reports an unavailable account file, check its permissions, size and contents before retrying. Refresh status after recovery.
After a write failure, check the current revision and authorized logins before retrying. Keep inbound access closed while reconciling uncertain state.
Restore the exact approved file and permissions, or restart with a verified current snapshot. Never restore superseded grants from a catalog backup.
Before a settings rollback, check the previous directory paths. If a path changed, verify that the rollback target contains only current grants.
For a rollback to file management, keep the legacy file empty until you have prepared the current permitted records offline.
Exclude suspended, expired and deleted logins. Remove the managed mount and its setting together. Verify old passwords remain denied.

## Prepare a device certificate entrance

Use an image containing this feature. The default installation leaves it off. This example applies to a standalone Linux Compose deployment.

1. Enable forwarding and routing profiles. Assign the test domain to an enabled profile.
2. Add a provider with a numeric IPv4 endpoint. For HTTPS, use a certificate valid for that IP or [set the verified TLS name](operations.md#add-an-upstream-and-verify-the-route) with `?sni=proxy.example`. For VLESS, configure TLS or REALITY with the expected server identity.
3. Set the profile or member DNS policy. Confirm that the provider permits numeric CONNECT to the resolver and the destination.
4. Prepare the following PEM files outside the repository. Restrict access to the service account (UID 10001). Keep the signing keys offline.

| File | Contents |
|---|---|
| server.pem | Server leaf and intermediate chain. Include the public proxy IP in the leaf IP subject alternative names. |
| server.key | Matching private key readable only by the service account. |
| client-ca.pem | Dedicated trusted client CA certificates. |
| devices.pem | Concatenated leaf certificates of the authorized devices. |

Issue a distinct client certificate with client authentication usage for each device. Generate its private key on that device. Keep the device key off the proxy server. Distribute the server CA through a trusted channel.

5. Add a site override like the following. Replace the documentation address with an IP assigned to the host. Limit the network sources at the firewall. Keep the management and plain forwarding ports private.

```yaml
services:
  proxy:
    environment:
      OP_SECURE_DIR: /run/secure-proxy
    volumes:
      - /srv/secure-proxy:/run/secure-proxy:ro
    ports:
      - "198.51.100.42:443:18443/tcp"
```

6. Validate the merged configuration before starting the candidate. Verify that only the authenticated port is reachable remotely. An invalid key, certificate chain file or missing allowlist can prevent service startup. Check existing clients after every restart.
7. To revoke access, remove the device leaf from the allowlist and restart the service. Confirm the old session closed. Test the removed device and a retained device. To remove the last device, disable the overlay. An empty allowlist prevents startup.
8. To roll back, remove this override and recreate the service with the previous verified image and configuration. Confirm the new port is closed. Retest the original HTTP and WireGuard paths.

## Connect with curl and a device certificate

Use a build with HTTPS proxy support. Replace the example IP and file paths. Keep the server IP in the proxy URL to avoid a bootstrap DNS lookup. Use a fresh invocation with no proxy bypass list.

```bash
curl -q --noproxy "" --proxy https://198.51.100.42:443 --proxy-cacert ./server-ca.pem --proxy-cert ./device.pem --proxy-key ./device.key --proto '=https' --max-time 20 https://example.com/
```

Keep certificate verification enabled for both TLS connections. The outer connection checks the proxy identity. The inner connection checks the website identity.

## Connect Chromium through a workstation TLS helper

Use this helper only on a trusted single-user workstation. Other local processes can use its listening socket with the device identity. Avoid this method on shared systems.

1. On the client workstation, prepare a private configuration for an independently managed stunnel client. Replace the address and paths below. Keep the helper and its configuration outside the server deployment.

```ini
foreground = yes
client = yes
[proxy]
accept = 127.0.0.1:19873
connect = 198.51.100.42:443
CAfile = /home/alice/proxy/server-ca.pem
cert = /home/alice/proxy/device.pem
key = /home/alice/proxy/device.key
verifyChain = yes
checkIP = 198.51.100.42
```

2. Activate the configuration in the workstation client. Confirm it owns the loopback socket before starting the browser.

3. Use a Linux Chromium build that honors a custom user data directory. From the repository root, run the [workstation launcher](../scripts/secure-chromium.sh) as your ordinary user. Replace the URL with a permitted HTTPS site.

```bash
./scripts/secure-chromium.sh https://example.com/
```

4. Check the profile path in `chrome://version` and effective policies in `chrome://policy`. Stop if the browser reuses another profile or overrides these settings. Run the packet check below before relying on this setup.
5. Close the dedicated browser before stopping the helper. Normal exit removes the temporary profile, including its cookies, sessions and bookmarks. The launcher leaves the regular browser profile untouched.

The launcher creates a private directory under your home directory. Before the first navigation it disables browser Secure DNS and page prediction. It sets `webrtc.ip_handling_policy` to `disable_non_proxied_udp`. This can prevent calls that require direct UDP. The resolver exception covers only the numeric loopback helper. The proxy still resolves site names through the profile's encrypted resolver.

On Chromium 159.0.8154.112 the previous command-line flag alone allowed WebRTC to announce a random `.local` name and the client's IPv4 address over multicast DNS. The announcement contained no site name. NetLog missed it. Do not reuse the previous launch command.

## Check Chromium for local traffic

Run the [offline regression](../tests/secure-chromium.sh) on Linux with Bash, unprivileged user and network namespaces, util-linux, iproute2, OpenSSL, NSS certutil, Node.js, dumpcap and tshark. Use the same Chromium build as the workstation. No running helper or device key is needed.

```bash
./tests/secure-chromium.sh
```

The test uses an isolated dual-stack network and a temporary trust store. A loopback CONNECT fixture serves an HTTPS page with DNS prefetch and a WebRTC offer. The page must load with the fixture running and fail after it stops. Both captures must contain traffic and report zero drops. Any UDP packet, including mDNS on port 5353, or TCP outside the loopback helper fails the check. A missing prerequisite or failed capture leaves the browser unqualified.

Repeat the check after a browser update. The fixture tests the launcher. Verify the actual helper, provider and device separately.

## Qualify DNS and failure handling

Use a different controlled public name for each run. Record the client versions, routing profile and resolver. Avoid recording keys or request contents.

1. Capture the client network log and a packet trace on a controlled network. Compare the authoritative DNS logs with the expected resolver. Check IPv4, IPv6, UDP, TCP, DNS, DoT and independent DoH connections. Port 53 alone cannot establish DNS privacy.
2. Verify a successful HTTPS response. Confirm the server sends the DNS query and numeric destination CONNECT through the same provider. Check for local DNS, direct connections and unexpected resolver traffic.
3. Repeat with an unavailable proxy, failed resolver, unreachable provider, revoked device, disabled suffix and missing route. Require failure without a direct retry. Also stop the local helper during the browser test.
4. Test browser preloading and WebRTC independently. Check background connections even when page loads fail. A browser network log alone cannot prove system-wide isolation.

Both authenticated entrances accept HTTP/1.1 CONNECT on port 443. The application checks the destination certificate. The proxy cannot verify the protocol inside a tunnel.

- For a hostname, the matching profile member resolves the name over encrypted DNS. The resolver can see the name. The proxy pins an allowed IPv4 answer.
- For a public IPv4 address, use an enabled [subnet, country or wildcard profile](operations.md#route-ipv4-addresses-without-a-hostname). The proxy forwards the exact address through that member without a DNS lookup. No service-specific list is required.
- The proxy rejects ordinary HTTP requests, IPv6 targets, private or special addresses, deployment exclusions and requests without a usable route. It never falls back to DIRECT or the global upstream.

A client can supply an IP address without revealing a domain. A domain-specific routing or exclusion rule cannot match that request. For hostname-only access, remove `*`, clear subnet and country rules and configure explicit domains before upgrading. Check the effect on HTTP and WireGuard first. These inputs share the profile rules.

A failed profile member can retry within that profile. For a hostname, each new member repeats encrypted resolution. Other services and existing clients retain their original DNS behavior. A provider with a hostname can still cause independent lookups during background health checks. Use only numeric providers throughout an isolated test deployment when measuring host-wide DNS.

### Diagnose a failed connection test

Check the target port in the client before interpreting the [quality counters](operations.md#compare-connection-quality).
A page on port 443 can open even when a separate test server uses another port.
The password listener rejects a CONNECT to another port with 403 before authentication and destination accounting.
The rejected request can be absent from both client analytics and setup counters.

For Speedtest, check the text under **Server Fetch Failed**. A list retrieval failure differs from a failed latency check.
In the latter case, check for WebSocket or HTTPS probes to destination ports 8080 and 5060 before investigating upload speed.
These are outbound tunnel targets. Do not publish either port on the proxy or router.

For a hostname, the proxy requests an A record even when IPv6 is disabled.
If no candidate returns a permitted IPv4 address, the proxy cannot open the data tunnel.
An empty A response can produce 502 and a setup error before any transfer.
A nonexistent name or a blocked address can produce the same result.
Compare A and AAAA answers from the relevant resolver before attributing a failure to an IPv6-only name.
Each member attempt can appear separately in analytics. Count the final setup outcome once in connection quality.

## Local test coverage

The [integration test](../crates/proxy/tests/secure.rs) uses ephemeral certificates and a local HTTPS provider. It verifies encrypted hostname resolution and public IPv4 forwarding through subnet and wildcard rules, plus rejection for unavailable country profiles. The password test checks all bytes of an 8 MiB upload with a delayed reader. It covers revoked and missing client identities, invalid routes, a named provider, a private answer and a resolver outage.

The password fixture checks HTTP 407, account limits, simultaneous device authentication, password rotation and revocation during setup and relay. A separate local curl 8.5.0 check received 407 without credentials and 200 for both CONNECT and the synthetic HTTPS response with credentials. This check used standalone TLS. Browser and mobile password compatibility remain unverified.

For the device certificate entrance on Linux, curl 8.5.0 and headless Chromium 159.0.8154.112 through stunnel loaded a synthetic HTTPS site. Both failed when the resolver or proxy stopped. Chromium also failed when the helper stopped. The trace showed no client DNS transaction for the site.

On the isolated dual-stack network, Chromium attempted a separate UDP socket connection to `[2001:4860:4860::8888]:443`. No packet to that address appeared in the capture. If the policy forbids even an attempted socket outside the proxy, use a network boundary that enforces that policy.
