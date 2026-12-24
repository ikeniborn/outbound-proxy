# HTTPS access for Linux applications

Use this optional entrance with a dedicated application profile. It protects requests sent through the proxy. It cannot control other processes, extensions, WebRTC or system services. Keep WireGuard for device-wide traffic.

## Prepare a test deployment

Use a candidate image containing this feature. The default installation leaves it off. This example applies to a standalone Linux Compose deployment. The managed installer does not provision this overlay. Keep it separate from installer-managed configuration.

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

## Connect with curl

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

The endpoint accepts HTTP/1.1 CONNECT for a DNS hostname on port 443. It cannot verify the protocol inside the tunnel. It rejects ordinary HTTP, literal target IPs, missing routes and forbidden DNS answers. It supports only approved public IPv4 destinations. The application still sees the website certificate and controls its verification. The selected resolver can see the target name.

A failed profile member can retry within that profile. Each new member repeats encrypted resolution. Other services and existing clients retain their original DNS behavior. A provider with a hostname can still cause independent lookups during background health checks. Use only numeric providers throughout an isolated test deployment when measuring host-wide DNS.

## Local test coverage

The [integration test](../crates/proxy/tests/secure.rs) uses ephemeral certificates and a local HTTPS provider. It verifies the encrypted resolver request and the numeric CONNECT. It covers revoked and missing client identities, invalid routes, a named provider, a private answer and a resolver outage.

On Linux, curl 8.5.0 and headless Chromium 159.0.8154.112 through stunnel loaded a synthetic HTTPS site. Both failed when the resolver or proxy stopped. Chromium also failed when the helper stopped. The trace showed no client DNS transaction for the site.

On the isolated dual-stack network, Chromium attempted a separate UDP socket connection to `[2001:4860:4860::8888]:443`. No packet to that address appeared in the capture. If the policy forbids even an attempted socket outside the proxy, use a network boundary that enforces that policy.
