# Historical source transfer

The initial standalone import came from the MiniPC checkout at revision `f772eb9333a4933b3c5e0678d2c759dc4e1bdf4b`. The service working-tree diff at import had SHA-256 `2289f4c85389dcdd06099dca2fd859e99122df8cd9294b92805a102360ad902b`. It includes the live Docker network inventory changes in the native panel.

| Source in MiniPC | Destination at import |
|---|---|
| docs/services/outbound-proxy/README.md | README.md |
| docs/services/outbound-proxy/docs/ | docs/ |
| docs/services/outbound-proxy/scripts/ | scripts/ |
| docs/services/outbound-proxy/tests/ | tests/ |
| scripts/outbound_proxy/ | scripts/outbound_proxy/ |
| scripts/outbound-proxy | scripts/outbound-proxy |
| scripts/minipc_proxy_apply.py | scripts/minipc_proxy_apply.py |

The import adjusted repository-relative paths. Private catalogs, runtime generations and browser credentials stayed on their hosts.

The pre-rewrite standalone sources and tests remain available at `da8d281d48caf390423ad6db776f12a4c65eb51e`.
The Rust workspace now provides the service, CLI, installer and delivery checks. The browser assets remain in `scripts/outbound_proxy/web/`.
The native migration tools have been retired. Preserve existing native installations and their backups.
See [coverage and historical evidence](container-acceptance.md) and [the site procedure](legacy-minipc.md) for the Docker deployment.
The original repository records site-specific deployment history. Reusable product documentation and delivery evidence belong to the outbound-proxy iwiki domain.
