# Rust dependency review

## GeoLite2 Country on 2026-12-27

The proxy uses [maxminddb 0.34.1](https://docs.rs/maxminddb/0.34.1/maxminddb/) with default features.
It reads a bounded local snapshot and verifies the database before use. Memory mapping and unsafe string decoding stay off.
The lockfile adds only this package. The proxy also uses the existing ipnetwork and thiserror 2 dependencies.
The [notices](rust-notices.txt) include the ISC license. Sapics server-country and MaxMind GeoLite2 Country use the same reader. Both databases remain separate site inputs.
The tests use a synthetic three-network [MMDB fixture](../../crates/proxy/tests/support/country.b64) with no MaxMind records.

## Selection on 2026-12-16

The workspace uses Cargo resolver 2 and Rust 1.96.1. The default minimum Rust version is 1.88. The gateway requires 1.95.
The single lockfile records registry sources, checksums and versions for all targets.
Use the pinned compiler and keep the lockfile unchanged during builds.
Review the normal, build and dev dependency trees before each update.

| Scope | Locked candidates and selection |
| --- | --- |
| Async HTTP | Tokio 1.54.2 supplies the threaded runtime, macros, I/O, network, processes, signals, synchronization and time. Hyper 1.13.1 handles HTTP/1 client and server connections. Hyper-util 0.1.22 supplies Tokio I/O adapters. HTTP-body-util 0.1.5 supports streaming. Avoid a pooled client that could retry a request. |
| Management | Use Hyper's httparse 1.10.1 parser directly to inspect duplicate HTTP/1 fields before normalization. Compare the session cookie and CSRF token with subtle 2.6.1. Both crates were already locked. Axum 0.8.9 adds routing and extractors for four API paths. Leave it out to keep validation and duplicate-field checks explicit. Leave tracing 0.1.45 out to avoid recording request fields. Use fixed, redacted errors. |
| Inventory | Use the Hyper HTTP/1 client and Tokio current-thread runtime over the Unix daemon socket. Apply HTTP-body-util's decoded body limit and validate the IPv4 subnet with ipnet. Share the network name validator and typed IPC response with the service through the local inventory library. |
| TLS | Use rustls 0.23.49 and tokio-rustls 0.26.6 with defaults disabled, AWS-LC and TLS 1.2 enabled. TLS 1.3 remains available. Leave early data, compression and TLS logging off. Use rustls-webpki 0.103.17 for chain and server name verification. |
| Credentials | Use getrandom 0.4.4 for OS entropy, zeroize 1.9.2 for temporary secrets and rpassword 7.5.5 for hidden input. Zeroization cannot erase other copies. Keep credentials out of arguments, diagnostics and public views. Secrecy 0.10.3 would change the existing string representation. Use separate private and public types. |
| Parsing | Use serde 1.0.230 with derives and serde_json 1.0.157 with standard recursion limits. Use strict types for untrusted input. Use clap 4.6.10 with derive, help, std and usage. Intercept parse errors before displaying them. Use percent-encoding 2.3.2 and base64 0.23.1 for credential decoding and Basic authentication. |
| OS | Use ipnet 2.12.3 for subnet checks, socket2 0.6.7 with platform socket options and libc 0.2.191 for OS interfaces. Keep Docker access confined to the optional inventory helper during operation. |
| Archives | Use tar 0.4.47 without xattrs, flate2 1.1.11 with the Rust backend and sha2 0.11.3. Stream members under explicit size limits. Reject unsafe paths, links, duplicate members and unexpected types before writing. Verify each digest before use. |
| Tests | Use tempfile 3.27.0 for isolated directories. Use Tokio test utilities for controlled time and rcgen 0.14.12 with AWS-LC for synthetic certificates. Use Criterion 0.8.2 without default features for benchmarks. Keep test-only code and xtask out of the release image. |

## Trust roots and builders

Load only the configured CA file through the rustls re-export of [rustls-pki-types 1.16.0](https://docs.rs/rustls-pki-types/1.16.0/rustls_pki_types/pem/trait.PemObject.html).
Reject invalid or empty roots. Supply the verified DNS name for SNI. Keep the standard server verifier.
Use the same policy for forwarding, route probes and measurements.

The selected [rustls provider](https://docs.rs/rustls/0.23.49/rustls/crypto/) uses aws-lc-rs 1.20.0 and aws-lc-sys 0.48.0.
The non-FIPS build provides generated bindings and assembly for Linux x86_64 and aarch64.
Set `AWS_LC_SYS_USE_SYSTEM=0` and `AWS_LC_SYS_CMAKE_BUILDER=0` in clean builders.
Leave system installation overrides unset. This selects the locked [AWS-LC source](https://docs.rs/crate/aws-lc-sys/0.48.0) and its cc build.
Use a target C compiler, assembler, archiver and linker. Host installers use their native linker and platform SDK.
Neither the installer nor inventory requires a TLS provider.
The cmake and pkg-config crates are build dependencies. The selected Linux build needs neither external program.
Criterion also compiles native code through alloca 0.4.0.
A Linux AMD64 dependency build with a restricted executable path and process tracing used no Python.
The ARM64 builder and host platforms still require their own release checks.

## Lockfile and maintenance

The [RustSec database](https://github.com/RustSec/advisory-db/tree/6ec1da012ca7d3ca50dbd106194d42cbf6d84f3b) contained 1,651 advisories at review.
Cargo-audit 0.23.0 found no vulnerabilities or warnings in the candidate lockfile, including target-specific and development dependencies.
The selected versions include fixes for Tokio interval and I/O races, TLS handshake validation and secret disclosure,
WebPKI intermediate trust, and tar link traversal and PAX size handling.
See [Tokio](https://rustsec.org/packages/tokio.html), [rustls](https://rustsec.org/packages/rustls.html),
[WebPKI](https://rustsec.org/packages/rustls-webpki.html) and [tar](https://rustsec.org/packages/tar.html).
The selected runtime, HTTP, TLS and archive crates all published updates in December 2026.

Cargo can lock optional packages without compiling them. Check the activated features on each target.
The reviewed tree uses one provider. The optional ring and x509-parser entries in the lockfile are inactive.
Cargo-deny 0.22.3 checks registry sources, bans, RustSec findings and licenses.
The approved licenses are Apache-2.0, MIT, ISC, BSD-3-Clause and Unicode-3.0.
Retain applicable notices for distributed code, including bundled AWS-LC code.
Recheck advisories and maintenance before release. Never waive a finding that breaks the trust boundary.

```bash
cargo tree --locked --target all -e features
cargo audit -D warnings
cargo deny --locked check
```

## Gateway review on 2026-12-17

The gateway requires Rust 1.95. The shared API and existing packages retain Rust 1.88.
Build all packages with the pinned Rust 1.96.1 toolchain.
The candidate added 85 registry packages without upgrading the existing versions.
All 240 registry archives matched their crates.io checksums in the workspace lockfile.
Cargo-audit 0.23.0 reported no vulnerabilities or warnings against
[1,654 RustSec advisories](https://github.com/RustSec/advisory-db/tree/34c4348eb368207fb6b5322181ae126a39881ce6).

| Dependency | Review and restrictions |
| --- | --- |
| [GotaTun 0.11.0](https://github.com/mullvad/gotatun/tree/5cd41ce414c4bfb805f58f29cebc8f2eac9e73ee) | Published December 8. Disable defaults. Select `device` and `aws-lc-rs`. The device enables `socket`. Leave OS tunnel adapters, packet capture and DAITA disabled. Use in-memory IP transport. |
| WireGuard cryptography | Both Linux targets use aws-lc-rs 1.20.0 for session AEAD, x25519-dalek 3.0.0 for key agreement and RustCrypto for BLAKE2s, HMAC and XChaCha20-Poly1305 cookies. Only the WebAssembly dependency of gotatun-noise activates the `ring` backend in the all-target tree. |
| Device profile recovery | The gateway uses sha2 0.11.3 to fingerprint the raw device public key. The browser imports the saved key locally with [Web Crypto](https://www.w3.org/TR/webcrypto-2/) and [RFC 8410](https://www.rfc-editor.org/rfc/rfc8410.html#section-7). It derives the public key using the [X25519 base point](https://www.rfc-editor.org/rfc/rfc7748.html#section-6.1) and compares the SHA-256 digest with authenticated status. |
| Diagnostics | GotaTun requires tracing 0.1.45. Enable [max_level_off](https://docs.rs/tracing/0.1.45/tracing/level_filters/index.html) for the gateway to suppress static events in debug and release builds. Keep subscribers, log forwarding and the GotaTun UAPI listener disabled. |
| [smoltcp 0.14.0](https://github.com/smoltcp-rs/smoltcp/tree/cbfe05f835cfc75bf781addc1c0eb2e1a0df1ea3) | Published August 17. Requires Rust 1.91. Disable defaults. Select only `std`, `medium-ip`, `proto-ipv4`, `socket-tcp` and `socket-udp`. These also enable `alloc` and `socket`. Keep raw sockets, TUN/TAP, fragmentation, IPv6 and logging off. Exclude netstack-smoltcp because its queues are unbounded and its diagnostics can expose payloads. |

For the [qualified gateway release](../container-acceptance.md#wireguard-release-on-2026-12-17), the locked audit and dependency policy checks passed with the same advisory snapshot.
Cargo-deny reported nine duplicate-version warnings. Review them again when refreshing the lockfile.
The proxy uses the verified TLS provider for both the HTTPS upstream and the inner DNS over HTTPS or DNS over TLS connection.

The Linux x86_64 and aarch64 feature trees retain the existing AWS-LC native build.
New build scripts use Rust compiler and target probes, conditional compilation and generated configuration.
Leave `SMOLTCP_*` environment overrides unset. The reviewed stack needs no new external build program.
The latest releases of managed and the ip_network lookup dependencies date from 2020–2021.
Recheck maintenance and advisories before each release. Test peer lookup and buffer limits on dependency changes.

### License exceptions and distribution

Limit cargo-deny exceptions to the versions below. Retain the existing global license list.

- **MPL-2.0** covers gotatun 0.11.0 and gotatun-crypto, gotatun-noise and gotatun-packet 0.1.0.
  These crates are unmodified. Preserve the Mullvad and Cloudflare notices.
  For external binary distribution, tell recipients where to obtain the [corresponding source](https://github.com/mullvad/gotatun/tree/5cd41ce414c4bfb805f58f29cebc8f2eac9e73ee)
  under [MPL-2.0](https://www.mozilla.org/MPL/2.0/). Include any changes to covered files.
  See [Mozilla's distribution guidance](https://www.mozilla.org/MPL/2.0/FAQ/#q8).
- **[0BSD](https://spdx.org/licenses/0BSD.html)** covers smoltcp 0.14.0 and managed 0.8.0.
  Both licenses permit redistribution without an attribution condition. Keep their license texts with the dependency notices.
- **BSD-2-Clause** covers [ip_network 0.4.1](https://docs.rs/crate/ip_network/0.4.1/source/LICENSE)
  and [ip_network_table 0.2.0](https://docs.rs/crate/ip_network_table/0.2.0/source/LICENSE).
  Reproduce both Jakub Onderka copyright notices, conditions and disclaimers with binary distributions.
  Retain notices for the remaining distributed dependencies, including the MIT-licensed lookup tree and BSD-3-Clause Dalek libraries.

## WireGuard QR encoder

The Rust proxy embeds the browser assets. Keep the [Project Nayuki MIT notice](qr-encoder-license.txt) with every distribution.
The panel serves the encoder locally. It sends no configuration data to an encoding service.

| Component | Reviewed value |
| --- | --- |
| [Project Nayuki QR Code generator 1.8.0](https://github.com/nayuki/QR-Code-generator/blob/720f62bddb7226106071d4728c292cb1df519ceb/typescript-javascript/qrcodegen.ts) | Revision `720f62bddb7226106071d4728c292cb1df519ceb` |
| `qrcodegen.ts` SHA-256 | `c4749095a91bf9696e3a303998b9905e467094f53041e64393e65e6d887737fd` |
| `scripts/outbound_proxy/web/qrcodegen.js` SHA-256 | `06a9e58c9d67bf5526eae5af7b60b72be015268240b1e4d380fb5a78ca2417ba` |
| `docs/security/qr-encoder-license.txt` SHA-256 | `110454636597685437f32965dc4a574ffde0f86534e6387a6fa1801d6b157b63` |

Use the pinned source and TypeScript 5.9.3 to reproduce the script.
Verify the npm distribution integrity before extracting the compiler into `package/`.
Keep the original license separately when removing comments.
The Rust build requires neither Node.js nor TypeScript.

```bash
node package/bin/tsc --target ES2018 --module none --strict --lib ES2018 --removeComments --outFile qrcodegen.js qrcodegen.ts
sha256sum qrcodegen.ts qrcodegen.js
```

## HTTPS proxy passwords on 2026-12-24

The proxy adds RustCrypto argon2 0.6.0 with `alloc` and `zeroize`. Its normal tree also adds base64ct 1.8.3.
Both use the Apache-2.0 terms in [the image notices](rust-notices.txt).
The lockfile also records password-hash 0.6.1 and phc 0.6.1. The proxy does not activate those optional dependencies.

Use Argon2id version 19 with a 16-byte random salt and a 32-byte output.
Keep the [OWASP parameters](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html#argon2id) fixed at 19 MiB, two passes and one lane.
The record cannot raise the memory cost. Compare the result with `subtle`.
Limit concurrent blocking checks to two per password entrance, including workers that outlive cancelled requests.
Review any parameter change together with the existing records. A changed derivation requires explicit migration or credential reset.
