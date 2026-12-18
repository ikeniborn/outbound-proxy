# Image channels

Install from `ghcr.io/ikeniborn/outbound-proxy@sha256:<index-digest>`. Copy the full reference from the **Publish verified image** run summary. The digest identifies the same OCI index on Linux AMD64 and ARM64. Use installation scripts from the Git revision in that summary.

Documentation-only PRs run the promotion and path checks. The service tests, Windows and macOS checks and image build are skipped when all changes are to the root `README.md` or Markdown under `docs/`. Documentation-only pushes skip the workflow. Use a promotion that produced a verified image for a release.

| Source | Checks and delivery |
|---|---|
| PR into `test` | **Verify image** checks the exact PR head, runs the service suite and builds both architectures. The run lists the Git revision and OCI index digest. |
| Same-repository PR into `test` | A successful eligible run publishes `pr-<number>-<full-head-sha>`. The **GHCR preview** commit status shows the index digest and links to the publisher. |
| Fork PR into `test` | Download the `oci-<run>-<attempt>-<head-sha>` artifact from the build run. It contains `image.oci.tar`. Sign in to GitHub with repository read access. Artifacts expire after 30 days. |
| Push to `test` | The integrated commit runs the checks again. A successful build for the current branch head publishes `test-<full-sha>` and advances `test`. |
| Promotion from `test` into `master` | The promotion PR runs the checks. The subsequent push to `master` builds and retains a qualified release artifact. |
| Approved release | The publisher uses the successful `master` artifact for the tagged promotion commit. It publishes the version tag. The GitHub release marked latest also advances `stable`. |

Select a PR check in GitHub and open its **Details** link. Copy the index digest to pull the reviewed image before merge. For a private package, sign in to GHCR first using an account with package read access.

```bash
read -r -p 'OCI index digest (sha256:...): ' image_digest
docker pull "ghcr.io/ikeniborn/outbound-proxy@$image_digest"
```

## Build and check the image

Maintainer and verification tools run on Linux AMD64. Use a clean, trusted checkout with the pinned Rust 1.96.1 toolchain, Cargo, a native compiler and build tools.
Build the standalone verifier and snapshot tool at the repository root. Keep the checkout and its reviewed `scripts/installer.sha256`, `scripts/ca-certificates.sha256` and `scripts/xray.sha256` intact.

```bash
export AWS_LC_SYS_USE_SYSTEM=0 AWS_LC_SYS_CMAKE_BUILDER=0
cargo fetch --locked
cargo build --locked -p xtask
cargo run --locked -p xtask -- check-retirement
```

For reproducible release builds, follow the two preparation and build steps in the [verify job](../.github/workflows/pr-image.yml).
Use a new, disposable Ubuntu 24.04 AMD64 builder. Set `REVISION` to the reviewed full Git commit and `RUNNER_TEMP` to an empty private directory.
Reserve the disposable marker and lab account for a dedicated [smoke guest](container-acceptance.md). Skip that provisioning for a build without smoke.

1. Provide Bubblewrap, GCC, G++, binutils, llvm-ar-18, GNU tar, xz, unzip and dpkg-deb. Install the five target components listed in the workflow.
   On the disposable Ubuntu builder, install `apparmor-profiles` and load `bwrap-userns-restrict` as shown in the verify job.
   This profile lets Bubblewrap configure its private loopback interface. Keep user namespace restrictions enabled and run the build as an unprivileged user.
2. Fetch the 34 named archives in [build-inputs.txt](../crates/xtask/build-inputs.txt). Preserve their relative paths. Verify each SHA-256 before use.
3. Use the workflow's isolated builder function. Mount the exported revision at `/src`, toolchain at `/rust` and archives at `/inputs` read-only. Expose no sockets or network.
4. Give each builder an independently populated Cargo home at `/home/build` and empty writable `/src/target` and `/src/dist` directories.
5. In both builders run the following from `/src` under the workflow's cleared environment. Use the same reviewed revision for both.

```bash
export PATH=/rust/bin:/usr/bin HOME=/home/build CARGO_HOME=/home/build
export CARGO_BUILD_JOBS=4 CARGO_NET_OFFLINE=true OP_BUILD_INPUTS=/inputs
export AWS_LC_SYS_USE_SYSTEM=0 AWS_LC_SYS_CMAKE_BUILDER=0
export LANG=C LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1672531200
export OP_REVISION="${OP_REVISION:?Set the full reviewed Git commit}"
cargo run --offline --locked -p xtask -- installers
(cd dist/installers && sha256sum --strict --check /src/scripts/installer.sha256)
```

Compare all five payloads byte for byte between the two independent outputs.
When changing installer pins, use `installers --candidate` in separate maintenance builds to write `dist/installer.sha256`.
Compare both candidates and payloads, review the changes and update the trusted manifest through review. Never regenerate pins during verification.

In the first verified builder create the image and a **new** layout directory. Record the emitted index digest.

```bash
cargo run --offline --locked -p xtask -- image
target/debug/xtask verify-oci dist/image.oci.tar dist/layout "$OP_REVISION"
```

Each platform has one scratch layer. Both contain the proxy and the optional WireGuard gateway.
The default user remains `10001:10001`. The default entry point remains `/usr/local/bin/proxy`.
Only the optional Linux service selects `/usr/local/bin/gateway` and user `10003:10003`.

Use the same reviewed checkout for packaging, verification, smoke tests and transfer.
Keep all five files in `scripts/outbound_proxy/web/` and all three distribution notices intact.
The verifier compares the installed panel files with those sources and checks for the same bytes in the proxy executable.
It compares the [Xray license](security/xray-license.txt), [QR encoder license](security/qr-encoder-license.txt) and [Rust dependency notices](security/rust-notices.txt)
with the copies in `/opt/outbound-proxy/licenses/`.
Review the [dependency and encoder provenance](security/rust-dependencies.md) when changing those inputs.
Keep the corresponding GotaTun source location and dependency notices with binary distributions.

The verifier checks both ELF architectures, every required path, the exact configuration and the following directory metadata.
Reject unexpected layers, extra files, changed asset bytes or unreviewed installer payloads before transport.
Compare the returned index digest with the approved build digest to identify the exact executable bytes.

| Image directory | UID | GID | Mode |
|---|---|---|---|
| `/var/lib/outbound-proxy` | 10001 | 10001 | `0700` |
| `/var/lib/outbound-gateway` | 10003 | 10003 | `0700` |
| `/run/op-control` | 10003 | 10001 | `2710` |
| `/run/op-data` | 10001 | 10003 | `2710` |
| `/tmp` | 0 | 0 | `1777` |

On a disposable Linux Docker Engine host, verify the first four paths again after Docker initializes fresh named volumes.
Require the listener to own its socket directory. Check the peer GID and setgid bit.
Stop on any mismatch. Do not repair permissions with a privileged startup helper.

The read-only producer runs native AMD64 installation smoke from the verified layout and checks the exact archive again before upload.
It uploads only `image.oci.tar`. Keep private guest data and evidence out of artifacts. Fork runs receive no registry credentials.

Before a gateway deployment, complete [the isolated WireGuard checks](container-acceptance.md#wireguard-qualification-on-disposable-guests) against that exact layout.
Verify both service identities against one platform image. Retain the previous local image for recovery.
The [MiniPC build](container-acceptance.md#wireguard-release-on-2026-12-17) used a private transfer. Its index identifies local verification only.

## Review an offline image

Use a separate, isolated Linux AMD64 review machine. Treat fork artifacts as untrusted.
Build the verifier from a reviewed trusted branch using the first commands above. Never build it from an untrusted submission.
In **Actions → Verify image** check the repository, workflow, run, attempt, exact head revision and sole artifact ID.
Download that artifact's ZIP. Obtain its SHA-256 from the matching GitHub artifact metadata.
Use a trusted copy of the tested index digest. The ZIP checksum, OCI index, platform manifest and configuration identify different objects.

Run the following with Bash, jq, unzip and GNU coreutils from the trusted checkout. Use a new private directory.
For a locally verified build, use its original archive instead of the ZIP and use a fresh layout.

```bash
set -euo pipefail
umask 077
stage=$(mktemp -d)
read -r -p 'Absolute path to the artifact ZIP: ' bundle
read -r -p 'GitHub archive digest (sha256:...): ' checksum
read -r -p 'Tested full Git commit: ' revision
read -r -p 'Approved OCI index digest (sha256:...): ' expected
test "sha256:$(sha256sum < "$bundle" | cut -d' ' -f1)" = "$checksum"
test "$(unzip -Z1 "$bundle")" = image.oci.tar
unzip -p "$bundle" image.oci.tar > "$stage/image.oci.tar"
index=$(target/debug/xtask verify-oci "$stage/image.oci.tar" "$stage/layout" "$revision")
test "$index" = "$expected"
```

Export one platform for the destination Docker host. Use `arm64` for ARM64.
Older Skopeo versions cannot select a platform from this nested index. The following projection uses only the verified descriptors and bytes.

```bash
arch=amd64
blobs="$stage/layout/blobs/sha256"
platform="$stage/$arch"
mkdir -p "$platform/blobs/sha256"
cp "$stage/layout/oci-layout" "$platform/"
jq -e --arg arch "$arch" '{schemaVersion:2,manifests:[.manifests[]|select(.platform.os=="linux" and .platform.architecture==$arch)]}' "$blobs/${index#sha256:}" > "$platform/index.json"
manifest=$(jq -er '.manifests[0].digest' "$platform/index.json")
config=$(jq -er '.config.digest' "$blobs/${manifest#sha256:}")
jq -er '.config.digest, .layers[].digest' "$blobs/${manifest#sha256:}" > "$stage/digests"
printf '%s\n' "$manifest" >> "$stage/digests"
while read -r digest
do
  cp "$blobs/${digest#sha256:}" "$platform/blobs/sha256/"
  (cd "$platform/blobs/sha256" && printf '%s  %s\n' "${digest#sha256:}" "${digest#sha256:}" | sha256sum --check)
done < "$stage/digests"
```

For a containerd image store, prepare an OCI tar and record the selected manifest as the expected ID.

```bash
tar -C "$platform" -cf "$stage/platform.tar" index.json oci-layout blobs
local_id=$manifest
```

For a classic image store, use trusted Skopeo with a unique, unused local tag and record the configuration ID.

```bash
skopeo --override-os linux --override-arch "$arch" copy "oci:$platform" "docker-archive:$stage/platform.tar:outbound-proxy:review-$revision"
local_id=$config
```

Transfer the archive privately. Verify its SHA-256 on arrival against the review host's copy.
On the destination host, set `stage`, `local_id`, `arch` and `revision` to the corresponding values.
Use the same local operator and Docker endpoint as the installer.

```bash
docker image load -i "$stage/platform.tar"
docker image inspect --format '{{.Id}} {{with (index . "Descriptor")}}{{.digest}}{{end}}' "$local_id"
test "$(docker image inspect --format '{{.Os}}/{{.Architecture}} {{index .Config.Labels "org.opencontainers.image.revision"}}' "$local_id")" = "linux/$arch $revision"
```

Require the expected ID in the image ID or descriptor, and the verified configuration identity for the chosen platform.
Use the full local ID with the [matching reviewed wrapper](container-install.md). Keep untrusted trials isolated even after integrity verification.

## Bootstrap the trusted publisher

1. Review both workflow files and their publishing helpers through the initial promotion into the default branch, `master`. Synchronize `test` with that baseline. GitHub loads the downstream `workflow_run` workflow from the default branch.
2. Protect `test` and `master`. Require a pull request and the **tests**, **Windows installer**, **macOS installer** and **verify** checks on both branches. Promote from `test` through a PR into `master`. A merged promotion authorizes the release. Restrict release-tag creation and changes to the release maintainers.
3. Keep fork PR tokens read-only. Keep fork secrets disabled. Use forks for contributors without repository write authority. Reserve same-repository branches for trusted collaborators.
4. Create the `ghcr-images` and `stable-release` environments. Restrict deployments in both environments to `master`. Use the merged promotion as the approval for `stable-release`.
5. Confirm the package visibility, intended readers and the repository's package write access with the owner. For an existing package, grant this repository Actions access in its package settings. Set the repository Actions variable `GHCR_PUBLISH_ENABLED` to `true` only after approval.
6. Open a feature PR into `test`. Compare its checked head, publisher summary and downloaded digest. Repeat with a new revision and pull the earlier digest to verify retention.

The publisher validates the repository, workflow ID, workflow file, event, PR association, commit, run attempt, artifact ID and GitHub archive checksum. It checks both platform configurations and layer digests before copying the local OCI layout into GHCR. It builds from the full trusted `master` checkout at the event SHA. Keep the pinned Rust toolchain, locked workspace, producer workflow, both trusted manifests, panel files and license notices available. Only qualification and transfer receive the GitHub token. The transfer rechecks the tag, revision, index digest, artifact ID, ZIP digest and verified local layout. No contributor code or image runs in this job. Changes to the producer workflow require review and promotion onto `master` before previews using the new rules can publish.

The publisher reads the installer pins, panel files and license notices from its own trusted `master` checkout.
A PR or `test` build can pass producer checks and still fail publication if those inputs differ.
Promote the reviewed inputs to `master` before publishing a build that needs them.
Do not copy the candidate's verification inputs into the publisher or bypass qualification.
The ELF checks identify the target architecture. Use the reviewed source revision and the independently approved OCI index digest to establish binary identity.

## Release a qualified commit

1. Merge the reviewed `test` promotion into `master`. Wait for **Verify image** on the resulting commit.
2. Publish a GitHub release for a protected `vX.Y.Z` tag at that merge commit. Choose its latest-release status.
3. Open **Actions → Publish verified image → Run workflow**. Select `master` and enter the published tag.
4. Check the publisher summary for the commit and exact install reference. Without registry credentials, confirm that the version tag resolves to the verified OCI index digest.
5. If GitHub marks this release as latest, verify that `stable` resolves to the same digest. Otherwise, verify that `stable` retains its prior digest.

Use the artifact during its 30-day retention period. If it has expired, rerun **Verify image** for the same `master` push and review the new attempt and digest. A revision or release tag already assigned to different content causes publication to fail. Keep the previous image, verified utility and matching checkout for [offline rollback](container-install.md#recover-or-roll-back-offline). Keep the referenced package version in GHCR while that rollback is needed.

## Historical v0.1.0 MiniZip exception

Use this exception only for the historical index shown here. Do not apply it to a new image.

The [v0.1.0 OpenVEX statement](security/v0.1.0-minizip.openvex.json) covers CVE-2023-45853 in the Debian `zlib1g` package for the AMD64 and ARM64 images at the digest below. Debian omits the affected MiniZip code from this package. [Debian Security Tracker](https://security-tracker.debian.org/tracker/CVE-2023-45853)

From the repository root, run Trivy for the platform you use. For ARM64, change `linux/amd64` to `linux/arm64`.

```bash
trivy image --platform linux/amd64 --vex docs/security/v0.1.0-minizip.openvex.json ghcr.io/ikeniborn/outbound-proxy@sha256:987aab84e76395c9c7456529a68b21885331bcc0d0afcf2a08aaf45f417c79fc
```

## VLESS runtime

The builder extracts only the Xray executable from each pinned [v26.11.9 archive](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9).
The builder and OCI verifier both check the executable against `scripts/xray.sha256`.
The image includes the [MPL 2.0 license](security/xray-license.txt). The [matching source](https://github.com/XTLS/Xray-core/tree/v26.11.9) is available upstream.
Update both archive and executable digests together when changing Xray versions. Repeat the VLESS interoperability checks before promotion.
