#!/bin/bash
# Use a fresh profile so no existing session can override startup settings.
set -euo pipefail
umask 077
if [[ $# != 1 || $1 != https://?* ]]; then
    echo 'Usage: secure-chromium.sh https://example.com/' >&2
    exit 2
fi

profile=$(mktemp -d "${HOME:?}/outbound-chromium.XXXXXXXX")
trap 'rm -rf -- "$profile"' EXIT
mkdir "$profile/Default"
cat >"$profile/Default/Preferences" <<'JSON'
{
  "dns_over_https": {"mode": "off"},
  "net": {"network_prediction_options": 2},
  "webrtc": {"ip_handling_policy": "disable_non_proxied_udp"}
}
JSON

chromium --user-data-dir="$profile" --no-first-run \
    --proxy-server=http://127.0.0.1:19873 '--proxy-bypass-list=<-loopback>' \
    '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1' \
    --disable-background-networking --disable-extensions --disable-quic "$1"
