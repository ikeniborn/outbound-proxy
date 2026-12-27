#!/bin/sh
# Run on the Docker host. Keep MaxMind credentials outside the proxy mount.
set -eu
umask 077
container=${1:?Specify the running proxy container}
dir=/var/lib/outbound-proxy-geoip
edition=GeoLite2-Country.mmdb
candidate=$dir/.candidate.mmdb
exec 9>"$dir/.lock"
flock -n 9
stage=$(mktemp -d "$dir/.update.XXXXXXXX")
ok=false

finish() {
    rm -f -- "$candidate"
    printf '{"checked_at":%s,"ok":%s}\n' "$(date +%s)" "$ok" > "$stage/status"
    chgrp 10001 "$stage/status"
    chmod 0640 "$stage/status"
    mv -fT "$stage/status" "$dir/update.json"
    rm -rf -- "$stage"
}
trap finish EXIT
trap 'exit 1' INT TERM

config=/etc/outbound-proxy/GeoIP.conf
provider=${GEOIP_SOURCE:-}
if [ -z "$provider" ]; then
    # Preserve configured MaxMind installations. A commented template needs no key.
    provider=sapics
    if [ -f "$config" ]; then
        if grep -Eq '^[[:space:]]*(AccountID|LicenseKey)[[:space:]]' "$config"; then
            provider=maxmind
        else
            [ "$?" -eq 1 ] || exit 1
        fi
    fi
fi

case "$provider" in
    sapics)
        base=https://github.com/sapics/ip-location-db/releases/download
        asset=server-country-ipv4.mmdb
        download() {
            curl -q --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
                --max-time 180 --max-filesize "$1" --output "$2" "$3"
        }
        download 256 "$stage/checksum" "$base/checksum/$asset.sha256"
        download 67108864 "$stage/$edition" "$base/latest/$asset"
        # Compare a fixed filename. Never interpret downloaded paths as a local manifest.
        digest=$(sha256sum "$stage/$edition")
        printf '%s  %s\n' "${digest%% *}" "$asset" | cmp -s - "$stage/checksum" || {
            echo "Sapics checksum mismatch." >&2
            exit 1
        }
        ;;
    maxmind)
        # Give geoipupdate a private copy for its conditional download.
        if [ -f "$dir/$edition" ]; then
            cp --reflink=auto "$dir/$edition" "$stage/$edition"
        fi
        geoipupdate -f "$config" -d "$stage"
        ;;
    *)
        echo "Set GEOIP_SOURCE to sapics or maxmind." >&2
        exit 1
        ;;
esac
chgrp 10001 "$stage/$edition"
chmod 0640 "$stage/$edition"
mv -fT "$stage/$edition" "$candidate"

# Check readability, edition and structure in the running image before publishing.
actual=$(docker exec --user 10001:10001 "$container" /usr/local/bin/proxy check-geoip "$provider")
expected=$(sha256sum "$candidate")
if [ "$actual" != "${expected%% *}" ]; then
    echo "The proxy did not verify the staged country database." >&2
    exit 1
fi
if ! cmp -s "$candidate" "$dir/$edition"; then
    mv -fT "$candidate" "$dir/$edition"
fi
ok=true
