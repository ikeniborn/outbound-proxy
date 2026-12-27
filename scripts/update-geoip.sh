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

# Give geoipupdate a private copy for its conditional download.
if [ -f "$dir/$edition" ]; then
    cp --reflink=auto "$dir/$edition" "$stage/$edition"
fi
geoipupdate -f /etc/outbound-proxy/GeoIP.conf -d "$stage"
chgrp 10001 "$stage/$edition"
chmod 0640 "$stage/$edition"
mv -fT "$stage/$edition" "$candidate"

# Check readability, edition and structure in the running image before publishing.
actual=$(docker exec --user 10001:10001 "$container" /usr/local/bin/proxy check-geoip)
expected=$(sha256sum "$candidate")
if [ "$actual" != "${expected%% *}" ]; then
    echo "The proxy did not verify the staged GeoLite2 file." >&2
    exit 1
fi
if ! cmp -s "$candidate" "$dir/$edition"; then
    mv -fT "$candidate" "$dir/$edition"
fi
ok=true
