#!/bin/sh
# Run on the Docker host. Mount only the output directory in the proxy.
set -eu
umask 077
network=${1:?Specify the internal client bridge}
directory=/var/lib/outbound-proxy-inventory
case "$network" in
    [!a-zA-Z0-9]*|*[!a-zA-Z0-9_.-]*) exit 2 ;;
esac
install -d -o 0 -g 10001 -m 0750 "$directory"
tmp=$(mktemp "$directory/.clients.XXXXXXXX")
trap 'rm -f -- "$tmp"' EXIT
docker network inspect "$network" | jq -ce --arg network "$network" '
    select(length == 1) | .[0] |
    select(.Name == $network and .Driver == "bridge" and .Internal and (.IPAM.Config | length == 1)) |
    [.Containers[] | {key: (.IPv4Address | split("/")[0]), value: .Name}] as $clients |
    select(($clients | length) == ($clients | unique_by(.key) | length)) |
    {network: .Name, subnet: .IPAM.Config[0].Subnet, gateway: .IPAM.Config[0].Gateway,
     members: ($clients | from_entries)}
' > "$tmp"
chgrp 10001 "$tmp"
chmod 0640 "$tmp"
mv -fT "$tmp" "$directory/clients.json"
