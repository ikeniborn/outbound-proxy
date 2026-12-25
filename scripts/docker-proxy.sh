#!/bin/sh
set -efu
umask 077
export LC_ALL=C
unset CDPATH TAR_OPTIONS OP_SELECTED_IMAGE OP_UTILITY_IMAGE
repository=ghcr.io/ikeniborn/outbound-proxy
fail() { printf 'Deployment failed: %s\n' "$1" >&2; exit 1; }

usage() {
    case $action in
        install|reconfigure)
            printf 'usage: docker-proxy.sh %s [-h] [--image IMAGE] [--port PORT]\n' "$action"
            printf '%s\n' '       [--lan ADDRESS --subnet CIDR | --local-only]' \
                '       [--clients | --no-clients] [--inventory | --no-inventory]' \
                '       [--https-config /absolute/path.json | --no-https]' \
                '       [--wireguard [--wg-bind IPv4] [--wg-endpoint PUBLIC_IPv4] [--wg-port PORT] | --no-wireguard]' \
                '  HTTPS requires native Linux Engine. Omit both options to keep the current mode.' \
                '  WireGuard requires native Linux Engine and both addresses on first use.' \
                '  The same UDP port applies locally and publicly (default 51821).' ;;
        status|rollback|remove) printf 'usage: docker-proxy.sh %s [-h]\n' "$action" ;;
        *) printf '%s\n' 'usage: docker-proxy.sh [-h] {install,reconfigure,status,rollback,remove} ...' ;;
    esac
    printf '%s\n' '  -h, --help  Show this help and exit.'
}
usage_error() { usage >&2; exit 2; }

# Check syntax before Docker. Keep the original argument list for the verified installer.
parse_args() {
    action=
    image=
    case ${1:-} in
        -h|--help) usage; exit 0 ;;
        install|reconfigure|status|rollback|remove) action=$1; shift ;;
        *) usage_error ;;
    esac
    seen=
    wireguard=
    wg_settings=
    while [ "$#" -gt 0 ]; do
        case $1 in -h|--help) usage; exit 0 ;; esac
        case $action in install|reconfigure) ;; *) usage_error ;; esac
        option=${1%%=*}
        key=$option
        case $option in
            --image|--port|--lan|--subnet|--wg-bind|--wg-endpoint|--wg-port|--https-config)
                case $1 in
                    *=*) value=${1#*=} ;;
                    *) shift; value=${1:-} ;;
                esac
                case $option in
                --https-config)
                    case $value in /*) ;; *) usage_error ;; esac ;;
                --wg-port)
                    wg_settings=1
                    case $value in ''|*[!0-9]*) usage_error ;; esac
                    [ "$value" -gt 0 ] 2>/dev/null && [ "$value" -le 65535 ] || usage_error ;;
                --wg-bind|--wg-endpoint)
                    wg_settings=1
                    case $value in ''|*[!0-9.]*) usage_error ;; esac
                    printf '%s\n' "$value" | awk -F '[.]' '
                        NF != 4 {exit 1}
                        {for (i = 1; i <= 4; i++) if ($i == "" || $i ~ /^0./ || $i > 255) exit 1}' || usage_error ;;
                --port)
                    # The installer validates the numeric range and reserved ports.
                    case ${value#[-+]} in ''|*[!0-9]*) usage_error ;; esac
                    ;;
                *)
                    case $value in ''|-*) usage_error ;; esac
                    if [ "$option" = --image ]; then image=$value; fi ;;
                esac ;;
            *)
                case $1 in
                    --local-only) key=--lan ;;
                    --no-https) key=--https-config ;;
                    --wireguard|--no-wireguard) wireguard=$1; key=--wireguard ;;
                    --clients|--no-clients) key=--clients ;;
                    --inventory|--no-inventory) key=--inventory ;;
                    *) usage_error ;;
                esac ;;
        esac
        case " $seen " in *" $key "*) usage_error ;; esac
        seen="$seen $key"
        shift
    done
    [ -z "$wg_settings" ] || [ "$wireguard" = --wireguard ] || usage_error
}
parse_args "$@"

uid=$(id -u)
case $(uname -sm) in
    'Linux x86_64') name=linux-amd64 ;;
    'Linux aarch64') name=linux-arm64 ;;
    'Darwin x86_64') name=darwin-amd64 ;;
    'Darwin arm64') name=darwin-arm64 ;;
    *) fail 'Unsupported installer platform.' ;;
esac
case $name in
    linux-*)
        state=/var/lib/outbound-proxy-deployment
        metadata() { stat -c '%u:%a:%h' "$1"; }
        hash() { sha256sum < "$1"; } ;;
    darwin-*)
        [ -z "$wireguard" ] || fail 'WireGuard requires native Linux Docker Engine.'
        [ "$uid" != 0 ] || fail 'Run as the signed-in Desktop user.'
        state="$HOME/Library/Application Support/outbound-proxy"
        metadata() { stat -f '%u:%Lp:%l' "$1"; }
        hash() { shasum -a 256 < "$1"; } ;;
esac
private_dir() {
    [ ! -L "$1" ] && [ -d "$1" ] && [ "$(cd -P "$1" && pwd -P)" = "$1" ] &&
        case $(metadata "$1") in "$uid:700:"*) return 0 ;; esac
    fail 'Use a private state directory.'
}
private_file() {
    if [ -L "$1" ] || [ ! -f "$1" ] || [ "$(metadata "$1")" != "$uid:$2:1" ]; then
        fail "Expected a private unlinked regular file."
    fi
}
hex() {
    [ "${#1}" = 64 ] && case $1 in *[!0-9a-f]*) return 1 ;; *) return 0 ;; esac
}
local_id() {
    case $1 in sha256:*) hex "${1#sha256:}" ;; *) return 1 ;; esac
}
digest() {
    case $1 in "$repository"@*) local_id "${1#*@}" ;; *) return 1 ;; esac
}
check_image() {
    if local_id "$1"; then
        ids=$(docker image inspect --format '{{.Id}} {{with (index . "Descriptor")}}{{.digest}}{{end}}' "$1")
        actual=${ids%% *}
        descriptor=${ids#"$actual"}
        descriptor=${descriptor# }
        local_id "$actual" || fail 'Malformed local image ID.'
        [ -z "$descriptor" ] || local_id "$descriptor" || fail 'Malformed image descriptor.'
        [ "$actual" = "$1" ] || [ "$descriptor" = "$1" ] || fail 'Local image ID mismatch.'
    elif digest "$1"; then
        refs=$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$1")
        printf '%s\n' "$refs" | grep -Fxq "$1" || fail 'Image digest mismatch.'
    else fail 'Invalid immutable image.'
    fi
}
verify() {
    actual=$(hash "$1")
    [ "${actual%% *}" = "$pin" ] || fail 'Installer digest mismatch.'
}
scripts=$(cd -P "$(dirname "$0")" && pwd -P)
pin=$(awk -v name="$name" '$2 == name {print $1}' "$scripts/installer.sha256")
hex "$pin" || fail 'Missing or ambiguous reviewed installer digest.'

context=$(docker context show)
case $context in ''|-*) fail 'Invalid Docker context.' ;; esac
if [ -z "${DOCKER_HOST:-}" ] || [ -n "${DOCKER_CONTEXT:-}" ]; then
    DOCKER_HOST=$(docker context inspect --format '{{.Endpoints.docker.Host}}' "$context")
fi
case $DOCKER_HOST in unix:///?*) ;; *) fail 'Select a local Docker socket.' ;; esac
export DOCKER_HOST
unset DOCKER_CONTEXT
[ "$(docker info --format '{{.OSType}}')" = linux ] || fail 'Select Linux containers.'
if [ -n "$wireguard" ]; then
    case $(docker info --format '{{.OperatingSystem}}') in
        ''|*'Docker Desktop'*) fail 'WireGuard requires native Linux Docker Engine.' ;;
    esac
fi

if [ -n "$image" ]; then
    if local_id "$image"; then
        selected=$image
    elif digest "$image"; then
        docker pull "$image" >&2
        selected=$image
    else
        case $image in "$repository":*) tag=${image#*:} ;; *) fail 'Invalid image.' ;; esac
        case $tag in ''|[-.]*|*[!A-Za-z0-9_.-]*) fail 'Invalid tag.' ;; esac
        [ "${#tag}" -le 128 ] || fail 'Invalid tag.'
        pull=$(docker pull "$image")
        resolved=$(printf '%s\n' "$pull" | awk '/^Digest: / {print $2}')
        local_id "$resolved" || fail 'Cannot resolve a unique image digest.'
        selected=$repository@$resolved
    fi
    check_image "$selected"
    OP_SELECTED_IMAGE=$selected
    OP_UTILITY_IMAGE=$selected
    export OP_SELECTED_IMAGE
    if [ ! -d "$state" ]; then
        parent=${state%/*}
        [ "$(cd -P "$parent" && pwd -P)" = "$parent" ] || fail 'Unsafe state path.'
        mkdir -m 700 "$state"
    fi
fi
private_dir "$state"
cache=$state/installer-$pin
label=io.github.ikeniborn.outbound-proxy.bootstrap

# Retry only a failed removal, never another live bootstrap's private stage.
retry_removal() {
    private_dir "$1"
    token=${1##*.}
    case $token in ''|*[!0-9a-zA-Z]*) fail 'Invalid cleanup receipt.' ;; esac
    for file in container endpoint image; do private_file "$1/$file" 600; done
    [ "$(cat "$1/endpoint")" = "$DOCKER_HOST" ] || fail 'Use the original Docker endpoint for cleanup.'
    cid=$(cat "$1/container")
    ref=$(cat "$1/image")
    hex "$cid" || fail 'Invalid cleanup container ID.'
    local_id "$ref" || digest "$ref" || fail 'Invalid cleanup image.'
    found=$(docker container ls -a --no-trunc --filter "id=$cid" --format '{{.ID}}')
    if [ -n "$found" ]; then
        [ "$found" = "$cid" ] || fail 'Unexpected cleanup container.'
        record=$(docker container inspect --format '{{.Id}} {{.State.Status}} {{.Config.Image}} {{index .Config.Labels "io.github.ikeniborn.outbound-proxy.bootstrap"}}' "$cid")
        [ "$record" = "$cid created $ref $token" ] || fail 'Cannot verify bootstrap container ownership.'
        docker rm -v "$cid" >/dev/null
    fi
    rm -rf "$1"
}
set +f
for pending in "$state"/.cleanup.*; do
    if [ -e "$pending" ] || [ -L "$pending" ]; then retry_removal "$pending"; fi
done
set -f

cleanup() {
    trap - EXIT HUP INT TERM
    if [ -n "$receipt" ] && [ -f "$receipt/container" ]; then
        cid=$(cat "$receipt/container")
        if hex "$cid" && ! docker rm -v "$cid" >/dev/null; then
            mv "$receipt" "$state/.cleanup.$token" || exit 1
            rm -rf "$stage"
            fail 'Container cleanup failed. Retry with the same Docker endpoint.'
        fi
    fi
    rm -rf "$stage"
}
if [ -n "$image" ]; then
    receipt=
    stage=$(mktemp -d "$state/.bootstrap.XXXXXXXXXXXXXXXX")
    trap cleanup EXIT
    trap 'exit 1' HUP INT TERM
    private_dir "$stage"
    token=${stage##*.}
    receipt=$stage/receipt
    mkdir "$receipt"
    printf '%s\n' "$DOCKER_HOST" > "$receipt/endpoint"
    printf '%s\n' "$selected" > "$receipt/image"
    docker create --cidfile "$receipt/container" --label "$label=$token" --pull never --network none "$selected" >/dev/null
    cid=$(cat "$receipt/container")
    hex "$cid" || fail 'Unexpected container ID.'
    docker cp "$cid:/opt/outbound-proxy/installers/$name" - > "$stage/archive"
    # Stream one root-owned regular file. Never unpack image paths into host storage.
    listing=$(tar --numeric-owner -tvf "$stage/archive")
    printf '%s\n' "$listing" | awk -v file="$name" '
        NR == 1 && $1 == "-rwxr-xr-x" && $NF == file &&
        ($2 == "0/0" || ($3 == "0" && $4 == "0")) { ok=1 }
        END { exit !(NR == 1 && ok) }' || fail 'Unsafe installer archive.'
    candidate=$stage/installer-$pin
    mkdir "$candidate"
    tar -xOf "$stage/archive" "$name" > "$candidate/installer"
    private_file "$candidate/installer" 600
    verify "$candidate/installer"
    chmod 700 "$candidate/installer"
    printf '%s  %s/installer\n' "$pin" "$cache" > "$candidate/installer.sha256"
    printf '%s\n' "$selected" > "$candidate/utility-image"
    # One same-filesystem rename publishes the complete set. Never replace a live boot pair.
    if [ ! -e "$cache" ] && [ ! -L "$cache" ]; then
        mv -n "$candidate" "$state/"
    fi
    cleanup
fi
private_dir "$cache"
private_file "$cache/installer" 700
private_file "$cache/installer.sha256" 600
[ "$(cat "$cache/installer.sha256")" = "$pin  $cache/installer" ] || fail 'Invalid boot checksum.'
utility=$cache/utility-image
if [ -z "$image" ] || [ -e "$utility" ] || [ -L "$utility" ]; then
    private_file "$utility" 600
fi
if [ -z "$image" ]; then
    OP_UTILITY_IMAGE=$(cat "$utility")
    check_image "$OP_UTILITY_IMAGE"
fi
export OP_UTILITY_IMAGE OP_INSTALLER_SHA256="$pin"
verify "$cache/installer"
if [ -z "$image" ]; then exec "$cache/installer" "$@"; fi
"$cache/installer" "$@"
# The initial receipt covers interrupted first installations. Refresh it only after success.
tmp=
receipt_failed() {
    printf '%s\n' 'Settings applied. Utility receipt update failed. Check status before retrying.' >&2
    if [ -n "$tmp" ]; then rm -f "$tmp"; fi
}
trap receipt_failed EXIT
trap 'exit 1' HUP INT TERM
[ ! -d "$utility" ]
tmp=$(mktemp "$cache/.utility.XXXXXXXXXXXXXXXX")
printf '%s\n' "$selected" > "$tmp"
mv -f "$tmp" "$utility"
trap - EXIT HUP INT TERM
