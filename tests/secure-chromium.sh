#!/bin/bash
# Offline Chromium acceptance. Run as an ordinary Linux user.
set -euo pipefail
cd "$(dirname "$0")/.."
BROWSER=$(command -v chromium)
export BROWSER
test -x "$BROWSER"
exec unshare --map-current-user --net --keep-caps bash -seuo pipefail <<'LAB'
umask 077
export LC_ALL=C
capture=
proxy=
HOME=$(mktemp -d)
export HOME
export TMPDIR="$HOME"
unset DBUS_SESSION_BUS_ADDRESS XDG_RUNTIME_DIR XDG_CONFIG_HOME XDG_DATA_HOME XDG_CACHE_HOME
cleanup() {
    if [[ -n ${capture:-} ]]; then kill "$capture" 2>/dev/null || true; fi
    if [[ -n ${proxy:-} ]]; then kill "$proxy" 2>/dev/null || true; fi
    rm -rf -- "$HOME"
}
trap cleanup EXIT
ip link set lo up
ip link add lab0 type dummy
ip link set lab0 multicast on up
ip addr add 198.51.100.43/24 dev lab0
ip -6 addr add 2001:db8:53::2/64 dev lab0 nodad
ip route add default dev lab0
ip -6 route add default dev lab0

# Trust an ephemeral site only inside the test user's empty home.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
    -subj /CN=site.test -addext subjectAltName=DNS:site.test \
    -keyout "$HOME/key" -out "$HOME/cert"
for db in "$HOME/.pki/nssdb" "$HOME/.local/share/pki/nssdb"; do
    mkdir -p "$db"
    certutil -N -d "sql:$db" --empty-password
    certutil -A -d "sql:$db" -t 'C,,' -n fixture -i "$HOME/cert"
done

# Terminate the mock CONNECT locally. Never forward a connection.
node <<'JS' &
const fs = require("node:fs");
const http = require("node:http");
const https = require("node:https");
const read = file => fs.readFileSync(process.env.HOME + "/" + file);
const origin = https.createServer({key: read("key"), cert: read("cert")}, (_, res) => {
    res.setHeader("Content-Type", "text/html");
    res.end(`<link rel="dns-prefetch" href="//prefetch.site.test"><body><script>
    const peer = new RTCPeerConnection({iceServers:[{urls:"stun:rtc.site.test:3478"}]});
    peer.createDataChannel("test");
    peer.createOffer().then(o => peer.setLocalDescription(o))
        .then(() => document.body.append("offer-ready"));
    </script></body>`);
});
http.createServer().on("connect", (req, socket) => {
    if (req.url !== "site.test:443") return socket.destroy();
    socket.write("HTTP/1.1 200 OK\r\n\r\n");
    origin.emit("connection", socket);
}).listen(19873, "127.0.0.1", () => fs.writeFileSync(process.env.HOME + "/ready", ""));
JS
proxy=$!
for _ in {1..100}; do
    [[ -e "$HOME/ready" ]] && break
    sleep .02
done
test -e "$HOME/ready"

# Add headless observation only. Exercise the actual launcher and its profile.
chromium() {
    timeout 20 "$BROWSER" --headless --virtual-time-budget=2200 --dump-dom "$@"
}
export -f chromium

run_case() {
    local name=$1
    dumpcap -q -i any -w "$HOME/$name.pcapng" 2>"$HOME/capture.log" &
    capture=$!
    for _ in {1..100}; do
        [[ -s "$HOME/$name.pcapng" ]] && break
        sleep .02
    done
    test -s "$HOME/$name.pcapng"
    bash scripts/secure-chromium.sh https://site.test/ >"$HOME/dom" 2>"$HOME/browser.log" || {
        tail -5 "$HOME/browser.log" >&2
        exit 1
    }
    # Let the capture buffer drain after a fast connection refusal.
    sleep 1
    kill -INT "$capture"
    wait "$capture"
    capture=
    grep -Eq "Packets received/dropped .*: [1-9][0-9]*/0 " "$HOME/capture.log" || {
        cat "$HOME/capture.log" >&2
        exit 1
    }
    tshark -n -r "$HOME/$name.pcapng" -Y "tcp.dstport == 19873 && tcp.flags.syn == 1" >"$HOME/attempts"
    test -s "$HOME/attempts"
    tshark -n -r "$HOME/$name.pcapng" -Y 'udp || (tcp && !(ip.src == 127.0.0.1 && ip.dst == 127.0.0.1 && tcp.port == 19873))' >"$HOME/unexpected"
    if [[ -s "$HOME/unexpected" ]]; then
        cat "$HOME/unexpected" >&2
        exit 1
    fi
    echo "$name: no off-proxy TCP or UDP"
}
run_case online
grep -q '</script>offer-ready</body>' "$HOME/dom"
kill "$proxy"
wait "$proxy" || true
proxy=
run_case offline
if grep -q "offer-ready" "$HOME/dom"; then exit 1; fi
grep -Eq 'ERR_PROXY_CONNECTION_FAILED|ERR_CONNECTION_RESET' "$HOME/dom" "$HOME/browser.log"
LAB
