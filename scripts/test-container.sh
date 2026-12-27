#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 2 ]]; then
    echo "Usage: $0 IMAGE VERSION" >&2
    exit 2
fi

cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
export XUN_IMAGE="$1" XUN_CONFIG="$tmp/config.json" XUN_PORT=127.0.0.1:0
compose=(docker compose --env-file /dev/null -f compose.yaml -p "xun-test-$$-$RANDOM")

cleanup() {
    if (( $? != 0 )); then
        "${compose[@]}" logs >&2 || true
    fi
    "${compose[@]}" down || true
    rm -rf "$tmp"
}
trap cleanup EXIT

cat > "$XUN_CONFIG" <<'JSON'
{
  "inbounds": [{"listen": "0.0.0.0", "port": 8443, "protocol": "socks", "tag": "socks-in"}],
  "outbounds": [{"protocol": "blackhole", "tag": "blocked"}]
}
JSON
chmod 0444 "$XUN_CONFIG"

"${compose[@]}" config --quiet
run=("${compose[@]}" run --rm --pull never -T xun)
version=$("${run[@]}" --version)
if [[ "$version" != "xun $2" ]]; then
    echo "Expected xun $2, got $version" >&2
    exit 1
fi
"${run[@]}" --license | cmp - LICENSE
"${run[@]}" validate -c /etc/xun/config.json

"${compose[@]}" up -d --pull never
id=$("${compose[@]}" ps -q xun)
if ! docker inspect "$id" | jq -e '.[0] |
    .Config.User == "65532:65532" and .HostConfig.ReadonlyRootfs and
    (.HostConfig.CapDrop | index("ALL") != null) and
    any(.HostConfig.SecurityOpt[]; . == "no-new-privileges:true" or . == "no-new-privileges") and
    any(.Mounts[]; .Destination == "/etc/xun/config.json" and .RW == false)' >/dev/null; then
    echo "Container user, security options or read-only mounts differ from the deployment contract" >&2
    exit 1
fi

endpoint=$("${compose[@]}" port xun 8443)
python3 - "$endpoint" <<'PY'
import socket
import sys
import time

host, port = sys.argv[1].rsplit(":", 1)
if host != "127.0.0.1":
    sys.exit(f"Expected loopback binding, got {host}")
deadline = time.monotonic() + 10
while True:
    try:
        with socket.create_connection((host, int(port)), timeout=1) as sock:
            sock.sendall(b"\x05\x01\x00")
            if sock.makefile("rb").read(2) != b"\x05\x00":
                raise OSError("SOCKS5 greeting rejected")
            break
    except OSError:
        if time.monotonic() >= deadline:
            raise
        time.sleep(0.1)
PY

"${compose[@]}" stop xun
state=$(docker inspect -f '{{.State.Status}} {{.State.ExitCode}} {{.RestartCount}}' "$id")
if [[ "$state" != "exited 0 0" ]]; then
    echo "Expected clean SIGTERM shutdown without restarts, got $state" >&2
    exit 1
fi
