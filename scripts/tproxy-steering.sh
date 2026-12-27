#!/usr/bin/env bash
# Real transparent-network steering verification for xun.
#
# Builds a throwaway three-namespace topology (client / gateway /
# destination), steers TPROXY + REDIRECT inside the gateway namespace into
# the xun dokodemo transparent inbounds, and verifies six arms from the
# client namespace:
#
#   tproxy-v4-tcp   client -> 198.18.0.10:80       TPROXY   :12345 (tcp)
#   tproxy-v4-udp   client -> 198.18.0.10:80/udp   TPROXY   :12345 (udp)
#   tproxy-v6-tcp   client -> [fd00:78::10]:80     TPROXY   :12346 (tcp)
#   tproxy-v6-udp   client -> [fd00:78::10]:80/udp TPROXY   :12346 (udp)
#   redirect-v4-tcp client -> 198.18.0.10:8080     REDIRECT :12347
#   control-v4-tcp  client -> 198.18.0.10:9999     no steering (forwarded)
#
# A steered arm can only pass through interception: the gateway forward
# path drops client traffic to every destination port except the control
# port, so a roundtrip through the echo proves the transparent inbound took
# the packet. The UDP arms use connected sockets, so the kernel also drops
# replies whose source is not the original destination — a pass additionally
# proves the FakeUDP identity (the reply is emitted as the original
# destination address:port). The control arm is the only allowed forward
# flow and proves the forwarding plane itself is healthy.
#
# Requirements: root with CAP_SYS_ADMIN (network namespaces) and
# CAP_NET_ADMIN (transparent sockets), iproute2 (ip), nft OR iptables
# (+ ip6tables), python3. Nothing touches the host network: every firewall
# rule lives inside the gateway namespace and dies with it on cleanup.
#
# Usage: tproxy-steering.sh [--tool nft|iptables] setup|verify|cleanup|all|dry-run
#
#   setup    create topology + rules + backends; keep the printed workdir
#   verify   run the six-arm driver with XRS_STEER_DIR from setup
#   cleanup  tear down with the same XRS_STEER_DIR from setup
#   all      setup + verify + cleanup (cleanup runs even on failure)
#   dry-run  print every command and file without touching anything
#
# The binary under test is `xun` from PATH, or the XUN_BIN
# environment variable (the tests/xray-bin wrapper passes it explicitly).
set -euo pipefail

TOOL=nft
CMD=
DRY=0
STEER_DIR=${XRS_STEER_DIR:-}
OWNED_NS=()
NS_IDS=()
UNVERIFIED_NS=
BACKENDS_STARTED=0
BIN=xun
XUN_BIN=${XUN_BIN:-${XRAY_RS_BIN:-}}

NS_CLIENT=xrs-steer-client
NS_GW=xrs-steer-gw
NS_DEST=xrs-steer-dest
IF_C=xrs-c2g-c    # client side of the client-gateway veth
IF_G=xrs-c2g-g    # gateway side: every steering rule matches this iif
IF_GW=xrs-g2d-g   # gateway side of the gateway-destination veth
IF_D=xrs-g2d-d    # destination side

# 198.18.0.0/15 (benchmark address space) carries the gateway-destination
# link. It sits inside freedom's default private-blackhole final rule, so
# the rs outbound configs below must allow it explicitly via finalRules.
PORT_TPROXY_V4=12345
PORT_TPROXY_V6=12346
PORT_REDIRECT=12347

# nft ruleset for the gateway namespace. One ruleset file keeps the whole
# steering face reviewable in dry-run; the tables die with the namespace.
NFT_RULESET=$(cat <<'NFT'
table ip xrs-steer {
    # Forward guard: client traffic may only reach the destination through
    # interception (steered ports have no forward path) or via the control
    # port. Replies from the destination arrive on a different iif and are
    # unaffected. rs's own outbound dials traverse OUTPUT, not FORWARD.
    chain forward-guard {
        type filter hook forward priority filter; policy accept;
        iifname "xrs-c2g-g" tcp dport 9999 accept
        iifname "xrs-c2g-g" udp dport 9999 accept
        iifname "xrs-c2g-g" drop
    }
    # Steering: matched on the client-facing iif only, so the gateway's
    # own traffic (rs dialing the destination) is exempt by topology.
    chain steer {
        type filter hook prerouting priority mangle; policy accept;
        iifname "xrs-c2g-g" meta l4proto tcp tcp dport 80 tproxy ip to :12345 meta mark set 1 accept
        iifname "xrs-c2g-g" meta l4proto udp udp dport 80 tproxy ip to :12345 meta mark set 1 accept
        iifname "xrs-c2g-g" meta l4proto tcp tcp dport 8080 redirect to :12347 accept
    }
}
table ip6 xrs-steer6 {
    chain forward-guard {
        type filter hook forward priority filter; policy accept;
        iifname "xrs-c2g-g" tcp dport 9999 accept
        iifname "xrs-c2g-g" udp dport 9999 accept
        iifname "xrs-c2g-g" drop
    }
    chain steer {
        type filter hook prerouting priority mangle; policy accept;
        iifname "xrs-c2g-g" meta l4proto tcp tcp dport 80 tproxy ip6 to :12346 meta mark set 1 accept
        iifname "xrs-c2g-g" meta l4proto udp udp dport 80 tproxy ip6 to :12346 meta mark set 1 accept
    }
}
NFT
)

# Destination echo: plain listeners in the destination namespace only.
# Never bind these in the gateway namespace: the rs FakeUDP reply sockets
# own 198.18.0.10:80 / [fd00:78::10]:80 there.
ECHO_PY=$(cat <<'PY'
"""TCP/UDP echo for the destination namespace (198.18.0.10 / fd00:78::10)."""
import socket
import threading

V4 = "198.18.0.10"
V6 = "fd00:78::10"


def echo_conn(conn):
    try:
        while True:
            data = conn.recv(65536)
            if not data:
                break
            conn.sendall(data)
    except OSError:
        pass
    finally:
        conn.close()


def serve_tcp(sock):
    while True:
        try:
            conn, _ = sock.accept()
        except OSError:
            return
        threading.Thread(target=echo_conn, args=(conn,), daemon=True).start()


def tcp_listener(fam, addr, port):
    sock = socket.socket(fam, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((addr, port))
    sock.listen(64)
    threading.Thread(target=serve_tcp, args=(sock,), daemon=True).start()


def udp_responder(fam, addr, port):
    sock = socket.socket(fam, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((addr, port))
    while True:
        try:
            data, peer = sock.recvfrom(65536)
            sock.sendto(data, peer)
        except OSError:
            return


for port in (80, 8080, 9999):
    tcp_listener(socket.AF_INET, V4, port)
    tcp_listener(socket.AF_INET6, V6, port)
for fam, addr in ((socket.AF_INET, V4), (socket.AF_INET6, V6)):
    threading.Thread(target=udp_responder, args=(fam, addr, 80), daemon=True).start()
threading.Event().wait()
PY
)

# Six-arm driver: runs in the client namespace. Output contract (asserted
# by tests/xray-bin/tests/tproxy_steering.rs): one "ARM <name>: PASS|FAIL"
# line per arm, then a final "VERIFICATION: PASS|FAIL"; exit 0 iff PASS.
DRIVER_PY=$(cat <<'PY'
"""Six-arm roundtrip verification for the steering topology.

Steered arms can only succeed through interception (the forward path is
guarded), and the UDP arms use connected sockets so the kernel drops any
reply not sourced from the original destination.
"""
import socket
import sys

DEST4 = "198.18.0.10"
DEST6 = "fd00:78::10"
TIMEOUT = 5.0

ARMS = [
    ("tproxy-v4-tcp", DEST4, 80, "tcp", b"steer-tproxy-v4-tcp-payload"),
    ("tproxy-v4-udp", DEST4, 80, "udp", b"steer-tproxy-v4-udp-payload"),
    ("tproxy-v6-tcp", DEST6, 80, "tcp", b"steer-tproxy-v6-tcp-payload"),
    ("tproxy-v6-udp", DEST6, 80, "udp", b"steer-tproxy-v6-udp-payload"),
    ("redirect-v4-tcp", DEST4, 8080, "tcp", b"steer-redirect-v4-tcp-payload"),
    ("control-v4-tcp", DEST4, 9999, "tcp", b"steer-control-v4-tcp-payload"),
]


def family(host):
    return socket.AF_INET6 if ":" in host else socket.AF_INET


def tcp_roundtrip(host, port, payload):
    with socket.socket(family(host), socket.SOCK_STREAM) as sock:
        sock.settimeout(TIMEOUT)
        sock.connect((host, port))
        sock.sendall(payload)
        got = b""
        while len(got) < len(payload):
            chunk = sock.recv(65536)
            if not chunk:
                break
            got += chunk
        return got


def udp_roundtrip(host, port, payload):
    with socket.socket(family(host), socket.SOCK_DGRAM) as sock:
        sock.settimeout(TIMEOUT)
        sock.connect((host, port))  # kernel drops replies from other sources
        sock.send(payload)
        data, peer = sock.recvfrom(65536)
        return data, peer


def main():
    ok = True
    for name, host, port, proto, payload in ARMS:
        note = ""
        passed = False
        try:
            if proto == "tcp":
                passed = tcp_roundtrip(host, port, payload) == payload
                if not passed:
                    note = "payload mismatch"
            else:
                data, peer = udp_roundtrip(host, port, payload)
                passed = data == payload and peer[0] == host and peer[1] == port
                if not passed:
                    note = "payload mismatch" if data != payload else "peer %s != %s:%s" % (peer, host, port)
        except OSError as exc:
            note = str(exc)
        print("ARM %s: %s%s" % (name, "PASS" if passed else "FAIL", " (%s)" % note if note else ""))
        ok = ok and passed
    print("VERIFICATION: %s" % ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
PY
)

# xun configs. Transparent dokodemo inbounds: the TPROXY pair serves
# v4 (:12345) and v6 (:12346) tcp+udp; the REDIRECT inbound (:12347) is
# tcp-only by protocol (nat-REDIRECT hides the UDP original destination).
# The freedom outbound needs finalRules allowing 198.18.0.0/15 and the
# destination v6 prefix (default private-blackhole final rule otherwise).
RS_TPROXY_JSON=$(cat <<'JSON'
{
  "log": {"loglevel": "info"},
  "inbounds": [
    {
      "listen": "0.0.0.0",
      "port": 12345,
      "protocol": "dokodemo-door",
      "settings": {"followRedirect": true, "tproxy": "tproxy", "network": "tcp,udp"},
      "tag": "tproxy-in4"
    },
    {
      "listen": "[::]",
      "port": 12346,
      "protocol": "dokodemo-door",
      "settings": {"followRedirect": true, "tproxy": "tproxy", "network": "tcp,udp"},
      "tag": "tproxy-in6"
    }
  ],
  "outbounds": [
    {
      "protocol": "freedom",
      "tag": "direct",
      "settings": {"finalRules": [{"action": "allow", "ip": ["198.18.0.0/15", "fd00:78::/64"]}]}
    }
  ]
}
JSON
)

RS_REDIRECT_JSON=$(cat <<'JSON'
{
  "log": {"loglevel": "info"},
  "inbounds": [
    {
      "listen": "0.0.0.0",
      "port": 12347,
      "protocol": "dokodemo-door",
      "settings": {"followRedirect": true, "tproxy": "redirect", "network": "tcp"},
      "tag": "redirect-in"
    }
  ],
  "outbounds": [
    {
      "protocol": "freedom",
      "tag": "direct",
      "settings": {"finalRules": [{"action": "allow", "ip": ["198.18.0.0/15", "fd00:78::/64"]}]}
    }
  ]
}
JSON
)

usage() {
    sed -n '2,36p' "$0" | sed 's/^# \{0,1\}//'
}

log() {
    printf '==> %s\n' "$*"
}

die() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

# Execute (or, in dry-run mode, only print) a command.
run() {
    if [ "$DRY" = 1 ]; then
        printf '    [dry-run] %s\n' "$*"
    else
        "$@"
    fi
}

# Create (or, in dry-run mode, only preview) a file.
write_file() {
    if [ "$DRY" = 1 ]; then
        printf '    [dry-run] write %s\n' "$1"
        printf '%s\n' "$2" | sed 's/^/    | /'
    else
        printf '%s\n' "$2" > "$1"
    fi
}

soft_missing() {
    if [ "$DRY" = 1 ]; then
        printf 'WARN: %s not found (dry-run continues)\n' "$1" >&2
    else
        die "required command not found: $1"
    fi
}

check_dep() {
    if ! command -v "$1" >/dev/null 2>&1; then
        soft_missing "$1"
    fi
}

check_root() {
    if [ "$(id -u)" != 0 ]; then
        if [ "$DRY" = 1 ]; then
            printf 'WARN: not root (dry-run continues; real runs need root)\n' >&2
        else
            die "must run as root (network namespaces + transparent sockets)"
        fi
    fi
}

check_environment_tools() {
    check_root
    check_dep ip
    check_dep stat
    if [ "$CMD" != verify ]; then
        check_dep pgrep
        check_dep pkill
        check_dep sed
        check_dep sleep
        check_dep mv
        check_dep rm
        check_dep rmdir
    fi
}

check_deps() {
    check_environment_tools
    check_dep python3
    if [ "$TOOL" = nft ]; then
        check_dep nft
    else
        check_dep iptables
        check_dep ip6tables
    fi
    if [ -n "${XUN_BIN:-}" ]; then
        if [ ! -x "$XUN_BIN" ]; then
            if [ "$DRY" = 1 ]; then
                printf 'WARN: XUN_BIN=%s not executable (dry-run continues)\n' "$XUN_BIN" >&2
            else
                die "XUN_BIN=$XUN_BIN is not executable"
            fi
        fi
        BIN=$XUN_BIN
    else
        if command -v xun >/dev/null 2>&1; then
            BIN=$(command -v xun)
        else
            soft_missing xun
        fi
    fi
}

use_steer_dir() {
    [ -n "$STEER_DIR" ] && [ -d "$STEER_DIR" ] && [ -O "$STEER_DIR" ] ||
        die "set XRS_STEER_DIR to a workdir owned by the current user"
    STEER_DIR=$(CDPATH='' cd -- "$STEER_DIR" && pwd -P)
    local mode
    mode=$(stat -c %a -- "$STEER_DIR")
    (( (8#$mode & 022) == 0 )) || die "XRS_STEER_DIR must not be writable by others"
}

ensure_steer_dir() {
    if [ -z "$STEER_DIR" ]; then
        if [ "$DRY" = 1 ]; then
            STEER_DIR=/tmp/xrs-steer-dryrun
        else
            STEER_DIR=$(mktemp -d /tmp/xrs-steer-XXXXXXXX)
        fi
    elif [ "$DRY" != 1 ]; then
        use_steer_dir
        (shopt -s nullglob dotglob; set -- "$STEER_DIR"/*; [ "$#" = 0 ]) ||
            die "XRS_STEER_DIR must be empty"
    fi
}

namespace_id() {
    stat -Lc '%d:%i' -- "/run/netns/$1"
}

save_environment() {
    local file="$STEER_DIR/.xrs-steer-ready" phase=$1
    if [[ -n $UNVERIFIED_NS ]]; then phase="unverified:$UNVERIFIED_NS"; fi
    write_file "$file.tmp" "$phase $BACKENDS_STARTED ${NS_IDS[*]}" && mv -fT -- "$file.tmp" "$file"
}

read_environment() {
    local file="$STEER_DIR/.xrs-steer-ready"
    [[ -f $file && -O $file && ! -L $file ]] || return 1
    printf '%s\n' "$(<"$file")"
}

resume_environment() {
    check_environment_tools
    if [ "$CMD" = verify ]; then check_dep python3; fi
    use_steer_dir
    local record phase ids id
    local names=("$NS_CLIENT" "$NS_GW" "$NS_DEST")
    record=$(read_environment) || die "set XRS_STEER_DIR to the workdir printed by setup"
    read -r phase BACKENDS_STARTED ids <<< "$record"
    if [[ $phase == unverified:* ]]; then
        die "inspect and resolve namespace ${phase#*:} manually, then replace the first field of $STEER_DIR/.xrs-steer-ready with cleanup"
    fi
    [[ $phase =~ ^(ready|cleanup)$ && $BACKENDS_STARTED =~ ^[01]$ && $record != *$'\n'* ]] ||
        die "invalid steering workdir record"
    read -r -a NS_IDS <<< "$ids"
    if [[ $phase == ready || $BACKENDS_STARTED == 1 ]]; then
        [[ $BACKENDS_STARTED == 1 && ${#NS_IDS[@]} == 3 ]] || die "incomplete steering record"
    fi
    (( ${#NS_IDS[@]} <= 3 )) || die "invalid namespace count"
    for id in "${NS_IDS[@]}"; do
        [[ $id =~ ^[0-9]+:[0-9]+$ ]] || die "invalid namespace identity"
    done
    OWNED_NS=("${names[@]:0:${#NS_IDS[@]}}")
    if [ "$CMD" = verify ]; then
        [[ $phase == ready ]] || die "environment needs cleanup"
    fi
    check_namespaces || die "steering namespaces changed"
}

check_namespaces() {
    local i ns current
    for i in "${!OWNED_NS[@]}"; do
        ns=${OWNED_NS[i]}
        current=$(namespace_id "$ns") || return 1
        if [[ $current != "${NS_IDS[i]}" ]]; then
            printf 'ERROR: namespace %s changed; refusing to use it\n' "$ns" >&2
            return 1
        fi
    done
}

stop_backends() {
    local pattern i=0
    pattern=$(printf '%s' "$STEER_DIR" | sed 's/[][\\.^$*+?(){}|]/\\&/g') || return 1
    pattern=" $pattern/xrs-steer-(echo\\.py$|(tproxy|redirect)\\.json run$)"
    pkill -f "$pattern" || [[ $? == 1 ]] || return 1
    while [ $i -lt 60 ]; do
        if pgrep -f "$pattern" >/dev/null; then
            if [ "$i" = 50 ]; then
                pkill -9 -f "$pattern" || [[ $? == 1 ]] || return 1
            fi
        else
            [[ $? == 1 ]]
            return
        fi
        sleep 0.1 || return 1
        i=$((i + 1))
    done
    return 1
}

release_environment() {
    check_namespaces || return 1
    if [ "$BACKENDS_STARTED" = 1 ]; then
        stop_backends || return 1
        BACKENDS_STARTED=0
    fi
    local i ns current
    while (( ${#OWNED_NS[@]} )); do
        i=$((${#OWNED_NS[@]} - 1))
        ns=${OWNED_NS[i]}
        current=$(namespace_id "$ns") || return 1
        [[ $current == "${NS_IDS[i]}" ]] || return 1
        ip netns del "$ns" || return 1
        unset 'OWNED_NS[i]' 'NS_IDS[i]'
    done
    [[ -z $UNVERIFIED_NS ]] || return 1
    rm -f -- "$STEER_DIR"/{xrs-steer-rules.nft,xrs-steer-{echo,driver}.py} \
        "$STEER_DIR"/xrs-steer-{tproxy,redirect}.json "$STEER_DIR"/xrs-steer-{echo,tproxy,redirect}.log ||
        return 1
    rm -f -- "$STEER_DIR"/.xrs-steer-ready{,.tmp} && rmdir -- "$STEER_DIR"
}

cleanup_now() {
    if ! release_environment; then
        if ! save_environment cleanup; then
            printf 'ERROR: cleanup incomplete; cannot save recovery record in %q; inspect manually: %s %s\n' \
                "$STEER_DIR" "${OWNED_NS[*]}" "$UNVERIFIED_NS" >&2
        elif [[ -n $UNVERIFIED_NS ]]; then
            printf 'ERROR: cleanup incomplete; inspect %s and the recovery record in %q manually\n' "$UNVERIFIED_NS" "$STEER_DIR" >&2
        else
            printf 'ERROR: cleanup incomplete; retry: XRS_STEER_DIR=%q %q cleanup\n' "$STEER_DIR" "$0" >&2
        fi
        return 1
    fi
    log "cleanup done"
}

with_environment() {
    check_deps
    ensure_steer_dir
    trap 'cleanup_now || exit 1' EXIT
    build_topology
    if [ "$1" = all ]; then
        cmd_verify
        return
    fi
    save_environment ready
    log "setup complete; run verify, then cleanup with this workdir:"
    printf 'XRS_STEER_DIR=%q %q verify\nXRS_STEER_DIR=%q %q cleanup\n' \
        "$STEER_DIR" "$0" "$STEER_DIR" "$0"
    trap - EXIT
}

build_topology() {
    log "creating namespaces $NS_CLIENT, $NS_GW, $NS_DEST"
    local ns id
    for ns in "$NS_CLIENT" "$NS_GW" "$NS_DEST"; do
        run ip netns add "$ns"
        if [ "$DRY" = 1 ]; then continue; fi
        UNVERIFIED_NS=$ns
        id=$(namespace_id "$ns") ||
            die "cannot identify newly created namespace $ns; inspect it manually before removal"
        NS_IDS+=("$id")
        OWNED_NS+=("$ns")
        UNVERIFIED_NS=
    done
    log "wiring veth pairs"
    run ip -n "$NS_CLIENT" link add "$IF_C" type veth peer name "$IF_G" netns "$NS_GW"
    run ip -n "$NS_GW" link add "$IF_GW" type veth peer name "$IF_D" netns "$NS_DEST"
    log "client namespace: $IF_C 10.77.0.1/24 fd00:77::1/64, default via gateway"
    run ip -n "$NS_CLIENT" link set lo up
    run ip -n "$NS_CLIENT" addr add 10.77.0.1/24 dev "$IF_C"
    run ip -n "$NS_CLIENT" -6 addr add fd00:77::1/64 dev "$IF_C" nodad
    run ip -n "$NS_CLIENT" link set "$IF_C" up
    run ip -n "$NS_CLIENT" route replace default via 10.77.0.2
    run ip -n "$NS_CLIENT" -6 route replace default via fd00:77::2
    log "gateway namespace: $IF_G 10.77.0.2/24, $IF_GW 198.18.0.1/24 (+ v6)"
    run ip -n "$NS_GW" link set lo up
    run ip -n "$NS_GW" addr add 10.77.0.2/24 dev "$IF_G"
    run ip -n "$NS_GW" -6 addr add fd00:77::2/64 dev "$IF_G" nodad
    run ip -n "$NS_GW" link set "$IF_G" up
    run ip -n "$NS_GW" addr add 198.18.0.1/24 dev "$IF_GW"
    run ip -n "$NS_GW" -6 addr add fd00:78::1/64 dev "$IF_GW" nodad
    run ip -n "$NS_GW" link set "$IF_GW" up
    log "destination namespace: $IF_D 198.18.0.10/24 fd00:78::10/64, default via gateway"
    run ip -n "$NS_DEST" link set lo up
    run ip -n "$NS_DEST" addr add 198.18.0.10/24 dev "$IF_D"
    run ip -n "$NS_DEST" -6 addr add fd00:78::10/64 dev "$IF_D" nodad
    run ip -n "$NS_DEST" link set "$IF_D" up
    run ip -n "$NS_DEST" route replace default via 198.18.0.1
    run ip -n "$NS_DEST" -6 route replace default via fd00:78::1
    log "gateway forwarding on; rp_filter off everywhere (transparent sends)"
    run ip netns exec "$NS_GW" sysctl -w net.ipv4.ip_forward=1
    run ip netns exec "$NS_GW" sysctl -w net.ipv6.conf.all.forwarding=1
    run ip netns exec "$NS_GW" sysctl -w net.ipv4.conf.all.rp_filter=0
    run ip netns exec "$NS_GW" sysctl -w net.ipv4.conf.default.rp_filter=0
    run ip netns exec "$NS_CLIENT" sysctl -w net.ipv4.conf.all.rp_filter=0
    run ip netns exec "$NS_CLIENT" sysctl -w net.ipv4.conf.default.rp_filter=0
    run ip netns exec "$NS_DEST" sysctl -w net.ipv4.conf.all.rp_filter=0
    run ip netns exec "$NS_DEST" sysctl -w net.ipv4.conf.default.rp_filter=0
    log "tproxy policy routing: fwmark 1 -> table 100 (local default dev lo), v4 + v6"
    run ip -n "$NS_GW" rule add fwmark 1 table 100
    run ip -n "$NS_GW" route add local default dev lo table 100
    run ip -n "$NS_GW" -6 rule add fwmark 1 table 100
    run ip -n "$NS_GW" -6 route add local default dev lo table 100
    install_rules
    start_backends
    wait_ready
}

install_rules() {
    log "installing steering rules inside $NS_GW only ($TOOL)"
    if [ "$TOOL" = nft ]; then
        write_file "$STEER_DIR/xrs-steer-rules.nft" "$NFT_RULESET"
        run ip netns exec "$NS_GW" nft -f "$STEER_DIR/xrs-steer-rules.nft"
    else
        # Equivalent translation of the manual steps in
        # docs/design/dokodemo-tproxy.md, plus the forward guard.
        run ip netns exec "$NS_GW" iptables -t mangle -A PREROUTING -i "$IF_G" -p tcp --dport 80 -j TPROXY --on-port "$PORT_TPROXY_V4" --tproxy-mark 1
        run ip netns exec "$NS_GW" iptables -t mangle -A PREROUTING -i "$IF_G" -p udp --dport 80 -j TPROXY --on-port "$PORT_TPROXY_V4" --tproxy-mark 1
        run ip netns exec "$NS_GW" iptables -t nat -A PREROUTING -i "$IF_G" -p tcp --dport 8080 -j REDIRECT --to-ports "$PORT_REDIRECT"
        run ip netns exec "$NS_GW" iptables -A FORWARD -i "$IF_G" -p tcp --dport 9999 -j ACCEPT
        run ip netns exec "$NS_GW" iptables -A FORWARD -i "$IF_G" -p udp --dport 9999 -j ACCEPT
        run ip netns exec "$NS_GW" iptables -A FORWARD -i "$IF_G" -j DROP
        run ip netns exec "$NS_GW" ip6tables -t mangle -A PREROUTING -i "$IF_G" -p tcp --dport 80 -j TPROXY --on-port "$PORT_TPROXY_V6" --tproxy-mark 1
        run ip netns exec "$NS_GW" ip6tables -t mangle -A PREROUTING -i "$IF_G" -p udp --dport 80 -j TPROXY --on-port "$PORT_TPROXY_V6" --tproxy-mark 1
        run ip netns exec "$NS_GW" ip6tables -A FORWARD -i "$IF_G" -p tcp --dport 9999 -j ACCEPT
        run ip netns exec "$NS_GW" ip6tables -A FORWARD -i "$IF_G" -p udp --dport 9999 -j ACCEPT
        run ip netns exec "$NS_GW" ip6tables -A FORWARD -i "$IF_G" -j DROP
    fi
}

start_backends() {
    log "writing echo, driver and rs configs to $STEER_DIR"
    write_file "$STEER_DIR/xrs-steer-echo.py" "$ECHO_PY"
    write_file "$STEER_DIR/xrs-steer-driver.py" "$DRIVER_PY"
    write_file "$STEER_DIR/xrs-steer-tproxy.json" "$RS_TPROXY_JSON"
    write_file "$STEER_DIR/xrs-steer-redirect.json" "$RS_REDIRECT_JSON"
    log "starting destination echo + two rs instances in their namespaces"
    if [ "$DRY" = 1 ]; then
        printf '    [dry-run] ip netns exec %s python3 %s >>%s 2>&1 &\n' \
            "$NS_DEST" "$STEER_DIR/xrs-steer-echo.py" "$STEER_DIR/xrs-steer-echo.log"
        printf '    [dry-run] ip netns exec %s %s -c %s run >>%s 2>&1 &\n' \
            "$NS_GW" "$BIN" "$STEER_DIR/xrs-steer-tproxy.json" "$STEER_DIR/xrs-steer-tproxy.log"
        printf '    [dry-run] ip netns exec %s %s -c %s run >>%s 2>&1 &\n' \
            "$NS_GW" "$BIN" "$STEER_DIR/xrs-steer-redirect.json" "$STEER_DIR/xrs-steer-redirect.log"
        return 0
    fi
    BACKENDS_STARTED=1
    ip netns exec "$NS_DEST" python3 "$STEER_DIR/xrs-steer-echo.py" \
        >>"$STEER_DIR/xrs-steer-echo.log" 2>&1 &
    ip netns exec "$NS_GW" "$BIN" -c "$STEER_DIR/xrs-steer-tproxy.json" run \
        >>"$STEER_DIR/xrs-steer-tproxy.log" 2>&1 &
    ip netns exec "$NS_GW" "$BIN" -c "$STEER_DIR/xrs-steer-redirect.json" run \
        >>"$STEER_DIR/xrs-steer-redirect.log" 2>&1 &
}

wait_ready() {
    if [ "$DRY" = 1 ]; then
        printf '    [dry-run] wait for 127.0.0.1:{%s,%s,%s} in %s (timeout 15s)\n' \
            "$PORT_TPROXY_V4" "$PORT_TPROXY_V6" "$PORT_REDIRECT" "$NS_GW"
        return 0
    fi
    log "waiting for rs listeners inside $NS_GW"
    local i=0
    while [ "$i" -lt 75 ]; do
        if ip netns exec "$NS_GW" python3 -c "
import socket, sys
def ready(p):
    try:
        socket.create_connection(('127.0.0.1', p), 1).close()
        return True
    except OSError:
        return False
sys.exit(0 if all(ready(p) for p in ($PORT_TPROXY_V4, $PORT_TPROXY_V6, $PORT_REDIRECT)) else 1)
" 2>/dev/null; then
            log "backends ready"
            return 0
        fi
        sleep 0.2
        i=$((i + 1))
    done
    die "rs listeners did not come up (see $STEER_DIR/xrs-steer-*.log)"
}

cmd_verify() {
    if [ "$DRY" != 1 ]; then
        [ -n "$STEER_DIR" ] && [ -d "$STEER_DIR" ] || die "no steering workdir (run setup or all first)"
        ip netns list 2>/dev/null | grep -qw "$NS_CLIENT" || die "namespace $NS_CLIENT missing (run setup first)"
    fi
    write_file "$STEER_DIR/xrs-steer-driver.py" "$DRIVER_PY"
    log "verifying six arms from $NS_CLIENT"
    if [ "$DRY" = 1 ]; then
        printf '    [dry-run] ip netns exec %s python3 %s\n' "$NS_CLIENT" "$STEER_DIR/xrs-steer-driver.py"
        printf '    [dry-run] expected: six "ARM <name>: PASS" lines, then "VERIFICATION: PASS"\n'
        return 0
    fi
    ip netns exec "$NS_CLIENT" python3 "$STEER_DIR/xrs-steer-driver.py"
}

cmd_dry_run() {
    DRY=1
    cat <<'INTRO'
[dry-run] plan for the real transparent-network steering verification
(nothing below is executed or created)

topology (throwaway namespaces, zero host-network residue):

  client ns (10.77.0.1, fd00:77::1)
     | veth xrs-c2g-c <-> xrs-c2g-g
     v
  gateway ns (10.77.0.2, fd00:77::2 | 198.18.0.1, fd00:78::1)
     | xun tproxy inbounds :12345 (v4 tcp+udp), :12346 (v6 tcp+udp)
     | xun redirect inbound :12347 (v4 tcp)
     | TPROXY / REDIRECT / forward-guard rules installed in THIS ns only
     | ip rule fwmark 1 -> table 100 (local default dev lo), v4 + v6
     v veth xrs-g2d-g <-> xrs-g2d-d
  destination ns (198.18.0.10, fd00:78::10)
     python3 echo: tcp 80 / 8080 / 9999 + udp 80, both families

arms (driven by python3 in the client namespace):
  tproxy-v4-tcp    -> 198.18.0.10:80        TPROXY :12345
  tproxy-v4-udp    -> 198.18.0.10:80/udp    TPROXY :12345
                    (connected socket: reply source must be the original
                     destination = FakeUDP identity proof)
  tproxy-v6-tcp    -> [fd00:78::10]:80      TPROXY :12346
  tproxy-v6-udp    -> [fd00:78::10]:80/udp  TPROXY :12346
  redirect-v4-tcp  -> 198.18.0.10:8080      REDIRECT :12347
  control-v4-tcp   -> 198.18.0.10:9999      no steering, forwarded directly

The forward guard drops client traffic to every destination port except
9999, so steered arms cannot pass via the direct path; the control arm
proves the forwarding plane is healthy. The gateway does not own
198.18.0.10, so the rs loopback guard cannot misfire.

cleanup: kill backends, then delete the three namespaces (all rules live in
the gateway namespace and die with it).
INTRO
    check_deps
    ensure_steer_dir
    build_topology
    cmd_verify
    printf '[dry-run] end of plan\n'
}

[[ ${BASH_SOURCE[0]} == "$0" ]] || return 0

while [ $# -gt 0 ]; do
    case "$1" in
    --tool)
        [ $# -ge 2 ] || die "--tool needs a value (nft|iptables)"
        TOOL=$2
        shift 2
        ;;
    --tool=*)
        TOOL=${1#*=}
        shift
        ;;
    setup | verify | cleanup | all | dry-run)
        CMD=$1
        shift
        ;;
    -h | --help)
        usage
        exit 0
        ;;
    *)
        die "unknown argument: $1 (see --help)"
        ;;
    esac
done
[ -n "$CMD" ] || {
    usage
    exit 1
}
case "$TOOL" in
nft | iptables) ;;
*) die "--tool must be nft or iptables" ;;
esac

case "$CMD" in
setup | all) with_environment "$CMD" ;;
verify) resume_environment; cmd_verify ;;
cleanup) resume_environment; cleanup_now ;;
dry-run) cmd_dry_run ;;
esac
