#!/usr/bin/env bash
set -eu
root=$(cd "$(dirname "$0")/../.." && pwd)
out=$(mktemp -d "${TMPDIR:-/tmp}/inbound-tlc.XXXXXXXX")
echo "TLC logs: $out"
cd "$out"
check() {
    module=$1
    variant=$2
    expected=$3
    name=$module$variant
    rc=0
    java -Djava.io.tmpdir="$out" -XX:+UseParallelGC -cp "$root/tla/tools/tla2tools.jar" tlc2.TLC \
        -workers 1 -fp 0 -metadir "$out/$name" -config "$root/tla/inbound/$name.cfg" \
        "$root/tla/inbound/$module.tla" >"$name.log" 2>&1 || rc=$?
    echo "$name exit=$rc"
    grep -E 'states generated|^Error:|Model checking completed' "$name.log" || true
    if [[ -z $variant ]]; then
        [[ $rc == 0 ]]
        grep -q 'Model checking completed. No error has been found.' "$name.log"
    else
        [[ $rc == 12 ]]
        grep -Fq "Invariant $expected is violated" "$name.log"
    fi
}
for model in ConnectGate HttpForward UdpAssociate; do
    check "$model" '' ''
done
check ConnectGate BrokenLate ReplyBeforeProbe
check ConnectGate BrokenDouble SingleReply
check ConnectGate BrokenDrop ExactRelay
check ConnectGate BrokenIgnore CorrectRoute
check HttpForward BrokenTunnel BodyBoundary
check HttpForward BrokenChunk BodyBoundary
check HttpForward BrokenHeader Framing
check HttpForward BrokenQuery OriginForm
check UdpAssociate BrokenIPv4 ReachableRelay
check UdpAssociate BrokenWildcard ReachableRelay
check UdpAssociate BrokenCross ReachableRelay
