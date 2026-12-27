#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

scenario() {
    local mode=$1 failure=$2 expected=$3 output rc=0
    output=$(bash -c '
        source scripts/tproxy-steering.sh
        check_deps() { :; }
        ensure_steer_dir() { STEER_DIR="/mock/work dir"; }
        build_topology() { echo build; if [[ $failure == build ]]; then return 7; fi; }
        cmd_verify() { echo verify; if [[ $failure == verify ]]; then return 8; fi; }
        write_file() { echo "ready $1"; }
        mv() { :; }
        cleanup_now() { echo cleanup; [[ $failure != cleanup ]]; }
        failure=$2
        with_environment "$1"
    ' steering "$mode" "$failure") || rc=$?
    [[ $rc == "$expected" ]] || { echo "unexpected exit $rc: $output" >&2; exit 1; }
    if [[ $failure == build ]]; then
        [[ $output == $'build\ncleanup' ]]
    elif [[ $mode == all ]]; then
        [[ $output == $'build\nverify\ncleanup' ]]
    else
        [[ $output == *'ready /mock/work dir/.xrs-steer-ready'* ]]
        [[ $output == *'XRS_STEER_DIR=/mock/work\ dir steering verify'* ]]
        [[ $output == *'XRS_STEER_DIR=/mock/work\ dir steering cleanup' ]]
    fi
}

scenario setup none 0
scenario setup build 7
scenario all none 0
scenario all build 7
scenario all verify 8
scenario all cleanup 1

if bash -c 'source scripts/tproxy-steering.sh; STEER_DIR=; resume_environment' 2>/dev/null; then
    exit 1
fi

partial=$(bash -c '
    source scripts/tproxy-steering.sh
    check_deps() { :; }
    ensure_steer_dir() { :; }
    run() { [[ $* == "ip netns add $NS_CLIENT" ]]; }
    namespace_id() { echo 4:1; }
    cleanup_now() { echo "owned: ${OWNED_NS[*]} backends: $BACKENDS_STARTED"; }
    with_environment setup
') && exit 1
[[ $partial == *"owned: xrs-steer-client backends: 0" ]]

unverified=$(bash -c '
    source scripts/tproxy-steering.sh
    check_deps() { :; }
    ensure_steer_dir() { STEER_DIR=/mock/steering; }
    run() { :; }
    namespace_id() { return 1; }
    ip() { echo "unexpected delete"; }
    rm() { echo "unexpected delete"; }
    rmdir() { echo "unexpected delete"; }
    write_file() { echo "$1 $2"; }
    mv() { :; }
    with_environment setup
' 2>&1) && exit 1
[[ $unverified == *".xrs-steer-ready.tmp unverified:xrs-steer-client 0 "* && $unverified == *"cleanup incomplete"* ]]
[[ $unverified != *"cleanup done"* && $unverified != *"unexpected delete"* ]]

(
    source scripts/tproxy-steering.sh
    STEER_DIR=/mock/steering
    UNVERIFIED_NS=$NS_CLIENT
    write_file() { return 1; }
    result=$(cleanup_now 2>&1) && exit 1
    [[ $result == *"inspect manually:"*"$NS_CLIENT"* && $result != *"retry:"* ]]
    check_environment_tools() { :; }
    use_steer_dir() { :; }
    CMD=cleanup
    read_environment() { echo "unverified:$NS_CLIENT 0 "; }
    result=$(resume_environment 2>&1) && exit 1
    [[ $result == *"resolve namespace $NS_CLIENT manually"* ]]
)

(
    source scripts/tproxy-steering.sh
    STEER_DIR=/mock/steering
    check_root() { :; }
    check_dep() { :; }
    use_steer_dir() { :; }
    saved='ready 1 4:1 4:2 4:3'
    read_environment() { printf '%s\n' "$saved"; }
    write_file() { saved=$2; }
    mv() { :; }
    gateway=4:9
    namespace_id() {
        case "$1" in
        "$NS_CLIENT") echo 4:1 ;;
        "$NS_GW") echo "$gateway" ;;
        "$NS_DEST") echo 4:3 ;;
        *) return 1 ;;
        esac
    }
    events=
    pkill() { events+="kill"; }
    pgrep() { return "$probe"; }
    ip() {
        [[ $1 == netns && $2 == del ]] || exit 1
        if [[ $3 == "$fail_delete" ]]; then return 1; fi
        events+=" $3"
    }
    rm() { events+=" rm"; }
    rmdir() { events+=" rmdir"; [[ $dir_busy == no ]]; }
    probe=1
    fail_delete=
    dir_busy=no
    CMD=verify
    if (resume_environment) 2>/dev/null; then exit 1; fi
    CMD=cleanup
    if (resume_environment) 2>/dev/null; then exit 1; fi
    if (saved='ready 1' resume_environment) 2>/dev/null; then exit 1; fi
    gateway=4:2
    resume_environment
    gateway=4:9
    if cleanup_now 2>/dev/null; then exit 1; fi
    [[ -z $events && $saved == 'cleanup 1 4:1 4:2 4:3' ]]

    gateway=4:2
    probe=2
    resume_environment
    if cleanup_now 2>/dev/null; then exit 1; fi
    [[ $events == kill && $saved == 'cleanup 1 4:1 4:2 4:3' ]]

    probe=1
    fail_delete=$NS_GW
    resume_environment
    if cleanup_now 2>/dev/null; then exit 1; fi
    [[ $events == "killkill $NS_DEST" && $saved == 'cleanup 0 4:1 4:2' ]]

    fail_delete=
    dir_busy=yes
    resume_environment
    if cleanup_now 2>/dev/null; then exit 1; fi
    [[ $events == "killkill $NS_DEST $NS_GW $NS_CLIENT rm rm rmdir" && $saved == 'cleanup 0 '* ]]

    events=
    dir_busy=no
    resume_environment
    cleanup_now >/dev/null
    [[ $events == ' rm rm rmdir' ]]
)

for tool in nft iptables; do
    plan=$(XRS_STEER_DIR='' bash scripts/tproxy-steering.sh --tool "$tool" dry-run)
    [[ $plan == *"ip -n xrs-steer-client link add xrs-c2g-c type veth peer name xrs-c2g-g netns xrs-steer-gw"* ]]
    [[ $plan == *"ip -n xrs-steer-gw link add xrs-g2d-g type veth peer name xrs-g2d-d netns xrs-steer-dest"* ]]
    [[ $plan == *"VERIFICATION: PASS"* && $plan != *"cleanup done"* ]]
done
