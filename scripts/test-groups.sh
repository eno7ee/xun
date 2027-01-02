#!/usr/bin/env sh
# Shared test-group definitions for local checks and CI jobs.
#
# Source this file; do not execute it:
#   . scripts/test-groups.sh
#
# Keeping the gate expressions here makes local and CI runs byte-identical.
# Duplicating them across scripts and workflow steps invites silent drift.

# Fast lane: xray-bin's heavy e2e/interop suite runs in its own layer, and the
# one interop test that needs a local peer binary is filtered out explicitly.
FAST_CRATE_EXCLUDE='xray-bin'
FAST_FILTER='not test(test_xray_rs_client)'

# Pinned xray-core used by interop/e2e tests. Source this file after cd to
# the repository root: the tests spawn the binary from their own cwd, so the
# exported path must be absolute or a relative override silently 404s.
REPO_ROOT="$(pwd)"
XRAY_CORE_BIN="${XRAY_CORE_BIN:-${REPO_ROOT}/xray-core-bin/xray}"
case "$XRAY_CORE_BIN" in
  /*) ;;
  *) XRAY_CORE_BIN="${REPO_ROOT}/${XRAY_CORE_BIN}" ;;
esac

XRAY_BIN="${XRAY_BIN:-$XRAY_CORE_BIN}"
case "$XRAY_BIN" in
  /*) ;;
  *) XRAY_BIN="${REPO_ROOT}/${XRAY_BIN}" ;;
esac
export FAST_CRATE_EXCLUDE FAST_FILTER XRAY_CORE_BIN XRAY_BIN

# Run a nextest command unchanged unless verify.sh requested a results artifact,
# in which case nextest emits its machine-readable stream to a fragment file.
nextest_run_capture() {
  if [ -n "${VERIFY_RESULTS_DIR:-}" ] && [ -d "$VERIFY_RESULTS_DIR" ]; then
    nextest_fragment_seq=$(( ${VERIFY_NEXTEST_FRAGMENT_SEQ:-0} + 1 ))
    VERIFY_NEXTEST_FRAGMENT_SEQ="$nextest_fragment_seq"
    fragment="${VERIFY_RESULTS_DIR}/nextest-$$-${nextest_fragment_seq}.jsonl"
    NEXTEST_EXPERIMENTAL_LIBTEST_JSON=1 cargo nextest run --message-format libtest-json-plus "$@" > "$fragment"
  elif [ "${count_nextest:-0}" = 1 ]; then
    nextest_rc=0
    counts=$(python3 scripts/verify-local.py nextest "$@") || nextest_rc=$?
    test_counts="${test_counts:-}${counts:-null}
"
    return "$nextest_rc"
  else
    cargo nextest run "$@"
  fi
}

# The fast-lane test commands live here so local runs and every CI platform
# invoke one definition instead of copying them into workflow steps.
run_nextest_fast() {
  nextest_run_capture --locked --no-fail-fast --workspace \
    --exclude "$FAST_CRATE_EXCLUDE" -E "$FAST_FILTER" || return 1
  run_nextest_fast_crate "$FAST_CRATE_EXCLUDE" || return 1
}

run_nextest_fast_crate() {
  fast_crate="$1"
  if [ "$fast_crate" = "$FAST_CRATE_EXCLUDE" ]; then
    nextest_run_capture --locked --no-tests=warn -p "$fast_crate" --bin xun \
      --test branding --test generation --test inspection --test cli_management \
      --test status --test doctor --test udp_datagram --test reality_routes || return 1
    if [ "$(uname -s)" = Linux ]; then
      run_nextest_stress_soak || return 1
    fi
  else
    nextest_run_capture --locked --no-fail-fast -p "$fast_crate" -E "$FAST_FILTER"
  fi
}

run_nextest_stress_soak() {
  nextest_run_capture --locked -p xray-bin --test stress_soak --no-tests=fail
}

run_nextest_quick() {
  nextest_run_capture --locked -p xray-transport --lib -E 'test(soak_idle_)' \
    --no-tests=fail || return 1
  run_nextest_stress_soak
}

run_soak_long() {
  soak_secs="$1"
  if [ "$(uname -s)" != Linux ]; then
    echo "soak_long_run requires Linux" >&2
    return 1
  fi
  CARGO_ENCODED_RUSTFLAGS=""
  export CARGO_ENCODED_RUSTFLAGS
  SOAK_SECS="$soak_secs" cargo nextest run --locked --release -p xray-bin \
    --test stress_soak -E 'test(=soak_long_run)' --run-ignored only \
    --no-capture --no-tests=fail
}

run_nextest_linux_standalone() {
  cargo nextest run --locked --no-fail-fast -p xray-bin \
    --test shutdown_signals --test xhttp_shutdown --test dns_hijack_e2e --test mux_interop \
    --test xudp_interop \
    -E 'binary(=shutdown_signals) or binary(=xhttp_shutdown)
        or test(=udp_hijack_answers_locally_and_unrouted_names_still_answer)
        or test(=udp_matrix_drop_direct_and_return)
        or test(=tcp_matrix_hijack_drop_return_direct)
        or test(=echo_throughput_counts_bits_in_both_directions)
        or test(=xray_rs_vision_xudp_loopback)'
}

run_script_tests() {
  python3 scripts/test-verify-local.py || return 1
  python3 scripts/test-verify-matrix.py || return 1
  python3 scripts/test-results-mapping.py || return 1
  scripts/test-tproxy-steering.sh || return 1
  scripts/test-pre-push.sh || return 1
  scripts/test-release.sh || return 1
  python3 scripts/test-release-candidate.py || return 1
}

run_compose_config() {
  docker compose -f compose.yaml config --quiet
}
