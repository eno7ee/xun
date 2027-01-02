#!/usr/bin/env sh
# Single verification entry point for agents and CI.
#
# Profiles answer one question each, so the inner loop stays fast while the
# heavy and release layers remain explicit and machine-readable.
set -eu
cd "$(dirname "$0")/.."
unset VERIFY_RESULTS_DIR
. scripts/test-groups.sh

profile_slug() {
  printf '%s' "$1" | tr '-' '_'
}

profile_upper() {
  profile_slug "$1" | tr '[:lower:]' '[:upper:]'
}

is_local_soak_profile() {
  case "$1" in
    quick|soak|soak-release) return 0 ;;
    *) return 1 ;;
  esac
}

is_standalone_profile() {
  case "$1" in
    container|musl) return 0 ;;
  esac
  is_local_soak_profile "$1"
}

PROFILE=fast
JSON=0
PRE_JSON=0
MATRIX=0
CRATE=""
TAG=""
TAG_SET=0
ASSETS_DIR=""
ASSETS_SET=0
RESULTS=""
RESULTS_SET=0
DOCTOR=0
REUSE=0
LIST=0

for arg in "$@"; do
  [ "$arg" = --json ] && PRE_JSON=1
  [ "$arg" = --matrix ] && MATRIX=1
done
started=0
if [ "$PRE_JSON" = 1 ] && command -v python3 >/dev/null 2>&1; then
  started=$(python3 -c 'import time; print(time.monotonic_ns())')
fi

usage() {
  cat <<'EOF'
Usage: scripts/verify.sh [--profile=fast|ci|full|perf|release|release-preflight|container|musl|quick|soak|soak-release] [--json] [--list]
                         [--crate=<name>] [--tag=<tag>] [--assets-dir=<dir>] [--reuse-fast]
                         [--results=<file>]
       scripts/verify.sh --doctor [--profile=<name>] [--json]
       scripts/verify.sh --matrix [--results=<file>] [--json]

  fast     hygiene (ratchet/smells/revision records/doc refs) + fmt + clippy/rustdoc -D warnings + fuzz harness check + nextest fast lane
  ci       local Linux extended gate: fast + script tests + standalone tests + compose config
  full     fast + scripts/check-interop.sh --on-missing-asset=fail (pinned version from docs/06-compatibility.md)
  perf     fast + resource gates (integer e2e assertions; missing assets skip the layer)
  release  full + preflight + 330 s soak + release build and --version check (requires --tag)
  musl     native static build, version check and transport and local proxy tests
  container  native Linux release build, image and Compose smoke test (requires Docker)
  release-preflight  release preflight + release build and --version check (requires --tag)
  quick    Linux-only local soak invariants: relay idle virtual-clock tests + stress_soak non-ignored tests
  soak     Linux-only local 75 s soak_long_run
  soak-release  Linux-only local 330 s soak_long_run (same function as release; no tag or receipt)

  --crate=<name>     narrow the fast lane to one workspace crate (fast profile only)
  --doctor           check local tools and assets for a profile (default fast); no gates
  --reuse-fast       local workspace fast only: record/reuse matching PASS for 15 min
                     (Git worktree + tools + environment; not CI or release evidence)
  --results=<file>   with --profile=full: require a machine-readable test report
                     with --matrix: join matrix rows against a results artifact
  --matrix           print compatibility matrix derived from docs/06-compatibility.md §4 (static coverage, no test run)
  --json             write only the JSON summary to stdout; send progress to stderr
                     tests counts fast or quick nextest summaries; null if unavailable
  --list             print layer -> command -> asset contract, then exit
EOF
}

emit_error() {
  layer="$1"
  step="$2"
  code="$3"
  detail="$4"
  if [ "$PRE_JSON" -eq 1 ] && command -v python3 >/dev/null 2>&1; then
    python3 - "$PROFILE" "$layer" "$step" "$code" "$detail" "$CRATE" "$started" <<'PY'
import json
import sys
import time

profile, layer, step, code, detail, crate, started = sys.argv[1:]
report = {
    "schema_version": 1,
    "scope": "crate" if crate else "workspace",
    "crate": crate or None,
    "duration_ms": (time.monotonic_ns() - int(started)) // 1_000_000,
    "tests": None,
    "profile": profile,
    "fast": "NOT-RUN",
    "perf": "NOT-RUN",
    "interop": "NOT-RUN",
    "release_preflight": "NOT-RUN",
    "status": "FAIL",
    "detail": detail,
    "failed_layer": layer,
    "failed_step": step,
    "error_code": code,
}
if profile in ("container", "musl", "quick", "soak", "soak-release"):
    report[profile] = "FAIL" if layer == profile else "NOT-RUN"
if profile == "ci":
    report["ci"] = "FAIL" if layer == "ci" else "NOT-RUN"
if layer == "interop":
    report["interop"] = "FAIL"
print(json.dumps(report, ensure_ascii=False))
PY
    echo "$detail" >&2
    exit 1
  fi
  echo "$detail" >&2
  usage >&2
  exit 1
}

emit_matrix_error() {
  step="$1"
  code="$2"
  detail="$3"
  if [ "$PRE_JSON" -eq 1 ] && command -v python3 >/dev/null 2>&1; then
    python3 - "$step" "$code" "$detail" <<'PY'
import json
import sys

step, code, detail = sys.argv[1:]
print(json.dumps({
    "schema_version": 1,
    "matrix": "compatibility",
    "execution": "none",
    "status": "FAIL",
    "detail": detail,
    "failed_layer": "matrix",
    "failed_step": step,
    "error_code": code,
}, ensure_ascii=False))
PY
  fi
  echo "$detail" >&2
  exit 1
}

if [ "$MATRIX" -eq 1 ]; then
  matrix_json=0
  matrix_seen=0
  matrix_results=""
  matrix_results_set=0
  for arg in "$@"; do
    case "$arg" in
      --matrix)
        [ "$matrix_seen" -eq 0 ] || emit_matrix_error parse_arguments DUPLICATE_MATRIX "--matrix specified more than once"
        matrix_seen=1
        ;;
      --json) matrix_json=$((matrix_json + 1)) ;;
      --results=*)
        matrix_results_set=1
        matrix_results="${arg#*=}"
        ;;
      *)
        emit_matrix_error parse_arguments MATRIX_ARGUMENT_CONFLICT "--matrix is a separate read-only mode; invalid argument: $arg"
        ;;
    esac
  done
  if [ "$matrix_results_set" -eq 1 ] && [ -z "$matrix_results" ]; then
    emit_matrix_error parse_arguments INVALID_RESULTS_PATH "--results requires a file path"
  fi
  if [ "$matrix_json" -gt 1 ]; then
    emit_matrix_error parse_arguments DUPLICATE_JSON "--json specified more than once"
  fi
  command -v python3 >/dev/null || { echo "matrix requires python3" >&2; exit 1; }
  if [ "$matrix_results_set" -eq 1 ]; then
    if [ "$matrix_json" -eq 1 ]; then
      exec python3 scripts/verify-matrix.py --json --results="$matrix_results"
    fi
    exec python3 scripts/verify-matrix.py --results="$matrix_results"
  fi
  if [ "$matrix_json" -eq 1 ]; then
    exec python3 scripts/verify-matrix.py --json
  fi
  exec python3 scripts/verify-matrix.py
fi

while [ $# -gt 0 ]; do
  case "$1" in
    --profile=*) PROFILE="${1#*=}" ;;
    --crate=) emit_error arguments validate_crate INVALID_CRATE "--crate requires a crate name" ;;
    --crate=*) CRATE="${1#*=}" ;;
    --tag=*) TAG="${1#*=}"; TAG_SET=1 ;;
    --assets-dir=*) ASSETS_DIR="${1#*=}"; ASSETS_SET=1 ;;
    --results=*) RESULTS_SET=1; RESULTS="${1#*=}" ;;
    --json) JSON=1 ;;
    --doctor) DOCTOR=1 ;;
    --reuse-fast) REUSE=1 ;;
    --list) LIST=1 ;;
    -h|--help) usage; exit 0 ;;
    *) emit_error arguments parse_arguments UNKNOWN_ARGUMENT "unknown argument: $1" ;;
  esac
  shift
done

if [ "$LIST" -eq 1 ]; then
  cat <<'EOF'
layer   command                                                    asset / policy
doctor  scripts/verify.sh --doctor [--profile=<name>] [--json]     profile tools and assets
reuse   scripts/verify.sh --profile=fast --reuse-fast              opt-in local fast workspace only, 15 min
fast    scripts/verify.sh --profile=fast                          none
ci      scripts/verify.sh --profile=ci                            Linux + python3 + Docker Compose; missing tools fail
full    fast + scripts/check-interop.sh --on-missing-asset=fail    pinned version in docs/06-compatibility.md; VERSION.txt and binary must match
perf    fast + resource gate e2e (stress/soak/fault/dhat/udp/dns/mux)  geo assets + pinned xray-core (skip, not fail)
release full + 330 s soak + preflight + release build + --version    tag + optional --assets-dir
musl    scripts/verify.sh --profile=musl                          Linux amd64/arm64 + matching Rust musl target, C toolchain, nextest, readelf, jq; missing tools fail
container scripts/verify.sh --profile=container                     Linux amd64/arm64 + Docker Buildx, Compose, jq; missing tools fail
release-preflight preflight + release build + --version              tag
quick   scripts/verify.sh --profile=quick                         Linux only; relay idle virtual-clock tests + stress_soak non-ignored tests; no real load
soak    scripts/verify.sh --profile=soak                          Linux only; 75 s soak_long_run
soak-release scripts/verify.sh --profile=soak-release             Linux only; 330 s soak_long_run; no tag or receipt
matrix  scripts/verify.sh --matrix [--results=<file>] [--json]     docs/06-compatibility.md §4 + pinned version (static coverage or results join)
EOF
  exit 0
fi

case "$PROFILE" in
  fast|ci|full|perf|release|release-preflight|container|musl|quick|soak|soak-release) ;;
  *) emit_error arguments validate_profile INVALID_PROFILE "invalid --profile: $PROFILE" ;;
esac

if [ -n "$CRATE" ] && [ "$PROFILE" != fast ]; then
  emit_error arguments validate_crate CRATE_REQUIRES_FAST "--crate is only supported with --profile=fast"
fi

if [ "$RESULTS_SET" -eq 1 ] && [ -z "$RESULTS" ]; then
  emit_error arguments validate_results INVALID_RESULTS_PATH "--results requires a file path"
fi

if [ "$RESULTS_SET" -eq 1 ] && [ "$PROFILE" != full ]; then
  emit_error arguments validate_results RESULTS_REQUIRE_FULL "--results is only supported with --profile=full"
fi

if [ "$RESULTS_SET" -eq 1 ]; then
  if ! results_error="$(python3 scripts/verify-results.py check-path --root "$(pwd)" --results "$RESULTS" 2>&1)"; then
    emit_error arguments validate_results_path INVALID_RESULTS_PATH "${results_error:-invalid --results path}"
  fi
fi

if is_local_soak_profile "$PROFILE" && { [ "$TAG_SET" -eq 1 ] || [ "$ASSETS_SET" -eq 1 ]; }; then
  emit_error arguments validate_mode MODE_CONFLICT "--profile=$PROFILE does not accept --tag or --assets-dir"
fi

if [ "$DOCTOR" = 1 ] || [ "$REUSE" = 1 ]; then
  if { [ "$REUSE" = 1 ] && [ "$PROFILE" != fast ]; } || [ -n "$CRATE$TAG$ASSETS_DIR" ] || [ "$RESULTS_SET" = 1 ] || [ "$DOCTOR" = "$REUSE" ]; then
    emit_error arguments validate_mode MODE_CONFLICT "use --doctor with a profile or --reuse-fast with workspace fast only"
  fi
  if [ "$DOCTOR" = 1 ]; then
    command -v python3 >/dev/null || { echo "doctor requires python3" >&2; exit 1; }
    exec python3 scripts/verify-local.py doctor "$JSON" "$PROFILE" "$started"
  fi
  if [ -n "${CI:-}${GITHUB_ACTIONS:-}" ]; then
    emit_error arguments validate_reuse REUSE_NOT_LOCAL "--reuse-fast is local only"
  fi
fi

if [ -n "$CRATE" ]; then
  if crate_error=$(python3 scripts/verify-local.py crate "$CRATE"); then
    :
  elif [ "$?" = 2 ]; then
    emit_error arguments validate_crate UNKNOWN_CRATE "$crate_error"
  else
    emit_error fast metadata METADATA_FAILED "$crate_error"
  fi
fi

if [ "$PROFILE" = ci ] && [ "$(uname -s)" != Linux ]; then
  emit_error ci platform CI_REQUIRES_LINUX "ci verification requires Linux"
fi
if [ "$PROFILE" = ci ] && ! docker compose version >/dev/null 2>&1; then
  emit_error ci compose_version COMPOSE_UNAVAILABLE "Install Docker Compose and check 'docker compose version'"
fi

if is_local_soak_profile "$PROFILE" && [ "$(uname -s)" != Linux ]; then
  emit_error "$PROFILE" platform "$(profile_upper "$PROFILE")_REQUIRES_LINUX" \
    "$PROFILE verification requires Linux"
fi

if [ -z "${CI:-}" ] && [ "$(git config --get core.hooksPath || true)" != ".githooks" ]; then
  echo "hint: run scripts/setup-hooks.sh to install local git hooks" >&2
fi

if { [ "$PROFILE" = release ] || [ "$PROFILE" = release-preflight ]; } && [ -z "$TAG" ]; then
  emit_error arguments validate_tag MISSING_TAG "release profile requires --tag=<tag>"
fi

if [ "$PROFILE" = release ] || [ "$PROFILE" = release-preflight ]; then
  CARGO_ENCODED_RUSTFLAGS=""
  export CARGO_ENCODED_RUSTFLAGS
fi

run_pinned_preflight() {
  pf_rc=0
  pf_tsv="$(python3 scripts/verify-pinned.py --root "$(pwd)" \
    --xray-core-bin "${XRAY_CORE_BIN:-}" --xray-bin "${XRAY_BIN:-}" \
    --on-missing-asset fail --format tsv)" || pf_rc=$?
  pf_status=FAIL
  pf_code=PINNED_PREFLIGHT_FAILED
  pf_pinned=unknown
  pf_local=unknown
  pf_actual=unknown
  pf_detail="pinned xray-core precondition failed"
  if [ -n "$pf_tsv" ]; then
    IFS="$(printf '\t')" read -r pf_status pf_code pf_pinned pf_local pf_actual pf_detail <<EOF
$pf_tsv
EOF
  fi
  if [ "$pf_status" != PASS ]; then
    case "$pf_code" in
      EXTERNAL_REALITY_SERVER|XRAY_BIN_MISMATCH)
        emit_error arguments validate_pinned_env "$pf_code" "$pf_detail"
        ;;
      *)
        emit_error interop asset_check "${pf_code:-PINNED_PREFLIGHT_FAILED}" \
          "${pf_detail:-pinned xray-core precondition failed}"
        ;;
    esac
  fi
}

if [ "$PROFILE" = full ] || [ "$PROFILE" = release ]; then
  run_pinned_preflight
fi

if [ "$PROFILE" = release ]; then
  if ! release_start_head="$(git rev-parse --verify HEAD)" ||
     ! release_status="$(git status --porcelain --untracked-files=normal)" ||
     [ -n "$release_status" ]; then
    emit_error release workspace RELEASE_WORKSPACE_INVALID "release requires a clean Git checkout"
  fi
fi

RESULTS_TMP=""
if [ "$RESULTS_SET" -eq 1 ]; then
  RESULTS_TMP="$(mktemp -d "${TMPDIR:-/tmp}/xun-verify-results.XXXXXX" 2>/dev/null || true)"
  if [ -z "$RESULTS_TMP" ]; then
    emit_error results prepare_results RESULTS_WORKSPACE_UNAVAILABLE "could not create results workspace"
  fi
  trap 'if [ -n "${RESULTS_TMP:-}" ]; then rm -rf "$RESULTS_TMP"; fi; unset VERIFY_RESULTS_DIR VERIFY_NEXTEST_FRAGMENT_SEQ' EXIT
  VERIFY_RESULTS_DIR="$RESULTS_TMP/fragments"
  if ! mkdir -p "$VERIFY_RESULTS_DIR" 2>/dev/null; then
    emit_error results prepare_results RESULTS_WORKSPACE_UNAVAILABLE "could not create results workspace"
  fi
  export VERIFY_RESULTS_DIR
  if ! python3 scripts/verify-results.py snapshot --root "$(pwd)" --results "$RESULTS" \
      --xray-core-bin "${XRAY_CORE_BIN:-}" --results-temp "$RESULTS_TMP" \
      > "$RESULTS_TMP/initial.json" 2>"$RESULTS_TMP/initial.err"; then
    snapshot_error="$(cat "$RESULTS_TMP/initial.err" 2>/dev/null || true)"
    emit_error results snapshot_metadata RESULTS_METADATA_FAILED "${snapshot_error:-could not snapshot repository metadata}"
  fi
fi

FAILED_LAYER=""
FAILED_STEP=""
ERROR_CODE=""
set_failure() {
  if [ -z "$FAILED_LAYER" ]; then
    FAILED_LAYER="$1"
    FAILED_STEP="$2"
    ERROR_CODE="$3"
  fi
}

run_fuzz_check() {
  cargo check --locked --manifest-path fuzz/Cargo.toml --bins
}

# Every step needs an explicit status check: errexit is disabled inside a
# function invoked as an `if` condition, so a failed step would otherwise be
# masked by the next one.
run_fast() {
  # One process reads each tree once: comment ratchet and smells share the
  # source parse, and the doc policy, link and section checks share one
  # markdown read. Shadow context stays gone.
  if ! python3 scripts/check-hygiene.py; then
    set_failure fast hygiene HYGIENE_FAILED
    return 1
  fi
  if ! cargo fmt --all -- --check; then
    set_failure fast fmt FMT_FAILED
    return 1
  fi
  if [ -n "$CRATE" ]; then
    if ! cargo clippy --locked -p "$CRATE" --all-targets -- -D warnings; then
      set_failure fast clippy CLIPPY_FAILED
      return 1
    fi
    if ! run_fuzz_check; then
      set_failure fast fuzz_harness FUZZ_HARNESS_FAILED
      return 1
    fi
    if ! RUSTDOCFLAGS="-D warnings" cargo doc --no-deps -p "$CRATE"; then
      set_failure fast rustdoc RUSTDOC_FAILED
      return 1
    fi
    if ! run_nextest_fast_crate "$CRATE"; then
      set_failure fast nextest_crate TESTS_FAILED
      return 1
    fi
  else
    if ! cargo clippy --locked --workspace --all-targets -- -D warnings; then
      set_failure fast clippy CLIPPY_FAILED
      return 1
    fi
    if ! run_fuzz_check; then
      set_failure fast fuzz_harness FUZZ_HARNESS_FAILED
      return 1
    fi
    if ! RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --workspace; then
      set_failure fast rustdoc RUSTDOC_FAILED
      return 1
    fi
    if ! run_nextest_fast; then
      set_failure fast nextest_fast TESTS_FAILED
      return 1
    fi
  fi
}

run_ci() {
  if [ "$(uname -s)" != Linux ]; then
    echo "ci verification requires Linux" >&2
    set_failure ci platform CI_REQUIRES_LINUX
    return 1
  fi
  if ! run_script_tests; then
    set_failure ci script_tests SCRIPT_TESTS_FAILED
    return 1
  fi
  if ! run_nextest_linux_standalone; then
    set_failure ci standalone STANDALONE_FAILED
    return 1
  fi
  if ! run_compose_config; then
    set_failure ci compose_config COMPOSE_CONFIG_FAILED
    return 1
  fi
}

# Metadata preflight plus a real release build. Building here closes the gap
# where a tag passed local checks but CI's release build failed afterwards.
run_release() {
  layer=release_preflight
  if [ "$PROFILE" = release ]; then
    layer=release
  fi
  if [ -n "$ASSETS_DIR" ]; then
    if ! scripts/release-preflight.sh "$TAG" --assets-dir="$ASSETS_DIR"; then
      set_failure "$layer" release_preflight PREFLIGHT_FAILED
      return 1
    fi
  else
    if ! scripts/release-preflight.sh "$TAG"; then
      set_failure "$layer" release_preflight PREFLIGHT_FAILED
      return 1
    fi
  fi
  if ! cargo build --locked --release -p xray-bin; then
    set_failure "$layer" release_build RELEASE_BUILD_FAILED
    return 1
  fi
  got="$(./target/release/xun --version 2>&1 || true)"
  want="xun ${TAG#v}"
  if [ "$got" != "$want" ]; then
    echo "release binary --version [${got}] != [${want}]" >&2
    set_failure "$layer" release_version VERSION_MISMATCH
    return 1
  fi
}

release_workspace_matches() {
  [ -n "$release_start_head" ] || return 1
  release_head="$(git rev-parse --verify HEAD 2>/dev/null)" || return 1
  [ "$release_head" = "$release_start_head" ] || return 1
  release_status="$(git status --porcelain --untracked-files=normal 2>/dev/null)" || return 1
  [ -z "$release_status" ]
}

write_release_receipt() {
  release_workspace_matches || return 1
  receipt_dir="$(git rev-parse --absolute-git-dir)/xun-release-receipts"
  mkdir -p "$receipt_dir" || return 1
  receipt_tmp="$receipt_dir/.receipt.tmp.$$"
  {
    printf 'HEAD=%s\n' "$release_start_head"
    printf 'TAG=%s\n' "$TAG"
    printf 'COMPLETED=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  } > "$receipt_tmp" || return 1
  mv "$receipt_tmp" "$receipt_dir/$TAG.receipt" || return 1
}

# Resource gates: integer e2e assertions only. Report-only lines print their
# measurements; a missing pinned asset skips the layer instead of passing it.
perf_skipped=0
run_perf() {
  CARGO_ENCODED_RUSTFLAGS=""
  export CARGO_ENCODED_RUSTFLAGS
  cargo test --locked --release -p xray-bin --test shutdown_signals || return 1
  if [ "$(uname -s)" = Linux ]; then
    cargo nextest run --locked --release -p xray-bin --test http_forward_perf --run-ignored only --no-capture || return 1
  fi
  cargo test --locked --release -p xray-bin --test mux_interop rs_mux_loopback_50_streams -- --ignored --nocapture --test-threads=1 || return 1
  if [ -x "$XRAY_CORE_BIN" ]; then
    if ! cargo test --locked --release -p xray-bin --test mux_interop mux_50_streams_parity_with_xray_core -- --ignored --nocapture --test-threads=1; then
      echo "perf: mux parity failed once; re-running to separate host noise from a regression" >&2
      cargo test --locked --release -p xray-bin --test mux_interop mux_50_streams_parity_with_xray_core -- --ignored --nocapture --test-threads=1 || return 1
    fi
  else
    perf_skipped=1
    echo "perf: SKIP mux parity (missing $XRAY_CORE_BIN)" >&2
  fi
  cargo test --locked --release -p xray-bin --test mux_interop mux_uplink_high_water_under_reader_stall -- --ignored --nocapture --test-threads=1 || return 1
  cargo test --locked --release -p xray-bin --test stress_soak fault_load -- --ignored --nocapture --test-threads=1 || return 1
  cargo test --locked --release -p xray-bin --test stress_soak release_reuse_cycle -- --ignored --nocapture --test-threads=1 || return 1
  cargo test --locked --release -p xray-bin --test stress_soak bulk_4k_three_cycles -- --ignored --nocapture --test-threads=1 || return 1
  run_soak || return 1
  cargo test --locked --release -p xray-bin --features dhat-heap --test memory_profile -- --ignored --nocapture --test-threads=1 || return 1
  cargo test --locked --release -p xray-bin --test udp_perf -- --ignored --nocapture --test-threads=1 || return 1
  cargo test --locked --release -p xray-bin --test udp_kernel_mem -- --ignored --nocapture --test-threads=1 || return 1
  cargo test --locked --release -p xray-bin --test xudp_interop xudp_registry_capacity_1024 -- --ignored --nocapture --test-threads=1 || return 1
  cargo test --locked --release -p xray-bin --test dns_perf -- --ignored --nocapture || return 1
  cargo test --locked --release -p xray-bin --test dns_perf dns_unique_name_flood_peak_rss -- --ignored --nocapture || return 1
  if [ -x "$XRAY_CORE_BIN" ]; then
    cargo test --locked --release -p xray-bin --test perf_baseline -- --ignored --nocapture --test-threads=1 || return 1
  else
    perf_skipped=1
    echo "perf: SKIP perf_baseline (missing $XRAY_CORE_BIN)" >&2
  fi
  if [ -x "$XRAY_CORE_BIN" ]; then
    cargo test --locked --release -p xray-bin --test vision_direct_perf -- --ignored --nocapture --test-threads=1 || return 1
  else
    perf_skipped=1
    echo "perf: SKIP vision_direct_perf (missing $XRAY_CORE_BIN)" >&2
  fi
  cargo test --locked --release -p xray-bin --test transport_perf -- --ignored --nocapture --test-threads=1 || return 1
  cargo test --locked --release -p xray-bin --test startup_perf -- --ignored --nocapture --test-threads=1 || return 1
  cargo test --locked --release -p xray-bin --test stress_soak load_latency_decay -- --ignored --nocapture --test-threads=1 || return 1
  cargo test --locked --release -p xray-bin --test xhttp_interop xhttp_throughput_10mib -- --exact --ignored --nocapture --test-threads=1 || return 1

  nofile="$(ulimit -n 2>/dev/null || echo 0)"
  case "$nofile" in
    unlimited) run_10k=1 ;;
    *[!0-9]*|"")
      run_10k=0
      ;;
    *)
      if [ "$nofile" -lt 30000 ]; then
        run_10k=0
      else
        run_10k=1
      fi
      ;;
  esac
  if [ "$run_10k" = 1 ]; then
    cargo test --locked --release -p xray-bin --test stress_soak stress_10k_connections -- --ignored --nocapture --test-threads=1 || return 1
  else
    perf_skipped=1
    echo "perf: SKIP stress_10k_connections (need 30000 fds, ulimit -n: $nofile)" >&2
  fi

  geo_dir="${GEO_ASSET_DIR:-$REPO_ROOT/xray-core-bin/geo-assets}"
  if [ -f "$geo_dir/geosite.dat" ] && [ -f "$geo_dir/geoip.dat" ]; then
    cargo test --locked --release -p xray-bin --test geo_real_assets perf_route_decisions_real_geo -- --ignored --nocapture || return 1
  else
    perf_skipped=1
    echo "perf: SKIP geo route decisions (missing $geo_dir assets)" >&2
  fi
}

run_quick() {
  run_nextest_quick
}

run_soak() {
  run_soak_long 75
}

run_soak_release() {
  run_soak_long 330
}

run_musl() (
  case "$(uname -s)-$(uname -m)" in
    Linux-x86_64|Linux-aarch64) target="$(uname -m)-unknown-linux-musl" ;;
    *) echo "musl verification requires native Linux amd64 or arm64" >&2; return 1 ;;
  esac
  export CARGO_ENCODED_RUSTFLAGS=""
  cargo nextest run --locked --target "$target" -p xray-transport -p xray-proxy --lib || return 1
  cargo nextest run --locked --target "$target" -p xray-proxy --test local_proxy || return 1
  cargo build --locked --release --target "$target" -p xray-bin --bin xun || return 1
  metadata=$(cargo metadata --locked --no-deps --format-version 1) || return 1
  dir=$(printf '%s' "$metadata" | jq -er '.target_directory') || return 1
  version=$(printf '%s' "$metadata" | jq -er '.packages[] | select(.name == "xray-bin") | .version') || return 1
  bin="$dir/$target/release/xun"
  headers=$(LC_ALL=C readelf -lW -d "$bin") || return 1
  case "$headers" in
    *INTERP*|*NEEDED*) echo "expected a static musl executable: $bin" >&2; return 1 ;;
  esac
  got=$("$bin" --version) || return 1
  echo "$target: $got"
  [ "$got" = "xun $version" ]
)

run_container() (
  case "$(uname -s)-$(uname -m)" in
    Linux-x86_64) arch=amd64 ;;
    Linux-aarch64) arch=arm64 ;;
    *) echo "container verification requires native Linux amd64 or arm64" >&2; return 1 ;;
  esac
  docker compose version || return 1
  docker buildx version || return 1
  docker info >/dev/null || return 1
  work=$(mktemp -d) || return 1
  trap 'rm -rf "$work"' EXIT
  CARGO_ENCODED_RUSTFLAGS="" cargo build --locked --release -p xray-bin || return 1
  cargo metadata --locked --no-deps --format-version 1 > "$work/metadata.json" || return 1
  version=$(jq -er '.packages[] | select(.name == "xray-bin") | .version' "$work/metadata.json") || return 1
  target=$(jq -er '.target_directory' "$work/metadata.json") || return 1
  install -Dm755 "$target/release/xun" "$work/dist/$arch/xun" || return 1
  cp Dockerfile .dockerignore "$work/" || return 1
  image="xun:local-$arch"
  docker buildx build --load --platform "linux/$arch" -t "$image" "$work" || return 1
  scripts/test-container.sh "$image" "$version"
)

standalone_status=NOT-RUN
fast_status=NOT-RUN
ci_status=NOT-RUN
perf_status=NOT-RUN
interop_status=NOT-RUN
preflight_status=NOT-RUN
detail=""
overall=0
test_counts=""
count_nextest=$JSON

if [ "$JSON" -eq 1 ]; then
  exec 3>&1 1>&2
fi

evidence=""
if [ "$REUSE" = 1 ]; then
  evidence=$(python3 scripts/verify-local.py lookup) || evidence=""
fi

if [ "$evidence" = hit ]; then
  fast_status=REUSED
  detail="matching local fast PASS (not a fresh gate)"
elif is_standalone_profile "$PROFILE"; then
  standalone_fn="$(profile_slug "$PROFILE")"
  if "run_$standalone_fn"; then
    standalone_status=PASS
  else
    standalone_status=FAIL
    overall=1
    detail="$PROFILE verification failed"
    set_failure "$PROFILE" "$PROFILE" "$(profile_upper "$PROFILE")_FAILED"
  fi
elif [ "$PROFILE" = release-preflight ]; then
  if run_release; then
    preflight_status=PASS
  else
    preflight_status=FAIL
    overall=1
    detail="release preflight failed"
  fi
elif run_fast; then
  count_nextest=0
  fast_status=PASS
  if [ -n "$evidence" ]; then
    python3 scripts/verify-local.py save "$evidence" || echo "fast evidence not saved" >&2
  fi
  if [ "$PROFILE" = ci ]; then
    if run_ci; then
      ci_status=PASS
    else
      ci_status=FAIL
      overall=1
      detail="ci verification failed"
    fi
  fi
else
  fast_status=FAIL
  if local_receipt=$(git rev-parse --git-path xun-local-fast 2>/dev/null); then
    rm -f "$local_receipt" || echo "could not invalidate local fast evidence" >&2
  fi
  overall=1
  detail="fast lane failed"
fi

if [ "$fast_status" = PASS ] && [ "$PROFILE" != fast ] && [ "$PROFILE" != ci ] && [ "$PROFILE" != release-preflight ]; then
  if [ "$PROFILE" = perf ]; then
    if run_perf; then
      if [ "$perf_skipped" -eq 1 ]; then
        perf_status=SKIP
      else
        perf_status=PASS
      fi
    else
      perf_status=FAIL
      overall=1
      detail="${detail:+$detail; }resource gate layer failed"
      set_failure perf resource_gates PERF_FAILED
    fi
  else
    if scripts/check-interop.sh --on-missing-asset=fail; then
      interop_status=PASS
    else
      interop_status=FAIL
      overall=1
      detail="${detail:+$detail; }interop layer failed"
      set_failure interop check_interop INTEROP_FAILED
    fi
  fi

  if [ "$PROFILE" = release ]; then
    if [ "$interop_status" = PASS ]; then
      if run_soak_release; then
        perf_status=PASS
      else
        perf_status=FAIL
        overall=1
        detail="${detail:+$detail; }330 s soak failed"
        set_failure perf soak SOAK_FAILED
      fi
    fi
    if [ "$interop_status" = PASS ] && [ "$perf_status" = PASS ]; then
      if run_release; then
        preflight_status=PASS
      else
        preflight_status=FAIL
        overall=1
        detail="${detail:+$detail; }release preflight failed"
      fi
    fi
  fi
fi

if [ "$overall" -eq 0 ] && [ "$PROFILE" = release ]; then
  if write_release_receipt; then
    :
  else
    preflight_status=FAIL
    overall=1
    detail="${detail:+${detail}; }release receipt write failed"
    set_failure release receipt RELEASE_RECEIPT_FAILED
  fi
fi

if [ "$RESULTS_SET" -eq 1 ]; then
  results_gate="PASS"
  if [ "$overall" -ne 0 ]; then
    results_gate="FAIL"
  fi
  results_error=""
  if ! results_error="$(python3 scripts/verify-results.py collect --root "$(pwd)" \
      --results "$RESULTS" --fragments "$VERIFY_RESULTS_DIR" --profile "$PROFILE" \
      --gate-status "$results_gate" --xray-core-bin "${XRAY_CORE_BIN:-}" \
      --initial-metadata "$RESULTS_TMP/initial.json" --results-temp "$RESULTS_TMP" 2>&1)"; then
    overall=1
    results_detail="$(printf '%s\n' "$results_error" | tail -n 1)"
    detail="${detail:+$detail; }${results_detail:-results artifact failed}"
    set_failure results collect_results RESULTS_COLLECTION_FAILED
    echo "verify: ${results_detail:-results artifact failed}" >&2
  fi
fi

if [ "$JSON" -eq 1 ]; then
  exec 1>&3 3>&-
  python3 - "$PROFILE" "$fast_status" "$perf_status" "$interop_status" "$preflight_status" \
    "$overall" "$detail" "$standalone_status" "$FAILED_LAYER" "$FAILED_STEP" "$ERROR_CODE" \
    "$ci_status" "$CRATE" "$started" "$test_counts" <<'PY'
import json
import sys
import time

keys = ("profile", "fast", "perf", "interop", "release_preflight", "status", "detail")
values = list(sys.argv[1:6]) + ["PASS" if sys.argv[6] == "0" else "FAIL", sys.argv[7]]
report = dict(zip(keys, values))
crate, started, counts = sys.argv[13:]
report.update(schema_version=1, scope="crate" if crate else "workspace", crate=crate or None,
              duration_ms=(time.monotonic_ns() - int(started)) // 1_000_000, tests=None)
batches = [json.loads(line) for line in counts.splitlines()]
if batches and all(batches):
    report["tests"] = dict(zip(("passed", "failed", "skipped"), map(sum, zip(*batches))))
    report["tests_profile"] = "quick" if report["profile"] == "quick" else "fast"
if report["profile"] in ("container", "musl", "quick", "soak", "soak-release"):
    report[report["profile"]] = sys.argv[8]
if report["profile"] == "ci":
    report["ci"] = sys.argv[12]
if report["status"] == "FAIL":
    layer, step, code = sys.argv[9:12]
    if not layer:
        layer = report["profile"]
    if not step:
        step = layer
    if not code:
        code = "VERIFY_FAILED"
    report["failed_layer"] = layer
    report["failed_step"] = step
    report["error_code"] = code
print(json.dumps(report, ensure_ascii=False))
PY
elif is_standalone_profile "$PROFILE"; then
  echo "verify[$PROFILE]: $PROFILE=$standalone_status"
elif [ "$PROFILE" = ci ]; then
  echo "verify[ci]: fast=${fast_status} ci=${ci_status}"
else
  echo "verify[${PROFILE}]: fast=${fast_status} perf=${perf_status} interop=${interop_status} release_preflight=${preflight_status}"
fi

exit "$overall"
