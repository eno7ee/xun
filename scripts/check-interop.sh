#!/usr/bin/env sh
set -eu
cd "$(dirname "$0")/.."
. scripts/test-groups.sh

ON_MISSING=fail
JSON=0
PRE_JSON=0
for arg in "$@"; do
  [ "$arg" = --json ] && PRE_JSON=1
done
usage() {
  cat <<'EOF'
Usage: scripts/check-interop.sh [--on-missing-asset=fail|not-run|skip] [--json]

Runs xray-bin's integration tests against the pinned xray-core binary from
docs/06-compatibility.md, matching VERSION.txt and the binary's own version.

  --on-missing-asset=fail     hard error (default, gate mode)
  --on-missing-asset=not-run  exploratory: report NOT-RUN and exit 0
  --on-missing-asset=skip     exploratory: report SKIP and exit 0
  --json                      print a machine-readable status summary
EOF
}
interop_error() {
  step="$1"
  code="$2"
  detail="$3"
  if [ "$PRE_JSON" -eq 1 ] && command -v python3 >/dev/null 2>&1; then
    python3 - "$ON_MISSING" "$XRAY_CORE_BIN" "${pinned:-unknown}" "${actual:-unknown}" \
      "$step" "$code" "$detail" <<'PY'
import json
import sys

on_missing, asset, pinned, actual, step, code, detail = sys.argv[1:]
print(json.dumps({
    "layer": "interop",
    "mode": "gate" if on_missing == "fail" else "exploratory",
    "status": "FAIL",
    "on_missing_asset": on_missing,
    "asset": asset,
    "pinned": pinned,
    "actual": actual,
    "detail": detail,
    "failed_layer": "interop",
    "failed_step": step,
    "error_code": code,
}, ensure_ascii=False))
PY
  fi
  echo "$detail" >&2
  usage >&2
  exit 1
}
while [ $# -gt 0 ]; do
  case "$1" in
    --on-missing-asset=*) ON_MISSING="${1#*=}" ;;
    --json) JSON=1 ;;
    -h|--help) usage; exit 0 ;;
    *) interop_error parse_arguments UNKNOWN_ARGUMENT "unknown argument: $1" ;;
  esac
  shift
done
case "$ON_MISSING" in
  fail|not-run|skip) ;;
  *) interop_error parse_arguments INVALID_ON_MISSING_ASSET "invalid --on-missing-asset: $ON_MISSING" ;;
esac

status=PASS
gate_failed=0
detail="asset ok"
pinned="unknown"
actual="unknown"
problem_code=""

if [ "$JSON" -eq 1 ]; then
  exec 3>&1 1>&2
fi

# $1 = reason text, $2 = machine-readable reason code
report_problem() {
  detail="$1"
  problem_code="$2"
  case "$ON_MISSING" in
    fail)
      echo "FAIL($2): $1" >&2
      status=FAIL
      gate_failed=1
      ;;
    not-run)
      echo "NOT-RUN($2): $1"
      status=NOT-RUN
      ;;
    skip)
      echo "SKIP($2): $1"
      status=SKIP
      ;;
  esac
}

preflight_tsv=""
pf_rc=0
preflight_tsv="$(python3 scripts/verify-pinned.py --root "$REPO_ROOT" \
  --xray-core-bin "$XRAY_CORE_BIN" --xray-bin "${XRAY_BIN:-}" \
  --on-missing-asset "$ON_MISSING" --format tsv)" || pf_rc=$?
pf_status=FAIL
pf_code=PREFLIGHT_FAILED
pf_pinned=unknown
pf_local=unknown
pf_actual=unknown
pf_detail="pinned xray-core precondition failed"
if [ -n "$preflight_tsv" ]; then
  IFS="$(printf '\t')" read -r pf_status pf_code pf_pinned pf_local pf_actual pf_detail <<EOF
$preflight_tsv
EOF
fi
pinned="$pf_pinned"
actual="$pf_actual"
if [ "$pf_status" = PASS ]; then
  status=PASS
elif [ "$pf_status" = FAIL ]; then
  detail="$pf_detail"
  problem_code="$pf_code"
  status=FAIL
  gate_failed=1
  echo "FAIL($problem_code): $detail" >&2
else
  report_problem "$pf_detail" "$pf_code"
fi

test_rc=0
if [ "$status" = PASS ]; then
  mode="gate"
  [ "$ON_MISSING" = fail ] || mode="exploratory"
  echo "interop layer (${mode}): pinned xray-core ${actual}, running xray-bin and xray-reality integration tests"
  # nextest skips #[ignore] perf/soak tests, so this layer stays bounded.
  nextest_run_capture --locked --no-fail-fast -p xray-bin || test_rc=$?
  nextest_run_capture --locked --no-fail-fast -p xray-reality --test xray_rs_client_test \
    || test_rc=$?
  if [ "$test_rc" -ne 0 ]; then
    status=FAIL
    gate_failed=1
    detail="interop test run exited ${test_rc}"
    problem_code=TEST_FAILED
  fi
fi

if [ "$JSON" -eq 1 ]; then
  exec 1>&3 3>&-
  python3 - interop "$status" "$ON_MISSING" "$XRAY_CORE_BIN" \
    "${pinned:-unknown}" "${actual:-unknown}" "$detail" "$problem_code" <<'PY'
import json
import sys

keys = ("layer", "status", "on_missing_asset", "asset", "pinned", "actual", "detail")
report = dict(zip(keys, sys.argv[1:8]))
report["mode"] = "gate" if report["on_missing_asset"] == "fail" else "exploratory"
if report["status"] != "PASS":
    code = sys.argv[8] or "INTEROP_FAILED"
    if code in ("MISSING_ASSET", "VERSION_MISMATCH", "PINNED_VERSION_MISSING"):
        step = "asset_check"
    elif code in ("EXTERNAL_REALITY_SERVER", "XRAY_BIN_MISMATCH"):
        step = "env_check"
    elif code == "TEST_FAILED":
        step = "tests"
    else:
        step = "interop"
    report["failed_layer"] = "interop"
    report["failed_step"] = step
    report["error_code"] = code
print(json.dumps(report, ensure_ascii=False))
PY
fi

exit "$gate_failed"
