#!/usr/bin/env sh
# Local, side-effect-free mirror of the release job's self-checks in ci.yml.
#
# Validates tag/package-version agreement and, when --assets-dir is given,
# the K-02 asset contract, checksums, binary version and declared os/arch.
# Nothing is published and no git tag is created.
set -eu
cd "$(dirname "$0")/.."

TAG=""
ASSETS_DIR=""
JSON=0
usage() {
  cat <<'EOF'
Usage: scripts/release-preflight.sh <tag> [--assets-dir=<dir>] [--json]

  <tag>              release tag to validate, e.g. v0.1.1
  --assets-dir=DIR   also validate staged assets against the K-02 contract
  --json             print a machine-readable per-check status summary

Checks without --assets-dir are reported as NOT-RUN, never as PASS.
EOF
}
while [ $# -gt 0 ]; do
  case "$1" in
    --assets-dir=*) ASSETS_DIR="${1#*=}" ;;
    --json) JSON=1 ;;
    -h|--help) usage; exit 0 ;;
    -*) echo "unknown argument: $1" >&2; usage >&2; exit 1 ;;
    *)
      if [ -n "$TAG" ]; then
        echo "unexpected second tag: $1" >&2
        exit 1
      fi
      TAG="$1"
      ;;
  esac
  shift
done
if [ -z "$TAG" ]; then
  echo "missing <tag>" >&2
  usage >&2
  exit 1
fi

VER="${TAG#v}"
tag_format=FAIL
tag_version_match=FAIL
asset_set=NOT-RUN
checksums=NOT-RUN
binary_version=NOT-RUN
binary_arch=NOT-RUN
detail=""

case "$TAG" in
  v*) tag_format=PASS ;;
  *) detail="tag must start with v: $TAG" ;;
esac

PKG_VERSION="$(cargo metadata --locked --no-deps --format-version 1 \
  | python3 -c 'import json, sys; print(next(p["version"] for p in json.load(sys.stdin)["packages"] if p["name"] == "xray-bin"))')"
if [ "$tag_format" = PASS ] && [ "$VER" = "$PKG_VERSION" ]; then
  tag_version_match=PASS
else
  detail="${detail:+$detail; }tag ${TAG} != xray-bin package version ${PKG_VERSION}"
fi

if [ -n "$ASSETS_DIR" ]; then
  if [ ! -d "$ASSETS_DIR" ]; then
    detail="${detail:+$detail; }assets dir not found: ${ASSETS_DIR}"
    asset_set=FAIL
  else
    expected="$(printf '%s\n' \
      "xun-${VER}-windows-x86_64.exe" \
      "xun-${VER}-windows-x86_64.exe.sha256" \
      "xun-${VER}-macos-aarch64" \
      "xun-${VER}-macos-aarch64.sha256" \
      "xun-${VER}-linux-aarch64" \
      "xun-${VER}-linux-aarch64.sha256" \
      "xun-${VER}-linux-x86_64" \
      "xun-${VER}-linux-x86_64.sha256" \
      checksums.txt | sort | paste -sd' ')"
    actual="$(cd "$ASSETS_DIR" && printf '%s\n' * | sort | paste -sd' ')"
    if [ "$actual" = "$expected" ]; then
      asset_set=PASS
    else
      detail="${detail:+$detail; }asset set mismatch: got [${actual}] expected [${expected}]"
      asset_set=FAIL
    fi

    if [ -f "$ASSETS_DIR/checksums.txt" ]; then
      if (
        cd "$ASSETS_DIR" || exit 1
        set -- "xun-${VER}-linux-aarch64" "xun-${VER}-linux-x86_64" \
          "xun-${VER}-macos-aarch64" "xun-${VER}-windows-x86_64.exe"
        for binary do
          sum=$(sha256sum -- "$binary") || exit 1
          printf '%s\n' "$sum" | cmp -s - "$binary.sha256" || exit 1
        done
        for binary do cat "$binary.sha256"; done | cmp -s - checksums.txt
      ); then
        checksums=PASS
      else
        detail="${detail:+$detail; }binary or checksum manifest mismatch"
        checksums=FAIL
      fi
    else
      detail="${detail:+$detail; }checksums.txt missing"
      checksums=FAIL
    fi

    linux_bin="$ASSETS_DIR/xun-${VER}-linux-x86_64"
    macos_bin="$ASSETS_DIR/xun-${VER}-macos-aarch64"
    windows_bin="$ASSETS_DIR/xun-${VER}-windows-x86_64.exe"
    if [ -x "$linux_bin" ]; then
      if got="$("$linux_bin" --version 2>&1)" && [ "$got" = "xun ${VER}" ]; then
        binary_version=PASS
      else
        detail="${detail:+$detail; }linux --version failed or mismatched: [${got}], expected [xun ${VER}]"
        binary_version=FAIL
      fi
    else
      detail="${detail:+$detail; }linux asset missing or not executable: ${linux_bin}"
      binary_version=FAIL
    fi

    if command -v file >/dev/null 2>&1; then
      arch_ok=1
      file_check() {
        file "$1" 2>/dev/null | grep -qi -- "$2" || arch_ok=0
      }
      file_check "$ASSETS_DIR/xun-${VER}-linux-aarch64" "ELF 64-bit.*aarch64"
      file_check "$linux_bin" ELF
      file_check "$linux_bin" x86-64
      file_check "$macos_bin" 'mach-o'
      file_check "$macos_bin" arm64
      file_check "$windows_bin" PE32+
      file_check "$windows_bin" x86-64
      if [ "$arch_ok" -eq 1 ]; then
        binary_arch=PASS
      else
        detail="${detail:+$detail; }file os/arch assertion failed"
        binary_arch=FAIL
      fi
    else
      detail="${detail:+$detail; }file(1) unavailable; binary_arch NOT-RUN"
    fi
  fi
fi

if [ "$JSON" -eq 1 ]; then
  python3 - "$TAG" "$PKG_VERSION" "$tag_format" "$tag_version_match" \
    "$asset_set" "$checksums" "$binary_version" "$binary_arch" "$detail" <<'PY'
import json
import sys

keys = (
    "tag", "package_version", "tag_format", "tag_version_match",
    "asset_set", "checksums", "binary_version", "binary_arch", "detail",
)
print(json.dumps(dict(zip(keys, sys.argv[1:])), ensure_ascii=False))
PY
fi

failed=0
for status in "$tag_format" "$tag_version_match" "$asset_set" "$checksums" "$binary_version" "$binary_arch"; do
  if [ "$status" = FAIL ]; then
    failed=1
  fi
done
if [ "$failed" -eq 1 ]; then
  [ -z "$detail" ] || echo "FAIL: $detail" >&2
  exit 1
fi

echo "preflight ${TAG}: tag/package version agree; asset checks reported above"
