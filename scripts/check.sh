#!/usr/bin/env sh
# Backward-compatible alias for the fast lane defined in verify.sh. Local runs
# and the linux CI gate use this same entry point; Windows/macOS jobs call the
# shared run_nextest_fast helper from test-groups.sh for the test subset.
# rust-toolchain.toml keeps the toolchain identical on all sides.
set -eu
cd "$(dirname "$0")/.."
exec scripts/verify.sh --profile=fast "$@"
