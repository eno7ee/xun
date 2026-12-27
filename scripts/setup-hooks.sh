#!/usr/bin/env sh
# Install the versioned hooks from .githooks/ as this clone's git hooks.
# Run once after cloning; the hooks themselves live in version control.
set -eu
cd "$(dirname "$0")/.."
git config core.hooksPath .githooks
echo "git hooks installed from .githooks"
