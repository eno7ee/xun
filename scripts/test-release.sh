#!/usr/bin/env sh
set -eu
cd "$(dirname "$0")/.."

work=$(mktemp -d "${TMPDIR:-/tmp}/release.XXXXXX")
trap 'rm -rf "$work"' EXIT
unset GIT_DIR GIT_COMMON_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_CONFIG_PARAMETERS
unset GIT_SSH_COMMAND GIT_TEMPLATE_DIR
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_COUNT=0
export GIT_ALLOW_PROTOCOL=ssh GIT_SSH="$work/ssh" GIT_SSH_VARIANT=simple
export REMOTE="$work/origin.git" LOG="$work/verify.log"
cat > "$GIT_SSH" <<'SH'
#!/usr/bin/env sh
set -eu
case "$2" in
  "git-upload-pack 'eno7ee/xun.git'") exec git-upload-pack "$REMOTE" ;;
  "git-receive-pack 'eno7ee/xun.git'") exec git-receive-pack "$REMOTE" ;;
  *) exit 1 ;;
esac
SH
chmod +x "$GIT_SSH"
mkdir "$work/rel" "$work/bin"
cat > "$work/bin/cargo" <<'SHIM'
#!/usr/bin/env sh
echo '{"packages":[{"name":"xray-bin","version":"1.2.3"}]}'
SHIM
cat > "$work/bin/file" <<'SHIM'
#!/usr/bin/env sh
echo 'ELF 64-bit x86-64 aarch64 Mach-O arm64 PE32+'
SHIM
chmod +x "$work"/bin/*
(
  cd "$work/rel"
  touch xun-1.2.3-linux-aarch64 xun-1.2.3-macos-aarch64 xun-1.2.3-windows-x86_64.exe
  cat > xun-1.2.3-linux-x86_64 <<'SHIM'
#!/bin/sh
echo xun 1.2.3
exit "${EXIT_CODE:-0}"
SHIM
  chmod +x xun-1.2.3-linux-x86_64
  sha256sum xun-* > checksums.txt
  for f in xun-*; do sha256sum "$f" > "$f.sha256"; done
)
PATH="$work/bin:$PATH" scripts/release-preflight.sh v1.2.3 --assets-dir="$work/rel"
arm="$work/rel/xun-1.2.3-linux-aarch64"
for asset in "$arm" "$arm.sha256"; do
  echo damage > "$asset"
  if PATH="$work/bin:$PATH" scripts/release-preflight.sh v1.2.3 --assets-dir="$work/rel" > "$work/out" 2>&1; then
    echo "preflight accepted corrupted $asset" >&2
    exit 1
  fi
  : > "$arm"
  (cd "$work/rel" && sha256sum xun-1.2.3-linux-aarch64 > "$arm.sha256")
done
echo "PASS preflight rejects corrupted Linux arm64 binary and checksum"
if EXIT_CODE=1 PATH="$work/bin:$PATH" scripts/release-preflight.sh v1.2.3 --assets-dir="$work/rel" > "$work/out" 2>&1; then
  echo 'preflight accepted nonzero --version' >&2
  exit 1
fi
echo "PASS preflight rejects nonzero --version even with matching output"
real_git=$(command -v git)
mkdir "$work/git-bin"
cat > "$work/git-bin/git" <<'SHIM'
#!/usr/bin/env sh
[ "${1:-}" != push ] || printf '%s\n' "$*" >> "$PUSH_LOG"
exec "$REAL_GIT" "$@"
SHIM
chmod +x "$work/git-bin/git"
export REAL_GIT="$real_git" PUSH_LOG="$work/push.log"
PATH="$work/git-bin:$PATH"
: > "$PUSH_LOG"
git init -q --bare "$REMOTE"
git init -q -b main "$work/repo"
mkdir "$work/repo/scripts" "$work/repo/.githooks"
cp .githooks/pre-push "$work/repo/.githooks/"
cp scripts/release.sh "$work/repo/scripts/"
cp scripts/release-receipt.sh "$work/repo/scripts/"
cd "$work/repo"
git config user.name release-test
git config user.email release-test@example.com
git config core.hooksPath .githooks
git config push.followTags true
git remote add origin git@github.com:eno7ee/xun.git

cat > scripts/release-preflight.sh <<'SH'
#!/usr/bin/env sh
[ "$1" = "v$(cat version)" ]
SH
cat > scripts/verify.sh <<'SH'
#!/usr/bin/env sh
set -eu
echo "$*" >> "$LOG"
[ "$1" != "${FAIL:-}" ] || exit 1
if [ "$1" = --profile=release ]; then
  head=$(git rev-parse HEAD)
  [ "$head" = "$(git -C "$REMOTE" rev-parse refs/heads/main)" ]
  tag=${2#--tag=}
  dir=$(git rev-parse --absolute-git-dir)/xun-release-receipts
  mkdir -p "$dir"
  printf 'HEAD=%s\nTAG=%s\nCOMPLETED=2026-01-02T03:04:05Z\n' "$head" "$tag" > "$dir/$tag.receipt"
fi
SH
chmod +x scripts/*.sh
git commit -q --allow-empty -m initial
echo 1.2.3 > version
git add .
git commit -qm "chore: 发布版本 1.2.3"
head=$(git rev-parse HEAD)
git tag -a unrelated -m unrelated
tag=v1.2.3
receipt=".git/xun-release-receipts/$tag.receipt"
: > "$LOG"

reject() {
  before=$(git tag --list "$tag" --format='%(objectname)')
  if scripts/release.sh "$@" > "$work/out" 2>&1; then
    echo "unexpected success: $*" >&2
    exit 1
  fi
  [ "$(git tag --list "$tag" --format='%(objectname)')" = "$before" ]
  [ ! -s "$LOG" ]
}

scripts/release.sh --help
reject prepare v1.2.4
reject prepare v1.2.3-rc1
reject publish "$tag"
git switch -qc other
reject prepare "$tag"
git switch -q main
git config core.hooksPath .disabled
reject prepare "$tag"
git config core.hooksPath .githooks
git remote set-url --push origin git@other.invalid:eno7ee/xun.git
reject prepare "$tag"
git config --unset remote.origin.pushurl
git config remote.origin.push refs/heads/main:refs/heads/other
reject prepare "$tag"
git config --unset remote.origin.push
touch dirty
reject prepare "$tag"
rm dirty
[ -z "$(git -C "$REMOTE" for-each-ref)" ]
if FAIL=--profile=fast scripts/release.sh prepare "$tag" > "$work/out" 2>&1; then exit 1; fi
[ "$(cat "$LOG")" = --profile=fast ]
[ -z "$(git -C "$REMOTE" for-each-ref)" ]
echo "PASS prepare rejects invalid inputs and stops on a failed fast gate"

: > "$LOG"
scripts/release.sh prepare "$tag"
[ "$(cat "$LOG")" = "--profile=fast
--profile=release --tag=$tag" ]
[ -z "$(git tag -l "$tag")" ]
[ -z "$(git -C "$REMOTE" tag -l)" ]
echo "PASS prepare pushes only main before the full release gate"

cp "$receipt" "$work/reuse-good"
receipt_before=$(cat "$receipt")
: > "$LOG"
: > "$PUSH_LOG"
scripts/release.sh prepare "$tag" > "$work/out" 2>&1
grep -q '^REUSED' "$work/out"
[ ! -s "$LOG" ]
[ ! -s "$PUSH_LOG" ]
[ "$(cat "$receipt")" = "$receipt_before" ]
[ -z "$(git tag -l "$tag")" ]
[ -z "$(git -C "$REMOTE" tag -l)" ]
[ "$(git -C "$REMOTE" rev-parse refs/heads/main)" = "$head" ]
echo "PASS prepare prints REUSED and skips push and duplicate gates for matching remote and receipt"

: > "$LOG"
: > "$PUSH_LOG"
touch dirty
if scripts/release.sh prepare "$tag" > "$work/out" 2>&1; then
  echo "prepare accepted dirty tree during receipt reuse" >&2
  exit 1
fi
rm dirty
[ ! -s "$LOG" ]
[ ! -s "$PUSH_LOG" ]
if grep -q 'REUSED' "$work/out"; then
  echo "prepare reported REUSED on a dirty tree" >&2
  exit 1
fi
[ "$(cat "$receipt")" = "$receipt_before" ]
echo "PASS prepare rejects dirty tree even when remote and receipt match"

expect_reuse_fallback() {
  : > "$LOG"
  : > "$PUSH_LOG"
  scripts/release.sh prepare "$tag" > "$work/out" 2>&1
  if grep -q 'REUSED' "$work/out"; then
    echo "prepare reused receipt case: $1" >&2
    exit 1
  fi
  [ "$(cat "$LOG")" = "--profile=fast
--profile=release --tag=$tag" ]
  [ -s "$PUSH_LOG" ]
  cmp -s "$receipt" "$work/reuse-good"
  [ -z "$(git tag -l "$tag")" ]
  [ -z "$(git -C "$REMOTE" tag -l)" ]
  [ "$(git -C "$REMOTE" rev-parse refs/heads/main)" = "$head" ]
}
for bad in '/COMPLETED/d' 's/HEAD=.*/HEAD=wrong/' 's/HEAD=/HEAD-/' 's/TAG=.*/TAG=v1.2.4/' 's/COMPLETED=.*/COMPLETED=1T2Z/' 's/COMPLETED=.*/COMPLETED=2026-13-01T00:00:00Z/' 's/COMPLETED=.*/COMPLETED=2026-02-29T00:00:00Z/' 's/COMPLETED=.*/COMPLETED=2026-04-31T00:00:00Z/' 'p'; do
  sed "$bad" "$work/reuse-good" > "$receipt"
  expect_reuse_fallback "$bad"
done
: > "$receipt"
expect_reuse_fallback empty
rm "$receipt"
expect_reuse_fallback missing
echo "PASS prepare falls back to push and full gate on every receipt error"

git -C "$REMOTE" update-ref refs/heads/main "$(git rev-parse HEAD~1)" "$head"
[ "$(git -C "$REMOTE" rev-parse refs/heads/main)" = "$(git rev-parse HEAD~1)" ]
: > "$LOG"
: > "$PUSH_LOG"
scripts/release.sh prepare "$tag" > "$work/out" 2>&1
if grep -q 'REUSED' "$work/out"; then
  echo "prepare reused when origin/main differed from HEAD" >&2
  exit 1
fi
[ "$(cat "$LOG")" = "--profile=fast
--profile=release --tag=$tag" ]
[ -s "$PUSH_LOG" ]
[ "$(git -C "$REMOTE" rev-parse refs/heads/main)" = "$head" ]
cmp -s "$receipt" "$work/reuse-good"
[ -z "$(git tag -l "$tag")" ]
echo "PASS prepare does not reuse when origin/main differs from HEAD"

: > "$LOG"
mv "$receipt" "$work/good"
reject publish "$tag"
for bad in '/COMPLETED/d' 's/HEAD=.*/HEAD=wrong/' 's/TAG=.*/TAG=v1.2.4/' 's/COMPLETED=.*/COMPLETED=1T2Z/' 's/COMPLETED=.*/COMPLETED=2026-13-01T00:00:00Z/' 's/COMPLETED=.*/COMPLETED=2026-02-29T00:00:00Z/' 's/COMPLETED=.*/COMPLETED=2026-04-31T00:00:00Z/' 'p'; do
  sed "$bad" "$work/good" > "$receipt"
  reject publish "$tag"
done
cp "$work/good" "$receipt"
touch dirty
reject publish "$tag"
rm dirty
git config core.hooksPath .disabled
reject publish "$tag"
git config core.hooksPath .githooks
git init -q --bare "$work/empty.git"
REMOTE="$work/empty.git" reject publish "$tag"
REMOTE="$work/missing.git" reject publish "$tag"
cp -R "$REMOTE" "$work/occupied.git"
git -C "$work/occupied.git" tag "$tag" refs/heads/main
REMOTE="$work/occupied.git" reject publish "$tag"
REMOTE="$work/occupied.git" reject prepare "$tag"
echo "PASS publish rejects incomplete or stale receipts, dirty tree, disabled hooks and missing origin/main"

scripts/release.sh publish "$tag"
[ "$(cat "$LOG")" = "--profile=release-preflight --tag=$tag" ]
[ "$(git -C "$REMOTE" tag -l)" = "$tag" ]
[ "$(git -C "$REMOTE" cat-file -t "$tag")" = tag ]
[ "$(git -C "$REMOTE" rev-parse "$tag^{commit}")" = "$head" ]
[ "$(git -C "$REMOTE" tag -l --format='%(subject)' "$tag")" = "xun 1.2.3" ]
echo "PASS publish pushes only the annotated tag through release-preflight"

: > "$LOG"
reject publish "$tag"
reject prepare "$tag"
tag=v1.2.4
echo 1.2.4 > version
git commit -qam "chore: another subject"
receipt=".git/xun-release-receipts/$tag.receipt"
sed "s/$head/$(git rev-parse HEAD)/;s/v1.2.3/$tag/" "$work/good" > "$receipt"
reject publish "$tag"
mv "$receipt" "$work/next"
if FAIL=--profile=release scripts/release.sh prepare "$tag" > "$work/out" 2>&1; then exit 1; fi
grep -q 'cold cache' "$work/out"
[ "$(cat "$LOG")" = "--profile=fast
--profile=release --tag=$tag" ]
: > "$LOG"
reject publish "$tag"
mv "$work/next" "$receipt"
if FAIL=--profile=release-preflight scripts/release.sh publish "$tag" > "$work/out" 2>&1; then exit 1; fi
[ "$(cat "$LOG")" = "--profile=release-preflight --tag=$tag" ]
[ "$(git cat-file -t "$tag")" = tag ]
[ -z "$(git -C "$REMOTE" tag -l "$tag")" ]
echo "PASS stale main and occupied tags are rejected; failed gates never publish or delete a local tag"
