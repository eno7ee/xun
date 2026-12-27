#!/usr/bin/env sh
set -eu
cd "$(dirname "$0")/.."

usage() {
  cat <<'EOF'
Usage: scripts/release.sh prepare vX.Y.Z
       scripts/release.sh publish vX.Y.Z

prepare  Push the committed version on main to origin, then run the full local
         release gate. No tag is created. For cache reuse, use a commit subject
         starting with "chore: 发布版本 " and wait for main CI to succeed.
publish  Create and push the annotated tag. This triggers actual publication.
EOF
}

die() {
  echo "release: $*" >&2
  exit 1
}

case "${1:-}" in
  --help|-h) usage; exit 0 ;;
  prepare|publish) ;;
  *) usage >&2; exit 1 ;;
esac
[ "$#" -eq 2 ] || die "expected one version tag"
tag=$2
git check-ref-format "refs/tags/$tag" || die "invalid tag"
printf '%s\n' "$tag" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$' || die "expected vX.Y.Z"

[ "$(git symbolic-ref -q HEAD)" = refs/heads/main ] || die "check out main first"
head=$(git rev-parse HEAD)
status=$(git status --porcelain --untracked-files=normal)
[ -z "$status" ] || die "working tree is dirty"
[ "$(git config --get core.hooksPath)" = .githooks ] && [ -x .githooks/pre-push ] ||
  die "enable .githooks/pre-push with scripts/setup-hooks.sh"

check_origin() {
  case "${1%.git}" in
    git@github.com:eno7ee/xun|https://github.com/eno7ee/xun|ssh://git@github.com/eno7ee/xun) ;;
    *) die "expected a single origin URL for github.com/eno7ee/xun" ;;
  esac
}

check_origin "$(git remote get-url --all origin)"
check_origin "$(git remote get-url --push --all origin)"
if git config --get-all remote.origin.push >/dev/null; then
  die "custom remote.origin.push refspecs could redirect a release push"
fi
local_tag=$(git tag --list "$tag")
[ -z "$local_tag" ] || die "$tag already exists locally"
remote=$(git ls-remote --refs origin refs/heads/main "refs/tags/$tag")
case "$remote" in
  *"refs/tags/$tag"*) die "$tag already exists on origin" ;;
esac

if [ "$1" = prepare ]; then
  scripts/release-preflight.sh "$tag"
  if [ "$remote" = "$(printf '%s\trefs/heads/main' "$head")" ]; then
    receipt="$(git rev-parse --absolute-git-dir)/xun-release-receipts/$tag.receipt"
    if [ -f "$receipt" ] && scripts/release-receipt.sh verify "$receipt" "$head" "$tag"; then
      echo "REUSED: origin/main matches $head and local release receipt for $tag is valid"
      exit 0
    fi
  fi
  subject=$(git log -1 --format=%s "$head")
  case "$subject" in
    "chore: 发布版本 "*) ;;
    *) echo "release: expected 'chore: 发布版本 ' prefix for CI warmup; proceeding with a cold cache" >&2 ;;
  esac
  git push --no-follow-tags origin main
  scripts/verify.sh --profile=release --tag="$tag"
  echo "Wait for main CI to succeed for cache reuse, then run scripts/release.sh publish $tag"
  exit 0
fi

[ "$remote" = "$(printf '%s\trefs/heads/main' "$head")" ] || die "origin/main is not at HEAD"
git_dir=$(git rev-parse --absolute-git-dir)
receipt="$git_dir/xun-release-receipts/$tag.receipt"
[ -f "$receipt" ] || die "missing release receipt; run scripts/release.sh prepare $tag"
scripts/release-receipt.sh verify "$receipt" "$head" "$tag" ||
  die "invalid release receipt for HEAD; run scripts/release.sh prepare $tag"

git tag -a "$tag" -m "xun ${tag#v}" "$head"
git push --no-follow-tags origin "refs/tags/$tag"
