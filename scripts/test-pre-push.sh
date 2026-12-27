#!/usr/bin/env sh
set -eu
cd "$(dirname "$0")/.."

work="$(mktemp -d "${TMPDIR:-/tmp}/pre-push-hook.XXXXXX")"
repo="$work/repo"
log="$work/verify.log"
out="$work/hook.out"
receipt_dir_name="xun-release-receipts"
cleanup() {
  rm -rf "$work"
}
trap cleanup EXIT

: > "$work/gitconfig"
export GIT_CONFIG_GLOBAL="$work/gitconfig"
export GIT_CONFIG_NOSYSTEM=1
export GIT_AUTHOR_NAME=pre-push-hook
export GIT_AUTHOR_EMAIL=pre-push-hook@example.com
export GIT_COMMITTER_NAME=pre-push-hook
export GIT_COMMITTER_EMAIL=pre-push-hook@example.com
export VERIFY_LOG="$log"

git init -q "$repo"
git -C "$repo" symbolic-ref HEAD refs/heads/main
mkdir -p "$repo/.githooks" "$repo/scripts"
cp .githooks/pre-push "$repo/.githooks/pre-push"
chmod +x "$repo/.githooks/pre-push"
cp scripts/release-receipt.sh "$repo/scripts/release-receipt.sh"
chmod +x "$repo/scripts/release-receipt.sh"
cat > "$repo/scripts/verify.sh" <<'SH'
#!/usr/bin/env sh
printf '%s\n' "$*" >> "$VERIFY_LOG"
case "$*" in
  "--profile=release --tag=v"*) tag="${2#--tag=}";;
  *) tag="";;
esac
if [ -n "$tag" ]; then
  receipt_dir="$(git rev-parse --absolute-git-dir)/$RECEIPT_DIR_NAME"
  mkdir -p "$receipt_dir"
  receipt_tmp="$receipt_dir/.receipt.tmp.$$"
  {
    printf 'HEAD=%s\n' "$(git rev-parse HEAD)"
    printf 'TAG=%s\n' "$tag"
    printf 'COMPLETED=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  } > "$receipt_tmp"
  mv "$receipt_tmp" "$receipt_dir/$tag.receipt"
fi
SH
chmod +x "$repo/scripts/verify.sh"
export RECEIPT_DIR_NAME="$receipt_dir_name"

printf 'one\n' > "$repo/tracked"
git -C "$repo" add .
git -C "$repo" commit -q -m one
printf 'two\n' >> "$repo/tracked"
git -C "$repo" commit -qam two
git -C "$repo" tag -a v0.0.1 -m v0.0.1
git -C "$repo" tag -a v0.0.0 HEAD~1 -m v0.0.0
git -C "$repo" branch old HEAD~1

head="$(git -C "$repo" rev-parse HEAD)"
old="$(git -C "$repo" rev-parse HEAD~1)"
head_tag="$(git -C "$repo" rev-parse refs/tags/v0.0.1)"
old_tag="$(git -C "$repo" rev-parse refs/tags/v0.0.0)"
zero=0000000000000000000000000000000000000000
gitdir="$repo/.git"
receipt_dir="$gitdir/$receipt_dir_name"
clear_receipts() {
  rm -rf "$receipt_dir"
}
write_receipt() {
  receipt_head=$1
  receipt_tag=$2
  completed=$3
  clear_receipts
  mkdir -p "$receipt_dir"
  {
    printf 'HEAD=%s\n' "$receipt_head"
    printf 'TAG=%s\n' "$receipt_tag"
    if [ -n "$completed" ]; then
      printf 'COMPLETED=%s\n' "$completed"
    fi
  } > "$receipt_dir/$receipt_tag.receipt"
}
write_raw_receipt() {
  receipt_tag=$1
  clear_receipts
  mkdir -p "$receipt_dir"
  cat > "$receipt_dir/$receipt_tag.receipt"
}

cases=0
failures=0

run_case() {
  label=$1
  expect=$2
  want=$3
  dirty=$4
  ref=$5
  sha=$6

  cases=$((cases + 1))
  : > "$log"
  if [ "$dirty" = 1 ]; then
    printf 'dirty\n' >> "$repo/tracked"
  fi
  set +e
  printf '%s %s %s %s\n' "$ref" "$sha" "$ref" "$zero" \
    | "$repo/.githooks/pre-push" >"$out" 2>&1
  status=$?
  set -e
  got="$(cat "$log")"
  git -C "$repo" reset -q --hard HEAD
  git -C "$repo" clean -qfd

  if [ "$expect" = reject ]; then
    if [ "$status" -eq 0 ]; then
      echo "FAIL ${label}: exit 0, expected rejection" >&2
      failures=$((failures + 1))
      return
    fi
    if [ -n "$got" ]; then
      echo "FAIL ${label}: verify.sh ran on a rejected push (${got})" >&2
      failures=$((failures + 1))
      return
    fi
    echo "PASS ${label}: rejected"
    return
  fi

  if [ "$status" -ne 0 ]; then
    echo "FAIL ${label}: exit ${status}, expected 0" >&2
    sed 's/^/  /' "$out" >&2
    failures=$((failures + 1))
    return
  fi
  if [ "$got" != "$want" ]; then
    echo "FAIL ${label}: verify args [${got}], expected [${want}]" >&2
    failures=$((failures + 1))
    return
  fi
  echo "PASS ${label}: ${got}"
}

run_case "dirty tree is rejected" reject "" 1 refs/heads/main "$head"
run_case "non-HEAD branch is rejected" reject "" 0 refs/heads/old "$old"
run_case "non-HEAD tag is rejected" reject "" 0 refs/tags/v0.0.0 "$old_tag"
run_case "stale ref cannot mask an old pushed commit" reject "" 0 refs/heads/main "$old"
run_case "HEAD branch runs the fast lane" allow "--profile=fast" 0 refs/heads/main "$head"
clear_receipts
run_case "HEAD annotated tag runs the release lane" allow "--profile=release --tag=v0.0.1" 0 refs/tags/v0.0.1 "$head_tag"
cases=$((cases + 1))
if [ -f "$receipt_dir/v0.0.1.receipt" ] &&
   "$repo/scripts/release-receipt.sh" verify "$receipt_dir/v0.0.1.receipt" "$head" v0.0.1; then
  echo "PASS release lane writes a valid receipt"
else
  echo "FAIL release lane did not write a valid receipt" >&2
  failures=$((failures + 1))
fi
run_case "deleted branch is not rejected" allow "--profile=fast" 0 refs/heads/old "$zero"
write_receipt "$head" v0.0.1 "2024-01-02T03:04:05Z"
run_case "matching receipt skips the release lane" allow "--profile=release-preflight --tag=v0.0.1" 0 refs/tags/v0.0.1 "$head_tag"
write_receipt "$head" v0.0.1 "2024-02-29T03:04:05Z"
run_case "leap day receipt skips the release lane" allow "--profile=release-preflight --tag=v0.0.1" 0 refs/tags/v0.0.1 "$head_tag"
write_receipt "$head" v0.0.1 ""
run_case "receipt without completion time runs the release lane" allow "--profile=release --tag=v0.0.1" 0 refs/tags/v0.0.1 "$head_tag"
write_receipt "$head" v0.0.1 "2024-13-02T03:04:05Z"
run_case "receipt with invalid month runs the release lane" allow "--profile=release --tag=v0.0.1" 0 refs/tags/v0.0.1 "$head_tag"
write_receipt "$head" v0.0.1 "2024-02-31T03:04:05Z"
run_case "receipt with impossible day runs the release lane" allow "--profile=release --tag=v0.0.1" 0 refs/tags/v0.0.1 "$head_tag"
write_receipt "$old" v0.0.1 "2024-01-02T03:04:05Z"
run_case "receipt for another HEAD runs the release lane" allow "--profile=release --tag=v0.0.1" 0 refs/tags/v0.0.1 "$head_tag"
write_receipt "$head" v0.9.9 "2024-01-02T03:04:05Z"
run_case "receipt for another tag runs the release lane" allow "--profile=release --tag=v0.0.1" 0 refs/tags/v0.0.1 "$head_tag"
write_raw_receipt v0.0.1 <<'RECEIPT'
HEAD=
TAG=v0.0.1
RECEIPT
run_case "receipt with empty HEAD runs the release lane" allow "--profile=release --tag=v0.0.1" 0 refs/tags/v0.0.1 "$head_tag"
write_raw_receipt v0.0.1 <<RECEIPT
HEAD=$head
RECEIPT
run_case "receipt without TAG runs the release lane" allow "--profile=release --tag=v0.0.1" 0 refs/tags/v0.0.1 "$head_tag"
write_raw_receipt v0.0.1 <<'RECEIPT'
TAG=v0.0.1
RECEIPT
run_case "receipt without HEAD runs the release lane" allow "--profile=release --tag=v0.0.1" 0 refs/tags/v0.0.1 "$head_tag"
write_raw_receipt v0.0.1 <<RECEIPT
HEAD=$head
TAG=v0.0.1
EXTRA=1
RECEIPT
run_case "receipt with an unknown key runs the release lane" allow "--profile=release --tag=v0.0.1" 0 refs/tags/v0.0.1 "$head_tag"
clear_receipts
write_receipt "$head" v0.0.1 "2024-01-02T03:04:05Z"
run_case "branch push ignores a matching tag receipt" allow "--profile=fast" 0 refs/heads/main "$head"
clear_receipts

echo "pre-push hook: ${cases} cases, ${failures} failure(s)"
[ "$failures" -eq 0 ]
