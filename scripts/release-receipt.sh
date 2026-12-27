#!/usr/bin/env sh
set -eu

usage() {
  cat <<'EOF'
Usage: scripts/release-receipt.sh verify <receipt> <head> <tag>

Accepts only the strict three-line receipt written by verify.sh:
  HEAD=<commit>
  TAG=<tag>
  COMPLETED=<YYYY-MM-DDTHH:MM:SSZ>
EOF
}

case "${1:-}" in
  -h|--help) usage; exit 0 ;;
  verify) shift ;;
  *) usage >&2; exit 2 ;;
esac
[ "$#" -eq 3 ] || { usage >&2; exit 2; }
receipt=$1
head=$2
tag=$3
[ -f "$receipt" ] || exit 1

LC_ALL=C awk -v head="$head" -v tag="$tag" '
  {
    lines++
    if (lines == 1 && $0 == ("HEAD=" head)) next
    if (lines == 2 && $0 == ("TAG=" tag)) next
    if (lines == 3 && $0 ~ /^COMPLETED=[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z$/) {
      year = substr($0, 11, 4) + 0
      month = substr($0, 16, 2) + 0
      day = substr($0, 19, 2) + 0
      hour = substr($0, 22, 2) + 0
      minute = substr($0, 25, 2) + 0
      second = substr($0, 28, 2) + 0
      days = 31
      if (month == 4 || month == 6 || month == 9 || month == 11) days = 30
      else if (month == 2) {
        leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
        days = leap ? 29 : 28
      }
      if (year >= 1 && month >= 1 && month <= 12 && day >= 1 && day <= days &&
          hour <= 23 && minute <= 59 && second <= 59) next
    }
    bad = 1
  }
  END { exit (bad || lines != 3) }
' "$receipt"
