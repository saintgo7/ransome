#!/bin/bash
# e2e_wine.sh <rgagent.exe> <profile> <rate>
# 모의기 모래상자를 만들고 wine 에이전트를 붙여 첫 경고까지의 시간과 손실을 잰다.
set -u
if [ "$#" -ne 3 ]; then
  echo "usage: e2e_wine.sh <rgagent.exe> <profile> <rate>" >&2
  exit 2
fi
ROOT=$(cd "$(dirname "$0")/.." && pwd) || exit 1
TMP=$(mktemp -d "${TMPDIR:-/tmp}/rge2e.XXXXXX") || exit 1
trap 'rm -rf "$TMP"' EXIT HUP INT TERM
python3 "$ROOT/harness/e2e_helper.py" "$1" "$2" "$3" "$TMP"
exit $?
