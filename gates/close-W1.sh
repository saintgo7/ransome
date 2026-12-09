#!/bin/bash
# 1파를 닫는 검사: 실제 탐지기와 실제 화면으로 만든 실행 파일이 모의 행위를 잡고 정상 작업에는 조용한지 본다.
cd "$(dirname "$0")/.." || exit 1
B=${RG_BUILD:-${TMPDIR:-/tmp}/rgbuild}; mkdir -p "$B"; export RG_BUILD=$B
for g in W0-event W1-01 W1-02 W1-03 W1-04 W1-05 W1-06 S-01; do echo "== $g"; bash gates/$g.sh > "$B/$g.log" 2>&1 || { tail -30 "$B/$g.log"; echo "$g 실패"; exit 1; }; done
python3 tools/gen_strings.py --check || exit 1
bash tools/mk/agent.sh "$B/rgagent.exe" --core detect --ui real || exit 1
python3 tools/win-audit.py "$B/rgagent.exe" 262144 || exit 1
python3 gates/lib/e2e.py "$B/rgagent.exe" --out "$B/e2e.json" || exit 1
echo "1파 닫음"
