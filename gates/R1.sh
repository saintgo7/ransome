#!/bin/bash
# 검토에서 나온 잘못이 다시 생기지 않는지 완성된 에이전트로 본다
cd "$(dirname "$0")/.." || exit 1
B=${RG_BUILD:-${TMPDIR:-/tmp}/rgbuild}; mkdir -p "$B"
bash tools/mk/agent.sh "$B/r1.exe" --core detect --ui real --with sense,lan,svc,check || exit 1
python3 tools/win-audit.py "$B/r1.exe" 262144 || exit 1
i686-w64-mingw32-gcc -O1 -s gates/lib/idle.c -o "$B/idle.exe" && i686-w64-mingw32-gcc -O1 -s gates/lib/squat.c -o "$B/squat.exe" -luser32 || exit 1
timeout 400 python3 gates/lib/r1_agent.py "$B/r1.exe" "$B/idle.exe" "$B/squat.exe"
