#!/bin/bash
cd "$(dirname "$0")/.." && . gates/lib/c.sh || exit 1
S=agent/sense
rg_cgate sense "$S/rg_sense_rules.c" $S/test/test_sense_rules.c $S || exit 1
bash tools/mk/agent.sh "$B/sense.exe" --core stub --ui stub --main mock --with sense || exit 1
python3 tools/win-audit.py "$B/sense.exe" 131072 || exit 1
i686-w64-mingw32-gcc -O1 -s gates/lib/idle.c -o "$B/idle.exe" || exit 1
timeout 200 python3 gates/lib/w2_03_sense.py "$B/sense.exe" "$B/idle.exe" || exit 1
bash tools/lsp-check.sh agent/sense
