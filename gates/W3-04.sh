#!/bin/bash
cd "$(dirname "$0")/.." || exit 1
B=${RG_BUILD:-${TMPDIR:-/tmp}/rgbuild}; mkdir -p "$B"
bash tools/mk/agent.sh "$B/check.exe" --core stub --ui stub --main mock --with check || exit 1
python3 tools/win-audit.py "$B/check.exe" 131072 || exit 1
timeout 400 python3 gates/lib/w3_04_check.py "$B/check.exe" || exit 1
bash tools/lsp-check.sh agent/check
