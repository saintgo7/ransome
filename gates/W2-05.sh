#!/bin/bash
cd "$(dirname "$0")/.." || exit 1
B=${RG_BUILD:-${TMPDIR:-/tmp}/rgbuild}; mkdir -p "$B"; T=$(mktemp -d)
gcc -std=c99 -Wall -Wextra -Werror -fsanitize=undefined -Iagent/svc gates/lib/svc_rate.c -o "$B/svc_rate" && "$B/svc_rate" || exit 1
bash tools/mk/agent.sh "$B/svc.exe" --core stub --ui stub --main mock --with svc,ticktest || exit 1
python3 tools/win-audit.py "$B/svc.exe" 131072 || exit 1
timeout 500 python3 gates/lib/w2_05_svc.py "$B/svc.exe" "$T" || exit 1
rm -rf "$T"
bash tools/lsp-check.sh agent/svc
