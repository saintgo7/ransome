#!/bin/bash
cd "$(dirname "$0")/.." && . gates/lib/c.sh || exit 1
D=core/base
for m in entropy magic window note tree; do rg_cgate base_$m $D/rg_$m.c $D/test_rg_$m.c $D || exit 1; done
rg_cforbid $D/rg_*.c $D/rg_*.h || exit 1
gcc -std=gnu11 -Os -I$D gates/lib/speed.c $D/rg_note.c $D/rg_entropy.c -lm -o "$B/speed" && "$B/speed" || { echo "너무 느림"; exit 1; }
bash tools/lsp-check.sh $D
