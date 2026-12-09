#!/bin/bash
cd "$(dirname "$0")/.." && . gates/lib/c.sh || exit 1
D=core/base
for m in entropy magic window note tree; do rg_cgate base_$m $D/rg_$m.c $D/test_rg_$m.c $D || exit 1; done
rg_cforbid $D/rg_*.c $D/rg_*.h || exit 1
bash tools/lsp-check.sh $D
