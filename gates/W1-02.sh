#!/bin/bash
cd "$(dirname "$0")/.." && . gates/lib/c.sh || exit 1
D=core/detect
rg_cgate detect "$D/rg_feat.c $D/rg_score.c core/event/rg_event.c" $D/test_rg_detect.c $D core/event || exit 1
rg_cforbid $D/rg_feat.c $D/rg_feat.h $D/rg_score.c $D/rg_score.h || exit 1
printf '#include "rg_score.h"\n_Static_assert(sizeof(rg_feat) <= 65536, "rg_feat too big");\n_Static_assert(sizeof(rg_score) <= 1024, "rg_score too big");\nint main(void){return 0;}\n' | gcc -std=c11 -I$D -x c - -o "$B/sz" || exit 1
python3 gates/lib/cross.py 40 || exit 1
python3 -m pytest -q -p no:cacheprovider tools/ref || exit 1
bash tools/lsp-check.sh $D
