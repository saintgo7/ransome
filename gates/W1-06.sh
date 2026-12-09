#!/bin/bash
cd "$(dirname "$0")/.." && . gates/lib/c.sh || exit 1
make -s -C harness clean all CORE=stub BUILD="$B/harness" || exit 1
H="$B/harness"; for x in rgreplay rgfeat rgrec; do [ -x "$H/$x" ] || { echo "$x 없음"; exit 1; }; done
python3 -m pytest -q harness --tb=short || exit 1
bash -n harness/e2e_wine.sh || exit 1
bash tools/lsp-check.sh harness
