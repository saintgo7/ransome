#!/bin/bash
cd "$(dirname "$0")/.." || exit 1
python3 -m pytest -q sim || exit 1
if grep -rn -E "\b(subprocess|socket|urllib|requests|http|ctypes|winreg|os\.system|popen|eval|exec)\b" --include='*.py' sim | grep -v "/test" ; then echo "모의기에 쓸 수 없는 모듈"; exit 1; fi
D=$(mktemp -d)/a/b/c/box; mkdir -p "$(dirname "$D")"
for p in full_rename head_only copy_delete; do rm -rf "$D"; python3 -m sim.ransim init "$D" --files 60 --dirs 5 --seed 7 >/dev/null && python3 -m sim.ransim run "$D" --profile $p --rate 500 --truth "$D.truth" >/dev/null && [ "$(grep -c '"destroy"' "$D.truth")" = 60 ] && ! python3 -m sim.ransim verify "$D" >/dev/null && python3 -m sim.ransim restore "$D" | grep -q "^RESTORED 60" && python3 -m sim.ransim verify "$D" >/dev/null || { echo "프로파일 $p 왕복 실패"; exit 1; }; rm -f "$D.truth"; done
bash tools/lsp-check.sh sim
