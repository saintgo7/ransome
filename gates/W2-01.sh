#!/bin/bash
cd "$(dirname "$0")/.." || exit 1
bash gates/W1-05.sh || exit 1
export RG_SIM_REGISTRY=$(mktemp -d)/reg.json
n=$(python3 -m sim.ransim profiles | wc -l); [ "$n" -ge 12 ] || { echo "프로파일이 12종 미만: $n"; exit 1; }
D=$(mktemp -d)/a/b/c/box; mkdir -p "$(dirname "$D")"
for p in $(python3 -m sim.ransim profiles); do rm -rf "$D"; python3 -m sim.ransim init "$D" --files 40 --dirs 4 --seed 9 --decoys > /dev/null && timeout 60 python3 -m sim.ransim run "$D" --profile "$p" --rate 500 --limit 30 --truth "$D.t" > /dev/null && grep -q '"destroy"' "$D.t" && python3 -m sim.ransim restore "$D" | grep -q RESTORED && python3 -m sim.ransim verify "$D" > /dev/null || { echo "프로파일 $p 왕복 실패"; exit 1; }; rm -f "$D.t"; done
t=$(python3 -m sim.benign tasks); [ "$(echo "$t" | wc -l)" -ge 12 ] || { echo "정상 작업이 12종 미만"; exit 1; }
rm -rf "$D"; python3 -m sim.ransim init "$D" --files 40 --dirs 4 --seed 9 > /dev/null
for k in $t; do timeout 120 python3 -m sim.benign "$D" --task "$k" > /dev/null || { echo "정상 작업 $k 실패"; exit 1; }; done
python3 -m sim.ransim restore "$D" | grep -q RESTORED && python3 -m sim.ransim verify "$D" > /dev/null || { echo "정상 작업 뒤 복구 실패"; exit 1; }
S=$(mktemp -d); ls sim/specs/*.json | wc -l | grep -qE '^(2[0-9]|[3-9][0-9])$' || { echo "묘사가 20개 미만"; exit 1; }
for x in 1 2; do python3 -m sim.synth --out "$S/$x" $(printf -- '--spec %s ' sim/specs/*.json) --runs 2 --seed 4 > /dev/null || exit 1; done
diff -rq "$S/1" "$S/2" || { echo "같은 seed 인데 다름"; exit 1; }
python3 gates/lib/w2_01_rgl.py "$S/1" || exit 1
bash tools/lsp-check.sh sim
