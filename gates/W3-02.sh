#!/bin/bash
cd "$(dirname "$0")/.." || exit 1
bash gates/W2-06.sh || exit 1
B=${RG_BUILD:-${TMPDIR:-/tmp}/rgbuild}/w302; rm -rf "$B"; mkdir -p "$B"
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-${TMPDIR:-/tmp}/rgtarget}
python3 -m llm.gen --out "$B" --train 50 --val 20 --test 300 --seed 21 > /dev/null || exit 1
# 파이썬과 러스트가 같은 물음을 만들고 같은 답을 걸러야 한다
PYTHONPATH=. python3 gates/lib/w3_02_vectors.py "$B/test.jsonl" > "$B/vec.jsonl" || exit 1
"$CARGO_TARGET_DIR/release/rg-console" --check-analyst "$B/vec.jsonl" || { echo "물음 또는 거르기가 다름"; exit 1; }
timeout 240 python3 gates/lib/w3_02_e2e.py "$CARGO_TARGET_DIR/release/rg-console" "$B/test.jsonl"
