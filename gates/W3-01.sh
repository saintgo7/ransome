#!/bin/bash
cd "$(dirname "$0")/.." || exit 1
export USE_HUB_KERNELS=NO HF_HUB_OFFLINE=1 TOKENIZERS_PARALLELISM=false
B=${RG_BUILD:-${TMPDIR:-/tmp}/rgbuild}/llm; rm -rf "$B"; mkdir -p "$B"
python3 -m pytest -q llm || exit 1
python3 -m llm.gen --out "$B" --train 400 --val 80 --test 120 --seed 5 || exit 1
python3 gates/lib/w3_01_check.py "$B" || exit 1
# 낱말이나 숫자만 보고 맞힐 수 있는 자료로는 학습하지 않는다
python3 -m llm.gen --out "$B/big" --train 5000 --val 200 --test 1200 --seed 11 || exit 1
python3 -W ignore gates/lib/w3_01_shortcut.py "$B/big" || exit 1
# 지어낸 답을 넣으면 채점기가 잡아내야 한다
python3 -m llm.evaluate --data "$B/test.jsonl" --pred gold --report "$B/gold.json" || exit 1
python3 -m llm.evaluate --data "$B/test.jsonl" --pred template --report "$B/tmpl.json" || exit 1
python3 - "$B" <<'PY' || exit 1
import json,sys
g=json.load(open(sys.argv[1]+'/gold.json')); t=json.load(open(sys.argv[1]+'/tmpl.json'))
assert g['macro_f1']>0.999 and g['json_valid']==1 and g['invented']==0, g
assert 0.2<t['macro_f1']<0.97 and t['json_valid']==1 and t['invented']==0, t
PY
# 상한 없이는 학습이 시작되면 안 된다
python3 -m llm.train --data "$B" --model none --out "$B/o" --gpu 1 2>/dev/null && { echo "메모리 상한 없이 학습이 시작됨"; exit 1; }
python3 -m llm.train --data "$B" --model none --out "$B/o" --gpu 0 --mem-fraction 0.3 2>/dev/null && { echo "GPU 1~3 밖에서 학습이 시작됨"; exit 1; }
timeout 600 python3 -m llm.train --data "$B" --model tiny-random --out "$B/o" --cpu --steps 4 --batch 2 || exit 1
[ -f "$B/o/adapter_model.safetensors" ] && [ -f "$B/o/train_log.jsonl" ] || { echo "어댑터 또는 학습 기록 없음"; exit 1; }
timeout 600 python3 -m llm.predict --data "$B/test.jsonl" --model tiny-random --adapter "$B/o" --cpu --limit 3 --out "$B/p.jsonl" || exit 1
python3 -m llm.evaluate --data "$B/test.jsonl" --pred "$B/p.jsonl" --report "$B/p.json" --limit 3 || exit 1
bash tools/lsp-check.sh llm
