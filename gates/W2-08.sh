#!/bin/bash
cd "$(dirname "$0")/.." || exit 1
python3 -m pytest -q rgpackaging || exit 1
python3 gates/lib/w2_08_pack.py || exit 1
grep -rqi "sim/" rgpackaging/*.py && { echo "꾸러미에 모의기가 섞일 수 있음"; exit 1; }
bash tools/lsp-check.sh rgpackaging
