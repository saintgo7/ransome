#!/bin/bash
cd "$(dirname "$0")/.." || exit 1
B=${RG_BUILD:-${TMPDIR:-/tmp}/rgbuild}/model; rm -rf "$B"; mkdir -p "$B"
python3 -m pytest -q model || exit 1
make -s -C harness all CORE=detect BUILD="$B/h" || exit 1
A=$(ls sim/specs/*.json | head -60)
python3 -m sim.synth --out "$B/runs" $(printf -- '--spec %s ' $A) --runs 6 --seed 11 > /dev/null || exit 1
python3 -m model.train --runs "$B/runs" --rgfeat "$B/h/rgfeat" --out "$B/m" --seed 1 --quick || exit 1
python3 - "$B/m" <<'PY' || exit 1
import json,os,sys
d=sys.argv[1]; r=json.load(open(d+'/report.json')); n=os.path.getsize(d+'/model.rgt')
assert n<=51200 and open(d+'/model.rgt','rb').read(4)==b'RGT1', n
assert not set(r['split']['train_families'])&set(r['split']['test_families']) and r['split']['test_families'], r['split']
for k in ('rules_only','with_model'): assert {'loss_median','loss_p90','missed','benign_max_level'}<=set(r[k]), r[k]
assert r['parity']['vectors']>=10000 and r['parity']['mismatch']==0, r['parity']
print('model',n,'bytes',r['decision'])
PY
bash tools/lsp-check.sh model
