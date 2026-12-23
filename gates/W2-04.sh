#!/bin/bash
cd "$(dirname "$0")/.." && . gates/lib/c.sh || exit 1
N=core/net
rg_cgate net "$N/rg_sha256.c $N/rg_msg.c" $N/test_rg_net.c $N || exit 1
rg_cforbid $N/rg_sha256.c $N/rg_sha256.h $N/rg_msg.c $N/rg_msg.h || exit 1
gcc -std=gnu11 -Wall -O1 -fsanitize=address,undefined -I$N gates/lib/rgm1_vec.c $N/rg_sha256.c $N/rg_msg.c -o "$B/vec" || exit 1
python3 -c 'import json;d=json.load(open("contracts/vectors/rgm1.json"));[print(d["site_key"],v["packet"]) for v in d["vectors"]]' | "$B/vec" || exit 1
bash tools/mk/agent.sh "$B/lan.exe" --core stub --ui stub --main mock --with lan,ticktest || exit 1
python3 tools/win-audit.py "$B/lan.exe" 131072 || exit 1
timeout 200 python3 gates/lib/w2_04_lan.py "$B/lan.exe" || exit 1
bash tools/lsp-check.sh core/net agent/lan
