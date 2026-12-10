#!/usr/bin/env python3
"""사건 자료의 성질 확인: 틀, 정답 새어 나감, 묶음 사이 겹침, 사실과의 일치."""
import collections
import json
import pathlib
import re
import sys

B = pathlib.Path(sys.argv[1])
VER = {"ransom_likely", "benign_likely", "unclear"}
HYP = {"none", "archive", "backup", "transcode", "cleanup", "install", "drm", "sync", "other"}
RGI = {"schema", "incident_id", "agent_id", "host", "os_code", "wall", "level", "total", "fam", "feat", "timeline", "paths", "suspects", "cmds", "caps", "test_flag"}
bad: list[str] = []
seen: dict[str, str] = {}
fams: dict[str, set[str]] = {}
for part in ("train", "val", "test"):
    rows = [json.loads(x) for x in (B / f"{part}.jsonl").read_text(encoding="utf-8").splitlines()]
    c = collections.Counter(r["gold"]["verdict"] for r in rows)
    if min(c[v] for v in VER) < 0.12 * len(rows):
        bad.append(f"{part}: 판정이 한쪽으로 쏠림 {dict(c)}")
    fams[part] = {r["scenario"] for r in rows}
    for r in rows:
        i, g = r["input"], r["gold"]
        if set(i) != RGI or len(i["fam"]) != 9 or len(i["feat"]) != 40 or len(i["paths"]) > 20 or len(i["suspects"]) > 3 or len(i["cmds"]) > 5:
            bad.append(f"{part}: RGI1 틀이 아님 {sorted(set(i) ^ RGI)}")
            break
        s = json.dumps(i, ensure_ascii=False, sort_keys=True)
        if r["scenario"] in s or re.search(r"ransim|benign|simul|모의", s, re.I):
            bad.append(f"{part}: 정답이 입력에 새어 나감 ({r['scenario']})")
            break
        k = json.dumps({x: i[x] for x in ("fam", "feat", "paths", "suspects", "cmds")}, ensure_ascii=False, sort_keys=True)
        if seen.setdefault(k, part) != part:
            bad.append(f"같은 사건이 {seen[k]} 와 {part} 에 있음")
            break
        if g["verdict"] not in VER or g["benign_hypothesis"] not in HYP or not 1 <= len(g["evidence"]) <= 5 or len(g["summary_ko"]) > 400 or not set(g["next_steps"]) <= set(range(1, 9)):
            bad.append(f"{part}: RGA1 틀이 아님")
            break
        strong = sum(x >= 25 for x in i["fam"][:5])
        tot = sum(i["fam"]) - i["fam"][7]
        raw = 3 if tot >= 100 and strong >= 2 else 2 if tot >= 60 and strong >= 1 else 1 if tot >= 25 or i["feat"][38] else 0
        if tot != i["total"] or raw > i["level"] or i["level"] < 1:
            bad.append(f"{part}: 점수가 계약과 안 맞음 fam={i['fam']} total={i['total']} level={i['level']}")
            break
        if (i["level"] == 3 or strong >= 2) and g["verdict"] == "benign_likely":
            bad.append(f"{part}: 강한 증거인데 정답이 정상")
            break
if not fams["test"] - fams["train"]:
    bad.append("시험 묶음에만 있는 시나리오가 없음")
print("\n".join(bad) or "사건 자료 이상 없음")
sys.exit(bool(bad))
