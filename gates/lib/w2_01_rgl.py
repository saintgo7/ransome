#!/usr/bin/env python3
"""합성 기록의 틀과 시각을 확인한다."""
import json
import pathlib
import struct
import sys

D = pathlib.Path(sys.argv[1])
rows = [json.loads(x) for x in (D / "runs.jsonl").read_text(encoding="utf-8").splitlines()]
bad: list[str] = []
for r in rows:
    b = (D / (r["run"] + ".rgl")).read_bytes()
    if b[:4] != b"RGL1" or struct.unpack_from("<HH", b, 4) != (1, 48) or (len(b) - 16) % 48 or len(b) < 16 + 48 * 5:
        bad.append(f"{r['run']}: 기록 머리 또는 길이")
        continue
    ev = [struct.unpack_from("<IBBHIIIIHHIHHIHHI", b, 16 + 48 * i) for i in range((len(b) - 16) // 48)]
    t0 = ev[0][0]
    t = [(e[0] - t0) & 0xFFFFFFFF for e in ev]
    if any(b2 < a2 for a2, b2 in zip(t, t[1:])):
        bad.append(f"{r['run']}: 시각이 거꾸로 감")
    if any((e[15] - ev[0][15]) & 0xFFFF != i & 0xFFFF for i, e in enumerate(ev)):
        bad.append(f"{r['run']}: 순번이 이어지지 않음")
    if any(not 1 <= e[1] <= 12 or e[2] != 8 or e[3] & 0xE000 or e[16] for e in ev):
        bad.append(f"{r['run']}: 값 범위")
    if any((e[3] & 1) == 0 and (e[3] & 0x106 or e[11] != 0xFFFF) for e in ev):
        bad.append(f"{r['run']}: 표본 없는 사건에 내용 값이 있음")
    d = r["destroy_ms"]
    if bool(d) != bool(r["label"]) or d != sorted(d):
        bad.append(f"{r['run']}: destroy_ms")
fam = {(r["family"], r["label"]) for r in rows}
if sum(x[1] for x in fam) < 8 or sum(1 - x[1] for x in fam) < 10:
    bad.append(f"공격 8종, 정상 10종 이상이어야 함: {len(fam)}")
print("\n".join(bad[:20]) or f"합성 기록 {len(rows)}개 이상 없음")
sys.exit(bool(bad))
