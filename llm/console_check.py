#!/usr/bin/env python3
"""실제 콘솔에 실제 모델을 붙여 시험 사건을 묻는다(모델이 있어야 하므로 게이트에는 넣지 않는다).

console_check.py <rg-console> <시험 사건 jsonl> <llama-server 포트> <개수> <결과 json>
"""
import hashlib
import hmac
import http.client
import json
import pathlib
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from typing import Any

BIN, DATA, PORT, COUNT, OUT = sys.argv[1], pathlib.Path(sys.argv[2]), sys.argv[3], int(sys.argv[4]), pathlib.Path(sys.argv[5])
OS = {"WXP": 51, "VISTA": 60, "W7": 61, "W8": 62, "W81": 63, "W10": 100, "W11": 100}
HTTP = 18478
root = pathlib.Path(tempfile.mkdtemp(prefix="rgreal"))
log = open(root / "log", "wb")
p = subprocess.Popen([BIN, "--data", str(root / "d"), "--http", f"127.0.0.1:{HTTP}", "--udp", "18479", "--model", f"http://127.0.0.1:{PORT}", "--model-timeout", "300"], stdout=log, stderr=subprocess.STDOUT)
cookie = ""


def req(method: str, path: str, body: "bytes | None" = None, **h: str) -> "tuple[int, Any, str]":
    c = http.client.HTTPConnection("127.0.0.1", HTTP, timeout=320)
    c.request(method, path, body, {**{k.replace("_", "-"): v for k, v in h.items()}, "Content-Type": "application/json", **({"Cookie": cookie} if cookie else {})})
    r = c.getresponse()
    b = r.read()
    return r.status, json.loads(b) if b[:1] in (b"{", b"[") else b, r.getheader("set-cookie") or ""


words: "list[str]" = []
try:
    for _ in range(100):
        time.sleep(0.1)
        words = re.findall(r"\b[A-Za-z0-9]{12}\b", (root / "log").read_text(encoding="utf-8", errors="replace"))
        if words and (root / "d" / "site.key").exists():
            break
    for w in dict.fromkeys(words):
        st, _, sc = req("POST", "/api/login", json.dumps({"password": w}).encode())
        if st == 200:
            cookie = sc.split(";")[0]
            break
    key = (root / "d" / "site.key").read_bytes()
    cases = [json.loads(x) for x in DATA.read_text(encoding="utf-8").splitlines()]
    rows = []
    for n, x in enumerate(cases[:: max(1, len(cases) // COUNT)][:COUNT]):
        i = x["input"]
        first = min(t["dt_ms"] for t in i["timeline"])
        i.update(incident_id=f"{0xABC00000 + n:08x}", agent_id=f"{n + 1:016x}", os_code=OS[i["os_code"]], timeline=[{**t, "dt_ms": t["dt_ms"] - first} for t in i["timeline"]])
        raw = json.dumps(i, ensure_ascii=False).encode()
        st, j, _ = req("POST", "/api/incidents", raw, X_RG_MAC=hmac.new(key, raw, hashlib.sha256).hexdigest())
        if st != 200:
            sys.exit(f"사건 기록이 안 들어감 {st} {j}")
        _, j, _ = req("GET", "/api/incidents")
        iid = next(str(k["id"]) for k in j if (d := req("GET", f"/api/incidents/{k['id']}")[1])["report"] and d["report"]["incident_id"] == i["incident_id"])
        t0 = time.time()
        st, a, _ = req("POST", f"/api/analyze/{iid}")
        rows.append({"id": x["id"], "scenario": x["scenario"], "gold": x["gold"]["verdict"], "source": a.get("source"), "verdict": a.get("verdict"), "sec": round(time.time() - t0, 1), "summary": a.get("summary_ko")})
        print(rows[-1], flush=True)
    by = [r for r in rows if r["source"] == "model"]
    out = {"cases": len(rows), "answered_by_model": len(by), "model_right": sum(r["verdict"] == r["gold"] for r in by), "opposite": sum({r["verdict"], r["gold"]} == {"ransom_likely", "benign_likely"} for r in by),
           "sec_median": statistics.median(r["sec"] for r in rows), "sec_max": max(r["sec"] for r in rows), "rows": rows}
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print({k: v for k, v in out.items() if k != "rows"})
finally:
    p.kill()
    shutil.rmtree(root, ignore_errors=True)
