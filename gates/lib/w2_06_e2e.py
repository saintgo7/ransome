#!/usr/bin/env python3
"""콘솔 서버를 실제로 띄워 계약(C4, C8)을 확인한다."""
import hashlib
import hmac
import http.client
import json
import os
import pathlib
import re
import socket
import struct
import subprocess
import sys
import tempfile
import time
import zlib

BIN = sys.argv[1]
errs: list[str] = []


def ck(c: object, m: str) -> None:
    if not c:
        errs.append(m)


def free(kind: int) -> int:
    s = socket.socket(socket.AF_INET, kind)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


D = tempfile.mkdtemp(prefix="rgcon")
HP, UP = free(socket.SOCK_STREAM), free(socket.SOCK_DGRAM)
logf = open(D + ".log", "wb")


def start(*extra: str) -> "subprocess.Popen[bytes]":
    p = subprocess.Popen([BIN, "--data", D, "--http", f"127.0.0.1:{HP}", "--udp", str(UP), *extra], stdout=logf, stderr=subprocess.STDOUT)
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", HP), 0.2).close()
            return p
        except OSError:
            time.sleep(0.1)
    sys.exit("서버가 뜨지 않음: " + open(D + ".log", encoding="utf-8", errors="replace").read()[-1500:])


cookie = ""


def req(m: str, path: str, body: "bytes | dict[str, object] | None" = None, **h: str) -> "tuple[int, object, dict[str, str]]":
    c = http.client.HTTPConnection("127.0.0.1", HP, timeout=20)
    hd = {k.replace("_", "-"): v for k, v in h.items()}
    if cookie:
        hd["Cookie"] = cookie
    if isinstance(body, dict):
        body = json.dumps(body).encode()
        hd.setdefault("Content-Type", "application/json")
    c.request(m, path, body, hd)
    r = c.getresponse()
    b = r.read()
    try:
        j: object = json.loads(b)
    except ValueError:
        j = b
    return r.status, j, dict(r.getheaders())


p = start()
text = ""
for _ in range(50):
    logf.flush()
    text = open(D + ".log", encoding="utf-8", errors="replace").read()
    if re.search(r"\b[A-Za-z0-9]{12}\b", text):
        break
    time.sleep(0.1)
pws = re.findall(r"\b[A-Za-z0-9]{12}\b", text)
ck(pws, "처음 뜰 때 12자 관리자 암호를 보이지 않음")
key = (pathlib.Path(D) / "site.key").read_bytes()
ck(len(key) == 32, "site.key 가 32바이트가 아님")
ck(os.stat(D + "/site.key").st_mode & 0o077 == 0, "site.key 를 남이 읽을 수 있음")
st, j, _ = req("GET", "/api/health")
ck(st == 200 and isinstance(j, dict) and j.get("ok") is True and j.get("demo") is False, f"health {st} {j}")
for m, u in [("GET", "/api/agents"), ("GET", "/api/incidents"), ("GET", "/api/key"), ("GET", "/api/stream"), ("POST", "/api/bundle/verify"), ("POST", "/api/analyze/1")]:
    st, _, _ = req(m, u)
    ck(st == 401, f"로그인 없이 {m} {u} 가 {st}")
st, _, _ = req("POST", "/api/login", {"password": "wrong"})
ck(st == 401, f"틀린 암호 {st}")
st, _, hd = 0, None, {}
for w in dict.fromkeys(pws):
    st, _, hd = req("POST", "/api/login", {"password": w})
    if st == 200:
        break
ck(st == 200, "보여 준 암호로 로그인 안 됨")
sc = hd.get("set-cookie", hd.get("Set-Cookie", ""))
ck("HttpOnly" in sc and "SameSite=Strict" in sc, f"쿠키 속성 {re.sub('=[^;]*', '=…', sc, count=1)}")
cookie = sc.split(";")[0]


def pkt(seq: int, typ: int = 1, level: int = 0, boot: int = 1, aid: int = 1, host: str = "회계-PC3", k: "bytes | None" = None) -> bytes:
    b = struct.pack("<4sBBBBI8sIIIHHHHBBH32s36s", b"RGM1", 1, typ, level, 0, zlib.crc32(b""), struct.pack(">Q", aid), boot, seq, int(time.time()), 11 if level else 0, 130 if level else 0,
                    12, 37, 51, 33, 1, host.encode()[:32], b"<img src=x onerror=1>")
    return b + hmac.new(k or key, b, hashlib.sha256).digest()[:16]


udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)


def send(b: bytes) -> None:
    udp.sendto(b, ("127.0.0.1", UP))
    time.sleep(0.15)


def agent(aid: int) -> "dict[str, object] | None":
    _, j, _ = req("GET", "/api/agents")
    return next((a for a in j if a["agent_id"] == f"{aid:016x}"), None) if isinstance(j, list) else None


sse = http.client.HTTPConnection("127.0.0.1", HP, timeout=10)
sse.request("GET", "/api/stream", headers={"Cookie": cookie})
sr = sse.getresponse()
ck(sr.status == 200 and "text/event-stream" in (sr.getheader("content-type") or ""), "SSE 응답이 아님")
send(pkt(1))
a = agent(1)
ck(a and a["state"] == "ok" and a["host"] == "회계-PC3" and a["os"], f"생존 신호 뒤 {a}")
line = b""
try:
    while b"data:" not in line:
        line += sr.fp.readline() if sr.fp else b""
    ck(b"event: agent" in line or b"event:agent" in line, "SSE 에 agent 사건 없음")
except OSError:
    ck(False, "SSE 에 10초 동안 아무것도 안 옴")
send(pkt(5, 2, 3))
a = agent(1)
ck(a and a["level"] == 3 and a["state"] == "danger" and a["files_est"] == 37, f"ALERT 뒤 {a}")
send(pkt(4, 1, 0))
a = agent(1)
ck(a and a["level"] == 3, "작은 seq(재전송)를 받아들임")
send(pkt(1, 1, 0, boot=2))
send(pkt(9, 2, 2, boot=1))
a = agent(1)
ck(a and a["level"] == 0, "이전 boot_id 로 돌아간 패킷을 받아들임")
send(pkt(99, 2, 3, aid=2, k=b"x" * 32))
ck(agent(2) is None, "MAC 이 틀린 패킷을 받아들임")
send(pkt(99, 2, 3, aid=3)[:127])
ck(agent(3) is None, "길이가 틀린 패킷을 받아들임")
for i in range(60):
    udp.sendto(pkt(100 + i, 1, 0, boot=2), ("127.0.0.1", UP))
time.sleep(0.5)
ck(agent(1), "폭주 뒤 사라짐")
rep = {"schema": "RGI1", "incident_id": "1a2b3c4d", "agent_id": f"{1:016x}", "host": "회계-PC3", "os_code": 51, "wall": int(time.time() * 1000), "level": 3, "total": 130, "fam": [50, 45, 0, 30, 0, 5, 0, 0, 0],
       "feat": [0] * 40, "timeline": [{"dt_ms": 0, "level": 1}, {"dt_ms": 900, "level": 3}], "paths": ["C:\\Users\\%U%\\문서\\예산.xlsx"], "suspects": [{"image": "a.exe", "pid": 7, "age_s": 20, "wr_kbps": 900, "loc": 4}], "cmds": [], "caps": 33, "test_flag": 1}
raw = json.dumps(rep, ensure_ascii=False).encode()
mac = hmac.new(key, raw, hashlib.sha256).hexdigest()
saved, cookie = cookie, ""
st, _, _ = req("POST", "/api/incidents", raw, X_RG_MAC="0" * 64, Content_Type="application/json")
ck(st == 401, f"틀린 MAC 의 사건 기록 {st}")
st, _, _ = req("POST", "/api/incidents", raw, X_RG_MAC=mac, Content_Type="application/json")
ck(st == 200, f"맞는 사건 기록 {st}")
st, _, _ = req("POST", "/api/incidents", raw, X_RG_MAC=mac, Content_Type="application/json")
ck(st == 200, f"같은 사건 기록 다시 {st}")
bad = b'{"schema":'
st, _, _ = req("POST", "/api/incidents", bad, X_RG_MAC=hmac.new(key, bad, hashlib.sha256).hexdigest())
ck(st in (400, 422), f"깨진 JSON {st}")
big = b" " * 300_000
st, _, _ = req("POST", "/api/incidents", big, X_RG_MAC=hmac.new(key, big, hashlib.sha256).hexdigest())
ck(st == 413, f"너무 큰 본문 {st}")
cookie = saved
st, j, _ = req("GET", "/api/incidents")
hit = [x for x in j if x.get("id") and x.get("host") == "회계-PC3"] if isinstance(j, list) else []
ck(st == 200 and hit, f"사건 목록 {st} {str(j)[:200]}")
reports = 0
for x in hit:
    st, j, _ = req("GET", f"/api/incidents/{x['id']}")
    ck(st == 200 and isinstance(j, dict) and j.get("timeline") is not None, f"사건 상세 {st}")
    if isinstance(j, dict) and isinstance(j.get("report"), dict) and j["report"]["incident_id"] == "1a2b3c4d":
        reports += 1
        i = x["id"]
        st, _, _ = req("POST", f"/api/incidents/{i}/ack", {"note": "확인"}, Origin="http://evil.example")
        ck(st == 403, f"다른 출처의 ack {st}")
        st, _, _ = req("POST", f"/api/incidents/{i}/ack", {"note": "확인"})
        ck(st == 200, f"ack {st}")
        _, j, _ = req("GET", f"/api/incidents/{i}")
        ck(isinstance(j, dict) and j["state"] == "acked", "ack 뒤 상태")
        st, j, _ = req("POST", f"/api/analyze/{i}")
        ck(st == 200 and isinstance(j, dict) and j.get("schema") == "RGA1" and j.get("source") in ("template", "model") and j.get("verdict") == "ransom_likely", f"분석 {st} {str(j)[:200]}")
        st, _, _ = req("POST", f"/api/incidents/{i}/close", {"note": "끝"})
        ck(st == 200, f"close {st}")
ck(reports == 1, f"사건 기록이 붙은 사건이 하나여야 함: {reports}")
st, j, _ = req("GET", "/api/incidents/999999")
ck(st == 404 and isinstance(j, dict) and "error" in j and "message" in j, f"없는 사건 {st}")
st, _, hd = req("GET", "/")
ck(st == 200 and "default-src 'self'" in (hd.get("content-security-policy") or hd.get("Content-Security-Policy") or ""), "첫 화면 또는 CSP 없음")
st, _, _ = req("GET", "/../../etc/passwd")
ck(st in (400, 404), f"경로 탈출 {st}")
p.terminate()
p.wait(10)
p = start()
st, j, _ = req("GET", "/api/incidents")
ck(st in (200, 401), f"다시 뜬 뒤 {st}")
cookie = ""
codes = [req("POST", "/api/login", {"password": f"no{i}"})[0] for i in range(7)]
ck(429 in codes, f"암호 여러 번 틀려도 막지 않음 {codes}")
p.terminate()
p.wait(10)
p = start("--demo")
st, j, _ = req("GET", "/api/health")
ck(isinstance(j, dict) and j.get("demo") is True, "demo 표시 없음")
p.terminate()
p.wait(10)
print("\n".join(errs) or "console e2e ok")
if errs:
    print(open(D + ".log", encoding="utf-8", errors="replace").read()[-1200:])
sys.exit(bool(errs))
