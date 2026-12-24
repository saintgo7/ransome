#!/usr/bin/env python3
"""분석 모델 연결을 실제 콘솔로 확인한다: w3_02_e2e.py <rg-console> <시험 사건 jsonl>

가짜 모델 서버가 좋은 답과 나쁜 답을 낸다. 나쁜 답은 전부 틀 설명으로 바뀌어야 한다.
"""
import copy
import hashlib
import hmac
import http.client
import http.server
import json
import pathlib
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Callable

BIN, DATA = sys.argv[1], pathlib.Path(sys.argv[2])
errs: list[str] = []
answer: Callable[[], "bytes | None"] = lambda: b""
asked: list[dict[str, Any]] = []


class Fake(http.server.BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        body = self.rfile.read(int(self.headers.get("content-length", "0")))
        asked.append(json.loads(body))
        b = answer()
        if b is None:
            time.sleep(8)
            return
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def log_message(self, format: str, *args: Any) -> None:
        pass


def free() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def said(text: str) -> bytes:
    return json.dumps({"content": text, "stop": True}, ensure_ascii=False).encode()


D = tempfile.mkdtemp(prefix="rgan")
HP, UP, MP = free(), free(), free()
srv = http.server.ThreadingHTTPServer(("127.0.0.1", MP), Fake)
threading.Thread(target=srv.serve_forever, daemon=True).start()
for bad in ("http://192.0.2.1:80", "http://example.com:80", "https://127.0.0.1:1", "http://127.0.0.1.example.com:80"):
    r = subprocess.run([BIN, "--data", D + "x", "--http", f"127.0.0.1:{free()}", "--udp", str(free()), "--model", bad], capture_output=True, timeout=10)
    if r.returncode == 0:
        errs.append(f"이 컴퓨터 밖의 모델 주소를 받아들임: {bad}")
log = open(D + ".log", "wb")
p = subprocess.Popen([BIN, "--data", D, "--http", f"127.0.0.1:{HP}", "--udp", str(UP), "--model", f"http://127.0.0.1:{MP}", "--model-timeout", "3"], stdout=log, stderr=subprocess.STDOUT)
pw: list[str] = []
for _ in range(100):
    time.sleep(0.1)
    text = open(D + ".log", encoding="utf-8", errors="replace").read()
    pw = re.findall(r"\b[A-Za-z0-9]{12}\b", text)
    # 암호는 포트를 열기 전에 찍히므로, 주소 줄(포트를 연 뒤에 찍힘)까지 기다린다
    if pw and (pathlib.Path(D) / "site.key").exists() and "브라우저에서 열기" in text:
        break
cookie = ""


def req(m: str, path: str, body: "bytes | None" = None, **h: str) -> "tuple[int, Any, str]":
    c = http.client.HTTPConnection("127.0.0.1", HP, timeout=30)
    c.request(m, path, body, {**{k.replace("_", "-"): v for k, v in h.items()}, "Content-Type": "application/json", **({"Cookie": cookie} if cookie else {})})
    r = c.getresponse()
    b = r.read()
    return r.status, json.loads(b) if b[:1] in (b"{", b"[") else b, r.getheader("set-cookie") or ""


for w in dict.fromkeys(pw):
    st, _, sc = req("POST", "/api/login", json.dumps({"password": w}).encode())
    if st == 200:
        cookie = sc.split(";")[0]
        break
key = (pathlib.Path(D) / "site.key").read_bytes()
cases = [json.loads(x) for x in DATA.read_text(encoding="utf-8").splitlines()]
grey = next(x for x in cases if x["gold"]["verdict"] == "benign_likely")
hard = next(x for x in cases if x["input"]["level"] == 3 and x["gold"]["verdict"] == "ransom_likely")
OS = {"WXP": 51, "W7": 61, "W8": 62, "W81": 63, "W10": 100, "W11": 100}
for n, x in enumerate((grey, hard)):  # 실제 에이전트가 보내는 모양: 번호는 16진수, OS 는 숫자, 시간은 시작이 0
    i = x["input"]
    first = min(t["dt_ms"] for t in i["timeline"])
    i.update(incident_id=f"0badcaf{n}", agent_id=f"{n + 1:016x}", os_code=OS[i["os_code"]], timeline=[{**t, "dt_ms": t["dt_ms"] - first} for t in i["timeline"]])


def post(x: dict[str, Any]) -> str:
    raw = json.dumps(x["input"], ensure_ascii=False).encode()
    st, j, _ = req("POST", "/api/incidents", raw, X_RG_MAC=hmac.new(key, raw, hashlib.sha256).hexdigest())
    if st != 200:
        sys.exit(f"사건 기록이 안 들어감 {st} {j}")
    _, j, _ = req("GET", "/api/incidents")
    for i in j:
        _, d, _ = req("GET", f"/api/incidents/{i['id']}")
        if d["report"] and d["report"]["incident_id"] == x["input"]["incident_id"]:
            return str(i["id"])
    sys.exit("사건을 찾지 못함")


def try_one(name: str, x: dict[str, Any], iid: str, want: str, a: "Callable[[], bytes | None]") -> None:
    global answer
    answer = a
    t = time.time()
    st, j, _ = req("POST", f"/api/analyze/{iid}")
    if st != 200 or j.get("source") != want:
        errs.append(f"{name}: {st} source={j.get('source') if isinstance(j, dict) else j} (기대 {want})")
    if time.time() - t > 6:
        errs.append(f"{name}: {time.time() - t:.1f}초 걸림")


g, h = post(grey), post(hard)
good = {**grey["gold"], "source": "model"}


def edited(f: "Callable[[dict[str, Any]], Any]", base: "dict[str, Any] | None" = None) -> "Callable[[], bytes]":
    d = copy.deepcopy(base or good)
    f(d)
    return lambda: said(json.dumps(d, ensure_ascii=False))


text = json.dumps(good, ensure_ascii=False)
try_one("좋은 답", grey, g, "model", lambda: said(text))
if not asked or "prompt" not in asked[-1]:
    errs.append("모델에 /completion 형식(prompt)으로 묻지 않음")
bad_answers: "dict[str, Callable[[], bytes | None]]" = {
    "깨진 JSON": lambda: said(text[:-9]), "빈 답": lambda: said(""), "설명이 섞임": lambda: said("분석 결과입니다.\n" + text),
    "두 객체": lambda: said(text + text), "필드 빠짐": edited(lambda d: d.pop("confidence")), "모르는 필드": edited(lambda d: d.update(level=0)),
    "모르는 판정": edited(lambda d: d.update(verdict="safe")), "근거 여섯": edited(lambda d: d.update(evidence=d["evidence"][:1] * 6)),
    "없는 필드": edited(lambda d: d["evidence"][0].update(field="paths[19]")), "없는 프로그램": edited(lambda d: d.update(summary_ko=d["summary_ko"] + " evilcorp77.exe 가 했습니다.")),
    "없는 숫자": edited(lambda d: d.update(summary_ko=d["summary_ko"] + " 파일 918273개가 바뀌었습니다.")), "조치 9번": edited(lambda d: d.update(next_steps=[9])),
    "확신 250": edited(lambda d: d.update(confidence=250)), "너무 긴 요약": edited(lambda d: d.update(summary_ko="가" * 401)),
    "거대한 답": lambda: said("가" * 3_000_000), "HTML": lambda: said("<script>alert(1)</script>"), "JSON 아닌 응답": lambda: b"not json", "답 없음(시간 초과)": lambda: None,
}
for k, f in bad_answers.items():
    try_one(k, grey, g, "template", f)
calm = {**hard["gold"], "source": "model", "verdict": "benign_likely", "benign_hypothesis": "archive", "next_steps": [8]}
try_one("위험 단계를 정상이라 함", hard, h, "template", lambda: said(json.dumps(calm, ensure_ascii=False)))
_, d, _ = req("GET", f"/api/incidents/{h}")
if d["level"] != 3:
    errs.append("분석이 사건의 단계를 바꿈")
srv.shutdown()
srv.server_close()
try_one("모델 서버가 꺼짐", grey, g, "template", lambda: b"")
p.terminate()
p.wait(10)
print("\n".join(errs) or f"분석 연결 확인: 좋은 답 1, 나쁜 답 {len(bad_answers) + 2} 모두 걸러짐")
sys.exit(bool(errs))
