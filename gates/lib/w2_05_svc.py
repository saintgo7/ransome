#!/usr/bin/env python3
"""설치·제거·서비스·사건 기록을 wine 에서 확인한다."""
import hashlib
import hmac
import http.server
import json
import os
import pathlib
import subprocess
import sys
import threading
import time

exe = pathlib.Path(sys.argv[1])
C = pathlib.Path(os.environ["WINEPREFIX"]) / "drive_c"
tmp = pathlib.Path(sys.argv[2])
err: list[str] = []
PIN = "4821가"
KEY = bytes(range(32))


def ck(c: object, m: str) -> None:
    if not c:
        err.append(m)


def w(*a: str, t: float = 90) -> "tuple[int, str]":
    r = subprocess.run(["wine", *a], capture_output=True, timeout=t)
    return r.returncode, r.stdout.decode("utf-8", "replace")


def win(p: pathlib.Path) -> str:
    return "Z:" + str(p).replace("/", "\\")


def ini(site: str) -> pathlib.Path:
    p = tmp / "설정 파일" / "rg.ini"
    p.parent.mkdir(exist_ok=True)
    p.write_text(f"[ransome]\nsite_name={site}\npin_hash={hashlib.sha256(PIN.encode()).hexdigest()}\n", encoding="utf-8")
    return p


D = C / "Program Files" / "Ransome"
exe.chmod(0o555)  # CD 나 쓰기 막힌 USB 에서 온 파일은 읽기 전용이다
RUN = r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run"
w(str(exe), "--uninstall", "--pin", PIN, "--quiet")
for site in ("하나", "둘"):
    rc, out = w(str(exe), "--install", "--ini", win(ini(site)), "--quiet")
    ck(rc == 0 and "RG INSTALL ok" in out, f"설치({site}) 종료 값 {rc} {out[-300:]}")
    ck((D / "rgagent.exe").is_file() and (D / "rgagent.exe").read_bytes() == exe.read_bytes(), "설치된 실행 파일이 다름")
    ck((D / "rg.ini").is_file() and site in (D / "rg.ini").read_text(encoding="utf-8-sig"), f"설정이 새 값이 아님({site})")
rc, out = w("reg", "query", RUN)
ck("--resident" in out and '"' in out, f"Run 값 없음 또는 따옴표 없음: {out[-200:]}")
rc, out = w("sc", "query", "RansomeGuard")
ck(rc == 0 and "RUNNING" in out.upper(), f"서비스가 돌지 않음 {out[-200:]}")
rc, out = w("reg", "query", r"HKLM\System\CurrentControlSet\Services\RansomeGuard", "/v", "ImagePath")
ck("--service" in out and '"' in out, f"서비스 경로에 따옴표가 없음(공백 경로 문제): {out[-200:]}")
w("reg", "add", r"HKLM\System\CurrentControlSet\Services\RansomeGuard", "/v", "Start", "/t", "REG_DWORD", "/d", "4", "/f")
rc, out = w(str(exe), "--install", "--quiet")
ck(rc == 0 and "둘" in (D / "rg.ini").read_text(encoding="utf-8-sig"), f"설정 파일 없이 다시 설치하면 설정을 지켜야 함 {rc} {out[-200:]}")
ck("auto_stop_sec" not in (D / "rg.ini").read_text(encoding="utf-8-sig"), "조용히 설치했는데 자동 멈춤을 정함")
# 자동 멈춤: --auto-stop 으로 묻지 않고 정한다. 마지막 값이 이기므로 다시 정할 수 있다
for ans, val in (("yes", "60"), ("no", "0"), ("YES", "60"), ("90", "90"), ("", "90")):
    rc, out = w(str(exe), "--install", "--quiet", *(["--auto-stop", ans] if ans else []))  # 빈 것은 인자 없이 다시 설치: 앞의 값을 지킨다
    t = (D / "rg.ini").read_text(encoding="utf-8-sig")
    last = [x.split("=", 1)[1].strip() for x in t.splitlines() if x.strip().startswith("auto_stop_sec")]
    ck(rc == 0 and (f"RG INSTALL auto-stop {val}" in out) == bool(ans) and last[-1:] == [val] and "둘" in t, f"--auto-stop {ans}: {rc} {last} {out[-200:]}")
rc, out = w(str(exe), "--install", "--quiet", "--auto-stop", "maybe")
ck(rc == 2, f"--auto-stop 에 이상한 값을 주면 2 로 끝나야 함 {rc}")
rc, out = w(str(exe), "--install", "--quiet", "--auto-stop")
ck(rc == 2, f"--auto-stop 뒤에 값이 없으면 2 로 끝나야 함 {rc}")
# 관리자가 읽기 전용으로 둔 설정에도 적고, 읽기 전용은 되돌린다(wine 은 읽기 전용을 쓰기 권한으로 나타낸다)
ini_ro = D / "rg.ini"
ini_ro.chmod(0o444)
rc, out = w(str(exe), "--install", "--quiet", "--auto-stop", "30")
t = ini_ro.read_text(encoding="utf-8-sig")
last = [x.split("=", 1)[1].strip() for x in t.splitlines() if x.strip().startswith("auto_stop_sec")]
ck(rc == 0 and "RG INSTALL auto-stop 30" in out and last[-1:] == ["30"] and not ini_ro.stat().st_mode & 0o222, f"읽기 전용 설정: {rc} {last} {oct(ini_ro.stat().st_mode)} {out[-200:]}")
ini_ro.chmod(0o644)
rc, out = w("reg", "query", r"HKLM\System\CurrentControlSet\Services\RansomeGuard", "/v", "Start")
ck("0x2" in out, f"꺼 둔 서비스를 다시 설치해도 자동 시작으로 돌아오지 않음 {out[-200:]}")
ck(not [x for x in D.iterdir() if x.name.endswith(".tmp")], "임시 파일이 남음")
rc, out = w(str(exe), "--uninstall", "--pin", "0000", "--quiet")
ck(rc == 5 and "RG ERROR pin" in out and (D / "rgagent.exe").is_file(), f"틀린 PIN 처리 {rc} {out[-200:]}")
rc, out = w(str(exe), "--uninstall", "--quiet")
ck(rc == 5, f"PIN 없이 제거됨 {rc}")
got: "list[tuple[str, str, bytes]]" = []
arr: "list[float]" = []  # 받은 시각(서버 쪽)


fail = [0]


class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        b = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        got.append((self.path, self.headers.get("X-RG-MAC", ""), b))
        arr.append(time.time())
        bad = fail[0] > 0
        fail[0] -= bad
        self.send_response(503 if bad else 200)
        self.end_headers()
        self.wfile.write(b'{"id":1}')

    def log_message(self, format: str, *args: object) -> None:
        pass


srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
threading.Thread(target=srv.serve_forever, daemon=True).start()


def records() -> "list[pathlib.Path]":
    return [p for p in C.rglob("*.json") if p.parent.name == "incidents"]


# 틱을 그대로 한 번, 2^31 밀어 한 번 돈다. 둘 중 하나는 반드시 켠 지 24.8일이 넘은 PC(틱 2^31 이상)와 같다.
# 2026-12-22: 0 을 '지금'으로 쓴 타이머 때문에 오래 켠 PC 에서 콘솔로 영영 보내지 않던 결함을 이것으로 잡는다
for skew in ("0", "2147483648"):
    for p in records():
        p.unlink()
    for portable in ("1", "0"):
        got.clear()
        rc, out = w(str(exe), "--portable", portable, "--site-key", KEY.hex(), "--console", f"127.0.0.1:{srv.server_port}", "--levels", "500:1,1500:2,3000:3", "--run-ms", "6000", "--tick-skew", skew)
        ck(rc == 0, f"모듈 실행 {rc} {out[-300:]}")
        ck(len(got) >= 2, f"[틱+{skew}] 콘솔로 보낸 기록 {len(got)}개(2단계와 3단계에 한 번씩)")
        for path, mac, b in got:
            ck(path == "/api/incidents" and hmac.compare_digest(mac, hmac.new(KEY, b, hashlib.sha256).hexdigest()), "보낸 기록의 주소 또는 MAC 이 틀림")
        ck(bool(records()) == (portable == "0"), f"[틱+{skew}] portable={portable} 일 때 파일 {len(records())}개")
    last = got[-1:]
    # 콘솔이 잠깐 안 되면(503) 같은 기록을 다시 보낸다
    got.clear()
    fail[0] = 1
    w(str(exe), "--portable", "1", "--site-key", KEY.hex(), "--console", f"127.0.0.1:{srv.server_port}", "--levels", "500:2", "--run-ms", "6000", "--tick-skew", skew)
    ck(len(got) == 2, f"[틱+{skew}] 503 뒤 다시 보내지 않았거나 너무 많이 보냄: {len(got)}번")
    got[:] = last


def live(*a: str) -> "tuple[int, list[tuple[float, str]]]":
    """표준 출력 줄을 받은 시각과 함께 모은다(TICKJUMP 가 언제 일어났는지 보려고)"""
    pr = subprocess.Popen(["wine", *a], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    ls: "list[tuple[float, str]]" = []
    assert pr.stdout is not None
    for raw in pr.stdout:
        ls.append((time.time(), raw.decode("utf-8", "replace").strip()))
    return pr.wait(60), ls


# 2026-12-24(5판): 재시도 대기 중에 틱이 2^31 넘게 건너뛰면 부호 있는 비교가 대기를 미래로 보아 다시 보내지 않았다.
# 503 세 번(대기 1·2·4초) 뒤 넷째에 200. 셋째 503 과 원래 재시도 사이(4초 대기 안)에 틱을 건너뛰게 한다
saved = got[:]


def retry(by: str) -> "tuple[list[float], float]":
    got.clear()
    arr.clear()
    fail[0] = 3
    rc, ls = live(str(exe), "--portable", "1", "--site-key", KEY.hex(), "--console", f"127.0.0.1:{srv.server_port}", "--levels", "500:2", "--run-ms", "13000",
                  *(["--tick-jump", f"7800:{by}"] if by else []))
    fail[0] = 0
    tj = next((t for t, x in ls if x == "TICKJUMP"), 0.0)
    ck(rc == 0 and bool(tj) == bool(by), f"[+{by or 0}] 모듈 실행 {rc}, TICKJUMP {'있음' if tj else '없음'}")
    t0 = next((t for t, x in ls if x == "READY"), arr[0] if arr else 0.0)
    print(f"     [+{by or 0}] 받은 시각 {[round(t - t0, 2) for t in arr]}" + (f", 건너뛰기 {tj - t0:.2f}" if tj else ""), flush=True)
    return arr[:], tj


def landed(a: "list[float]", tj: float, gap: float) -> bool:
    # 셋째 503 을 읽은 뒤(셋째 도착 + 0.75초 넘게)이고 원래 재시도(셋째 도착 + 자연 간격 - 0.5초)보다 앞
    return len(a) >= 3 and a[2] + 0.75 < tj < a[2] + gap - 0.5


n0 = len(err)
a, _ = retry("")
gap = a[3] - a[2] if len(a) == 4 else 0.0
ck(len(a) == 4 and gap >= 4.0, f"[대조 점프 없음] 503 세 번 뒤 넷째 전송, 넷째-셋째 = 원래 대기 4초 이상: {len(a)}번, {gap:.2f}초")
a, tj = retry("5000")
ck(len(a) == 4 and landed(a, tj, gap) and a[3] - tj < 1.5, f"[대조 +5000] 대기 중 5초 건너뛰면 곧 넷째 전송: {len(a)}번")
ctl = len(err) == n0
print(("ok   " if ctl else "실패 ") + "[대조] 재시도 대기와 틱 건너뛰기 시험 장치", flush=True)
a, tj = retry("3000000000")
ck(len(a) < 3 or landed(a, tj, gap), f"[검사 +3000000000] 건너뛰기가 셋째 503 과 원래 재시도 사이가 아님(시험이 결함을 보지 못함): {tj - a[2] if len(a) >= 3 and tj else -1:.2f}초")
ok4 = len(a) == 4 and a[3] - a[2] < gap - 1.0
ck(ok4, f"[검사 +3000000000] 재시도 대기 중 틱을 건너뛴 뒤 넷째 전송(정확히 4번, 넷째-셋째 < {gap - 1.0:.2f}초): {len(a)}번")
print(("ok   " if ok4 else "실패 ") + "[검사 +3000000000] 재시도 대기 중 틱 건너뛰기", flush=True)
if not ctl:
    err.append("대조가 실패해 검사 결과를 믿을 수 없음")
got[:] = saved
WANT = {"schema", "incident_id", "agent_id", "host", "os_code", "wall", "level", "total", "fam", "feat", "timeline", "paths", "suspects", "cmds", "caps", "test_flag"}
for raw in [p.read_bytes() for p in records()] + [b for _, _, b in got[-1:]]:
    try:
        j = json.loads(raw.decode("utf-8"))
    except ValueError as e:
        ck(False, f"JSON 이 아님 {e}")
        continue
    ck(set(j) == WANT, f"항목이 다름 {sorted(set(j) ^ WANT)}")
    ck(j["schema"] == "RGI1" and j["incident_id"] == "1a2b3c4d" and j["level"] == 3 and len(j["fam"]) == 9 and len(j["feat"]) == 40 and j["feat"][9] == 12, "값이 다름")
    ck(len(j["paths"]) == 2 and all("홍길동" not in p and "%U%" in p for p in j["paths"]) and '"따옴표"' in j["paths"][1] and "🙂" in j["paths"][0], f"경로 {j['paths']}")
    ck([(x["pid"], x["age_s"], x["wr_kbps"], x["loc"]) for x in j["suspects"]] == [(4242, 35, 910, 3), (777, 86400, 12, 2)] and '"도구".exe' in j["suspects"][0]["image"] and j["suspects"][1]["image"] == "7z.exe", f"의심 프로그램 {j['suspects']}")
    ck(len(j["cmds"]) == 1 and "%U%\\a b.exe" in j["cmds"][0] and "홍길동전.txt" in j["cmds"][0], f"명령줄 {j['cmds']}")
    ck([t["level"] for t in j["timeline"]] == [1, 2, 3] and abs(j["wall"] / 1000 - time.time()) < 100, f"시간표 {j['timeline']} {j['wall']}")
keep = len(records())
pk = b"PK"
DECOY = pk + b"\3\4" + bytes((i * 31 + 7) % 251 for i in range(4, 6122)) + pk + b"\5\6" + bytes(18)
user = next(p for p in (C / "users").iterdir() if p.name not in ("Public", "공용"))
docs = user / "Documents"
docs = docs if docs.is_dir() and not docs.is_symlink() else None
ours = [C / "!000_예산.xlsx", C / "힣_보관_2.docx"] + ([docs / "힣_보관.docx"] if docs else [])
other = C / "!000_예산_2.xlsx"
for q in ours:
    q.write_bytes(DECOY)
other.write_bytes(DECOY[:-1] + b"x")
rc, out = w(str(exe), "--uninstall", "--pin", PIN, "--quiet")
ck(rc == 0 and not (D / "rgagent.exe").exists(), f"제거 {rc} {out[-200:]}")
ck("--resident" not in w("reg", "query", RUN)[1], "Run 값이 남음")
ck(w("sc", "query", "RansomeGuard")[0] != 0, "서비스가 남음")
ck(len(records()) == keep, "사건 기록을 지움")
ck(not any(q.exists() for q in ours), f"제거 뒤에도 미끼가 남음 {[str(q) for q in ours if q.exists()]}")
ck(other.exists(), "내용이 다른 사용자 파일을 지움")
other.unlink(missing_ok=True)
print("\n".join(err) or "svc ok")
sys.exit(bool(err))
