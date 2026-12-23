#!/usr/bin/env python3
"""사내망 모듈 끝까지 시험: 모의 껍데기를 wine 에서 띄우고 UDP 를 받아 확인한다."""
import hashlib
import hmac
import json
import pathlib
import socket
import struct
import subprocess
import sys
import time

exe = sys.argv[1]
V = json.loads((pathlib.Path(__file__).resolve().parents[2] / "contracts/vectors/rgm1.json").read_text(encoding="utf-8"))
key = bytes.fromhex(V["site_key"])


def ok(p: bytes) -> bool:
    return len(p) == 128 and p[:5] == b"RGM1\x01" and hmac.compare_digest(hmac.new(key, p[:112], hashlib.sha256).digest()[:16], p[112:])


s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 0))
s.settimeout(0.2)
port = s.getsockname()[1]


def run(*extra: str) -> "tuple[list[tuple[float, bytes]], str]":
    p = subprocess.Popen(["wine", exe, "--lan", "1", "--lan-port", str(port), "--lan-dest", "127.0.0.1", "--site", "시험", "--site-key", key.hex(), *extra],
                         stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    got: list[tuple[float, bytes]] = []
    end = time.time() + 60
    while time.time() < end:
        try:
            got.append((time.time(), s.recvfrom(2048)[0]))
        except socket.timeout:
            if p.poll() is not None:
                break
    return got, p.communicate()[0].decode("utf-8", "replace")


got, out = run("--levels", "1500:3", "--run-ms", "7000")
bad = [g for _, g in got if not ok(g)]
types = [g[5] for _, g in got]
seqs = [struct.unpack_from("<I", g, 24)[0] for _, g in got]
alerts = [t for t, g in got if g[5] == 2]
err = []
if bad:
    err.append(f"MAC·머리가 틀린 패킷 {len(bad)}개")
if 1 not in types[:2]:
    err.append("시작 때 생존 신호 없음")
if len(alerts) < 3:
    err.append(f"ALERT 가 3번 미만: {len(alerts)}")
elif not (0.7 < alerts[1] - alerts[0] < 1.6 and 1.6 < alerts[2] - alerts[1] < 2.7):
    err.append(f"ALERT 간격이 0·1·3초가 아님: {[round(a - alerts[0], 2) for a in alerts]}")
if types[-1:] != [4]:
    err.append("마지막 패킷이 AGENT_STOP 이 아님")
if seqs != sorted(set(seqs)) or (seqs and seqs[0] != 1):
    err.append(f"seq 가 1 부터 커지지 않음: {seqs}")
if "LAN 1" not in out:
    err.append("rg_host_set_lan(1) 을 부르지 않음")
print("\n".join(err) or f"lan ok: {len(got)} packets", flush=True)
if err:
    print(out[-1500:])


def jump(tag: str, by: str, hb_want: int) -> bool:
    """도는 중에 틱을 건너뛴다(시험 빌드 --with ticktest). 시각은 패킷이 도착한 때로 잰다.
    1초에 3단계 → ALERT 0·1초, 2.5초에 건너뛰기, 셋째 ALERT 는 원래 3초. 생존 신호는 60초마다"""
    g, o = run("--levels", "1000:3", "--run-ms", "8000", "--tick-jump", f"2500:{by}")
    hb = [t for t, x in g if x[5] == 1]
    al = [t for t, x in g if x[5] == 2]
    sq = [struct.unpack_from("<I", x, 24)[0] for _, x in g]
    bad: list[str] = []
    if "TICKJUMP" not in o:
        bad.append("틱 건너뛰기가 일어나지 않음")
    if [x for _, x in g if not ok(x)]:
        bad.append("MAC·머리가 틀린 패킷")
    if len(hb) != hb_want or (hb_want == 2 and not hb[1] - hb[0] < 4.5):
        bad.append(f"생존 신호 {len(hb)}번(기대 {hb_want}번{', 둘째는 첫째 뒤 4.5초 안(원래 60초)' if hb_want == 2 else ''}): {[round(t - hb[0], 2) for t in hb]}")
    if len(al) != 3:
        bad.append(f"ALERT {len(al)}번(기대 3번)")
    if [x[5] for _, x in g][-1:] != [4]:
        bad.append("마지막 패킷이 AGENT_STOP 이 아님")
    if sq != sorted(set(sq)) or (sq and sq[0] != 1):
        bad.append(f"seq 가 1 부터 커지지 않음: {sq}")
    t0 = g[0][0] if g else 0.0
    print(("ok   " if not bad else "실패 ") + f"[{tag} +{by}] 틱을 건너뛴 뒤 예약 송신: 패킷 {[(round(t - t0, 2), x[5]) for t, x in g]}", flush=True)
    for b in bad:
        print("     " + b)
    return not bad


# 2026-12-24(5판): 부호 있는 틱 비교는 2^31 넘게 건너뛴 뒤 예약을 미래로 보아 생존 신호·ALERT 가 멈췄다
ctl = jump("대조", "5000", 1)   # 해롭지 않은 건너뛰기: 고치기 전 코드도 통과해야 한다
chk = jump("검사", "3000000000", 2)
if not ctl:
    print("대조가 실패해 검사 결과를 믿을 수 없음")
sys.exit(bool(err) or not ctl or not chk)
