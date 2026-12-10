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
p = subprocess.Popen(["wine", exe, "--lan", "1", "--lan-port", str(port), "--lan-dest", "127.0.0.1", "--site", "시험", "--site-key", key.hex(),
                      "--levels", "1500:3", "--run-ms", "7000"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
got: list[tuple[float, bytes]] = []
end = time.time() + 60
while time.time() < end:
    try:
        got.append((time.time(), s.recvfrom(2048)[0]))
    except socket.timeout:
        if p.poll() is not None:
            break
out = p.communicate()[0].decode("utf-8", "replace")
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
print("\n".join(err) or f"lan ok: {len(got)} packets")
if err:
    print(out[-1500:])
sys.exit(bool(err))
