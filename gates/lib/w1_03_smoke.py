#!/usr/bin/env python3
"""에이전트 연기 시험(대역 코어): 미끼 변경 → 3단계, 200개 수정에 유실 없음, 자기 폴더에 쓰지 않음."""
import os
import re
import shutil
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from wine_agent import Agent  # noqa: E402

exe = sys.argv[1]
base = tempfile.mkdtemp(prefix="rgsmoke")
bindir = os.path.join(base, "bin")
os.mkdir(bindir)
shutil.copy(exe, bindir)
exe = os.path.join(bindir, os.path.basename(exe))
a, b = os.path.join(base, "자료"), os.path.join(base, "자료", "하위 폴더")
os.makedirs(b)
for d in (a, b):
    for i in range(100):
        with open(os.path.join(d, f"문서{i}.txt"), "w", encoding="utf-8") as f:
            f.write("보통 글 " * 200)


def fail(msg: str, ag: "Agent | None" = None) -> None:
    print("FAIL:", msg)
    if ag:
        print("\n".join(s for _, s in ag.lines[-25:]))
        ag.p.kill()
    sys.exit(1)


ag = Agent(exe, [a, b], "--run-ms", "45000", cwd=bindir)
if not ag.wait("RG READY", 30):
    fail("RG READY 가 30초 안에 없음", ag)
names = [os.listdir(d) for d in (a, b)]
extra = [[n for n in ns if not n.startswith("문서") and n != "하위 폴더"] for ns in names]
if any(len(e) != 2 for e in extra):
    fail(f"미끼가 뿌리마다 2개가 아님: {extra}", ag)
if ag.wait("RG LEVEL 1", 2) or ag.wait("RG LEVEL 3", 1):
    fail("미끼를 놓는 것만으로 단계가 올라감", ag)
for d in (a, b):
    for i in range(100):
        with open(os.path.join(d, f"문서{i}.txt"), "a", encoding="utf-8") as f:
            f.write("한 줄 더\n")
time.sleep(6)
if any(s.startswith("RG LEVEL") for _, s in ag.lines if not s.startswith("RG LEVEL 0")):
    fail("보통 수정으로 단계가 올라감", ag)
t0 = time.time()
with open(os.path.join(b, sorted(extra[1])[0]), "wb") as f:
    f.write(os.urandom(5000))
if not ag.wait("RG LEVEL 3", 10):
    fail("미끼를 바꿨는데 10초 안에 3단계가 아님", ag)
print(f"canary -> level 3 in {time.time() - t0:.2f}s")
if not ag.wait("RG UI 3", 3):
    fail("화면 모듈에 전달되지 않음", ag)
rc = ag.close(60)
self_lines = [s for _, s in ag.lines if s.startswith("RG SELF")]
if rc != 0 or not self_lines:
    fail(f"정상 종료가 아님 rc={rc} self={self_lines}", ag)
m = re.search(r"events=(\d+) dropped=(\d+)", self_lines[-1])
if not m or int(m.group(1)) < 200 or int(m.group(2)) != 0:
    fail("사건 수 또는 유실 수가 틀림: " + self_lines[-1], ag)
if os.listdir(bindir) != [os.path.basename(exe)]:
    fail(f"실행 파일 폴더에 무언가를 썼음: {os.listdir(bindir)}")
left = [n for n in os.listdir(a) if not n.startswith("문서") and n != "하위 폴더"]
if left:
    fail(f"그대로인 미끼가 끝난 뒤에도 남음: {left}")
shutil.rmtree(base)
print("agent smoke ok:", self_lines[-1])
