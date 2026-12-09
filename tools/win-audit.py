#!/usr/bin/env python3
"""win-audit.py <exe> [최대 바이트] : XP SP3·i586 하한을 정적으로 확인한다.
가져오기 허용 목록, 금지 명령어(cmov, mmx, sse, fcomi), PE 서브시스템 5.1, 크기."""
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OBJDUMP = "i686-w64-mingw32-objdump"
OPS = re.compile(r"\t(cmov\w*|fcomi\w*|fucomi\w*|sysenter|[lms]fence|prefetch\w*|movnt\w*)\b|%xmm|%ymm|%mm[0-7]")


def allowed() -> dict[str, set[str]]:
    table: dict[str, set[str]] = {}
    with open(os.path.join(ROOT, "contracts", "win32_allow.tsv"), encoding="utf-8") as f:
        for line in f:
            if line.strip() and not line.startswith("#"):
                dll, names = line.rstrip("\n").split("\t")
                table[dll.lower()] = set(names.split())
    return table


def run(*args: str) -> str:
    return subprocess.run([OBJDUMP, *args], capture_output=True, text=True, check=True, errors="replace").stdout


def main() -> int:
    exe = sys.argv[1]
    limit = int(sys.argv[2]) if len(sys.argv) > 2 else 262144
    bad: list[str] = []
    head = run("-p", exe)
    table = allowed()
    dll, count = "", 0
    for line in head.splitlines():
        m = re.match(r"\s*DLL Name: (\S+)", line)
        if m:
            dll = m.group(1)
            if dll.lower() not in table:
                bad.append(f"허용 목록에 없는 DLL: {dll}")
            continue
        m = re.match(r"\s*[0-9a-f]+\s+(?:<none>\s+)?[0-9a-f]+\s+([A-Za-z_]\w*)\s*$", line)
        if dll and m:
            count += 1
            if dll.lower() in table and m.group(1) not in table[dll.lower()]:
                bad.append(f"허용 목록에 없는 함수: {dll}!{m.group(1)}")
    ver = [int(x) for x in re.findall(r"M(?:ajor|inor)SubsystemVersion\s+(\d+)", head)]
    if ver[:2] != [5, 1]:
        bad.append(f"서브시스템 버전이 5.1 이 아님: {ver[:2]}")
    ops = [x.strip() for x in run("-d", "--no-show-raw-insn", exe).splitlines() if OPS.search(x)]
    if ops:
        bad.append(f"금지 명령어 {len(ops)}건: " + " | ".join(ops[:5]))
    size = os.path.getsize(exe)
    if size > limit:
        bad.append(f"크기 {size} > {limit}")
    if count == 0:
        bad.append("가져오기를 하나도 읽지 못함")
    print(f"audit {os.path.basename(exe)}: imports={count} size={size} " + ("OK" if not bad else "FAIL"))
    for b in bad:
        print("  " + b)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
