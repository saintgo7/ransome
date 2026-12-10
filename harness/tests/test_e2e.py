from __future__ import annotations

import os
import re
import shutil
import subprocess
import textwrap
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]

FAKE_SIM = r'''
import json
import os
import sys
import time


def main() -> int:
    cmd = sys.argv[1]
    if cmd == "init":
        box = sys.argv[2]
        os.makedirs(os.path.join(box, "sub"), exist_ok=True)
        with open(os.path.join(box, ".rg-sandbox"), "w", encoding="utf-8") as f:
            f.write("fake")
        with open(os.path.join(box, "sub", "a.txt"), "w", encoding="utf-8") as f:
            f.write("a")
        return 0
    if cmd == "run":
        truth = sys.argv[sys.argv.index("--truth") + 1]
        with open(truth, "w", encoding="utf-8") as f:
            for i in range(3):
                f.write(json.dumps({
                    "wall": int(time.time() * 1000),
                    "path_hash": i,
                    "op": "destroy",
                }) + "\n")
                f.flush()
                time.sleep(0.05)
        return 0
    if cmd == "restore":
        print("RESTORED 1")
        return 0
    if cmd == "profiles":
        print("full_rename")
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
'''

FAKE_AGENT = r'''#!/bin/bash
echo "RG READY roots=2 tick=0"
sleep 1
wall=$(date +%s%3N)
echo "RG LEVEL 2 wall=$wall tick=1000 total=60 strong=1 fam=15,0,0,0,0,0,0,0,0 files=1"
sleep 30
'''

FAKE_WINE = '#!/bin/bash\nexe=$1\nshift\nexec "$exe" "$@"\n'


def test_e2e_with_fake_sim(tmp_path: Path) -> None:
    root = tmp_path / "root"
    (root / "harness").mkdir(parents=True)
    (root / "gates" / "lib").mkdir(parents=True)
    (root / "sim").mkdir()
    fakebin = tmp_path / "bin"
    fakebin.mkdir()

    shutil.copy(REPO / "harness" / "e2e_wine.sh", root / "harness" / "e2e_wine.sh")
    shutil.copy(REPO / "harness" / "e2e_helper.py", root / "harness" / "e2e_helper.py")
    shutil.copy(REPO / "gates" / "lib" / "wine_agent.py", root / "gates" / "lib" / "wine_agent.py")
    (root / "sim" / "__init__.py").write_text("", encoding="utf-8")
    (root / "sim" / "ransim.py").write_text(textwrap.dedent(FAKE_SIM), encoding="utf-8")

    agent = tmp_path / "fakeagent.exe"
    agent.write_text(textwrap.dedent(FAKE_AGENT), encoding="utf-8")
    agent.chmod(0o755)
    wine = fakebin / "wine"
    wine.write_text(FAKE_WINE, encoding="utf-8")
    wine.chmod(0o755)

    env = os.environ.copy()
    env["PATH"] = str(fakebin) + os.pathsep + env.get("PATH", "")
    p = subprocess.run(
        ["bash", str(root / "harness" / "e2e_wine.sh"), str(agent), "full_rename", "50"],
        cwd=tmp_path,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=90,
    )
    assert p.returncode == 0, p.stderr
    lines = [line for line in p.stdout.splitlines() if line.strip()]
    assert lines, p.stderr
    m = re.fullmatch(
        r"E2E profile=full_rename rate=50 level2_ms=(\d+) loss=(\d+) max_level=(\d+)",
        lines[-1],
    )
    assert m, p.stdout
    assert int(m.group(1)) >= 0
    assert int(m.group(2)) == 3
    assert int(m.group(3)) == 2
