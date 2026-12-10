#!/usr/bin/env python3
"""가져다 쓴 공개 소프트웨어의 허가 글을 모은다.

notices.py agent   <출력>   에이전트 꾸러미에 들어가는 것(QR 그리기, 안내 화면의 QR 읽기)
notices.py console <출력>   콘솔 실행 파일에 들어가는 것(러스트 꾸러미 전부와 화면의 QR 읽기)
허가 글이 없는 꾸러미가 하나라도 있거나 허용하지 않는 허가가 섞이면 실패한다.
"""
import json
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
ALLOWED = {"MIT", "Apache-2.0", "BSD-3-Clause", "BSD-2-Clause", "Zlib", "ISC", "Unicode-3.0", "0BSD", "Unlicense", "BSL-1.0", "CC0-1.0"}
LINE = "=" * 72


def c_comment(path: pathlib.Path) -> str:
    head = path.read_text(encoding="utf-8").split("*/", 1)[0]
    return "\n".join(re.sub(r"^\s*/?\*\s?", "", x).rstrip() for x in head.splitlines()).strip()


def agent_parts() -> "list[tuple[str, str, str]]":
    js = ROOT / "console/web/node_modules/jsqr"
    return [("QR Code generator library (Project Nayuki)", "MIT", c_comment(ROOT / "third_party/qrcodegen/qrcodegen.c")),
            ("jsQR (안내 화면의 QR 읽기)", "Apache-2.0", (js / "LICENSE").read_text(encoding="utf-8").strip())]


MIT = """Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE."""


def texts(d: pathlib.Path, lic: str, authors: "list[str]") -> str:
    found = {p.name: p.read_text(encoding="utf-8", errors="replace").strip() for p in sorted(d.iterdir())
             if p.is_file() and re.match(r"(?i)(licen[cs]e|copying|notice|unlicense|copyright)", p.name)}
    pick_mit = [t for n, t in found.items() if "MIT" in n.upper()]
    if pick_mit and " AND " not in lic and re.search(r"\bMIT\b", lic):  # 여럿 가운데 고를 수 있으면 짧은 MIT 를 고른다
        return pick_mit[0]
    if not found and lic == "MIT":  # 꾸러미에 글이 빠진 경우 표준 글과 지은이
        return f"Copyright (c) {', '.join(re.sub(r' *<.*?>', '', a) for a in authors)}\n\n{MIT}"
    return "\n\n".join(dict.fromkeys(found.values()))


def crates() -> "list[tuple[str, str, str]]":
    seen: "dict[str, tuple[str, str]]" = {}
    for target in ("x86_64-pc-windows-gnu", "x86_64-unknown-linux-gnu"):
        r = subprocess.run(["cargo", "tree", "--offline", "-e", "normal", "--prefix", "none", "--no-dedupe", "--target", target, "--format", "{p}|{l}"],
                           cwd=ROOT / "console/server", capture_output=True, text=True, check=True)
        for line in r.stdout.splitlines():
            m = re.match(r"(\S+) v(\S+?)(?: \(.*\))?\|(.*)$", line)
            if m and m[1] != "rg-console":
                seen[f"{m[1]} {m[2]}"] = (m[1], m[3])
    meta = subprocess.run(["cargo", "metadata", "--offline", "--format-version", "1"], cwd=ROOT / "console/server", capture_output=True, text=True, check=True)
    where = {f"{p['name']} {p['version']}": p for p in json.loads(meta.stdout)["packages"]}
    return [(k, lic, texts(pathlib.Path(where[k]["manifest_path"]).parent, lic, where[k]["authors"])) for k, (_, lic) in sorted(seen.items())]


def main() -> int:
    if len(sys.argv) != 3 or sys.argv[1] not in ("agent", "console"):
        print(__doc__)
        return 2
    parts = agent_parts()[1:] + crates() if sys.argv[1] == "console" else agent_parts()
    bad = [f"{n}: 허가 글 없음 ({lic})" for n, lic, t in parts if not t]
    for n, lic, _ in parts:
        for clause in re.split(r"\s+AND\s+", lic.replace("(", "").replace(")", "")):
            if not set(re.split(r"\s+OR\s+|/", clause)) & ALLOWED:
                bad.append(f"{n}: 허용하지 않는 허가 {lic}")
    same: "dict[str, list[str]]" = {}
    for n, lic, t in parts:
        same.setdefault(t, []).append(f"{n} — {lic}")
    out = ["이 프로그램에는 아래 공개 소프트웨어가 들어 있습니다.", "This program includes the following open-source software.", ""]
    for t, names in same.items():
        out += [LINE, *names, LINE, t, ""]
    pathlib.Path(sys.argv[2]).write_text("\n".join(out), encoding="utf-8")
    print("\n".join(bad) or f"공개 소프트웨어 {len(parts)}개, 허가 글 {len(same)}가지")
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
