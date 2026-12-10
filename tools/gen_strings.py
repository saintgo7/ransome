#!/usr/bin/env python3
"""contracts/strings.tsv 에서 agent/glue/gen/rg_strings.{h,c} 를 만든다. --check 면 최신인지 확인만 한다."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GEN = os.path.join(ROOT, "agent", "glue", "gen")


def main() -> int:
    rows: list[list[str]] = []
    with open(os.path.join(ROOT, "contracts", "strings.tsv"), encoding="utf-8") as f:
        for line in f:
            if line.strip() and not line.startswith("#"):
                cols = line.rstrip("\n").split("\t")
                if len(cols) != 3 or not all(cols):
                    raise SystemExit(f"strings.tsv 줄이 잘못됨: {line!r}")
                rows.append(cols)
    head = "/* tools/gen_strings.py 가 만든 파일. 직접 고치지 않는다 */\n"
    h = head + "#ifndef RG_STRINGS_H\n#define RG_STRINGS_H\nenum {\n"
    h += "".join(f"  RGS_{k},\n" for k, _, _ in rows) + "  RGS_COUNT\n};\n#endif\n"
    c = head + '#include "rg_host.h"\n#include "rg_strings.h"\n'
    for name, i in (("ko", 1), ("en", 2)):
        body = "".join('  L"' + r[i].replace("\\", "\\\\").replace('"', '\\"').replace("\\\\n", "\\n") + '",\n' for r in rows)
        c += f"static const wchar_t *const {name}[RGS_COUNT] = {{\n{body}}};\n"
    c += 'const wchar_t *rg_str(int id, int lang_en) {\n  if (id < 0 || id >= RGS_COUNT) return L"";\n  return lang_en ? en[id] : ko[id];\n}\n'
    stale = False
    for name, text in (("rg_strings.h", h), ("rg_strings.c", c)):
        path = os.path.join(GEN, name)
        old = open(path, encoding="utf-8").read() if os.path.exists(path) else ""
        if old != text:
            stale = True
            if "--check" not in sys.argv:
                with open(path, "w", encoding="utf-8") as f:
                    f.write(text)
    if stale and "--check" in sys.argv:
        print("글자 표가 최신이 아님: python3 tools/gen_strings.py")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
