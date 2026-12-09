#!/usr/bin/env python3
"""gen_model.py [model.rgt] : 모델 파일을 agent/glue/gen/rg_model.c 로 넣는다. 인자가 없으면 모델 없음."""
import pathlib
import sys

OUT = pathlib.Path(__file__).resolve().parent.parent / "agent/glue/gen/rg_model.c"
data = pathlib.Path(sys.argv[1]).read_bytes() if len(sys.argv) > 1 else b""
if data and (data[:4] != b"RGT1" or len(data) > 51200):
    sys.exit("RGT1 이 아니거나 50KB 를 넘음")
body = ",\n".join(",".join(str(b) for b in data[i:i + 24]) for i in range(0, len(data), 24)) or "0"
note = f"{len(data)}바이트 모델" if data else "지금은 모델 없음"
OUT.write_text(f'/* tools/gen_model.py 가 만든다. {note} */\n#include "rg_host.h"\n'
               f"const unsigned char rg_model_blob[{max(1, len(data))}] = {{{body}}};\n"
               f"const uint32_t rg_model_len = {len(data)};\n", encoding="utf-8")
print(note)
