"""콘솔(러스트)과 llm/(파이썬)이 같은지 볼 견본: 줄마다 {"input","prompt","answer","ok"}"""
import copy
import json
import random
import sys
from typing import Any

from llm import ground, prompt

rng = random.Random(5)
for line in open(sys.argv[1], encoding="utf-8"):
    x = json.loads(line)
    good: dict[str, Any] = {**x["gold"], "source": "model"}
    answers = [good]
    d = copy.deepcopy(good)
    k = rng.randrange(7)
    if k == 0:
        d["summary_ko"] += f" {rng.randrange(10**5, 10**6)}개입니다."
    elif k == 1:
        d["summary_ko"] += " zz9tool.exe 입니다."
    elif k == 2:
        d["evidence"][0]["field"] = "suspects[7].image"
    elif k == 3:
        d["verdict"], d["benign_hypothesis"] = "benign_likely", "archive"
    elif k == 4:
        d["evidence"][0]["text"] = d["evidence"][-1]["text"]
    elif k == 5:
        d["confidence"] = 101
    else:
        d["evidence"] = []
    answers.append(d)
    p = prompt.render_chat(prompt.build_messages(x["input"]))
    for a in answers:
        t = json.dumps(a, ensure_ascii=False)
        ok, v, _ = prompt.try_parse(t)
        print(json.dumps({"input": x["input"], "prompt": p, "answer": t, "ok": bool(ok and not ground.violations(x["input"], v))}, ensure_ascii=False))
