"""학습 자료에 지름길이 있는지 본다: w3_01_shortcut.py <자료 폴더>

낱말만 세는 모델이 잘 맞히면 자료가 답을 흘리고 있다는 뜻이다. 숫자는 진짜 근거이므로 숫자만 보는 모델은 견줄 값으로 찍기만 한다.
짝(pair)은 같은 PC, 같은 낱말에서 사실 한둘이 달라 답이 갈리는 두 사건이다.
"""
import collections
import json
import pathlib
import re
import sys
from typing import Any

import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.feature_extraction.text import HashingVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import f1_score

Case = dict[str, Any]


def load(p: pathlib.Path) -> list[Case]:
    return [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines()]


def numbers(s: list[Case]) -> np.ndarray:
    return np.array([x["input"]["feat"] + x["input"]["fam"] + [x["input"]["total"], x["input"]["level"]]
                     + [len(x["input"][k]) for k in ("paths", "cmds", "suspects", "timeline")] for x in s])


def words(x: Case) -> str:
    i = x["input"]
    return " ".join([i["host"], *i["paths"], *i["cmds"], *(f"{s['image']} L{s['loc']}" for s in i["suspects"])])


def main() -> int:
    d = pathlib.Path(sys.argv[1])
    train, test = load(d / "train.jsonl"), load(d / "test.jsonl")
    yt = [x["gold"]["verdict"] for x in train]
    ye = np.array([x["gold"]["verdict"] for x in test])
    seen = {x["scenario"] for x in train}
    mask = np.array([x["scenario"] in seen for x in test])
    vec = HashingVectorizer(token_pattern=r"[^\\/\s.\"]+|\.[A-Za-z0-9]+", n_features=2**18, ngram_range=(1, 2))
    guess = {
        "숫자만": HistGradientBoostingClassifier(max_iter=200).fit(numbers(train), yt).predict(numbers(test)),
        "낱말만": LogisticRegression(max_iter=3000).fit(vec.transform(map(words, train)), yt).predict(vec.transform(map(words, test))),
    }
    bad: list[str] = []
    pairs: dict[str, list[int]] = collections.defaultdict(list)
    for n, x in enumerate(test):
        if x.get("pair"):
            pairs[x["pair"]].append(n)
    full = [v for v in pairs.values() if len(v) == 2]
    if len(full) * 2 < 0.5 * len(test):
        bad.append(f"짝을 이룬 시험 사건이 {len(full) * 2}/{len(test)}")
    for a, b in full:
        wa, wb = set(words(test[a]).split()), set(words(test[b]).split())
        if ye[a] == ye[b]:
            bad.append(f"답이 같은 짝 {test[a]['pair']}")
        if len(wa & wb) < 0.7 * min(len(wa), len(wb)):
            bad.append(f"너무 다른 짝 {test[a]['pair']}")
    for name, p in guess.items():
        f1 = f1_score(ye[mask], p[mask], average="macro")
        both = float(np.mean([p[a] == ye[a] and p[b] == ye[b] for a, b in full])) if full else 1.0
        print(f"{name}: 본 유형 macro F1 {f1:.3f}, 짝 둘 다 맞힘 {both:.3f}, 못 본 유형 정확도 {np.mean(p[~mask] == ye[~mask]):.3f}")
        if name == "낱말만" and (f1 > 0.88 or both > 0.60):
            bad.append(f"{name}으로 너무 잘 맞힘")
    # 근거가 사람이 읽을 문장이고 뜻이 있는가
    ev = [(e["field"], e["text"]) for x in train + test for e in x["gold"]["evidence"]]
    raw = sum(bool(re.fullmatch(r"\w+=-?\d+", t)) or not re.search("[가-힣]", t) for _, t in ev)
    if raw:
        bad.append(f"읽을 수 없는 근거 {raw}/{len(ev)}")
    if any(f.startswith("timeline") and f.endswith("level") for f, _ in ev):
        bad.append("뜻 없는 근거(timeline 의 level)")
    sums = [x["gold"]["summary_ko"] for x in train]
    if len(set(sums)) < 0.97 * len(sums):
        bad.append(f"같은 요약 {len(sums) - len(set(sums))}/{len(sums)}")
    print("\n".join(dict.fromkeys(bad)) if bad else "지름길 없음")
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
