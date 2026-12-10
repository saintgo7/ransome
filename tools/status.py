#!/usr/bin/env python3
"""공식 측정 결과(tools/campaign.py)를 사이트의 검증 상태표로 옮긴다. 숫자를 손으로 적지 않는다.

status.py <공격 결과.json> <일상 작업 결과.json> <빠른 공격 결과.json> <미끼까지 쓸기 결과.json> [--check]
앞의 둘은 campaign.py, 셋째는 fast.py, 넷째는 sweep.py 가 만든다. --check 는 쓰지 않고 지금 파일과 같은지만 본다.
"""
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent


def main() -> int:
    d, daily, fast, sweep = (json.loads(pathlib.Path(x).read_text(encoding="utf-8")) for x in sys.argv[1:5])
    if len({x["agent_sha256"] for x in (d, daily, fast, sweep)}) != 1 or any(x["warned"] != x["runs"] for x in fast["summary"]):
        sys.exit("결과마다 에이전트가 다르거나, 빠른 공격을 놓친 적이 있음. 문장을 다시 정한다")
    if not all(r["bait"] for r in daily["runs"] if r["kind"] == "benign"):
        sys.exit("일상 작업은 꾸러미의 기본값대로 미끼를 켜고 잰 결과여야 함")
    s, b = d["summary"], daily["summary"]
    then = [r for r in sweep["runs"] if r["name"].startswith("then_")]
    alone = [r for r in sweep["runs"] if r not in then]
    loud = [r for r in then if r["max_level"] >= 2]
    kind = lambda rows: len({r["name"] for r in rows})  # noqa: E731
    if kind(then) != b["benign_kinds"] or not loud or any(r["max_level"] >= 2 for r in alone):
        sys.exit("미끼까지 쓸어 간 결과가 달라짐. 문장을 다시 정한다")
    asked = sum(r["max_level"] == 1 for r in alone)
    slow = s["by_rate"]["2"]["ms_to_warning"]
    at = s["by_rate"]["20"]
    loss, ms = at["files_before_warning"], at["ms_to_warning"]
    missed = s["attack_runs"] - s["warned"]
    top = s["by_rate"]["100"]["files_before_warning"]["max"]
    rate = max(x["rate"] for x in fast["summary"])
    worst = max(x["max"] for x in fast["summary"] if x["rate"] == rate)
    out = {
        "updated": max(d["date"], daily["date"], sweep["date"]),
        "stages": {
            "simulated": {
                "ko": f"공격 흉내 {s['attack_kinds']}종 {s['attack_runs']}번 가운데 {s['warned']}번 경고" + (f", {missed}번 놓침" if missed else ""),
                "en": f"Warned in {s['warned']} of {s['attack_runs']} simulated attacks ({s['attack_kinds']} kinds)",
            },
            "virtual_pc": None, "real_pc": None, "field": None,
        },
        "metrics": {
            "files_lost_before_warning": {
                "ko": f"보통 {loss['median']:g}개, 가장 많았을 때 {loss['max']:g}개 (1초에 20개씩 망가뜨릴 때). 빠를수록 더 잃습니다: 1초에 100개면 {top:g}개, {rate:,.0f}개면 {worst:,}개까지 잃은 적이 있습니다",
                "en": f"Typically {loss['median']:g}, most seen {loss['max']:g} (at 20 files a second). Faster attacks cost more: most seen {top:g} at 100 a second and {worst:,} at {rate:,.0f} a second",
            },
            "seconds_to_warning": {
                "ko": f"보통 {ms['median'] / 1000:.1f}초, 가장 길었을 때 {ms['max'] / 1000:.1f}초 (1초에 20개씩 망가뜨릴 때). 느린 공격은 늦게 압니다: 1초에 2개면 보통 {slow['median'] / 1000:.1f}초, 가장 길었을 때 {slow['max'] / 1000:.1f}초",
                "en": f"Typically {ms['median'] / 1000:.1f} s, longest seen {ms['max'] / 1000:.1f} s (at 20 files a second). Slow attacks take longer to notice: typically {slow['median'] / 1000:.1f} s, longest seen {slow['max'] / 1000:.1f} s at 2 a second",
            },
            "false_warnings": {
                "ko": f"흉내 낸 일상 작업 {b['benign_kinds']}종 {b['benign_runs']}번 가운데 경고 {b['benign_warned']}번, 작은 창으로 물은 것 {b['benign_asked']}번 (문서 보안 프로그램은 설정에 미리 적어 두고). 미끼 파일까지 옮기거나 이름을 바꾸거나 지우는 {kind(alone)}종 {len(alone)}번에서는 경고 없이 {asked}번 물었습니다. 그 질문에 답하지 않고 일상 작업을 이어서 하면 {len(then)}번 가운데 {len(loud)}번 경고했습니다(파일을 한꺼번에 고쳐 쓰는 {kind(loud)}종)",
                "en": f"{b['benign_warned']} warnings and {b['benign_asked']} small questions in {b['benign_runs']} runs of {b['benign_kinds']} simulated everyday tasks (document-protection software entered in the settings first). Moving, renaming or deleting the bait files too: no warning, {asked} small questions in {len(alone)} runs of {kind(alone)} tasks. Leaving that question unanswered and carrying on with everyday tasks: {len(loud)} warnings in {len(then)} runs (the {kind(loud)} tasks that rewrite many files at once)",
            },
            "idle_memory": None,
        },
    }
    path, text = ROOT / "site" / "data" / "status.json", json.dumps(out, ensure_ascii=False, indent=2) + "\n"
    if "--check" in sys.argv:
        return 0 if path.read_text(encoding="utf-8") == text else print("상태표가 측정 결과와 다름") or 1
    path.write_text(text, encoding="utf-8")
    print(json.dumps(out["metrics"], ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
