#!/usr/bin/env python3
"""공식 측정 결과(tools/campaign.py)를 사이트의 검증 상태표로 옮긴다. 숫자를 손으로 적지 않는다.

status.py <campaign.py 결과.json> <fast.py 결과.json>
"""
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent


def main() -> int:
    d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
    fast = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))
    if fast["agent_sha256"] != d["agent_sha256"] or any(x["warned"] != x["runs"] for x in fast["summary"]):
        sys.exit("두 결과의 에이전트가 다르거나, 빠른 공격을 놓친 적이 있음. 문장을 다시 정한다")
    s = d["summary"]
    at = s["by_rate"]["20"]
    loss, ms = at["files_before_warning"], at["ms_to_warning"]
    missed = s["attack_runs"] - s["warned"]
    top = s["by_rate"]["100"]["files_before_warning"]["max"]
    rate = max(x["rate"] for x in fast["summary"])
    worst = max(x["max"] for x in fast["summary"] if x["rate"] == rate)
    out = {
        "updated": d["date"],
        "stages": {
            "simulated": {
                "ko": f"공격 흉내 {s['attack_kinds']}종 {s['attack_runs']}번 가운데 {s['warned']}번 경고" + (f", {missed}번 놓침" if missed else ""),
                "en": f"Warned in {s['warned']} of {s['attack_runs']} simulated attacks ({s['attack_kinds']} kinds)",
            },
            "virtual_pc": None, "real_pc": None, "field": None,
        },
        "metrics": {
            "files_lost_before_warning": {
                "ko": f"보통 {loss['median']:g}개, 많으면 {loss['max']:g}개 (1초에 20개씩 망가뜨릴 때). 빠를수록 더 잃습니다: 1초에 100개면 최대 {top:g}개, {rate:,.0f}개면 최대 {worst:,}개",
                "en": f"Typically {loss['median']:g}, at most {loss['max']:g} (at 20 files a second). Faster attacks cost more: up to {top:g} at 100 a second, up to {worst:,} at {rate:,.0f} a second",
            },
            "seconds_to_warning": {
                "ko": f"보통 {ms['median'] / 1000:.1f}초, 길면 {ms['max'] / 1000:.1f}초 (1초에 20개씩 망가뜨릴 때)",
                "en": f"Typically {ms['median'] / 1000:.1f} s, at most {ms['max'] / 1000:.1f} s (at 20 files a second)",
            },
            "false_warnings": {
                "ko": f"일상 작업 {s['benign_kinds']}종 {s['benign_runs']}번 가운데 경고 {s['benign_warned']}번, 작은 창으로 물은 것 {s['benign_asked']}번",
                "en": f"{s['benign_warned']} warnings and {s['benign_asked']} small questions in {s['benign_runs']} runs of {s['benign_kinds']} everyday tasks",
            },
            "idle_memory": None,
        },
    }
    (ROOT / "site" / "data" / "status.json").write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(out["metrics"], ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
