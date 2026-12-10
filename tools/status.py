#!/usr/bin/env python3
"""공식 측정 결과(tools/campaign.py)를 사이트의 검증 상태표로 옮긴다. 숫자를 손으로 적지 않는다.

status.py <측정 결과.json>
"""
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent


def main() -> int:
    d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
    s = d["summary"]
    at = s["by_rate"]["20"]
    loss, ms = at["files_before_warning"], at["ms_to_warning"]
    missed = s["attack_runs"] - s["warned"]
    worst = max(int(str(r["loss_l2"])) for r in d["runs"] if r.get("loss_l2") is not None)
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
                "ko": f"보통 {loss['median']:g}개, 많으면 {loss['max']:g}개 (1초에 20개씩 망가뜨릴 때). 모든 속도에서 가장 많을 때 {worst}개",
                "en": f"Typically {loss['median']:g}, at most {loss['max']:g} (at 20 files a second). Worst at any speed: {worst}",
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
