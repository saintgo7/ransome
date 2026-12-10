from __future__ import annotations

from typing import Sequence

from llm.guard import GpuGuard, GuardConfig


def test_pause_and_resume_after_quiet() -> None:
    clock = [0.0]
    pid_calls = [0]
    events: list[dict[str, object]] = []

    def runner(args: Sequence[str]) -> str:
        joined = " ".join(args)
        if "pmon" in joined:
            return ""
        if "utilization.gpu" in joined:
            return "80\n"
        pid_calls[0] += 1
        # 처음 네 번은 다른 프로세스가 있고, 그 뒤에는 없다.
        return "4242\n" if pid_calls[0] <= 4 else ""

    def sleeper(seconds: float) -> None:
        clock[0] += seconds

    guard = GpuGuard(
        enabled=True,
        gpu_index=1,
        log=events.append,
        config=GuardConfig(poll_s=10.0, busy_hold_s=30.0, quiet_s=60.0),
        runner=runner,
        clock=lambda: clock[0],
        sleeper=sleeper,
    )
    guard.wait_if_busy()
    names = [event["event"] for event in events]
    assert names == ["pause", "resume"]
    assert not guard.paused


def test_disabled_does_nothing() -> None:
    guard = GpuGuard(enabled=False)
    guard.wait_if_busy()
    assert not guard.paused