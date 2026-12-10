"""다른 작업이 GPU 를 쓰면 학습을 잠시 멈춘다."""
from __future__ import annotations

import os
import subprocess
import time
from dataclasses import dataclass
from typing import Callable, Sequence


@dataclass(frozen=True)
class GuardConfig:
    poll_s: float = 10.0
    busy_percent: float = 20.0
    busy_hold_s: float = 30.0
    quiet_s: float = 60.0


class GpuGuard:
    """nvidia-smi 를 10초마다 보고 다른 프로세스가 바쁘면 기다린다."""

    def __init__(
        self,
        enabled: bool = True,
        gpu_index: int = 0,
        log: Callable[[dict[str, object]], None] | None = None,
        config: GuardConfig | None = None,
        runner: Callable[[Sequence[str]], str] | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], None] = time.sleep,
    ) -> None:
        self.enabled = enabled
        self.gpu_index = gpu_index
        self.log = log
        self.config = config or GuardConfig()
        self._runner = runner
        self._clock = clock
        self._sleep = sleeper
        self._busy_since: float | None = None
        self._quiet_since: float | None = None
        self._next_sample = 0.0
        self.paused = False

    def _run(self, args: Sequence[str]) -> str:
        if self._runner is not None:
            return self._runner(args)
        try:
            result = subprocess.run(
                list(args),
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return ""
        return result.stdout

    def other_process_busy(self) -> bool:
        if not self.enabled:
            return False
        my_pid = os.getpid()
        pmon = self._run(
            [
                "nvidia-smi",
                "-i",
                str(self.gpu_index),
                "pmon",
                "-s",
                "u",
                "-c",
                "1",
            ]
        )
        rows: list[tuple[int, int]] = []
        for line in pmon.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) < 4:
                continue
            try:
                gpu_index = int(parts[0])
                pid = int(parts[1])
                sm = int(parts[3])
            except ValueError:
                continue
            if gpu_index == self.gpu_index:
                rows.append((pid, sm))
        if rows:
            return any(pid != my_pid and sm > self.config.busy_percent for pid, sm in rows)
        util_text = self._run(
            [
                "nvidia-smi",
                f"--id={self.gpu_index}",
                "--query-gpu=utilization.gpu",
                "--format=csv,noheader,nounits",
            ]
        )
        pids_text = self._run(
            [
                "nvidia-smi",
                f"--id={self.gpu_index}",
                "--query-compute-apps=pid",
                "--format=csv,noheader,nounits",
            ]
        )
        try:
            util = max(int(x.strip()) for x in util_text.splitlines() if x.strip())
        except ValueError:
            return False
        others = False
        for line in pids_text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                pid = int(line.split(",")[0].strip())
            except ValueError:
                continue
            if pid != my_pid:
                others = True
                break
        return others and util > self.config.busy_percent

    def _emit(self, event: str, util_busy: bool) -> None:
        if self.log is not None:
            self.log(
                {
                    "kind": "guard",
                    "event": event,
                    "gpu": self.gpu_index,
                    "other_busy": util_busy,
                    "time": self._clock(),
                }
            )

    def wait_if_busy(self) -> None:
        if not self.enabled:
            return
        if not self.paused and self._clock() < self._next_sample:
            return
        while True:
            busy = self.other_process_busy()
            now = self._clock()
            self._next_sample = now + self.config.poll_s
            if busy:
                self._quiet_since = None
                if self._busy_since is None:
                    self._busy_since = now
                if not self.paused and now - self._busy_since >= self.config.busy_hold_s:
                    self.paused = True
                    self._emit("pause", True)
            else:
                self._busy_since = None
                if not self.paused:
                    return
                if self._quiet_since is None:
                    self._quiet_since = now
                if now - self._quiet_since >= self.config.quiet_s:
                    self.paused = False
                    self._quiet_since = None
                    self._emit("resume", False)
                    return
            self._sleep(self.config.poll_s)

    def check_once(self) -> bool:
        """한 번 표본을 보고 지금 멈춤 상태인지 돌려준다."""
        busy = self.other_process_busy()
        now = self._clock()
        if busy:
            self._quiet_since = None
            if self._busy_since is None:
                self._busy_since = now
            if not self.paused and now - self._busy_since >= self.config.busy_hold_s:
                self.paused = True
                self._emit("pause", True)
        else:
            self._busy_since = None
            if self.paused:
                if self._quiet_since is None:
                    self._quiet_since = now
                if now - self._quiet_since >= self.config.quiet_s:
                    self.paused = False
                    self._quiet_since = None
                    self._emit("resume", False)
        return self.paused