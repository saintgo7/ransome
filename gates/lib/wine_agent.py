#!/usr/bin/env python3
"""wine 에서 에이전트를 띄우고 표준 출력 줄을 읽는 시험 도구. 폴더마다 감시 뿌리로 준다
(wine 은 먼저 있던 하위 폴더의 변경을 알리지 않는다)."""
from __future__ import annotations

import os
import queue
import subprocess
import threading
import time


def winpath(p: str) -> str:
    return "Z:" + os.path.abspath(p).replace("/", "\\")


class Agent:
    def __init__(self, exe: str, roots: list[str], *args: str, cwd: str | None = None) -> None:
        cmd = ["wine", os.path.abspath(exe), "--portable", *[winpath(r) for r in roots], "--log-stdout", *args]
        self.p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, cwd=cwd)
        self.lines: list[tuple[float, str]] = []
        self.q: queue.Queue[str] = queue.Queue()
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self) -> None:
        assert self.p.stdout is not None
        for raw in self.p.stdout:
            s = raw.decode("utf-8", "replace").rstrip("\r\n")
            self.lines.append((time.time(), s))
            self.q.put(s)

    def wait(self, prefix: str, timeout: float) -> str | None:
        end = time.time() + timeout
        for _, s in list(self.lines):
            if s.startswith(prefix):
                return s
        while time.time() < end:
            try:
                s = self.q.get(timeout=max(0.05, end - time.time()))
            except queue.Empty:
                break
            if s.startswith(prefix):
                return s
        return None

    def close(self, timeout: float = 20) -> int:
        try:
            return self.p.wait(timeout)
        except subprocess.TimeoutExpired:
            self.p.kill()
            return -9
