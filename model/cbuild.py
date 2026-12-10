"""측정·패리티용 작은 C 도구를 만든다."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
INCLUDES = (
    ROOT / "core" / "event",
    ROOT / "core" / "base",
    ROOT / "core" / "detect",
)


def ensure_binary(
    name: str,
    sources: list[Path],
    build_dir: str,
    extra_cflags: tuple[str, ...] = (),
) -> str:
    out_dir = Path(build_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / name
    if out.is_file():
        newest = max(path.stat().st_mtime for path in sources)
        if out.stat().st_mtime >= newest:
            return str(out)
    cc = os.environ.get("CC", "cc")
    cmd = [
        cc,
        "-std=c99",
        "-O2",
        "-D_GNU_SOURCE",
        "-Wall",
        "-Wextra",
        "-Wpedantic",
        *extra_cflags,
        *(f"-I{path}" for path in INCLUDES),
        *(str(path) for path in sources),
        "-o",
        str(out),
    ]
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"C 빌드 실패: {' '.join(cmd)}\n{proc.stderr}")
    return str(out)


def replay_binary(build_dir: str) -> str:
    return ensure_binary(
        "rgreplay_model",
        [
            ROOT / "model" / "replay.c",
            ROOT / "core" / "event" / "rg_event.c",
            ROOT / "core" / "base" / "rg_tree.c",
            ROOT / "core" / "detect" / "rg_feat.c",
            ROOT / "core" / "detect" / "rg_score.c",
        ],
        build_dir,
    )


def parity_binary(build_dir: str) -> str:
    return ensure_binary(
        "rgt_parity",
        [
            ROOT / "model" / "parity.c",
            ROOT / "core" / "base" / "rg_tree.c",
        ],
        build_dir,
    )
