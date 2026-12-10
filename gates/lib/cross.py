"""C 탐지기와 파이썬 기준 구현 대조. cross.py <기록 수> [시작 seed]

같은 무작위 기록을 둘에 넣고 특징 40개, 근거 9개, 합계, 강한 근거 수, 단계를 견준다.
"""
import ctypes as C
import pathlib
import random
import subprocess
import sys
import tempfile

REPO = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "tools/ref"))
import rg_ref  # noqa: E402  # pyright: ignore[reportMissingImports]
from gen_random import make_event  # noqa: E402  # pyright: ignore[reportMissingImports]

DET, EVT = REPO / "core/detect", REPO / "core/event"


class Verdict(C.Structure):
    _fields_ = [("fam", C.c_int32 * 9), ("total", C.c_int32), ("strong", C.c_int32), ("level", C.c_int32)]


def build(out: pathlib.Path) -> C.CDLL:
    src = [DET / "rg_feat.c", DET / "rg_score.c", EVT / "rg_event.c"]
    subprocess.run(["gcc", "-std=gnu11", "-O2", "-shared", "-fPIC", f"-I{DET}", f"-I{EVT}", *map(str, src), "-o", str(out)], check=True)
    lib = C.CDLL(str(out))
    lib.rg_feat_init.argtypes = lib.rg_score_init.argtypes = [C.c_void_p]
    lib.rg_feat_push.argtypes = [C.c_void_p, C.c_char_p]
    lib.rg_feat_vector.argtypes = [C.c_void_p, C.c_uint32, C.c_void_p]
    lib.rg_score_step.argtypes = [C.c_void_p, C.c_uint32, C.c_void_p, C.c_int, C.c_int32, C.c_void_p]
    return lib


def compare(lib: C.CDLL, recs: list[bytes]) -> str | None:
    feat, score = C.create_string_buffer(65536), C.create_string_buffer(1024)
    lib.rg_feat_init(feat)
    lib.rg_score_init(score)
    ref, ref_score = rg_ref.Ref(), rg_ref.Score()
    for i, rec in enumerate(recs):
        ref.push(rec)
        lib.rg_feat_push(feat, rec)
        if i % 7 and i != len(recs) - 1:
            continue
        now = int.from_bytes(rec[:4], "little")
        want_f = ref.vector(now)
        w = ref_score.step(now, want_f, 0, 0)
        out, v = (C.c_int32 * 40)(), Verdict()
        lib.rg_feat_vector(feat, now, out)
        lib.rg_score_step(score, now, out, 0, 0, C.byref(v))
        want = [*want_f, *w.fam, w.total, w.strong, w.level]
        got = [*out, *v.fam, v.total, v.strong, v.level]
        if got != want:
            j = next(j for j, (a, b) in enumerate(zip(got, want)) if a != b)
            name = f"특징 {j}" if j < 40 else [*(f"F{k}" for k in range(1, 10)), "합계", "강한 근거", "단계"][j - 40]
            return f"사건 {i} {name}: C {got[j]}, 기준 {want[j]}"
    return None


def fast(seed: int, files: int, rate: int, wait: int) -> list[bytes]:
    """복사 후 삭제를 아주 빠르게: DELETE 는 바로, CREATE 는 wait ms 뒤. 짝을 찾는 고리가 여러 번 돈다"""
    rng, evs = random.Random(seed), []
    for i in range(files):
        t, path = 1000 + i * 1000 // rate, f"C:\\d{rng.randrange(3)}\\r{i}.docx"
        evs.append(make_event(rng, t, path, rg_ref.KIND_DELETE, 0))
        evs.append(make_event(rng, t + wait + rng.randrange(40), path + ".locked", rg_ref.KIND_CREATE, 0, high_ent=True))
    return [e.pack() for e in sorted(evs, key=lambda e: e.t_ms)]


def main() -> int:
    count, first = int(sys.argv[1]), int(sys.argv[2]) if len(sys.argv) > 2 else 0
    with tempfile.TemporaryDirectory() as tmp:
        lib, rgl, bad = build(pathlib.Path(tmp) / "detect.so"), pathlib.Path(tmp) / "x.rgl", 0
        for seed in range(first, first + count):
            subprocess.run([sys.executable, str(REPO / "tools/ref/gen_random.py"), str(rgl), "--seed", str(seed), "--n", "800"],
                           check=True, capture_output=True)
            body = rgl.read_bytes()[16:]
            why = compare(lib, [body[k:k + 48] for k in range(0, len(body) - 47, 48)])
            if why:
                bad += 1
                print(f"seed {seed}: {why}")
        speeds = ((400, 280, 400), (900, 700, 500), (1500, 1500, 900))
        for n, (files, rate, wait) in enumerate(speeds):
            why = compare(lib, fast(first + n, files, rate, wait))
            if why:
                bad += 1
                print(f"빠른 공격 초당 {rate}개: {why}")
    print(f"대조 {count + len(speeds)}개 기록, 어긋남 {bad}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
