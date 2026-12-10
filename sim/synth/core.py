"""C11 합성기: 디스크 대신 .rgl 사건 기록을 만든다."""
import hashlib
import json
import math
import os
import random
import struct
from dataclasses import dataclass, field

from ..extable import EXT_DOC, EXT_IDS, EXT_LOWENT

KIND_CREATE = 1
KIND_MODIFY = 2
KIND_DELETE = 3
KIND_RENAME = 4
KIND_OVERFLOW = 5
KIND_PROC_START = 6
KIND_PROC_EXIT = 7
KIND_CMD_INHIBIT = 8
KIND_NET_LLM = 9
KIND_USER_ACK = 10
KIND_SELF_TAMPER = 11
KIND_TICK = 12

F_SAMPLED = 1 << 0
F_MAGIC_BAD = 1 << 1
F_MAGIC_OK = 1 << 2
F_DOUBLE_EXT = 1 << 3
F_PREEXIST = 1 << 4
F_CANARY = 1 << 5
F_DOC = 1 << 6
F_LOWENT = 1 << 7
F_TAIL_BAD = 1 << 8
F_EXCLUDED = 1 << 9
F_REMOVABLE = 1 << 10
F_SMALLTEXT = 1 << 11
F_CANARY_BAD = 1 << 12

EVENT = struct.Struct("<IBBHIIIIHHIHHIHHI")
RGL_HEADER = struct.Struct("<4sHHII")

MAGIC_KIND = {
    "zip": "zip",
    "docx": "zip",
    "xlsx": "zip",
    "pptx": "zip",
    "hwpx": "zip",
    "jar": "zip",
    "doc": "ole",
    "xls": "ole",
    "ppt": "ole",
    "hwp": "ole",
    "msi": "ole",
    "pdf": "pdf",
    "jpg": "jpg",
    "jpeg": "jpg",
    "png": "png",
    "gif": "gif",
    "mp4": "ftyp",
    "mov": "ftyp",
    "m4a": "ftyp",
}
DOUBLE_TRAILERS = {"bak", "tmp", "part", "crdownload", "old", "gz", "7z"}
NOTE_EXT_IDS = {20, 22, 24, 25}
ZIP_EXT_IDS = {1, 2, 3, 4, 5, 6}

DIR_POOL = (
    "문서",
    "보고서",
    "자료실",
    "사진",
    "회의록",
    "참고 자료",
    "백업",
    "Documents",
    "Photos",
    "reports",
    "scans",
    "프로젝트",
    "공유",
    "archive",
    "old",
    "2024",
    "2025",
    "exports",
    "Desktop",
    "Downloads",
    "OneDrive",
    "중요",
    "임시",
    "AppData/Local/Temp",
    "ProgramData/Common",
)
NAME_POOL = (
    "보고서",
    "회의록",
    "거래처 명단",
    "가계부",
    "제안서",
    "계약서",
    "매출 자료",
    "사진 정리",
    "할 일",
    "주소록",
    "report",
    "invoice",
    "family photo",
    "budget",
    "scan",
    "memo",
    "견적서",
    "계획",
    "명단",
    "사진",
)
NOTE_NAMES = (
    "[모의 시험 파일] 복구 안내.txt",
    "README.txt",
    "HOW_TO_RESTORE.txt",
    "복구 방법.txt",
    "_readme.txt",
)


def _ascii_lower(text):
    return "".join(chr(ord(ch) + 32) if "A" <= ch <= "Z" else ch for ch in text)


def fnv1a(data):
    value = 2166136261
    for byte in data:
        value ^= byte
        value = (value * 16777619) & 0xFFFFFFFF
    return value


def normalize_path(path):
    text = path.replace("/", "\\").rstrip("\\")
    raw = text.encode("utf-8")
    return bytes(byte + 32 if 0x41 <= byte <= 0x5A else byte for byte in raw)


def fnv1a_path(path):
    return fnv1a(normalize_path(path))


def _split_name(name):
    dot = name.rfind(".")
    if dot <= 0 or dot == len(name) - 1:
        return name, ""
    return name[:dot], name[dot + 1:]


def split_path(path):
    text = path.replace("/", "\\").rstrip("\\")
    cut = text.rfind("\\")
    if cut >= 0:
        parent, name = text[:cut], text[cut + 1:]
    else:
        parent, name = "", text
    stem, ext = _split_name(name)
    return parent, name, stem, ext


def path_hashes(path):
    parent, name, stem, ext = split_path(path)
    return (
        fnv1a(normalize_path(parent)),
        fnv1a(normalize_path(name)),
        fnv1a(normalize_path(stem)),
        fnv1a(normalize_path(ext)) if ext else 0,
    )


def ext_id_for_name(ext):
    return EXT_IDS.get(_ascii_lower(ext), 0)


def second_ext_id(name):
    _stem, ext = _split_name(name)
    if not ext:
        return 0
    _inner_stem, inner = _split_name(_stem)
    return ext_id_for_name(inner) if inner else 0


def double_ext(path):
    _parent, _name, stem, ext = split_path(path)
    if not ext or len(ext) > 16:
        return False
    _inner_stem, inner = _split_name(stem)
    if not inner:
        return False
    ext_l = _ascii_lower(ext)
    inner_l = _ascii_lower(inner)
    if inner_l not in MAGIC_KIND:
        return False
    if ext_l in MAGIC_KIND or ext_l in DOUBLE_TRAILERS:
        return False
    return True


def class_ext_id(kind, ext_id, ext2_id):
    if kind == KIND_RENAME:
        return ext2_id
    return ext_id if ext_id != 0 else ext2_id


def is_note_ext(ext_id, ext_hash):
    if ext_id == 0 and ext_hash == 0:
        return True
    return ext_id in NOTE_EXT_IDS


def is_excluded_path(path):
    lowered = path.replace("\\", "/").lower()
    parts = [part for part in lowered.split("/") if part]
    if not parts:
        return False
    if parts[0] in ("windows", "program files", "program files (x86)", "programdata"):
        return True
    if len(parts) >= 3 and parts[0] == "appdata" and parts[1] == "local" and parts[2] == "temp":
        return True
    return "temp" in parts or "tmp" in parts


def _sample_segments(size):
    if size <= 0:
        return []
    if size <= 65536:
        return [(0, size)]
    total_gap = size - 65536
    base_gap = total_gap // 7
    extra = total_gap % 7
    segments = []
    pos = 0
    for index in range(8):
        segments.append((pos, 8192))
        if index < 7:
            gap = base_gap + (1 if index < extra else 0)
            pos += 8192 + gap
    return segments


def _stripe_intervals(size, bytes_n, stride, keep_head, keep_tail):
    if size <= 0:
        return []
    if keep_head >= size:
        return [(0, size)]
    start = keep_head
    stop = size - keep_tail
    if stop <= start:
        stop = min(size, start + 1)
    intervals = []
    for begin in range(start, stop, stride):
        intervals.append((begin, min(begin + bytes_n, stop)))
    return intervals


def _mix_entropy(base, fraction):
    if fraction <= 0.0:
        return base
    if fraction >= 1.0:
        return 7.98
    # 조각 안에서 무작위 바이트와 원래 바이트가 섞인 경우의 근사. 정확값은 아니라고 적어 둔다.
    return base + fraction * (7.98 - base) + 0.25 * math.sin(math.pi * fraction)


def _entropy_for_ext(ext, rng):
    # 실제 디스크 표본이 아니라 형식별 대략치. 압축 형식은 원래 높고 글자 파일은 4~5비트다.
    kind = MAGIC_KIND.get(ext)
    if kind == "zip":
        return rng.uniform(7.55, 7.95)
    if kind in ("jpg", "png", "gif", "ftyp"):
        return rng.uniform(7.6, 7.98)
    if kind == "pdf":
        return rng.uniform(5.2, 7.4)
    if kind == "ole":
        return rng.uniform(6.0, 7.8)
    if ext in ("txt", "csv", "log", "ini", "xml", "html", "htm", "rtf", "md", "json", "yml", "css", "js", "c", "h", "py", "sql"):
        return rng.uniform(4.0, 5.0)
    if ext == "bmp":
        return rng.uniform(1.0, 6.0)
    if ext in ("7z", "rar", "mp3", "wav", "tif", "eml", "pst"):
        return rng.uniform(7.4, 7.95)
    return rng.uniform(4.0, 7.8)


@dataclass
class Content:
    ext: str
    entropy: float
    magic_valid: bool = True
    tail_valid: bool = True
    kind: str = "orig"
    bytes_n: int = 0
    stride: int = 0
    keep_head: int = 0
    keep_tail: int = 0
    generation: int = 0

    def head_original(self, size):
        if self.kind in ("orig", "edit", "archive"):
            return True
        if self.kind == "drm":
            return False
        if self.kind == "stripe":
            intervals = _stripe_intervals(
                size, self.bytes_n, self.stride, self.keep_head, self.keep_tail
            )
            return not any(begin < 1024 for begin, _end in intervals)
        return False

    def tail_intact(self, size):
        if self.kind in ("orig", "edit", "archive", "drm"):
            return self.tail_valid
        if self.kind == "stripe":
            intervals = _stripe_intervals(
                size, self.bytes_n, self.stride, self.keep_head, self.keep_tail
            )
            # 꼬리 검사는 마지막 66KB 에서 EOCD 를 찾는 것이다. 끝 22바이트가 남으면 통과한다.
            return self.tail_valid and not any(
                end >= size - 21 for _begin, end in intervals
            )
        return False

    def entropies(self, size):
        segments = _sample_segments(size)
        if not segments:
            return []
        if self.kind in ("orig", "edit", "drm"):
            return [self.entropy for _ in segments]
        if self.kind == "archive":
            return [7.8 for _ in segments]
        if self.kind in ("overwrite", "random"):
            return [7.98 for _ in segments]
        intervals = []
        if self.kind == "head":
            intervals = [(0, min(self.bytes_n, size))]
        elif self.kind == "stripe":
            intervals = _stripe_intervals(
                size, self.bytes_n, self.stride, self.keep_head, self.keep_tail
            )
        values = []
        for begin, length in segments:
            end = begin + length
            touched = 0
            for low, high in intervals:
                touched += max(0, min(end, high) - max(begin, low))
            fraction = touched / float(length) if length else 0.0
            values.append(_mix_entropy(self.entropy, fraction))
        return values



@dataclass
class VFile:
    path: str
    size: int
    content: Content
    preexisting: bool = True
    decoy: bool = False


@dataclass
class Op:
    t: int
    kind: str
    path: str
    old_path: str = ""
    size: int = 0
    content: object = None
    pid: int = 0
    aux: int = 0
    preexisting: bool = False
    decoy: bool = False
    decoy_bad: bool = False
    note_score: int = 0
    order: int = 0


@dataclass
class RunContext:
    spec: dict
    rng: random.Random
    files: dict = field(default_factory=dict)
    initial: list = field(default_factory=list)
    ops: list = field(default_factory=list)
    destroy: dict = field(default_factory=dict)
    dirs: list = field(default_factory=list)
    used_paths: set = field(default_factory=set)
    order: int = 0

    def add_op(self, op):
        op.order = self.order
        self.order += 1
        self.ops.append(op)

    def add_file(self, vfile):
        self.files[vfile.path] = vfile
        self.used_paths.add(vfile.path)

    def remove_file(self, path):
        self.files.pop(path, None)

    def unique_path(self, path):
        if path not in self.used_paths and path not in self.files:
            self.used_paths.add(path)
            return path
        stem, ext = os.path.splitext(path)
        for serial in range(2, 10000):
            candidate = "%s (%d)%s" % (stem, serial, ext)
            if candidate not in self.used_paths and candidate not in self.files:
                self.used_paths.add(candidate)
                return candidate
        raise ValueError("경로를 만들 수 없습니다: %s" % path)


def _join(directory, name):
    return directory + "/" + name if directory else name


def _dirname(path):
    if "/" not in path:
        return ""
    return path.rsplit("/", 1)[0]


def _ext(path):
    name = path.rsplit("/", 1)[-1]
    _stem, ext = _split_name(name)
    return ext.lower()


def _pick_range(rng, value, integer=False):
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return int(value) if integer else float(value)
    if isinstance(value, (list, tuple)) and len(value) == 2:
        low, high = value
        if integer:
            return rng.randint(int(low), int(high))
        return rng.uniform(float(low), float(high))
    if isinstance(value, str):
        try:
            return int(value) if integer else float(value)
        except ValueError:
            return 0
    return 0


def _pick_int(rng, value):
    return int(_pick_range(rng, value, True))


def _weighted_ext(rng, ext_mix):
    items = []
    for ext, weight in ext_mix.items():
        try:
            number = float(weight)
        except (TypeError, ValueError):
            continue
        if number > 0:
            items.append((str(ext).lstrip(".").lower(), number))
    if not items:
        items = [("docx", 1.0)]
    total = sum(weight for _ext, weight in items)
    pick = rng.random() * total
    upto = 0.0
    for ext, weight in items:
        upto += weight
        if pick <= upto:
            return ext
    return items[-1][0]


def _size_for_ext(ext, rng):
    # 크기 분포는 추측이다. 로그 균등으로 작은 파일과 큰 파일을 함께 만든다.
    if ext in ("txt", "csv", "log", "ini", "xml", "html", "htm", "rtf", "md", "json", "yml", "css", "js", "c", "h", "py", "sql"):
        low, high = 512, 200000
    elif ext in ("docx", "xlsx", "pptx", "hwp", "pdf", "doc", "xls", "ppt"):
        low, high = 10000, 3000000
    elif ext in ("jpg", "jpeg", "png", "gif", "bmp", "tif"):
        low, high = 20000, 8000000
    elif ext in ("mp4", "avi", "mov", "m4a", "mp3", "wav"):
        low, high = 5000000, 2000000000
    elif ext in ("exe", "dll", "sys", "msi"):
        low, high = 10000, 50000000
    elif ext in ("zip", "7z", "rar"):
        low, high = 10000, 500000000
    else:
        low, high = 1000, 1000000
    low_log = math.log10(low)
    high_log = math.log10(high)
    return int(10 ** rng.uniform(low_log, high_log))


def _new_content(ext, rng):
    entropy = _entropy_for_ext(ext, rng)
    magic_valid = ext in MAGIC_KIND
    return Content(ext=ext, entropy=entropy, magic_valid=magic_valid)


def _make_initial(ctx):
    rng = ctx.rng
    spec = ctx.spec
    file_range = spec.get("files", [20, 200])
    if isinstance(file_range, int):
        count = max(0, file_range)
    else:
        low = int(file_range[0])
        high = int(file_range[1])
        if low > high:
            low, high = high, low
        count = rng.randint(max(0, low), max(0, high))
    dirs_spec = spec.get("dirs", [1, 6])
    if isinstance(dirs_spec, int):
        dir_count = max(0, dirs_spec)
        dir_names = []
    elif dirs_spec and all(isinstance(item, str) for item in dirs_spec):
        dir_names = list(dirs_spec)
        dir_count = len(dir_names)
    elif not dirs_spec:
        dir_count = 0
        dir_names = []
    else:
        low = int(dirs_spec[0])
        high = int(dirs_spec[1])
        if low > high:
            low, high = high, low
        dir_count = rng.randint(max(0, low), max(0, high))
        dir_names = []
    pool = list(DIR_POOL)
    rng.shuffle(pool)
    chosen = []
    for name in dir_names + pool:
        if name not in chosen:
            chosen.append(name)
        if len(chosen) >= dir_count:
            break
    ctx.dirs = [""] + chosen
    ext_mix = spec.get("ext_mix") or {"docx": 4, "xlsx": 3, "pdf": 2, "jpg": 2, "txt": 1}
    used_names = {}
    for index in range(count):
        directory = ctx.dirs[index % len(ctx.dirs)] if ctx.dirs else ""
        ext = _weighted_ext(rng, ext_mix)
        base = rng.choice(NAME_POOL)
        key = (directory, base, ext)
        serial = used_names.get(key, 0)
        used_names[key] = serial + 1
        if serial:
            base = "%s %d" % (base, serial)
        path = ctx.unique_path(_join(directory, "%s.%s" % (base, ext)))
        size = _size_for_ext(ext, rng)
        content = _new_content(ext, rng)
        ctx.add_file(VFile(path=path, size=size, content=content, preexisting=True))
        ctx.initial.append(path)
    # 미끼는 공격·정상 실행에 똑같이 놓는다. 에이전트가 뿌리마다 두 개를 둔다.
    for name in ("!000_예산.xlsx", "힣_보관.docx"):
        path = ctx.unique_path(name)
        content = Content(ext="xlsx", entropy=7.9, magic_valid=True, tail_valid=True)
        ctx.add_file(
            VFile(path=path, size=6144, content=content, preexisting=True, decoy=True)
        )
        ctx.initial.append(path)


def _actor_params(actor):
    params = actor.get("params")
    return params if isinstance(params, dict) else {}


def _actor_start(actor, rng):
    return _pick_int(rng, actor.get("start_ms", [0, 0]))


def _actor_rate(ctx, actor):
    params = _actor_params(actor)
    if "rate" in params:
        return _pick_range(ctx.rng, params["rate"])
    return _pick_range(ctx.rng, ctx.spec.get("rate", [1, 10]))


def _actor_pid(rng):
    return rng.randint(1000, 60000)
def _actor_interval(ctx, actor):
    params = _actor_params(actor)
    rate = _actor_rate(ctx, actor)
    pause = max(0, _pick_int(ctx.rng, params.get("pause_ms", 0))) / 1000.0
    threads = max(1, _pick_int(ctx.rng, params.get("threads", 1)))
    return max(1.0 / rate if rate > 0 else 0.0, pause) / threads




def _proc_op(ctx, t, pid, loc, script=False, llm=False, exit_only=False):
    aux = 0 if exit_only else (loc & 0xFF)
    if script:
        aux |= 0x100
    if llm:
        aux |= 0x200
    ctx.add_op(
        Op(
            t=t,
            kind="proc_exit" if exit_only else "proc_start",
            path="",
            pid=pid,
            aux=aux,
        )
    )


def _rename_options(params, rng):
    raw = params.get("rename", "none")
    ext = params.get("ext", "")
    random_ext = bool(params.get("random_ext", False))
    if isinstance(raw, dict):
        mode = str(raw.get("mode", "none"))
        ext = raw.get("ext", ext)
        random_ext = bool(raw.get("random", random_ext))
    else:
        mode = str(raw)
    if isinstance(ext, (list, tuple)):
        ext = rng.choice(list(ext)) if ext else ""
    ext = str(ext)
    if ext and not ext.startswith("."):
        ext = "." + ext
    return mode, ext, random_ext


def _random_ext(rng, used):
    for _ in range(100):
        ext = "." + "".join(rng.choice("0123456789abcdef") for _ in range(8))
        if ext not in used:
            used.add(ext)
            return ext
    return ".locked"


def _transformed(content, mode, bytes_n, stride, keep_head, keep_tail):
    return Content(
        ext=content.ext,
        entropy=content.entropy,
        magic_valid=content.magic_valid,
        tail_valid=content.tail_valid,
        kind=mode,
        bytes_n=bytes_n,
        stride=stride,
        keep_head=keep_head,
        keep_tail=keep_tail,
        generation=content.generation + 1,
    )


def _note(ctx, directory, t, pid, rng):
    name = rng.choice(NOTE_NAMES)
    path = ctx.unique_path(_join(directory, name))
    size = rng.randint(300, 1800)
    content = Content(ext="txt", entropy=4.5, magic_valid=False, tail_valid=True, kind="note")
    ctx.add_file(VFile(path=path, size=size, content=content, preexisting=False))
    ctx.add_op(
        Op(
            t=t,
            kind="create",
            path=path,
            size=size,
            content=content,
            pid=pid,
            note_score=rng.randint(85, 100),  # 협박문 점수도 대략치
        )
    )


def _encrypt(ctx, actor, start):
    rng = ctx.rng
    params = _actor_params(actor)
    mode = str(params.get("mode", "overwrite"))
    order = str(params.get("order", "walk"))
    bytes_n = max(1, _pick_int(rng, params.get("bytes", 4096)))
    stride = max(1, _pick_int(rng, params.get("stride", 65536)))
    keep_head = max(0, _pick_int(rng, params.get("keep_head", 0)))
    keep_tail = max(0, _pick_int(rng, params.get("keep_tail", 0)))
    threads = max(1, _pick_int(rng, params.get("threads", 1)))
    pause_ms = max(0, _pick_int(rng, params.get("pause_ms", 0)))
    skip_decoys = _pick_range(rng, params.get("skip_decoys", 0.0))
    note = str(params.get("note", "none"))
    rate = _actor_rate(ctx, actor)
    pid = _actor_pid(rng)
    loc = _pick_int(rng, params.get("loc", actor.get("proc", {}).get("loc", [3])))
    script = bool(params.get("script_host", False))
    _proc_op(ctx, start, pid, loc, script=script)
    rename_mode, ext, random_ext = _rename_options(params, rng)
    targets = [ctx.files[path] for path in ctx.initial if path in ctx.files]
    if order == "random":
        rng.shuffle(targets)
    elif order == "small_first":
        targets.sort(key=lambda item: (item.size, item.path))
    elif order == "selected":
        targets = [item for item in targets if EXT_DOC.get(ext_id_for_name(_ext(item.path)), 0) == 1]
        targets.sort(key=lambda item: item.path)
    else:
        targets.sort(key=lambda item: item.path)
    if note == "first":
        _note(ctx, "", start, pid, rng)
    touched_dirs = []
    used_ext = set()
    interval = max(1.0 / rate if rate > 0 else 0.0, pause_ms / 1000.0)
    if threads > 1:
        interval = interval / threads
    last_t = start
    for index, vfile in enumerate(targets):
        if vfile.decoy and rng.random() < skip_decoys:
            continue
        if vfile.path not in ctx.files:
            continue
        t = start + int(index * interval * 1000) + rng.randint(0, 3)
        last_t = max(last_t, t)
        file_ext = _random_ext(rng, used_ext) if random_ext else ext
        if mode == "copy_delete":
            new_path = ctx.unique_path(vfile.path + (file_ext or ".enc"))
            new_content = _transformed(
                vfile.content, "overwrite", bytes_n, stride, keep_head, keep_tail
            )
            ctx.add_op(
                Op(
                    t=t,
                    kind="create",
                    path=new_path,
                    size=vfile.size,
                    content=new_content,
                    pid=pid,
                )
            )
            ctx.add_file(
                VFile(
                    path=new_path,
                    size=vfile.size,
                    content=new_content,
                    preexisting=False,
                    decoy=vfile.decoy,
                )
            )
            ctx.add_op(
                Op(
                    t=t + 1,
                    kind="delete",
                    path=vfile.path,
                    size=0,
                    pid=pid,
                    preexisting=vfile.preexisting,
                    decoy=vfile.decoy,
                )
            )
            if vfile.preexisting:
                ctx.destroy.setdefault(vfile.path, t + 1)
            ctx.remove_file(vfile.path)
            last_t = max(last_t, t + 1)
            continue
        new_content = _transformed(
            vfile.content, mode, bytes_n, stride, keep_head, keep_tail
        )
        directory = _dirname(vfile.path)
        if note == "each_dir" and directory not in touched_dirs:
            touched_dirs.append(directory)
            _note(ctx, directory, max(start, t - 1), pid, rng)
        if rename_mode == "before" and file_ext:
            new_path = ctx.unique_path(vfile.path + file_ext)
            ctx.add_op(
                Op(
                    t=t,
                    kind="rename",
                    path=new_path,
                    old_path=vfile.path,
                    size=vfile.size,
                    content=vfile.content,
                    pid=pid,
                    preexisting=vfile.preexisting,
                    decoy=vfile.decoy,
                    decoy_bad=vfile.decoy and vfile.content.generation > 0,
                )
            )
            ctx.remove_file(vfile.path)
            vfile.path = new_path
            ctx.add_file(vfile)
            t += 1 + rng.randint(0, 3)
            ctx.add_op(
                Op(
                    t=t,
                    kind="modify",
                    path=vfile.path,
                    size=vfile.size,
                    content=new_content,
                    pid=pid,
                    preexisting=vfile.preexisting,
                    decoy=vfile.decoy,
                    decoy_bad=vfile.decoy,
                )
            )
        else:
            ctx.add_op(
                Op(
                    t=t,
                    kind="modify",
                    path=vfile.path,
                    size=vfile.size,
                    content=new_content,
                    pid=pid,
                    preexisting=vfile.preexisting,
                    decoy=vfile.decoy,
                    decoy_bad=vfile.decoy,
                )
            )
            if rename_mode == "after" and file_ext:
                new_path = ctx.unique_path(vfile.path + file_ext)
                ctx.add_op(
                    Op(
                        t=t + 1 + rng.randint(0, 3),
                        kind="rename",
                        path=new_path,
                        old_path=vfile.path,
                        size=vfile.size,
                        content=new_content,
                        pid=pid,
                        preexisting=vfile.preexisting,
                        decoy=vfile.decoy,
                        decoy_bad=vfile.decoy,
                    )
                )
                ctx.remove_file(vfile.path)
                vfile.path = new_path
                ctx.add_file(vfile)
        vfile.content = new_content
        if vfile.preexisting:
            ctx.destroy.setdefault(vfile.path, t)
        last_t = max(last_t, t + 4)
    if note == "last":
        _note(ctx, "", last_t + 100, pid, rng)
    _proc_op(ctx, last_t + 200, pid, loc, exit_only=True)


def _archive(ctx, actor, start):
    rng = ctx.rng
    params = _actor_params(actor)
    pid = _actor_pid(rng)
    _proc_op(ctx, start, pid, 3)
    targets = [ctx.files[path] for path in ctx.initial if path in ctx.files]
    rng.shuffle(targets)
    count = max(1, _pick_int(rng, params.get("archives", 1)))
    interval = _actor_interval(ctx, actor)
    for index in range(count):
        chosen = targets[index * 20:(index + 1) * 20]
        if not chosen:
            break
        directory = _dirname(chosen[0].path)
        path = ctx.unique_path(_join(directory, "archive_%d.zip" % (index + 1)))
        size = int(sum(item.size for item in chosen) * 0.62) + 512
        content = Content(ext="zip", entropy=7.8, magic_valid=True, tail_valid=True, kind="archive")
        t = start + int(index * interval * 1000)
        ctx.add_file(VFile(path=path, size=size, content=content, preexisting=False))
        ctx.add_op(Op(t=t, kind="create", path=path, size=size, content=content, pid=pid))
    _proc_op(ctx, start + 2000, pid, 3, exit_only=True)


def _backup(ctx, actor, start):
    rng = ctx.rng
    pid = _actor_pid(rng)
    _proc_op(ctx, start, pid, 3)
    interval = _actor_interval(ctx, actor)
    targets = [
        ctx.files[path]
        for path in ctx.initial
        if path in ctx.files and EXT_DOC.get(ext_id_for_name(_ext(path)), 0) == 1
    ]
    targets.sort(key=lambda item: item.path)
    for index, item in enumerate(targets):
        directory = _dirname(item.path)
        backup_dir = _join("backup", directory) if directory else "backup"
        path = ctx.unique_path(_join(backup_dir, item.path.rsplit("/", 1)[-1] + ".enc"))
        content = _transformed(item.content, "overwrite", 4096, 65536, 0, 0)
        t = start + int(index * interval * 1000)
        ctx.add_file(
            VFile(path=path, size=item.size, content=content, preexisting=False)
        )
        ctx.add_op(Op(t=t, kind="create", path=path, size=item.size, content=content, pid=pid))
    _proc_op(ctx, start + int(len(targets) * interval * 1000) + 500, pid, 3, exit_only=True)


def _copy(ctx, actor, start):
    rng = ctx.rng
    pid = _actor_pid(rng)
    _proc_op(ctx, start, pid, 3)
    targets = [ctx.files[path] for path in ctx.initial if path in ctx.files]
    targets.sort(key=lambda item: item.path)
    interval = _actor_interval(ctx, actor)
    for index, item in enumerate(targets):
        path = ctx.unique_path(_join("복사본", item.path))
        t = start + int(index * interval * 1000)
        ctx.add_file(
            VFile(path=path, size=item.size, content=item.content, preexisting=False)
        )
        ctx.add_op(
            Op(t=t, kind="create", path=path, size=item.size, content=item.content, pid=pid)
        )
    _proc_op(ctx, start + int(len(targets) * interval * 1000) + 500, pid, 3, exit_only=True)


def _delete(ctx, actor, start):
    rng = ctx.rng
    params = _actor_params(actor)
    pid = _actor_pid(rng)
    _proc_op(ctx, start, pid, 3)
    if params.get("any"):
        candidates = [item for item in ctx.files.values() if not item.decoy]
    else:
        candidates = [
            item
            for item in ctx.files.values()
            if _ext(item.path) in ("tmp", "log", "bak", "old", "part")
        ]
    candidates.sort(key=lambda item: item.path)
    limit = _pick_int(rng, params.get("count", len(candidates)))
    for index, item in enumerate(candidates[:limit]):
        t = start + index * 20
        ctx.add_op(
            Op(
                t=t,
                kind="delete",
                path=item.path,
                size=0,
                pid=pid,
                preexisting=item.preexisting,
                decoy=item.decoy,
            )
        )
        ctx.remove_file(item.path)
    _proc_op(ctx, start + len(candidates[:limit]) * 20 + 200, pid, 3, exit_only=True)


def _edit(ctx, actor, start):
    rng = ctx.rng
    params = _actor_params(actor)
    pid = _actor_pid(rng)
    _proc_op(ctx, start, pid, 3)
    interval = _actor_interval(ctx, actor)
    dance = bool(params.get("dance", False))
    in_place = bool(params.get("in_place", False))
    targets = [
        ctx.files[path]
        for path in ctx.initial
        if path in ctx.files and EXT_DOC.get(ext_id_for_name(_ext(path)), 0) == 1
    ]
    targets.sort(key=lambda item: item.path)
    count = min(len(targets), _pick_int(rng, params.get("count", 20)))
    for index, item in enumerate(targets[:count]):
        t = start + int(index * interval * 1000)
        directory = _dirname(item.path)
        name = item.path.rsplit("/", 1)[-1]
        content = Content(
            ext=item.content.ext,
            entropy=item.content.entropy,
            magic_valid=item.content.ext in MAGIC_KIND,
            tail_valid=True,
            kind="edit",
            generation=item.content.generation + 1,
        )
        if in_place:
            ctx.add_op(
                Op(
                    t=t,
                    kind="modify",
                    path=item.path,
                    size=item.size,
                    content=content,
                    pid=pid,
                    preexisting=item.preexisting,
                )
            )
        elif dance:
            tmp = ctx.unique_path(_join(directory, ".~%s.tmp" % name))
            backup = ctx.unique_path(_join(directory, "~" + name))
            ctx.add_op(
                Op(t=t, kind="create", path=tmp, size=item.size, content=content, pid=pid)
            )
            ctx.add_op(
                Op(
                    t=t + 10,
                    kind="rename",
                    path=backup,
                    old_path=item.path,
                    size=item.size,
                    content=item.content,
                    pid=pid,
                    preexisting=item.preexisting,
                )
            )
            ctx.add_op(
                Op(
                    t=t + 20,
                    kind="rename",
                    path=item.path,
                    old_path=tmp,
                    size=item.size,
                    content=content,
                    pid=pid,
                    preexisting=False,
                )
            )
            ctx.add_op(
                Op(
                    t=t + 30,
                    kind="delete",
                    path=backup,
                    size=0,
                    pid=pid,
                    preexisting=item.preexisting,
                )
            )
        else:
            tmp = ctx.unique_path(_join(directory, ".~%s.tmp" % name))
            ctx.add_op(
                Op(t=t, kind="create", path=tmp, size=item.size, content=content, pid=pid)
            )
            ctx.add_op(
                Op(
                    t=t + 20,
                    kind="rename",
                    path=item.path,
                    old_path=tmp,
                    size=item.size,
                    content=content,
                    pid=pid,
                    preexisting=False,
                )
            )
        item.content = content
    _proc_op(ctx, start + int(count * interval * 1000) + 500, pid, 3, exit_only=True)


def _transcode(ctx, actor, start):
    rng = ctx.rng
    params = _actor_params(actor)
    pid = _actor_pid(rng)
    _proc_op(ctx, start, pid, 3)
    count = max(1, _pick_int(rng, params.get("count", 2)))
    for index in range(count):
        directory = ctx.dirs[index % len(ctx.dirs)] if ctx.dirs else ""
        stem = _join(directory, "video_%d" % (index + 1))
        avi = ctx.unique_path(stem + ".avi")
        mp4 = ctx.unique_path(stem + ".mp4")
        size = rng.randint(20000000, 1500000000)
        avi_content = Content(ext="avi", entropy=7.8, magic_valid=True, tail_valid=True)
        mp4_content = Content(ext="mp4", entropy=7.9, magic_valid=True, tail_valid=True)
        t = start + index * 3000
        ctx.add_file(VFile(path=avi, size=size, content=avi_content, preexisting=False))
        ctx.add_op(Op(t=t, kind="create", path=avi, size=size, content=avi_content, pid=pid))
        ctx.add_file(VFile(path=mp4, size=int(size * 0.7), content=mp4_content, preexisting=False))
        ctx.add_op(
            Op(
                t=t + 2000,
                kind="create",
                path=mp4,
                size=int(size * 0.7),
                content=mp4_content,
                pid=pid,
            )
        )
        ctx.add_op(
            Op(
                t=t + 2100,
                kind="delete",
                path=avi,
                size=0,
                pid=pid,
                preexisting=False,
            )
        )
        ctx.remove_file(avi)
    _proc_op(ctx, start + count * 3000 + 500, pid, 3, exit_only=True)


def _drm(ctx, actor, start):
    rng = ctx.rng
    params = _actor_params(actor)
    pid = _actor_pid(rng)
    _proc_op(ctx, start, pid, 3)
    interval = _actor_interval(ctx, actor)
    targets = [
        ctx.files[path]
        for path in ctx.initial
        if path in ctx.files and EXT_DOC.get(ext_id_for_name(_ext(path)), 0) == 1
    ]
    targets.sort(key=lambda item: item.path)
    for index, item in enumerate(targets):
        content = Content(
            ext=item.content.ext,
            entropy=item.content.entropy,
            magic_valid=False,
            tail_valid=item.content.tail_valid,
            kind="drm",
            generation=item.content.generation + 1,
        )
        t = start + int(index * interval * 1000)
        item.content = content
        item.size += 32
        ctx.add_op(
            Op(
                t=t,
                kind="modify",
                path=item.path,
                size=item.size,
                content=content,
                pid=pid,
                preexisting=item.preexisting,
            )
        )
    _proc_op(ctx, start + int(len(targets) * interval * 1000) + 500, pid, 3, exit_only=True)


def _rename_actor(ctx, actor, start):
    rng = ctx.rng
    params = _actor_params(actor)
    pid = _actor_pid(rng)
    _proc_op(ctx, start, pid, 3)
    move = bool(params.get("move", False))
    interval = _actor_interval(ctx, actor)
    targets = [ctx.files[path] for path in ctx.initial if path in ctx.files]
    if params.get("images_only"):
        targets = [item for item in targets if _ext(item.path) in ("jpg", "jpeg", "png", "gif", "bmp", "tif")]
    targets.sort(key=lambda item: item.path)
    for index, item in enumerate(targets):
        directory = _dirname(item.path)
        name = item.path.rsplit("/", 1)[-1]
        stem, ext = os.path.splitext(name)
        if move:
            new_dir = _join("moved", directory) if directory else "moved"
            new_path = ctx.unique_path(_join(new_dir, name))
        else:
            new_path = ctx.unique_path(
                _join(directory, "photo_%04d%s" % (index + 1, ext))
            )
        t = start + int(index * interval * 1000)
        ctx.add_op(
            Op(
                t=t,
                kind="rename",
                path=new_path,
                old_path=item.path,
                size=item.size,
                content=item.content,
                pid=pid,
                preexisting=item.preexisting,
                decoy=item.decoy,
                decoy_bad=item.decoy and item.content.generation > 0,
            )
        )
        ctx.remove_file(item.path)
        item.path = new_path
        ctx.add_file(item)
    _proc_op(ctx, start + int(len(targets) * interval * 1000) + 500, pid, 3, exit_only=True)


def _install(ctx, actor, start):
    rng = ctx.rng
    params = _actor_params(actor)
    pid = _actor_pid(rng)
    _proc_op(ctx, start, pid, _pick_int(rng, params.get("loc", [3])))
    interval = _actor_interval(ctx, actor)
    count = _pick_int(rng, params.get("count", ctx.spec.get("files", [50, 200])))
    style = str(params.get("style", "install"))
    if style == "checkout":
        exts = ["c", "h", "py", "js", "json", "md", "txt", "yml", "html", "css", "sql"]
        base = "checkout"
    else:
        exts = ["exe", "dll", "sys", "ini", "log", "json", "xml", "txt", "dat", "bin"]
        base = "installed"
    for index in range(count):
        directory = _join(base, "sub%d" % (index % 7))
        ext = exts[index % len(exts)]
        path = ctx.unique_path(_join(directory, "file_%04d.%s" % (index, ext)))
        size = rng.randint(200, 8000)
        if ext in ("exe", "dll", "sys", "bin", "dat"):
            content = Content(ext=ext, entropy=rng.uniform(6.0, 7.6), magic_valid=False)
        else:
            content = Content(
                ext=ext,
                entropy=rng.uniform(4.0, 5.0),
                magic_valid=ext in MAGIC_KIND,
            )
        t = start + int(index * interval * 1000)
        ctx.add_file(VFile(path=path, size=size, content=content, preexisting=False))
        ctx.add_op(Op(t=t, kind="create", path=path, size=size, content=content, pid=pid))
    _proc_op(ctx, start + int(count * interval * 1000) + 500, pid, 3, exit_only=True)


def _sync(ctx, actor, start):
    rng = ctx.rng
    params = _actor_params(actor)
    pid = _actor_pid(rng)
    _proc_op(ctx, start, pid, 3)
    interval = _actor_interval(ctx, actor)
    count = _pick_int(rng, params.get("count", 40))
    for index in range(count):
        directory = _join("OneDrive/sync", "folder%d" % (index % 4))
        ext = _weighted_ext(rng, ctx.spec.get("ext_mix") or {"docx": 3, "xlsx": 2, "jpg": 2})
        path = ctx.unique_path(_join(directory, "sync_%04d.%s" % (index, ext)))
        size = _size_for_ext(ext, rng)
        content = _new_content(ext, rng)
        t = start + int(index * interval * 1000)
        tmp = ctx.unique_path(path + ".tmp")
        ctx.add_op(Op(t=t, kind="create", path=tmp, size=size, content=content, pid=pid))
        ctx.add_op(
            Op(
                t=t + 30,
                kind="rename",
                path=path,
                old_path=tmp,
                size=size,
                content=content,
                pid=pid,
                preexisting=False,
            )
        )
        ctx.add_file(VFile(path=path, size=size, content=content, preexisting=False))
    _proc_op(ctx, start + int(count * interval * 1000) + 500, pid, 3, exit_only=True)


def _decoy_actor(ctx, actor, start):
    rng = ctx.rng
    pid = _actor_pid(rng)
    _proc_op(ctx, start, pid, 3)
    decoys = [item for item in ctx.files.values() if item.decoy]
    decoys.sort(key=lambda item: item.path)
    for index, item in enumerate(decoys):
        t = start + index * 100
        action = rng.choice(["modify", "rename", "delete"])
        if action == "modify":
            content = _transformed(item.content, "overwrite", 4096, 65536, 0, 0)
            item.content = content
            ctx.add_op(
                Op(
                    t=t,
                    kind="modify",
                    path=item.path,
                    size=item.size,
                    content=content,
                    pid=pid,
                    preexisting=True,
                    decoy=True,
                    decoy_bad=True,
                )
            )
        elif action == "rename":
            new_path = ctx.unique_path(item.path + ".locked")
            ctx.add_op(
                Op(
                    t=t,
                    kind="rename",
                    path=new_path,
                    old_path=item.path,
                    size=item.size,
                    content=item.content,
                    pid=pid,
                    preexisting=True,
                    decoy=True,
                    decoy_bad=False,
                )
            )
            ctx.remove_file(item.path)
            item.path = new_path
            ctx.add_file(item)
        else:
            ctx.add_op(
                Op(
                    t=t,
                    kind="delete",
                    path=item.path,
                    size=0,
                    pid=pid,
                    preexisting=True,
                    decoy=True,
                )
            )
            ctx.remove_file(item.path)
    _proc_op(ctx, start + len(decoys) * 100 + 200, pid, 3, exit_only=True)


def _command(ctx, actor, start):
    rng = ctx.rng
    params = _actor_params(actor)
    pid = _actor_pid(rng)
    _proc_op(ctx, start, pid, _pick_int(rng, params.get("loc", [3])), script=True)
    count = _pick_int(rng, params.get("count", [1, 4]))
    for index in range(count):
        ctx.add_op(
            Op(
                t=start + index * 80,
                kind="cmd",
                path="",
                pid=pid,
                aux=rng.randint(1, 15),
            )
        )
    _proc_op(ctx, start + count * 80 + 200, pid, 3, exit_only=True)


def _llm(ctx, actor, start):
    rng = ctx.rng
    params = _actor_params(actor)
    pid = _actor_pid(rng)
    loc = _pick_int(rng, params.get("loc", [3]))
    local = bool(params.get("local", False))
    _proc_op(
        ctx,
        start,
        pid,
        loc,
        script=bool(params.get("script_host", False)),
        llm=True,
    )
    count = _pick_int(rng, params.get("count", [1, 5]))
    for index in range(count):
        ctx.add_op(
            Op(
                t=start + index * 250,
                kind="llm_proc" if local else "net_llm",
                path="",
                pid=pid,
                aux=(0x200 | loc) if local else rng.choice([11434, 1234, 8080, 5000]),
            )
        )
    _proc_op(ctx, start + count * 250 + 200, pid, loc, exit_only=True)


ACTOR_FUNCS = {
    "encrypt": _encrypt,
    "archive": _archive,
    "backup": _backup,
    "copy": _copy,
    "delete": _delete,
    "edit": _edit,
    "transcode": _transcode,
    "drm": _drm,
    "rename": _rename_actor,
    "install": _install,
    "sync": _sync,
    "decoy": _decoy_actor,
    "command": _command,
    "llm": _llm,
}


def _background(ctx):
    bg = ctx.spec.get("background")
    if not isinstance(bg, dict):
        return
    rng = ctx.rng
    duration = _pick_int(rng, bg.get("duration_ms", [5000, 120000]))
    edits = _pick_int(rng, bg.get("user_edits", 0))
    downloads = _pick_int(rng, bg.get("browser_downloads", 0))
    updates = _pick_int(rng, bg.get("update_writes", 0))
    acks = _pick_int(rng, bg.get("user_acks", 0))
    if edits:
        editor_pid = _actor_pid(rng)
        _proc_op(ctx, 0, editor_pid, 3)
        _proc_op(ctx, duration + 1000, editor_pid, 3, exit_only=True)
    if downloads:
        browser_pid = _actor_pid(rng)
        _proc_op(ctx, 0, browser_pid, 3)
        _proc_op(ctx, duration + 1200, browser_pid, 3, exit_only=True)
    if updates:
        update_pid = _actor_pid(rng)
        _proc_op(ctx, 0, update_pid, 4)
        _proc_op(ctx, duration + 1500, update_pid, 4, exit_only=True)
    docs = [
        ctx.files[path]
        for path in ctx.initial
        if path in ctx.files and EXT_DOC.get(ext_id_for_name(_ext(path)), 0) == 1
    ]
    for index in range(edits):
        if not docs:
            break
        item = rng.choice(docs)
        t = rng.randint(0, max(1, duration))
        directory = _dirname(item.path)
        name = item.path.rsplit("/", 1)[-1]
        tmp = ctx.unique_path(_join(directory, ".~%s.tmp" % name))
        content = Content(
            ext=item.content.ext,
            entropy=item.content.entropy,
            magic_valid=item.content.ext in MAGIC_KIND,
            tail_valid=True,
            kind="edit",
            generation=item.content.generation + 1,
        )
        pid = _actor_pid(rng)
        ctx.add_op(Op(t=t, kind="create", path=tmp, size=item.size, content=content, pid=pid))
        ctx.add_op(
            Op(
                t=t + 40,
                kind="rename",
                path=item.path,
                old_path=tmp,
                size=item.size,
                content=content,
                pid=pid,
                preexisting=False,
            )
        )
        item.content = content
    for index in range(downloads):
        t = rng.randint(0, max(1, duration))
        directory = "Downloads"
        ext = rng.choice(["zip", "pdf", "exe", "xlsx"])
        final_path = ctx.unique_path(_join(directory, "download_%d.%s" % (index, ext)))
        part_path = final_path + ".crdownload"
        size = _size_for_ext(ext, rng)
        content = _new_content(ext, rng)
        pid = _actor_pid(rng)
        ctx.add_op(
            Op(t=t, kind="create", path=part_path, size=size, content=content, pid=pid)
        )
        ctx.add_op(
            Op(
                t=t + rng.randint(200, 4000),
                kind="rename",
                path=final_path,
                old_path=part_path,
                size=size,
                content=content,
                pid=pid,
                preexisting=False,
            )
        )
        ctx.add_file(VFile(path=final_path, size=size, content=content, preexisting=False))
    for index in range(updates):
        t = rng.randint(0, max(1, duration))
        directory = rng.choice(["AppData/Local/Temp", "ProgramData/Common"])
        ext = rng.choice(["tmp", "msi", "exe", "dll"])
        path = ctx.unique_path(_join(directory, "update_%d.%s" % (index, ext)))
        size = rng.randint(1000, 2000000)
        content = Content(
            ext=ext,
            entropy=rng.uniform(6.0, 7.8),
            magic_valid=ext == "msi",
        )
        pid = _actor_pid(rng)
        ctx.add_op(Op(t=t, kind="create", path=path, size=size, content=content, pid=pid))
        ctx.add_op(
            Op(
                t=t + 100,
                kind="modify",
                path=path,
                size=size,
                content=content,
                pid=pid,
                preexisting=False,
            )
        )
        ctx.add_file(VFile(path=path, size=size, content=content, preexisting=False))
    for index in range(acks):
        ctx.add_op(
            Op(
                t=rng.randint(0, max(1, duration)),
                kind="ack",
                path="",
                pid=0,
            )
        )


def _emit_pending(ctx, pending, t, out):
    out.append((t, pending))


def _coalesce(ctx):
    ops = sorted(ctx.ops, key=lambda item: (item.t, item.order))
    pending = {}
    out = []
    for op in ops:
        if op.kind in ("create", "modify"):
            current = pending.get(op.path)
            if current is not None:
                if op.t - current.last_t <= 300 and op.t - current.first_t <= 1000:
                    current.last_t = op.t
                    current.kind = "create" if current.kind == "create" or op.kind == "create" else "modify"
                    current.size = op.size
                    current.content = op.content
                    current.preexisting = op.preexisting
                    current.decoy = current.decoy or op.decoy
                    current.decoy_bad = current.decoy_bad or op.decoy_bad
                    current.note_score = max(current.note_score, op.note_score)
                    continue
                emit_t = min(current.last_t + 300, current.first_t + 1000)
                _emit_pending(ctx, current, emit_t, out)
                del pending[op.path]
            pending[op.path] = _Pending(op)
        elif op.kind == "rename":
            for path in (op.old_path, op.path):
                current = pending.pop(path, None)
                if current is not None:
                    _emit_pending(ctx, current, op.t, out)
            out.append((op.t, op))
        elif op.kind == "delete":
            current = pending.pop(op.path, None)
            if current is not None:
                _emit_pending(ctx, current, op.t, out)
            out.append((op.t, op))
        else:
            out.append((op.t, op))
    for current in pending.values():
        emit_t = min(current.last_t + 300, current.first_t + 1000)
        _emit_pending(ctx, current, emit_t, out)
    out.sort(key=lambda pair: (pair[0], pair[1].order))
    return out


class _Pending:
    def __init__(self, op):
        self.first_t = op.t
        self.last_t = op.t
        self.kind = op.kind
        self.path = op.path
        self.size = op.size
        self.content = op.content
        self.pid = op.pid
        self.preexisting = op.preexisting
        self.decoy = op.decoy
        self.decoy_bad = op.decoy_bad
        self.note_score = op.note_score
        self.order = op.order
        self.aux = op.aux
        self.old_path = op.old_path


def _magic_state(path, content, size):
    # C6: DOUBLE_EXT 이면 안쪽 확장자로 검사한다(a.docx.locked 는 docx 로).
    ext = _ext(path.rsplit(".", 1)[0] if double_ext(path) else path)
    kind = MAGIC_KIND.get(ext)
    if kind is None:
        return 0
    if not content.head_original(size) or not content.magic_valid:
        return F_MAGIC_BAD
    if MAGIC_KIND.get(content.ext) != kind:
        return F_MAGIC_BAD
    return F_MAGIC_OK


def _event_from_op(op, t, sampled, ent_head, ent_max, flags, seq):
    if op.kind in ("proc_start", "proc_exit", "cmd", "net_llm", "llm_proc", "ack"):
        dir_hash = name_hash = stem_hash = ext_hash = 0
        ext_id = ext2_id = 0
        kind = {
            "proc_start": KIND_PROC_START,
            "proc_exit": KIND_PROC_EXIT,
            "cmd": KIND_CMD_INHIBIT,
            "net_llm": KIND_NET_LLM,
            "llm_proc": KIND_PROC_START,
            "ack": KIND_USER_ACK,
        }[op.kind]
    elif op.kind == "rename":
        dir_hash, name_hash, stem_hash, ext_hash = path_hashes(op.path)
        _parent, _name, _old_stem, old_ext = split_path(op.old_path)
        ext_id = ext_id_for_name(_ext(op.path))
        ext2_id = ext_id_for_name(old_ext)
        kind = KIND_RENAME
    else:
        dir_hash, name_hash, stem_hash, ext_hash = path_hashes(op.path)
        ext_id = ext_id_for_name(_ext(op.path))
        ext2_id = second_ext_id(op.path.rsplit("/", 1)[-1])
        kind = {
            "create": KIND_CREATE,
            "modify": KIND_MODIFY,
            "delete": KIND_DELETE,
        }[op.kind]
    if op.kind == "delete":
        size = 0
    else:
        size = op.size & 0xFFFFFFFF
    return EVENT.pack(
        t & 0xFFFFFFFF,
        kind & 0xFF,
        8,
        flags & 0xFFFF,
        dir_hash,
        name_hash,
        stem_hash,
        ext_hash,
        ext_id & 0xFFFF,
        ext2_id & 0xFFFF,
        size,
        ent_head & 0xFFFF,
        ent_max & 0xFFFF,
        op.pid & 0xFFFFFFFF,
        op.aux & 0xFFFF,
        seq & 0xFFFF,
        0,
    )


def _build_events(ctx, emitted):
    rng = ctx.rng
    del rng
    records = []
    last_sample = {}
    rate_sec = -1
    rate_count = 0
    rate_bytes = 0
    seq = 0
    for t, op in emitted:
        if op.kind in ("proc_start", "proc_exit", "cmd", "net_llm", "llm_proc", "ack"):
            flags = 0
            records.append(_event_from_op(op, t, False, 0xFFFF, 0xFFFF, flags, seq))
            seq += 1
            continue
        ext_id = ext_id_for_name(_ext(op.path))
        if op.kind == "rename":
            _parent, _name, _stem, old_ext = split_path(op.old_path)
            ext2_id = ext_id_for_name(old_ext)
        else:
            ext2_id = second_ext_id(op.path.rsplit("/", 1)[-1])
        cls = class_ext_id(
            KIND_RENAME if op.kind == "rename" else 0, ext_id, ext2_id
        )
        flags = 0
        if EXT_DOC.get(cls, 0):
            flags |= F_DOC
        if EXT_LOWENT.get(cls, 0):
            flags |= F_LOWENT
        if double_ext(op.path):
            flags |= F_DOUBLE_EXT
        if op.preexisting:
            flags |= F_PREEXIST
        if op.decoy:
            flags |= F_CANARY
            if op.decoy_bad and op.kind != "delete":
                flags |= F_CANARY_BAD
        if is_excluded_path(op.path):
            flags |= F_EXCLUDED
        sampled = False
        ent_head = 0xFFFF
        ent_max = 0xFFFF
        content = op.content
        if op.kind != "delete" and content is not None and op.size > 0:
            total = op.size if op.size <= 65536 else 65536
            sec = t // 1000
            if sec != rate_sec:
                rate_sec = sec
                rate_count = 0
                rate_bytes = 0
            recent = last_sample.get(op.path)
            if recent is not None and t - recent < 2000:
                pass
            elif rate_count >= 32 or rate_bytes + total > 1024 * 1024:
                pass
            else:
                sampled = True
                if op.kind != "rename":  # C6: 이름 변경의 표본은 2초 제한을 시작하지 않는다
                    last_sample[op.path] = t
                rate_count += 1
                rate_bytes += total
        if sampled:
            assert content is not None
            values = content.entropies(op.size)
            if values:
                ent_head = max(0, min(2048, int(round(values[0] * 256))))
                ent_max = max(0, min(2048, int(round(max(values) * 256))))
            flags |= F_SAMPLED
            magic = _magic_state(op.path, content, op.size)
            flags |= magic
            if magic == F_MAGIC_OK and (second_ext_id(op.path.rsplit("/", 1)[-1]) if flags & F_DOUBLE_EXT else ext_id) in ZIP_EXT_IDS:
                # rgrec 는 꼬리 66KB 를 더 읽어 같은 초 예산에 넣는다.
                rate_bytes += min(op.size, 66 * 1024)
                if not content.tail_intact(op.size):
                    flags |= F_TAIL_BAD
            if op.size <= 16384 and is_note_ext(ext_id, path_hashes(op.path)[3]):
                flags |= F_SMALLTEXT
                if op.kind in ("create", "modify"):
                    op.aux = op.note_score
        records.append(
            _event_from_op(op, t, sampled, ent_head, ent_max, flags, seq)
        )
        seq += 1
    return b"".join(records)


def _run_seed(seed, spec_index, run_index):
    digest = hashlib.sha256(
        b"rg-synth"
        + int(seed).to_bytes(8, "big", signed=True)
        + int(spec_index).to_bytes(4, "big")
        + int(run_index).to_bytes(4, "big")
    ).digest()
    return int.from_bytes(digest[:8], "big")


def generate_run(spec, seed, spec_index, run_index):
    rng = random.Random(_run_seed(seed, spec_index, run_index))
    ctx = RunContext(spec=spec, rng=rng)
    _make_initial(ctx)
    actors = spec.get("actors")
    if not isinstance(actors, list):
        actors = []
    prepared = []
    for actor in actors:
        if isinstance(actor, dict):
            prepared.append((_actor_start(actor, rng), actor))
    prepared.sort(key=lambda pair: pair[0])
    for start, actor in prepared:
        kind = str(actor.get("kind", ""))
        func = ACTOR_FUNCS.get(kind)
        if func is not None:
            func(ctx, actor, start)
    _background(ctx)
    emitted = _coalesce(ctx)
    # 실행의 첫 사건을 0 으로 옮겨 dur_ms 와 destroy_ms 를 같은 시간축에 둔다.
    times = [op.t for op in ctx.ops] + [t for t, _op in emitted]
    base = min(times) if times else 0
    if base:
        emitted = [(t - base, op) for t, op in emitted]
        ctx.destroy = {path: t - base for path, t in ctx.destroy.items()}
    body = _build_events(ctx, emitted)
    header = RGL_HEADER.pack(b"RGL1", 1, 48, 0, 0)
    last_t = max([t for t, _op in emitted] or [0])
    label = 1 if int(spec.get("label", 0)) else 0
    destroy = sorted(ctx.destroy.values()) if label else []
    record = {
        "run": "",
        "family": str(spec.get("family", "unknown")),
        "label": label,
        "destroy_ms": destroy,
        "dur_ms": int(last_t),
    }
    return header + body, record


def load_spec(path):
    with open(path, "r", encoding="utf-8") as handle:
        spec = json.load(handle)
    if not isinstance(spec, dict):
        raise ValueError("묘사는 JSON 객체여야 합니다: %s" % path)
    if not isinstance(spec.get("family"), str) or not spec.get("family"):
        raise ValueError("family 가 없습니다: %s" % path)
    if int(spec.get("label", 0)) not in (0, 1):
        raise ValueError("label 은 0 또는 1 이어야 합니다: %s" % path)
    return spec


def write_runs(out_dir, specs, runs, seed):
    if not os.path.isdir(out_dir):
        os.makedirs(out_dir, exist_ok=True)
    rows = []
    run_no = 0
    for spec_index, spec in enumerate(specs):
        for run_index in range(runs):
            data, record = generate_run(spec, seed, spec_index, run_index)
            name = str(run_no)
            record["run"] = name
            with open(os.path.join(out_dir, name + ".rgl"), "wb") as handle:
                handle.write(data)
            rows.append(record)
            run_no += 1
    with open(os.path.join(out_dir, "runs.jsonl"), "w", encoding="utf-8", newline="\n") as handle:
        for record in rows:
            handle.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n")
    return rows