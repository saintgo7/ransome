"""모의기가 실제 사용자 자료를 건드리지 못하게 막는 검사들."""
import hashlib
import json
import ntpath
import os
import stat

MARKER_NAME = ".rg-sandbox"
MANIFEST_NAME = ".rg-manifest.json"
JOURNAL_NAME = ".rg-journal.jsonl"
MARKER_SIZE = 32
MIN_DEPTH = 3
REGISTRY_VERSION = 1

_HOME_DIRS = (
    "Documents",
    "Desktop",
    "Downloads",
    "Pictures",
    "My Documents",
    "My Pictures",
    "문서",
    "바탕 화면",
    "바탕화면",
    "다운로드",
    "사진",
)

_HOME_DIRS_LOWER = tuple(name.lower() for name in _HOME_DIRS)

_POSIX_SYSTEM_DIRS = (
    "/bin",
    "/boot",
    "/dev",
    "/etc",
    "/lib",
    "/lib32",
    "/lib64",
    "/proc",
    "/root",
    "/run",
    "/sbin",
    "/sys",
    "/usr",
    "/opt",
    "/var/cache",
    "/var/lib",
    "/var/log",
    "/var/mail",
    "/var/spool",
)


class SafetyError(Exception):
    pass


def is_reparse(st):
    return bool(getattr(st, "st_file_attributes", 0) & 0x400)


def normcase_real(path):
    return os.path.normcase(os.path.realpath(os.path.abspath(path)))


def path_depth(path):
    """드라이브 뿌리에서 몇 단계인지 센다."""
    text = os.fspath(path)
    if len(text) >= 2 and text[1] == ":":
        tail = text[2:].replace("/", "\\").lstrip("\\")
        if not tail:
            return 0
        return len([part for part in tail.split("\\") if part])
    if text.startswith("\\\\"):
        parts = [part for part in text.replace("/", "\\").split("\\") if part]
        return max(0, len(parts) - 2)
    p = os.path.abspath(text)
    anchor = os.path.splitdrive(p)[0] + os.sep
    try:
        rel = os.path.relpath(p, anchor)
    except ValueError:
        return 0
    if rel == os.curdir:
        return 0
    return len([part for part in rel.split(os.sep) if part and part != os.curdir])


def check_depth(path, minimum=MIN_DEPTH):
    if path_depth(path) < minimum:
        raise SafetyError("폴더가 드라이브 뿌리에서 너무 얕습니다: %s" % (path,))


def _within(parent, child):
    try:
        return os.path.commonpath([parent, child]) == parent
    except ValueError:
        return False


def _home_variants():
    home = os.path.expanduser("~")
    if not home or home == "~":
        return []
    values = {os.path.normcase(os.path.abspath(home)), normcase_real(home)}
    return sorted(values)


def _system_dirs():
    values = set()
    if os.name == "nt":
        for key in ("SystemRoot", "windir", "ProgramFiles", "ProgramFiles(x86)", "ProgramData"):
            value = os.environ.get(key)
            if value:
                values.add(value)
        system_drive = os.environ.get("SystemDrive", "C:")
        for name in ("Windows", "Program Files", "Program Files (x86)", "ProgramData"):
            values.add(system_drive + "\\" + name)
    else:
        values.update(_POSIX_SYSTEM_DIRS)
    result = set()
    for value in values:
        result.add(os.path.normcase(os.path.abspath(value)))
        if os.path.exists(value):
            result.add(normcase_real(value))
    return sorted(result)


def _windows_style_forbidden(path):
    if len(path) < 3 or path[1] != ":":
        return False
    low = path.replace("/", "\\").lower()
    prefixes = ["c:\\windows", "c:\\program files", "c:\\programdata"]
    system_drive = os.environ.get("SystemDrive")
    if system_drive:
        drive = system_drive.lower()
        prefixes = [drive + "\\windows", drive + "\\program files", drive + "\\programdata"]
    for prefix in prefixes:
        if low == prefix or low.startswith(prefix + "\\"):
            return True
    return False


def _windows_home_forbidden(path):
    parts = path.replace("/", "\\").lower().split("\\")
    if len(parts) < 3 or not parts[0].endswith(":") or parts[1] != "users":
        return False
    if len(parts) == 3:
        return True
    if parts[3] in _HOME_DIRS_LOWER:
        return True
    return False


def is_forbidden_location(path):
    """홈 자체·홈의 표준 문서 폴더·시스템 폴더이면 참."""
    if _windows_style_forbidden(os.fspath(path)):
        return True
    if _windows_home_forbidden(os.fspath(path)):
        return True
    p = os.path.normcase(os.path.abspath(path))
    pr = normcase_real(path)
    for home in _home_variants():
        if p == home or pr == home:
            return True
        for name in _HOME_DIRS:
            blocked = os.path.normcase(os.path.join(home, name))
            if p == blocked or pr == blocked or _within(blocked, p) or _within(blocked, pr):
                return True
    for folder in _system_dirs():
        if p == folder or pr == folder or _within(folder, p) or _within(folder, pr):
            return True
    return False


def check_init_target(path):
    """init 대상이 안전하면 실제 경로를 돌려준다. 아무것도 만들지 않는다."""
    try:
        path = os.fspath(path)
    except TypeError:
        raise SafetyError("폴더 경로가 잘못되었습니다")
    if not isinstance(path, str) or not path:
        raise SafetyError("폴더 경로가 비었습니다")
    original = os.path.abspath(path)
    if os.path.lexists(original):
        st = os.lstat(original)
        if stat.S_ISLNK(st.st_mode) or is_reparse(st):
            raise SafetyError("링크 폴더는 쓸 수 없습니다: %s" % (path,))
        if not stat.S_ISDIR(st.st_mode):
            raise SafetyError("폴더가 아닙니다: %s" % (path,))
        if os.listdir(original):
            raise SafetyError("빈 폴더가 아닙니다: %s" % (path,))
    canonical = os.path.realpath(original)
    if os.path.lexists(canonical) and not os.path.isdir(canonical):
        raise SafetyError("폴더를 만들 수 없습니다: %s" % (path,))
    check_depth(original)
    check_depth(canonical)
    if is_forbidden_location(original) or is_forbidden_location(canonical):
        raise SafetyError("홈·시스템 폴더는 쓸 수 없습니다: %s" % (path,))
    return canonical


def validate_sandbox_root(path):
    """run/restore/verify 대상 모래상자의 뿌리를 확인한다."""
    try:
        path = os.fspath(path)
    except TypeError:
        raise SafetyError("폴더 경로가 잘못되었습니다")
    if not isinstance(path, str) or not path:
        raise SafetyError("폴더 경로가 비었습니다")
    original = os.path.abspath(path)
    if not os.path.lexists(original):
        raise SafetyError("폴더가 없습니다: %s" % (path,))
    st = os.lstat(original)
    if stat.S_ISLNK(st.st_mode) or is_reparse(st) or not stat.S_ISDIR(st.st_mode):
        raise SafetyError("모래상자 뿌리가 폴더나 링크가 아닙니다: %s" % (path,))
    canonical = os.path.realpath(original)
    check_depth(canonical)
    if is_forbidden_location(original) or is_forbidden_location(canonical):
        raise SafetyError("홈·시스템 폴더는 쓸 수 없습니다: %s" % (path,))
    return canonical


def valid_rel(rel):
    if not isinstance(rel, str) or not rel or "\x00" in rel:
        return False
    if rel.startswith("/") or rel.startswith("\\"):
        return False
    if ":" in rel:
        return False
    if ntpath.splitdrive(rel)[0]:
        return False
    parts = rel.replace("\\", "/").split("/")
    for part in parts:
        if part in ("", ".", ".."):
            return False
    return True


def resolve_inside(root, rel):
    """상대 경로를 실제 경로로 바꾸고 모래상자 안인지 확인한다."""
    if not valid_rel(rel):
        raise SafetyError("안전하지 않은 상대 경로: %r" % (rel,))
    root_real = normcase_real(root)
    target = os.path.join(root_real, *rel.replace("\\", "/").split("/"))
    current = root_real
    for part in rel.replace("\\", "/").split("/"):
        current = os.path.join(current, part)
        if os.path.lexists(current):
            st = os.lstat(current)
            if stat.S_ISLNK(st.st_mode) or is_reparse(st):
                raise SafetyError("링크를 따라가지 않습니다: %s" % (rel,))
    real = normcase_real(target)
    if not _within(root_real, real):
        raise SafetyError("모래상자 밖 경로입니다: %s" % (rel,))
    return target


def check_regular_no_links(path):
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode):
        raise SafetyError("일반 파일이 아닙니다: %s" % (path,))
    if is_reparse(st):
        raise SafetyError("재분석 지점을 건드리지 않습니다: %s" % (path,))
    if getattr(st, "st_nlink", 1) >= 2:
        raise SafetyError("하드 링크가 있는 파일은 건드리지 않습니다: %s" % (path,))
    return st


def _open_flags(access, create=False):
    flags = access
    flags |= getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    if create:
        flags |= os.O_CREAT | os.O_EXCL
    return flags


def safe_open(root, rel, mode="rb"):
    """열기 직전에 실제 경로를 다시 확인한다. mode: rb, r+b, xb."""
    target = resolve_inside(root, rel)
    if mode == "rb":
        check_regular_no_links(target)
        fd = os.open(target, _open_flags(os.O_RDONLY))
    elif mode == "r+b":
        check_regular_no_links(target)
        fd = os.open(target, _open_flags(os.O_RDWR))
    elif mode == "xb":
        if os.path.lexists(target):
            raise SafetyError("이미 있는 파일입니다: %s" % (rel,))
        fd = os.open(target, _open_flags(os.O_WRONLY, create=True), 0o600)
    else:
        raise ValueError("모르는 열기 모드: %r" % (mode,))
    return os.fdopen(fd, mode)


def read_bytes(root, rel):
    with safe_open(root, rel, "rb") as f:
        return f.read()


def write_new(root, rel, data):
    with safe_open(root, rel, "xb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def overwrite_bytes(root, rel, data):
    with safe_open(root, rel, "r+b") as f:
        f.write(data)
        f.truncate()
        f.flush()
        os.fsync(f.fileno())


def remove_file(root, rel):
    target = resolve_inside(root, rel)
    check_regular_no_links(target)
    os.remove(target)


def make_dir(root, rel):
    target = resolve_inside(root, rel)
    if os.path.lexists(target):
        raise SafetyError("이미 있습니다: %s" % (rel,))
    os.mkdir(target)


def remove_dir(root, rel):
    target = resolve_inside(root, rel)
    st = os.lstat(target)
    if not stat.S_ISDIR(st.st_mode) or stat.S_ISLNK(st.st_mode) or is_reparse(st):
        raise SafetyError("폴더가 아니거나 링크입니다: %s" % (rel,))
    os.rmdir(target)


def rename_no_replace(root, src_rel, dst_rel):
    """대상이 없을 때만 이름을 바꾼다. 빈 자리 표시를 먼저 만들어 덮어쓰기를 막는다."""
    src = resolve_inside(root, src_rel)
    dst = resolve_inside(root, dst_rel)
    if os.path.lexists(dst):
        raise SafetyError("이름을 바꿀 대상이 이미 있습니다: %s" % (dst_rel,))
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    fd = os.open(dst, flags, 0o600)
    os.close(fd)
    try:
        os.replace(src, dst)
    except Exception:
        try:
            if os.path.lexists(dst):
                os.remove(dst)
        except OSError:
            pass
        raise


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(root, rel):
    digest = hashlib.sha256()
    with safe_open(root, rel, "rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def read_marker(root):
    try:
        data = read_bytes(root, MARKER_NAME)
    except (OSError, SafetyError) as exc:
        raise SafetyError("표식이 없습니다: %s" % (exc,))
    if len(data) != MARKER_SIZE:
        raise SafetyError("표식 크기가 32바이트가 아닙니다")
    return data


def _valid_hex(value, length):
    if not isinstance(value, str) or len(value) != length:
        return False
    try:
        bytes.fromhex(value)
    except ValueError:
        return False
    return True


def validate_entry(entry):
    if not isinstance(entry, dict):
        raise SafetyError("목록 항목이 객체가 아닙니다")
    if not valid_rel(entry.get("path")):
        raise SafetyError("목록에 안전하지 않은 경로가 있습니다")
    size = entry.get("size")
    if not isinstance(size, int) or isinstance(size, bool) or size < 0:
        raise SafetyError("목록 크기가 잘못되었습니다")
    if not _valid_hex(entry.get("sha256"), 64):
        raise SafetyError("목록 SHA-256 이 잘못되었습니다")
    if not _valid_hex(entry.get("key"), 64):
        raise SafetyError("목록 열쇠가 잘못되었습니다")


def registry_path():
    env = os.environ.get("RG_SIM_REGISTRY")
    if env:
        return os.path.abspath(os.path.expanduser(env))
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA")
        if not base:
            base = os.path.join(os.path.expanduser("~"), "AppData", "Local")
    else:
        base = os.environ.get("XDG_CACHE_HOME")
        if not base:
            base = os.path.join(os.path.expanduser("~"), ".cache")
    return os.path.join(base, "rg-sim", "registry.json")


def _registry_key(path):
    return normcase_real(path)


def ensure_registry_outside(root):
    root_real = normcase_real(root)
    reg_real = normcase_real(registry_path())
    if _within(root_real, reg_real):
        raise SafetyError("등록부는 모래상자 밖에 있어야 합니다")


def read_registry():
    path = registry_path()
    try:
        with open(path, "rb") as f:
            raw = f.read()
    except FileNotFoundError:
        return {"version": REGISTRY_VERSION, "sandboxes": {}}
    except OSError as exc:
        raise SafetyError("등록부를 읽을 수 없습니다: %s" % (exc,))
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise SafetyError("등록부 JSON 이 잘못되었습니다: %s" % (exc,))
    if not isinstance(data, dict) or not isinstance(data.get("sandboxes"), dict):
        raise SafetyError("등록부 모양이 잘못되었습니다")
    return data


def _write_registry(data):
    path = registry_path()
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    payload = json.dumps(data, ensure_ascii=False, sort_keys=True).encode("utf-8") + b"\n"
    tmp = None
    for serial in range(1, 1000):
        candidate = "%s.tmp-%d-%d" % (path, os.getpid(), serial)
        if os.path.lexists(candidate):
            continue
        tmp = candidate
        break
    if tmp is None:
        raise SafetyError("등록부 임시 파일을 만들 수 없습니다")
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        try:
            if tmp is not None and os.path.lexists(tmp):
                os.remove(tmp)
        except OSError:
            pass


def preflight_registry(root):
    """모래상자를 만들기 전에 등록부를 읽고 쓸 수 있는지 본다."""
    ensure_registry_outside(root)
    read_registry()
    path = registry_path()
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    if os.path.isdir(path):
        raise SafetyError("등록부 경로가 폴더입니다: %s" % (path,))
    probe = None
    for serial in range(1, 1000):
        candidate = "%s.probe-%d-%d" % (path, os.getpid(), serial)
        if os.path.lexists(candidate):
            continue
        probe = candidate
        break
    if probe is None:
        raise SafetyError("등록부를 쓸 수 없습니다")
    try:
        fd = os.open(probe, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
        os.close(fd)
    finally:
        try:
            if probe is not None and os.path.lexists(probe):
                os.remove(probe)
        except OSError:
            pass


def register_sandbox(root, marker, manifest_bytes):
    canonical = _registry_key(root)
    ensure_registry_outside(canonical)
    st = os.stat(canonical)
    try:
        manifest = json.loads(manifest_bytes.decode("utf-8"))
        paths = [item["path"] for item in manifest["files"]]
        raw_dirs = manifest.get("dirs", [])
        if not isinstance(raw_dirs, list):
            raise ValueError("dirs")
        dirs = list(raw_dirs)
    except (UnicodeDecodeError, ValueError, KeyError, TypeError):
        raise SafetyError("등록부에 적을 목록이 잘못되었습니다")
    real_path = os.path.realpath(root)
    data = read_registry()
    for old_key in list(data["sandboxes"]):
        old_entry = data["sandboxes"][old_key]
        if not isinstance(old_entry, dict):
            continue
        old_path = old_entry.get("path")
        if isinstance(old_path, str) and _registry_key(old_path) == canonical:
            del data["sandboxes"][old_key]
    data["sandboxes"][real_path] = {
        "path": real_path,
        "realpath": real_path,
        "marker": marker.hex(),
        "dev": int(st.st_dev),
        "ino": int(st.st_ino),
        "st_dev": int(st.st_dev),
        "st_ino": int(st.st_ino),
        "manifest_sha256": sha256_bytes(manifest_bytes),
        "paths": paths,
        "dirs": dirs,
    }
    _write_registry(data)


def check_registry(root, manifest_bytes):
    canonical = _registry_key(root)
    ensure_registry_outside(canonical)
    data = read_registry()
    entry = data["sandboxes"].get(canonical)
    if not isinstance(entry, dict):
        for candidate in data["sandboxes"].values():
            if not isinstance(candidate, dict):
                continue
            candidate_path = candidate.get("path")
            if isinstance(candidate_path, str) and _registry_key(candidate_path) == canonical:
                entry = candidate
                break
    if not isinstance(entry, dict):
        raise SafetyError("등록부에 없는 모래상자입니다: %s" % (root,))
    stored_path = entry.get("path")
    dev = entry.get("dev")
    ino = entry.get("ino")
    if not isinstance(stored_path, str) or not isinstance(dev, int) or not isinstance(ino, int):
        raise SafetyError("등록부 항목이 잘못되었습니다")
    try:
        same_path = _registry_key(stored_path) == canonical
        st = os.stat(canonical)
    except OSError:
        raise SafetyError("등록부 항목이 잘못되었습니다")
    same_dev = dev == int(st.st_dev)
    same_ino = ino == int(st.st_ino)
    if not same_path or not same_dev or not same_ino:
        raise SafetyError("등록부의 경로·장치·아이노드가 맞지 않습니다")
    if entry.get("manifest_sha256") != sha256_bytes(manifest_bytes):
        raise SafetyError("등록부의 목록 해시가 맞지 않습니다")
    return entry


def load_manifest(root, require_registry=True):
    """표식·목록이 맞고, 필요하면 등록부까지 맞을 때만 목록을 돌려준다."""
    canonical = validate_sandbox_root(root)
    try:
        raw = read_bytes(canonical, MANIFEST_NAME)
    except (OSError, SafetyError) as exc:
        raise SafetyError("목록이 없습니다: %s" % (exc,))
    marker = read_marker(canonical)
    entry = None
    if require_registry:
        entry = check_registry(canonical, raw)
        if entry.get("marker") != marker.hex():
            raise SafetyError("등록부의 표식이 맞지 않습니다")
    try:
        manifest = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise SafetyError("목록 JSON 이 잘못되었습니다: %s" % (exc,))
    if not isinstance(manifest, dict) or not isinstance(manifest.get("files"), list):
        raise SafetyError("목록 모양이 잘못되었습니다")
    decoys = manifest.get("decoys", [])
    if not isinstance(decoys, list) or any(not isinstance(path, str) for path in decoys):
        raise SafetyError("목록의 미끼 항목이 잘못되었습니다")
    dirs = manifest.get("dirs", [])
    if not isinstance(dirs, list) or any(not isinstance(path, str) for path in dirs):
        raise SafetyError("목록의 폴더 항목이 잘못되었습니다")
    for rel in dirs:
        if not valid_rel(rel):
            raise SafetyError("목록에 안전하지 않은 폴더가 있습니다")
    seed = manifest.get("seed")
    if seed is not None:
        if not isinstance(seed, int) or isinstance(seed, bool):
            raise SafetyError("목록의 seed 가 잘못되었습니다")
        if seed < -(1 << 63) or seed >= (1 << 63):
            raise SafetyError("목록의 seed 범위를 벗어났습니다")
    if manifest.get("marker") != marker.hex():
        raise SafetyError("표식과 목록이 서로 맞지 않습니다")
    seen = set()
    for item in manifest["files"]:
        validate_entry(item)
        if item["path"] in seen:
            raise SafetyError("목록에 같은 경로가 두 번 있습니다: %s" % (item["path"],))
        seen.add(item["path"])
    if entry is not None:
        registered_paths = entry.get("paths")
        if not isinstance(registered_paths, list) or any(
            not isinstance(path, str) for path in registered_paths
        ):
            raise SafetyError("등록부의 목록 경로가 잘못되었습니다")
        if len(registered_paths) != len(seen) or set(registered_paths) != seen:
            raise SafetyError("등록부에 없는 목록 항목이 있습니다")
        registered_dirs = entry.get("dirs")
        if not isinstance(registered_dirs, list) or registered_dirs != dirs:
            raise SafetyError("등록부에 없는 폴더 항목이 있습니다")
    return canonical, manifest


def entry_matches(root, entry):
    """지금 파일이 목록에 적힌 일반 파일과 같을 때만 참."""
    try:
        target = resolve_inside(root, entry["path"])
        st = check_regular_no_links(target)
        if st.st_size != entry["size"]:
            return False
        return sha256_file(root, entry["path"]) == entry["sha256"]
    except (OSError, SafetyError):
        return False


def manifest_mismatches(root, manifest):
    bad = []
    for entry in manifest["files"]:
        if not entry_matches(root, entry):
            bad.append(entry["path"])
    return bad


def check_truth_target(root, manifest, path):
    """정답 출력이 모래상자의 목록 파일이나 표식·일지를 덮지 못하게 한다."""
    if not path:
        return
    target = normcase_real(path)
    protected = [MARKER_NAME, MANIFEST_NAME, JOURNAL_NAME]
    protected.extend(entry["path"] for entry in manifest.get("files", []))
    for rel in protected:
        candidate = normcase_real(os.path.join(root, *rel.replace("\\", "/").split("/")))
        if target == candidate:
            raise SafetyError("정답 파일이 모래상자의 보호 파일을 덮습니다: %s" % (path,))


def write_marker(root, marker):
    if len(marker) != MARKER_SIZE:
        raise SafetyError("표식은 32바이트여야 합니다")
    write_new(root, MARKER_NAME, marker)


def write_manifest(root, manifest):
    data = json.dumps(manifest, ensure_ascii=False, indent=1, sort_keys=True).encode("utf-8")
    payload = data + b"\n"
    write_new(root, MANIFEST_NAME, payload)
    return payload


def fnv1a32(data):
    value = 2166136261
    for byte in data:
        value ^= byte
        value = (value * 16777619) & 0xFFFFFFFF
    return value


def normalize_rel_for_hash(rel):
    rel = rel.replace("/", "\\")
    out = []
    for ch in rel:
        code = ord(ch)
        if 0x41 <= code <= 0x5A:
            out.append(chr(code + 0x20))
        else:
            out.append(ch)
    return "".join(out)


def path_hash(rel):
    return fnv1a32(normalize_rel_for_hash(rel).encode("utf-8"))