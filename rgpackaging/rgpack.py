"""RGB1 서명 꾸러미를 만들고 검증한다."""
from __future__ import annotations

import argparse
import hashlib
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import zipfile
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PUBKEYS = ROOT / "contracts" / "pubkeys.txt"
TEMPLATE_DIR = Path(__file__).resolve().parent / "templates"
MANIFEST_NAME = "MANIFEST.txt"
SIG_NAME = "MANIFEST.sig"
ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
DEFAULT_EPOCH = 1767225600  # 2026-01-01T00:00:00Z
MAX_ZIP_ENTRIES = 2000
MAX_ZIP_BYTES = 300 * 1024 * 1024
FIRST_RE = re.compile(r"RGB1 version ([0-9]+) key (DEV|REL)\Z")
LOOSE_KIND_RE = re.compile(r"RGB1 version .* key (DEV|REL)\s*\Z")
ENTRY_RE = re.compile(r"([0-9a-fA-F]{64}) ([0-9]+) (.+)\Z")
DRIVE_RE = re.compile(r"^[A-Za-z]:")


class PackError(Exception):
    """꾸러미 작업 실패."""


@dataclass(frozen=True)
class Problem:
    kind: str
    path: str

    def line(self) -> str:
        shown = "".join(
            ch if ch.isprintable() else f"\\x{ord(ch):02x}" for ch in self.path
        )
        return f"{self.kind} {shown}"


@dataclass(frozen=True)
class Entry:
    sha: str
    size: int
    path: str


def _run(cmd: list[str]) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(cmd, capture_output=True, check=False)


def _load_pubkeys(path: Path) -> dict[str, bytes]:
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise PackError(f"공개 열쇠 {path}") from exc
    keys: dict[str, bytes] = {}
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) != 2 or parts[0] not in ("DEV", "REL"):
            raise PackError(f"공개 열쇠 {path}:{lineno}")
        if not re.fullmatch(r"[0-9a-fA-F]{64}", parts[1]):
            raise PackError(f"공개 열쇠 {path}:{lineno}")
        if parts[0] in keys:
            raise PackError(f"공개 열쇠 {path}:{lineno}")
        keys[parts[0]] = bytes.fromhex(parts[1])
    return keys


def _usable_pub(keys: dict[str, bytes], kind: str) -> bytes | None:
    pub = keys.get(kind)
    if pub is None or pub == bytes(32):
        return None
    return pub


def _derive_public(key: Path) -> bytes:
    proc = _run(
        [
            "openssl", "pkey", "-in", str(key), "-pubout",
            "-outform", "DER", "-passin", "pass:",
        ]
    )
    der = proc.stdout
    if proc.returncode != 0 or len(der) != 44 or der[:12] != ED25519_SPKI_PREFIX:
        raise PackError("비밀 열쇠가 Ed25519 형식이 아닙니다")
    return der[-32:]


def _sign(manifest: Path, key: Path, sig_out: Path) -> None:
    proc = _run(
        [
            "openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(key),
            "-in", str(manifest), "-out", str(sig_out), "-passin", "pass:",
        ]
    )
    if proc.returncode != 0:
        raise PackError("서명에 실패했습니다")


def _verify_sig(manifest: bytes, sig: bytes, pub: bytes, work: Path) -> bool:
    man = work / "MANIFEST.bin"
    sig_path = work / "MANIFEST.sig"
    key_path = work / "pub.der"
    man.write_bytes(manifest)
    sig_path.write_bytes(sig)
    key_path.write_bytes(ED25519_SPKI_PREFIX + pub)
    proc = _run(
        [
            "openssl", "pkeyutl", "-verify", "-rawin", "-pubin",
            "-keyform", "DER", "-inkey", str(key_path),
            "-in", str(man), "-sigfile", str(sig_path),
        ]
    )
    return proc.returncode == 0


def _source_epoch() -> int:
    raw = os.environ.get("SOURCE_DATE_EPOCH", "")
    if not raw:
        return DEFAULT_EPOCH
    try:
        value = int(raw)
    except ValueError:
        return DEFAULT_EPOCH
    return value if value >= 0 else DEFAULT_EPOCH


def _safe_gmtime(epoch: int) -> time.struct_time:
    try:
        return time.gmtime(epoch)
    except (OverflowError, OSError, ValueError):
        return time.gmtime(DEFAULT_EPOCH)


def _zip_time(epoch: int) -> tuple[int, int, int, int, int, int]:
    t = _safe_gmtime(epoch)
    if t.tm_year < 1980:
        return (1980, 1, 1, 0, 0, 0)
    if t.tm_year > 2107:
        return (2107, 12, 31, 23, 59, 58)
    return (t.tm_year, t.tm_mon, t.tm_mday, t.tm_hour, t.tm_min, t.tm_sec)


def _iso_time(epoch: int) -> str:
    t = _safe_gmtime(epoch)
    return (
        f"{t.tm_year:04d}{t.tm_mon:02d}{t.tm_mday:02d}"
        f"{t.tm_hour:02d}{t.tm_min:02d}{t.tm_sec:02d}00"
    )


def _set_tree_times(root: Path, epoch: int) -> None:
    for dirpath, dirnames, filenames in os.walk(root):
        for name in filenames:
            try:
                os.utime(Path(dirpath) / name, (epoch, epoch), follow_symlinks=False)
            except OSError:
                pass
        for name in dirnames:
            try:
                os.utime(Path(dirpath) / name, (epoch, epoch), follow_symlinks=False)
            except OSError:
                pass
    try:
        os.utime(root, (epoch, epoch), follow_symlinks=False)
    except OSError:
        pass


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _copy(src: Path, dst: Path) -> None:
    try:
        shutil.copyfile(src, dst)
    except OSError as exc:
        raise PackError(f"파일을 읽을 수 없습니다 {src}") from exc


def _manifest_entries(root: Path) -> list[tuple[str, int, str]]:
    found: list[tuple[str, int, str]] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(filenames):
            path = Path(dirpath) / name
            rel = path.relative_to(root).as_posix()
            if any(part.upper().startswith("MANIFEST.") for part in rel.split("/")):
                continue
            if path.is_symlink() or not path.is_file():
                raise PackError(f"보통 파일이 아닙니다 {rel}")
            found.append((rel, path.stat().st_size, _sha256(path)))
    found.sort(key=lambda item: item[0])
    return found


def _write_manifest(root: Path, version: int, kind: str, key: Path, pub: bytes, work: Path) -> None:
    lines = [f"RGB1 version {version} key {kind}\n"]
    for rel, size, digest in _manifest_entries(root):
        lines.append(f"{digest} {size} {rel}\n")
    manifest = "".join(lines).encode("utf-8")
    manifest_path = root / MANIFEST_NAME
    manifest_path.write_bytes(manifest)
    sig_path = root / SIG_NAME
    _sign(manifest_path, key, sig_path)
    sig = sig_path.read_bytes()
    if len(sig) != 64 or not _verify_sig(manifest, sig, pub, work):
        raise PackError("만든 서명을 확인할 수 없습니다")


def _build_tree(args: argparse.Namespace, work: Path, version: int, kind: str, pub: bytes) -> Path:
    tree = work / "tree"
    ransome = tree / "RANSOME"
    guide = ransome / "guide"
    guide.mkdir(parents=True)
    (tree / "autorun.inf").mkdir()

    agent = Path(args.agent)
    if not agent.is_file():
        raise PackError(f"에이전트가 없습니다 {agent}")
    _copy(agent, ransome / "rgagent.exe")
    for name in ("rg.ini", "START.bat", "CHECK.bat", "INSTALL.bat", "UNINSTALL.bat", "README.txt"):
        _copy(TEMPLATE_DIR / name, ransome / name)
    # 이 프로그램의 사용 조건을 먼저, 가져다 쓴 공개 소프트웨어의 허가 글을 뒤에 둔다
    notice = (TEMPLATE_DIR.parents[1] / "LICENSE.md").read_text(encoding="utf-8") + "\n" + "=" * 72 + "\n\n" \
        + (TEMPLATE_DIR.parents[1] / "third_party" / "NOTICE-agent.txt").read_text(encoding="utf-8")
    (ransome / "LICENSES.txt").write_bytes(b"\xef\xbb\xbf" + notice.replace("\n", "\r\n").encode("utf-8"))
    guide_src = Path(args.guide) if args.guide is not None else TEMPLATE_DIR / "guide.html"
    print_src = Path(args.print_page) if args.print_page is not None else TEMPLATE_DIR / "print.html"
    if not guide_src.is_file():
        raise PackError(f"안내 파일이 없습니다 {guide_src}")
    if not print_src.is_file():
        raise PackError(f"인쇄 파일이 없습니다 {print_src}")
    _copy(guide_src, guide / "guide.html")
    _copy(print_src, guide / "print.html")
    (tree / "autorun.inf" / "KEEP.TXT").write_bytes(b"")
    _write_manifest(ransome, version, kind, Path(args.key), pub, work)
    _set_tree_times(tree, _source_epoch())
    return tree


def _zip_entries(tree: Path) -> list[tuple[str, Path | None]]:
    items: dict[str, Path | None] = {}
    for dirpath, dirnames, filenames in os.walk(tree):
        base = Path(dirpath)
        for name in dirnames:
            rel = (base / name).relative_to(tree).as_posix()
            items[rel + "/"] = None
        for name in filenames:
            path = base / name
            rel = path.relative_to(tree).as_posix()
            items[rel] = path
    return sorted(items.items(), key=lambda item: item[0])


def _build_zip(tree: Path, out_path: Path, epoch: int) -> None:
    date_time = _zip_time(epoch)
    with zipfile.ZipFile(
        out_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9, allowZip64=True
    ) as zf:
        zf.comment = b""
        for name, path in _zip_entries(tree):
            info = zipfile.ZipInfo(name, date_time=date_time)
            info.extra = b""
            info.comment = b""
            info.create_system = 3
            if path is None:
                info.compress_type = zipfile.ZIP_STORED
                info.external_attr = (0o40755 << 16) | 0x10
                data = b""
            else:
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = 0o100644 << 16
                data = path.read_bytes()
            zf.writestr(info, data)


def _build_iso(tree: Path, out_path: Path, epoch: int) -> None:
    proc = _run(
        [
            "xorriso", "-as", "mkisofs", "-quiet", "-no-pad",
            "-V", "RANSOME", "-J", "-r", "-uid", "0", "-gid", "0",
            "-file-mode", "0644", "-dir-mode", "0755",
            f"--modification-date={_iso_time(epoch)}",
            "--set_all_file_dates", _iso_time(epoch),
            "-o", str(out_path), str(tree),
        ]
    )
    if proc.returncode != 0:
        raise PackError("ISO 를 만들지 못했습니다")


def _move(src: Path, dst: Path) -> None:
    try:
        os.replace(src, dst)
    except OSError:
        shutil.move(str(src), str(dst))


def _remove(path: Path) -> None:
    if path.is_symlink() or path.is_file():
        path.unlink()
    elif path.is_dir():
        shutil.rmtree(path)


def _commit(work: Path, out: Path, version: int) -> None:
    payload = {
        "RANSOME": work / "tree" / "RANSOME",
        "autorun.inf": work / "tree" / "autorun.inf",
        f"ransome-usb-{version}.zip": work / f"ransome-usb-{version}.zip",
        f"ransome-{version}.iso": work / f"ransome-{version}.iso",
    }
    made_out = not out.exists()
    try:
        out.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise PackError(f"출력 폴더를 만들 수 없습니다 {out}") from exc
    if not out.is_dir():
        raise PackError(f"출력 폴더가 아닙니다 {out}")

    backup = Path(tempfile.mkdtemp(prefix="rgpack-old-"))
    old_names: list[str] = []
    new_names: list[str] = []
    try:
        for name, src in payload.items():
            dst = out / name
            if os.path.lexists(dst):
                _move(dst, backup / name)
                old_names.append(name)
            _move(src, dst)
            new_names.append(name)
    except (OSError, shutil.Error) as exc:
        for name in reversed(new_names):
            _remove(out / name)
        for name in old_names:
            _move(backup / name, out / name)
        if made_out:
            try:
                out.rmdir()
            except OSError:
                pass
        raise PackError("출력 폴더에 배치하지 못했습니다") from exc
    finally:
        shutil.rmtree(backup, ignore_errors=True)


def _nonnegative(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("정수가 아닙니다") from exc
    if number < 0:
        raise argparse.ArgumentTypeError("음수 판 번호는 쓸 수 없습니다")
    return number


def _make_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="pack.py", description="RGB1 꾸러미 도구")
    sub = parser.add_subparsers(dest="cmd", required=True)

    build = sub.add_parser("build", help="꾸러미 만들기")
    build.add_argument("agent", help="rgagent.exe")
    build.add_argument("out", help="출력 폴더")
    build.add_argument("--version", required=True, type=_nonnegative)
    build.add_argument("--key", required=True)
    build.add_argument("--kind", choices=("DEV", "REL"), default="DEV")
    build.add_argument("--guide")
    build.add_argument("--print", dest="print_page")
    build.add_argument("--pubkeys", default=str(DEFAULT_PUBKEYS))

    verify = sub.add_parser("verify", help="꾸러미 검증")
    verify.add_argument("target", help="RANSOME 폴더 또는 zip")
    verify.add_argument("--installed", type=_nonnegative)
    verify.add_argument("--pubkeys", default=str(DEFAULT_PUBKEYS))
    return parser


def _check_key_location(key: Path, out: Path, version: int) -> None:
    try:
        rel = key.resolve().relative_to(out.resolve())
    except (OSError, ValueError):
        return
    names = {
        "RANSOME",
        "autorun.inf",
        f"ransome-usb-{version}.zip",
        f"ransome-{version}.iso",
    }
    if rel.parts and rel.parts[0] in names:
        raise PackError("비밀 열쇠는 출력 꾸러미 밖에 두세요")


def _cmd_build(args: argparse.Namespace) -> int:
    version = int(args.version)
    kind = str(args.kind)
    out = Path(args.out)
    key = Path(args.key)
    if not key.is_file():
        raise PackError(f"비밀 열쇠가 없습니다 {key}")
    _check_key_location(key, out, version)
    keys = _load_pubkeys(Path(args.pubkeys))
    pub = _usable_pub(keys, kind)
    if pub is None:
        raise PackError(f"{kind} 공개 열쇠가 없습니다")
    if _derive_public(key) != pub:
        raise PackError("비밀 열쇠가 공개 열쇠와 다릅니다")

    work = Path(tempfile.mkdtemp(prefix="rgpack-build-"))
    try:
        tree = _build_tree(args, work, version, kind, pub)
        epoch = _source_epoch()
        _build_zip(tree, work / f"ransome-usb-{version}.zip", epoch)
        _build_iso(tree, work / f"ransome-{version}.iso", epoch)
        _commit(work, out, version)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return 0


def _path_problem(path: str) -> str | None:
    if not path:
        return "빈 경로"
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in path):
        return "제어 문자"
    if any(ord(ch) > 0x7E for ch in path):
        return "ASCII 가 아닌 경로"
    if path.startswith("/"):
        return "절대 경로"
    if "\\" in path:
        return "백슬래시"
    if ":" in path:
        return "콜론"
    parts = path.split("/")
    if any(part == "" for part in parts):
        return "빈 요소"
    if ".." in parts:
        return "상위 폴더"
    if any(part.upper().startswith("MANIFEST.") for part in parts):
        return "MANIFEST 이름"
    return None


def _parse_manifest(data: bytes) -> tuple[bool, int, str, list[Entry], bool]:
    try:
        text = data.decode("utf-8")
    except UnicodeError:
        return False, 0, "", [], False
    terminated = text.endswith("\n")
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    if not lines:
        return False, 0, "", [], False
    match = FIRST_RE.fullmatch(lines[0])
    if match is None:
        loose = LOOSE_KIND_RE.fullmatch(lines[0])
        kind = loose.group(1) if loose else ""
        return False, 0, kind, [], True
    kind = match.group(2)
    try:
        version = int(match.group(1))
    except ValueError:
        return False, 0, kind, [], True
    if not terminated:
        return True, version, kind, [], False
    entries: list[Entry] = []
    for line in lines[1:]:
        item = ENTRY_RE.fullmatch(line)
        if item is None:
            return True, version, kind, [], False
        try:
            size = int(item.group(2))
        except ValueError:
            return True, version, kind, [], False
        entries.append(Entry(item.group(1).lower(), size, item.group(3)))
    return True, version, kind, entries, True


def _canonical_rel(path: str) -> str | None:
    parts = path.split("/")
    if parts[-1] == ".":
        return None
    return "/".join(part for part in parts if part != ".")


def _check_file_entries(root: Path, entries: list[Entry]) -> list[Problem]:
    problems: list[Problem] = []
    for entry in entries:
        canonical = _canonical_rel(entry.path)
        if canonical is None:
            problems.append(Problem("파일", entry.path))
            continue
        parts = canonical.split("/")
        current = root
        parent_ok = True
        for index, part in enumerate(parts[:-1]):
            current = current / part
            try:
                info = os.lstat(current)
            except OSError:
                problems.append(Problem("파일", entry.path))
                parent_ok = False
                break
            if stat.S_ISLNK(info.st_mode):
                problems.append(Problem("링크", "/".join(parts[: index + 1])))
                parent_ok = False
                break
            if not stat.S_ISDIR(info.st_mode):
                problems.append(Problem("파일", entry.path))
                parent_ok = False
                break
        if not parent_ok:
            continue
        path = root.joinpath(*parts)
        try:
            info = os.lstat(path)
        except OSError:
            problems.append(Problem("파일", entry.path))
            continue
        if stat.S_ISLNK(info.st_mode):
            problems.append(Problem("링크", entry.path))
            continue
        if not stat.S_ISREG(info.st_mode):
            problems.append(Problem("파일", entry.path))
            continue
        if info.st_size != entry.size:
            problems.append(Problem("크기", entry.path))
        try:
            digest = _sha256(path)
        except OSError:
            problems.append(Problem("파일", entry.path))
            continue
        if digest != entry.sha:
            problems.append(Problem("해시", entry.path))
    return problems


def _scan_extra(root: Path, listed: set[str]) -> list[Problem]:
    problems: list[Problem] = []
    listed_dirs: set[str] = set()
    for rel in listed:
        parts = rel.split("/")[:-1]
        for index in range(1, len(parts) + 1):
            listed_dirs.add("/".join(parts[:index]))

    def walk(directory: Path, prefix: str) -> None:
        try:
            with os.scandir(directory) as iterator:
                children = sorted(iterator, key=lambda item: item.name)
        except OSError:
            problems.append(Problem("파일", prefix.rstrip("/") or "."))
            return
        for child in children:
            rel = prefix + child.name
            try:
                info = child.stat(follow_symlinks=False)
            except OSError:
                problems.append(Problem("파일", rel))
                continue
            if stat.S_ISLNK(info.st_mode):
                problems.append(Problem("링크", rel))
            elif stat.S_ISDIR(info.st_mode):
                if rel not in listed_dirs:
                    problems.append(Problem("여분", rel))
                    continue
                walk(Path(child.path), rel + "/")
            elif stat.S_ISREG(info.st_mode):
                if prefix == "" and rel in (MANIFEST_NAME, SIG_NAME):
                    continue
                if rel not in listed:
                    problems.append(Problem("여분", rel))
            else:
                problems.append(Problem("파일", rel))

    walk(root, "")
    return problems


def _verify_tree(root: Path, keys: dict[str, bytes], installed: int | None) -> list[Problem]:
    manifest_path = root / MANIFEST_NAME
    sig_path = root / SIG_NAME
    try:
        sig_info = os.lstat(sig_path)
    except OSError:
        return [Problem("서명", SIG_NAME)]
    if stat.S_ISLNK(sig_info.st_mode):
        return [Problem("링크", SIG_NAME)]
    if not stat.S_ISREG(sig_info.st_mode):
        return [Problem("서명", SIG_NAME)]
    try:
        sig = sig_path.read_bytes()
    except OSError:
        return [Problem("서명", SIG_NAME)]
    if len(sig) != 64:
        return [Problem("서명", SIG_NAME)]

    try:
        man_info = os.lstat(manifest_path)
    except OSError:
        return [Problem("파일", MANIFEST_NAME)]
    if stat.S_ISLNK(man_info.st_mode):
        return [Problem("링크", MANIFEST_NAME)]
    if not stat.S_ISREG(man_info.st_mode):
        return [Problem("파일", MANIFEST_NAME)]
    try:
        manifest = manifest_path.read_bytes()
    except OSError:
        return [Problem("파일", MANIFEST_NAME)]

    first_ok, version, kind, entries, entries_ok = _parse_manifest(manifest)
    if not first_ok:
        loose = LOOSE_KIND_RE.fullmatch(manifest.split(b"\n", 1)[0].decode("utf-8", "ignore"))
        pub = _usable_pub(keys, loose.group(1)) if loose else None
        if pub is None:
            return [Problem("첫줄", MANIFEST_NAME)]
        with tempfile.TemporaryDirectory(prefix="rgverify-sig-") as tmp:
            if not _verify_sig(manifest, sig, pub, Path(tmp)):
                return [Problem("서명", SIG_NAME)]
        return [Problem("첫줄", MANIFEST_NAME)]
    pub = _usable_pub(keys, kind)
    if pub is None:
        return [Problem("서명", SIG_NAME)]
    with tempfile.TemporaryDirectory(prefix="rgverify-sig-") as tmp:
        if not _verify_sig(manifest, sig, pub, Path(tmp)):
            return [Problem("서명", SIG_NAME)]

    if not entries_ok:
        return [Problem("형식", MANIFEST_NAME)]
    path_problems: list[Problem] = []
    seen: set[str] = set()
    paths = [entry.path for entry in entries]
    for entry in entries:
        reason = _path_problem(entry.path)
        if reason is not None:
            path_problems.append(Problem("경로", entry.path))
        lowered = entry.path.lower()
        if lowered in seen:
            path_problems.append(Problem("중복", entry.path))
        seen.add(lowered)
    if paths != sorted(paths):
        path_problems.append(Problem("순서", MANIFEST_NAME))
    if path_problems:
        return path_problems

    file_problems = _check_file_entries(root, entries)
    if file_problems:
        return file_problems
    listed: set[str] = set()
    for entry in entries:
        canonical = _canonical_rel(entry.path)
        if canonical is not None:
            listed.add(canonical)
    extra = _scan_extra(root, listed)
    if extra:
        return extra
    if installed is not None and version < installed:
        return [Problem("판", MANIFEST_NAME)]
    return []


def _is_symlink_info(info: zipfile.ZipInfo) -> bool:
    return stat.S_ISLNK(info.external_attr >> 16)


def _zip_name_problem(name: str) -> str | None:
    if not name:
        return "빈 경로"
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in name):
        return "제어 문자"
    if any(ord(ch) > 0x7E for ch in name):
        return "ASCII 가 아닌 경로"
    if name.startswith("/") or DRIVE_RE.match(name):
        return "절대 경로"
    if "\\" in name:
        return "백슬래시"
    if ":" in name:
        return "콜론"
    parts = name.split("/")
    if name.endswith("/"):
        parts.pop()
    if ".." in parts:
        return "상위 폴더"
    for part in parts:
        if part != ".." and part.rstrip(" .") == "..":
            return "상위 폴더"
    return None


def _zip_canonical(name: str) -> str:
    parts = [part for part in name.split("/") if part not in ("", ".")]
    canonical = "/".join(parts)
    if name.endswith("/") and canonical:
        canonical += "/"
    return canonical


def _zip_structure(infos: list[zipfile.ZipInfo], label: str) -> list[Problem]:
    if len(infos) > MAX_ZIP_ENTRIES:
        return [Problem("개수", label)]
    if sum(info.file_size for info in infos) > MAX_ZIP_BYTES:
        return [Problem("용량", label)]
    problems: list[Problem] = []
    seen: set[str] = set()
    seen_lower: set[str] = set()
    for info in infos:
        name = info.filename
        canonical = _zip_canonical(name)
        key = canonical if canonical else name
        lowered = key.lower()
        if key in seen or lowered in seen_lower:
            problems.append(Problem("중복", name))
            continue
        seen.add(key)
        seen_lower.add(lowered)
        reason = _zip_name_problem(name)
        if reason is not None:
            problems.append(Problem("경로", name))
        elif _is_symlink_info(info):
            problems.append(Problem("링크", name))
    return problems


def _safe_extract(zf: zipfile.ZipFile, infos: list[zipfile.ZipInfo], dest: Path) -> None:
    total = 0
    for info in infos:
        parts = [
            part for part in info.filename.split("/") if part not in ("", ".")
        ]
        if info.is_dir():
            if not parts:
                continue
            target = dest.joinpath(*parts)
            target.mkdir(parents=True, exist_ok=True)
            continue
        if not parts:
            raise PackError("zip 경로가 비었습니다")
        target = dest.joinpath(*parts)
        target.parent.mkdir(parents=True, exist_ok=True)
        with zf.open(info, "r") as src, target.open("wb") as out:
            for chunk in iter(lambda: src.read(1024 * 1024), b""):
                total += len(chunk)
                if total > MAX_ZIP_BYTES:
                    raise PackError("zip 이 너무 큽니다")
                out.write(chunk)


def _zip_outer_problems(tmp: Path) -> list[Problem]:
    problems: list[Problem] = []
    for dirpath, dirnames, filenames in os.walk(tmp, followlinks=False):
        base = Path(dirpath)
        rel_dir = base.relative_to(tmp).as_posix()
        prefix = "" if rel_dir == "." else rel_dir + "/"
        for name in sorted(list(dirnames)):
            rel = prefix + name
            if prefix == "" and name == "RANSOME":
                dirnames.remove(name)
            elif rel == "autorun.inf":
                continue
            else:
                problems.append(Problem("여분", rel))
                dirnames.remove(name)
        for name in sorted(filenames):
            rel = prefix + name
            if rel == "autorun.inf/KEEP.TXT":
                continue
            problems.append(Problem("여분", rel))
    return problems


def _verify_zip(target: Path, keys: dict[str, bytes], installed: int | None) -> list[Problem]:
    try:
        with zipfile.ZipFile(target, "r") as zf:
            infos = zf.infolist()
            structural = _zip_structure(infos, str(target))
            if structural:
                return structural
            with tempfile.TemporaryDirectory(prefix="rgverify-") as tmp_name:
                tmp = Path(tmp_name)
                try:
                    _safe_extract(zf, infos, tmp)
                except (OSError, EOFError, RuntimeError, NotImplementedError, ValueError, zipfile.BadZipFile, PackError):
                    return [Problem("형식", str(target))]
                if (tmp / "RANSOME" / MANIFEST_NAME).exists():
                    problems = _verify_tree(tmp / "RANSOME", keys, installed)
                    if problems:
                        return problems
                    return _zip_outer_problems(tmp)
                if (tmp / MANIFEST_NAME).exists():
                    return _verify_tree(tmp, keys, installed)
                return [Problem("파일", MANIFEST_NAME)]
    except Exception:
        return [Problem("형식", str(target))]


def _folder_root(target: Path) -> tuple[Path | None, list[Problem]]:
    if os.path.lexists(target / MANIFEST_NAME):
        return target, []
    sub = target / "RANSOME"
    if os.path.lexists(sub) and sub.is_symlink():
        return None, [Problem("링크", "RANSOME")]
    if os.path.lexists(sub / MANIFEST_NAME) or os.path.lexists(sub / SIG_NAME):
        return sub, []
    return target, []


def _folder_outer_problems(target: Path) -> list[Problem]:
    problems: list[Problem] = []
    artifact = re.compile(r"ransome-usb-[0-9]+\.zip\Z|ransome-[0-9]+\.iso\Z")
    for dirpath, dirnames, filenames in os.walk(target, followlinks=False):
        base = Path(dirpath)
        rel_dir = base.relative_to(target).as_posix()
        prefix = "" if rel_dir == "." else rel_dir + "/"
        for name in sorted(list(dirnames)):
            rel = prefix + name
            path = base / name
            if path.is_symlink():
                problems.append(Problem("링크", rel))
                dirnames.remove(name)
                continue
            if prefix == "" and name == "RANSOME":
                dirnames.remove(name)
                continue
            if rel == "autorun.inf":
                continue
            problems.append(Problem("여분", rel))
            dirnames.remove(name)
        for name in sorted(filenames):
            rel = prefix + name
            path = base / name
            try:
                info = os.lstat(path)
            except OSError:
                problems.append(Problem("파일", rel))
                continue
            if stat.S_ISLNK(info.st_mode):
                problems.append(Problem("링크", rel))
            elif not stat.S_ISREG(info.st_mode):
                problems.append(Problem("파일", rel))
            elif rel == "autorun.inf/KEEP.TXT":
                continue
            elif prefix == "" and artifact.fullmatch(name):
                continue
            else:
                problems.append(Problem("여분", rel))
    return problems


def _cmd_verify(args: argparse.Namespace) -> int:
    try:
        keys = _load_pubkeys(Path(args.pubkeys))
    except PackError:
        print(Problem("열쇠", str(args.pubkeys)).line())
        return 1
    target = Path(args.target)
    installed = args.installed
    if not os.path.lexists(target):
        print(Problem("파일", str(target)).line())
        return 1
    if target.is_symlink():
        print(Problem("링크", str(target)).line())
        return 1
    if target.is_dir():
        root, problems = _folder_root(target)
        if not problems and root is not None:
            problems = _verify_tree(root, keys, installed)
            if not problems and root != target:
                problems = _folder_outer_problems(target)
    elif target.is_file():
        problems = _verify_zip(target, keys, installed)
    else:
        problems = [Problem("형식", str(target))]
    for problem in problems:
        print(problem.line())
    return 1 if problems else 0


def main(argv: list[str] | None = None) -> int:
    parser = _make_parser()
    if argv is None:
        argv = sys.argv[1:]
    try:
        args = parser.parse_args([str(item) for item in argv])
    except SystemExit as exc:
        code = exc.code
        return code if isinstance(code, int) else 2
    try:
        if args.cmd == "build":
            return _cmd_build(args)
        if args.cmd == "verify":
            return _cmd_verify(args)
    except PackError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"오류 {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"오류 {exc}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    sys.exit(main())