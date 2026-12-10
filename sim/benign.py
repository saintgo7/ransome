"""정상 작업 재현기. 모래상자 안의 자기 파일과 새 파일만 다룬다."""
import argparse
import base64
import hashlib
import io
import os
import posixpath
import struct
import sys
import zipfile

from . import safety
from .ransim import (
    Journal,
    TruthWriter,
    _entry_ext,
    _entry_key,
    _join_rel,
    _safe_rel_dir,
    generate_document,
    read_journal,
    transform_bytes,
)

TASKS = (
    "zip_make",
    "unzip",
    "copy_tree",
    "bulk_delete",
    "edit_docs",
    "save_dance",
    "photo_batch",
    "install_tree",
    "checkout_tree",
    "per_file_backup",
    "drm_header",
    "office_password",
    "report_export",
    "transcode",
    "mass_rename",
    "move_tree",
    "log_rotate",
)


def _unique_file(root, base):
    for serial in range(1, 1000):
        name = base if serial == 1 else "%s (%d)%s" % (
            posixpath.splitext(base)[0],
            serial,
            posixpath.splitext(base)[1],
        )
        try:
            target = safety.resolve_inside(root, name)
        except safety.SafetyError:
            continue
        if not os.path.lexists(target):
            return name
    raise safety.SafetyError("새 파일 이름을 찾지 못했습니다")


def _unique_dir(root, base):
    for serial in range(1, 1000):
        name = base if serial == 1 else "%s (%d)" % (base, serial)
        try:
            target = safety.resolve_inside(root, name)
        except safety.SafetyError:
            continue
        if not os.path.lexists(target):
            return name
    raise safety.SafetyError("새 폴더 이름을 찾지 못했습니다")


def _plan_dirs(paths):
    dirs = set()
    for path in paths:
        directory = posixpath.dirname(path)
        while directory and directory != ".":
            dirs.add(directory)
            directory = posixpath.dirname(directory)
    return sorted(dirs, key=lambda item: (item.count("/"), item))


def _zip_bytes(root, entries):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zfile:
        for entry in entries:
            data = safety.read_bytes(root, entry["path"])
            info = zipfile.ZipInfo(entry["path"], date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_STORED
            info.create_system = 3
            info.external_attr = 0o600 << 16
            zfile.writestr(info, data)
    return buf.getvalue()


def _task_zip_make(root, manifest, journal, truth):
    entries = [entry for entry in manifest["files"] if safety.entry_matches(root, entry)]
    if not entries:
        raise safety.SafetyError("zip 으로 묶을 문서가 없습니다")
    rel = _unique_file(root, "문서 모음.zip")
    journal.append({"op": "b_task", "task": "zip_make", "path": rel, "files": [rel], "dirs": []})
    journal.append({"op": "b_create", "task": "zip_make", "path": rel, "dir": False})
    journal.created(rel)
    data = _zip_bytes(root, entries)
    safety.write_new(root, rel, data)
    digest = safety.sha256_bytes(data)
    journal.append({"op": "b_created", "path": rel, "sha": digest})
    truth.emit("create", rel)
    return rel


def _latest_task(records, task):
    for record in reversed(records):
        if record.get("op") == "b_task" and record.get("task") == task:
            return record
    return None


def _safe_zip_members(zfile):
    members = []
    seen = set()
    for info in zfile.infolist():
        name = info.filename
        if name.endswith("/"):
            continue
        if name.startswith("/") or name.startswith("\\") or "\x00" in name:
            raise safety.SafetyError("zip 안에 안전하지 않은 경로가 있습니다")
        if ":" in name:
            raise safety.SafetyError("zip 안에 드라이브 경로가 있습니다")
        parts = name.replace("\\", "/").split("/")
        if any(part in ("", ".", "..") for part in parts):
            raise safety.SafetyError("zip 안에 안전하지 않은 경로가 있습니다")
        mode = (info.external_attr >> 16) & 0xFFFF
        if mode and (mode & 0o170000) == 0o120000:
            raise safety.SafetyError("zip 안의 링크는 풀지 않습니다")
        rel = "/".join(parts)
        if rel in seen:
            raise safety.SafetyError("zip 안에 같은 경로가 두 번 있습니다")
        seen.add(rel)
        members.append((rel, info))
    return members


def _task_unzip(root, journal, truth, records):
    task = _latest_task(records, "zip_make")
    if task is None:
        raise safety.SafetyError("먼저 zip_make 작업을 실행해야 합니다")
    zip_rel = task.get("path")
    if not zip_rel or not safety.valid_rel(zip_rel):
        raise safety.SafetyError("zip 경로가 잘못되었습니다")
    if not os.path.lexists(safety.resolve_inside(root, zip_rel)):
        raise safety.SafetyError("zip 파일이 없습니다")
    try:
        with safety.safe_open(root, zip_rel, "rb") as raw:
            with zipfile.ZipFile(raw, "r") as zfile:
                members = _safe_zip_members(zfile)
                if not members:
                    raise safety.SafetyError("zip 안에 문서가 없습니다")
                dest = _unique_dir(root, posixpath.splitext(posixpath.basename(zip_rel))[0] + " 풀림")
                file_rels = [_join_rel(dest, rel) for rel, _info in members]
                dirs = _plan_dirs(file_rels)
                if dest not in dirs:
                    dirs = [dest] + dirs
                journal.append(
                    {
                        "op": "b_task",
                        "task": "unzip",
                        "dest": dest,
                        "files": file_rels,
                        "dirs": dirs,
                    }
                )
                for directory in dirs:
                    journal.append({"op": "b_mkdir", "path": directory})
                    journal.created(directory, directory=True)
                for rel in file_rels:
                    journal.append({"op": "b_create", "task": "unzip", "path": rel, "dir": False})
                    journal.created(rel)
                for directory in dirs:
                    safety.make_dir(root, directory)
                for (_rel, info), out_rel in zip(members, file_rels):
                    data = zfile.read(info)
                    safety.write_new(root, out_rel, data)
                    journal.append(
                        {"op": "b_created", "path": out_rel, "sha": safety.sha256_bytes(data)}
                    )
                    truth.emit("create", out_rel)
    except zipfile.BadZipFile:
        raise safety.SafetyError("zip 파일이 올바르지 않습니다")
    return dest


def _task_copy_tree(root, manifest, journal, truth):
    entries = [entry for entry in manifest["files"] if safety.entry_matches(root, entry)]
    if not entries:
        raise safety.SafetyError("복사할 문서가 없습니다")
    dest = _unique_dir(root, "문서 복사본")
    file_rels = [_join_rel(dest, entry["path"]) for entry in entries]
    dirs = _plan_dirs(file_rels)
    if dest not in dirs:
        dirs = [dest] + dirs
    journal.append(
        {
            "op": "b_task",
            "task": "copy_tree",
            "dest": dest,
            "files": file_rels,
            "dirs": dirs,
        }
    )
    for directory in dirs:
        journal.append({"op": "b_mkdir", "path": directory})
        journal.created(directory, directory=True)
    for rel in file_rels:
        journal.append({"op": "b_create", "task": "copy_tree", "path": rel, "dir": False})
        journal.created(rel)
    for directory in dirs:
        safety.make_dir(root, directory)
    for entry, out_rel in zip(entries, file_rels):
        data = safety.read_bytes(root, entry["path"])
        safety.write_new(root, out_rel, data)
        journal.append({"op": "b_created", "path": out_rel, "sha": entry["sha256"]})
        truth.emit("create", out_rel)
    return dest


def _tree_contents(root, dest):
    files = []
    dirs = []
    base = safety.resolve_inside(root, dest)
    for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
        rel_dir = os.path.relpath(dirpath, base).replace(os.sep, "/")
        if rel_dir == ".":
            rel_dir = ""
        for name in dirnames:
            full = os.path.join(dirpath, name)
            st = os.lstat(full)
            if safety.is_reparse(st) or os.path.islink(full):
                raise safety.SafetyError("복사본 폴더에 링크가 있습니다")
            dirs.append(_join_rel(dest, _join_rel(rel_dir, name)))
        for name in filenames:
            full = os.path.join(dirpath, name)
            st = os.lstat(full)
            if not os.path.isfile(full) or os.path.islink(full) or safety.is_reparse(st):
                raise safety.SafetyError("복사본 폴더에 다른 파일이 있습니다")
            if getattr(st, "st_nlink", 1) >= 2:
                raise safety.SafetyError("복사본 폴더에 하드 링크가 있습니다")
            files.append(_join_rel(dest, _join_rel(rel_dir, name)))
    return files, dirs


def _task_bulk_delete(root, journal, truth, records):
    task = _latest_task(records, "copy_tree")
    if task is None:
        raise safety.SafetyError("먼저 copy_tree 작업을 실행해야 합니다")
    dest = task.get("dest")
    if not dest or not safety.valid_rel(dest):
        raise safety.SafetyError("복사본 폴더 경로가 잘못되었습니다")
    if not os.path.lexists(safety.resolve_inside(root, dest)):
        raise safety.SafetyError("복사본 폴더가 없습니다")
    planned_files_list = task.get("files", [])
    planned_dirs_list = task.get("dirs", [])
    if not isinstance(planned_files_list, list) or not isinstance(planned_dirs_list, list):
        raise safety.SafetyError("복사본 기록이 잘못되었습니다")
    planned_files = {p for p in planned_files_list if isinstance(p, str)}
    planned_dirs = {p for p in planned_dirs_list if isinstance(p, str)}
    created_sha = {}
    for record in records:
        if record.get("op") in ("b_created", "created_done"):
            path = record.get("path")
            sha = record.get("sha")
            if isinstance(path, str) and isinstance(sha, str):
                created_sha[path] = sha
    files, dirs = _tree_contents(root, dest)
    # 우리가 만든 그대로인 것만 지운다. 남이 놓은 파일과 바뀐 파일은 그대로 두고 지나간다.
    files = [
        rel
        for rel in files
        if rel in planned_files
        and rel in created_sha
        and safety.sha256_file(root, rel) == created_sha[rel]
    ]
    dirs = [rel for rel in dirs if rel in planned_dirs]
    if not files:
        raise safety.SafetyError("지울 복사본이 없습니다")
    journal.append({"op": "b_delete", "task": "bulk_delete", "paths": files})
    for rel in files:
        safety.remove_file(root, rel)
        truth.emit("delete", rel)
    for rel in sorted(dirs, key=lambda item: item.count("/"), reverse=True):
        try:
            safety.remove_dir(root, rel)
        except (OSError, safety.SafetyError):
            pass
    try:
        safety.remove_dir(root, dest)
    except (OSError, safety.SafetyError):
        pass
    return dest


def _task_edit_docs(root, manifest, journal, truth):
    entries = []
    for entry in manifest["files"]:
        if len(entries) >= 20:
            break
        if safety.entry_matches(root, entry):
            entries.append(entry)
    if not entries:
        raise safety.SafetyError("다시 저장할 문서가 없습니다")
    for entry in entries:
        rel = entry["path"]
        ext = _entry_ext(rel)
        if ext == "jpeg":
            ext = "jpg"
        key = hashlib.sha256(_entry_key(entry, manifest) + b"edit").digest()
        data = generate_document(ext, entry["size"], key)
        post = safety.sha256_bytes(data)
        directory = _safe_rel_dir(rel)
        base = posixpath.basename(rel)
        tmp_rel = None
        for serial in range(1, 1000):
            candidate = _join_rel(
                directory, ".%s.rg-edit-%d-%d.tmp" % (base, os.getpid(), serial)
            )
            target = safety.resolve_inside(root, candidate)
            if not os.path.lexists(target):
                tmp_rel = candidate
                break
        if tmp_rel is None:
            raise safety.SafetyError("임시 파일 이름을 찾지 못했습니다")
        journal.append({"op": "edit", "path": rel, "tmp": tmp_rel, "post": post})
        journal.created(tmp_rel)
        safety.write_new(root, tmp_rel, data)
        journal.created_done(tmp_rel, post)
        if not safety.entry_matches(root, entry):
            try:
                safety.remove_file(root, tmp_rel)
            except (OSError, safety.SafetyError):
                pass
            continue
        target = safety.resolve_inside(root, rel)
        safety.check_regular_no_links(target)
        tmp_target = safety.resolve_inside(root, tmp_rel)
        os.replace(tmp_target, target)
        truth.emit("destroy", rel)
        journal.append({"op": "edit_done", "path": rel, "post": post})
    return len(entries)


def _exists(root, rel):
    try:
        target = safety.resolve_inside(root, rel)
    except safety.SafetyError:
        return False
    return os.path.lexists(target)


def _unique_in_dir(root, directory, name):
    stem, ext = posixpath.splitext(name)
    for serial in range(1, 1000):
        candidate = name if serial == 1 else "%s (%d)%s" % (stem, serial, ext)
        rel = _join_rel(directory, candidate)
        try:
            target = safety.resolve_inside(root, rel)
        except safety.SafetyError:
            continue
        if not os.path.lexists(target):
            return rel
    raise safety.SafetyError("새 파일 이름을 찾지 못했습니다")


def _write_created(root, journal, truth, rel, data, task):
    journal.append({"op": "b_create", "task": task, "path": rel, "dir": False})
    journal.created(rel)
    safety.write_new(root, rel, data)
    digest = safety.sha256_bytes(data)
    journal.append({"op": "b_created", "path": rel, "sha": digest})
    truth.emit("create", rel)


def _make_dirs(root, journal, dirs):
    for directory in dirs:
        journal.append({"op": "b_mkdir", "path": directory})
        journal.created(directory, directory=True)
    for directory in dirs:
        safety.make_dir(root, directory)


def _mixed_bytes(rel, ext, size):
    seed = hashlib.sha256(rel.encode("utf-8")).digest()
    if ext in ("exe", "dll", "sys", "bin", "dat"):
        head = b"MZ\x90\x00" if ext in ("exe", "dll", "sys") else b"RGDAT\x00"
        body = bytearray(head)
        counter = 0
        while len(body) < size:
            body.extend(hashlib.sha256(seed + counter.to_bytes(4, "big")).digest())
            counter += 1
        return bytes(body[:size])
    lines = []
    total = 0
    index = 0
    while total < size:
        line = "%s %s %d\n" % (ext, rel, index)
        data = line.encode("utf-8")
        lines.append(data)
        total += len(data)
        index += 1
    data = b"".join(lines)
    if len(data) < size:
        data += b" " * (size - len(data))
    return data[:size]


def _task_save_dance(root, manifest, journal, truth, records):
    known = _known_hashes(manifest, records)
    entries = [
        entry
        for entry in manifest["files"]
        if _state_known(root, entry["path"], known)
    ][:10]
    if not entries:
        raise safety.SafetyError("save_dance 로 저장할 문서가 없습니다")
    for entry in entries:
        rel = entry["path"]
        ext = _entry_ext(rel)
        key = hashlib.sha256(_entry_key(entry, manifest) + b"edit").digest()
        try:
            data = generate_document(ext, entry["size"], key)
        except ValueError:
            continue
        post = safety.sha256_bytes(data)
        current = safety.read_bytes(root, rel)
        current_sha = safety.sha256_bytes(current)
        directory = _safe_rel_dir(rel)
        base = posixpath.basename(rel)
        tmp_rel = _unique_in_dir(root, directory, ".~" + base + ".tmp")
        backup_rel = _unique_in_dir(root, directory, "~" + base)
        journal.append({"op": "edit", "path": rel, "tmp": tmp_rel, "post": post})
        _write_created(root, journal, truth, tmp_rel, data, "save_dance")
        journal.created(backup_rel)
        journal.append(
            {"op": "b_created", "path": backup_rel, "sha": current_sha}
        )
        safety.rename_no_replace(root, rel, backup_rel)
        truth.emit("rename", backup_rel)
        safety.rename_no_replace(root, tmp_rel, rel)
        truth.emit("rename", rel)
        safety.remove_file(root, backup_rel)
        truth.emit("delete", backup_rel)
        truth.emit("destroy", rel)
    return len(entries)


def _task_photo_batch(root, manifest, journal, truth, records):
    known = _known_hashes(manifest, records)
    entries = []
    for entry in manifest["files"]:
        ext = _entry_ext(entry["path"])
        if ext in ("jpg", "jpeg", "png") and _state_known(
            root, entry["path"], known
        ):
            entries.append(entry)
    if not entries:
        raise safety.SafetyError("다시 저장할 사진이 없습니다")
    for entry in entries:
        rel = entry["path"]
        ext = _entry_ext(rel)
        gen_ext = "jpg" if ext == "jpeg" else ext
        key = hashlib.sha256(_entry_key(entry, manifest) + b"edit").digest()
        data = generate_document(gen_ext, entry["size"], key)
        post = safety.sha256_bytes(data)
        journal.append({"op": "edit", "path": rel, "tmp": "", "post": post})
        safety.overwrite_bytes(root, rel, data)
        truth.emit("destroy", rel)
    return len(entries)


def _task_install_tree(root, manifest, journal, truth):
    base = _unique_dir(root, "설치된 프로그램")
    subdirs = ["bin", "data", "logs", "help", "help/images"]
    dirs = [base] + [_join_rel(base, item) for item in subdirs]
    exts = ("exe", "dll", "sys", "ini", "log", "json", "xml", "txt", "dat", "bin")
    plan = []
    for index in range(120):
        directory = dirs[1 + index % len(subdirs)]
        ext = exts[index % len(exts)]
        rel = _join_rel(directory, "module_%03d.%s" % (index, ext))
        size = 256 + (index * 137) % 7937
        plan.append((rel, ext, size))
    journal.append(
        {
            "op": "b_task",
            "task": "install_tree",
            "files": [rel for rel, _ext, _size in plan],
            "dirs": dirs,
        }
    )
    _make_dirs(root, journal, dirs)
    for rel, ext, size in plan:
        _write_created(root, journal, truth, rel, _mixed_bytes(rel, ext, size), "install_tree")
    return base


def _task_checkout_tree(root, manifest, journal, truth):
    base = _unique_dir(root, "checkout")
    subdirs = ["src", "include", "tests", "docs", "scripts"]
    dirs = [base] + [_join_rel(base, item) for item in subdirs]
    exts = ("c", "h", "py", "js", "json", "md", "txt", "yml", "html", "css", "sql")
    plan = []
    for index in range(80):
        directory = dirs[1 + index % len(subdirs)]
        ext = exts[index % len(exts)]
        rel = _join_rel(directory, "file_%03d.%s" % (index, ext))
        size = 200 + (index * 89) % 5999
        plan.append((rel, ext, size))
    journal.append(
        {
            "op": "b_task",
            "task": "checkout_tree",
            "files": [rel for rel, _ext, _size in plan],
            "dirs": dirs,
        }
    )
    _make_dirs(root, journal, dirs)
    for rel, ext, size in plan:
        _write_created(root, journal, truth, rel, _mixed_bytes(rel, ext, size), "checkout_tree")
    return base


def _task_per_file_backup(root, manifest, journal, truth, records):
    known = _known_hashes(manifest, records)
    entries = [
        entry
        for entry in manifest["files"]
        if _state_known(root, entry["path"], known)
    ]
    if not entries:
        raise safety.SafetyError("백업할 문서가 없습니다")
    base = _unique_dir(root, "backup")
    file_rels = [_join_rel(base, entry["path"] + ".enc") for entry in entries]
    dirs = _plan_dirs(file_rels)
    if base not in dirs:
        dirs = [base] + dirs
    journal.append(
        {
            "op": "b_task",
            "task": "per_file_backup",
            "files": file_rels,
            "dirs": dirs,
        }
    )
    _make_dirs(root, journal, dirs)
    for entry, out_rel in zip(entries, file_rels):
        data = safety.read_bytes(root, entry["path"])
        encrypted = transform_bytes(data, _entry_key(entry, manifest), "overwrite")
        _write_created(root, journal, truth, out_rel, encrypted, "per_file_backup")
    return base


def _known_hashes(manifest, records):
    """우리 작업이 만든 (경로, 내용 해시) 상태들. 사람 수정과 구분하는 데 쓴다."""
    known = {entry["path"]: {entry["sha256"]} for entry in manifest["files"]}

    def add(path, value):
        if isinstance(path, str) and isinstance(value, str):
            known.setdefault(path, set()).add(value)

    for record in records:
        op = record.get("op")
        path = record.get("path")
        src = record.get("src")
        dst = record.get("dst")
        if op in ("created_done", "b_created", "note_done", "note"):
            add(path, record.get("sha"))
        elif op == "edit":
            add(path, record.get("post"))
        elif op == "drm":
            add(path, record.get("post"))
            add(path, record.get("pre_sha"))
        elif op == "rename":
            add(src, record.get("sha"))
            add(dst, record.get("sha"))
            add(dst, record.get("post"))
        elif op == "transform":
            add(dst, record.get("post"))
        elif op == "copy":
            add(dst, record.get("post"))
    return known


def _state_known(root, rel, known):
    if not _exists(root, rel):
        return False
    try:
        current = safety.sha256_file(root, rel)
    except (OSError, safety.SafetyError):
        return False
    return current in known.get(rel, set())


def _rewrite_in_place(root, manifest, journal, truth, records, exts, header_of, body_of):
    """우리가 만든 문서의 내용을 그 자리에서 바꾼다. 원래 내용은 저널에 남겨 되돌릴 수 있다."""
    known = _known_hashes(manifest, records)
    done = 0
    for entry in manifest["files"]:
        rel = entry["path"]
        if exts and _entry_ext(rel) not in exts:
            continue
        if not _state_known(root, rel, known):
            # 앞에서 우리가 만든 상태가 아니면 사람이 고친 것이다.
            continue
        current = safety.read_bytes(root, rel)
        header = header_of(entry)
        post_bytes = header + body_of(entry, current)
        journal.append(
            {
                "op": "drm",
                "path": rel,
                "header": header.hex(),
                "pre": base64.b64encode(current).decode("ascii"),
                "pre_sha": safety.sha256_bytes(current),
                "post": safety.sha256_bytes(post_bytes),
            }
        )
        safety.overwrite_bytes(root, rel, post_bytes)
        truth.emit("destroy", rel)
        done += 1
    if not done:
        raise safety.SafetyError("내용을 바꿀 문서가 없습니다")
    return done


def _task_drm_header(root, manifest, journal, truth, records):
    """문서보안 제품이 모든 문서의 머리를 바꾼다."""
    return _rewrite_in_place(
        root, manifest, journal, truth, records, None,
        lambda entry: b"RGDRM01\x00"
        + hashlib.sha256(_entry_key(entry, manifest) + b"drm").digest()[:24],
        lambda entry, current: current,
    )


def _task_office_password(root, manifest, journal, truth, records):
    """새 형식 오피스 문서에 한꺼번에 암호를 건다. 속은 복합 문서 머리와 암호화된 내용이 된다."""
    return _rewrite_in_place(
        root, manifest, journal, truth, records, ("docx", "xlsx", "pptx", "hwpx"),
        lambda entry: bytes.fromhex("d0cf11e0a1b11ae1") + bytes(504),
        lambda entry, current: transform_bytes(
            current, _entry_key(entry, manifest), "overwrite"
        ),
    )


def _task_report_export(root, manifest, journal, truth):
    """업무 프로그램이 지난 보고서 40개를 내보낸다. 이름은 xls 인데 속은 HTML 표이다."""
    base = _unique_dir(root, "보고서 내보내기")
    rels = [_join_rel(base, "매출 보고서 %02d.xls" % i) for i in range(1, 41)]
    journal.append({"op": "b_task", "task": "report_export", "files": rels, "dirs": [base]})
    _make_dirs(root, journal, [base])
    for number, rel in enumerate(rels):
        rows = "".join(
            "<tr><td>2026-12</td><td>매출</td><td>%d</td></tr>\n" % (number * 1000 + i)
            for i in range(200)
        )
        data = ("<html><meta charset=utf-8><table>\n%s</table></html>" % rows).encode("utf-8")
        _write_created(root, journal, truth, rel, data, "report_export")
    return base


def _avi_bytes(index):
    body = bytearray()
    seed = hashlib.sha256(b"avi%d" % index).digest()
    counter = 0
    while len(body) < 200000:
        body.extend(hashlib.sha256(seed + counter.to_bytes(4, "big")).digest())
        counter += 1
    payload = b"AVI " + bytes(body[:200000])
    return b"RIFF" + struct.pack("<I", len(payload)) + payload


def _task_transcode(root, manifest, journal, truth):
    base = _unique_dir(root, "영상")
    plan = []
    for index in range(3):
        stem = "촬영_%d" % (index + 1)
        avi_rel = _join_rel(base, stem + ".avi")
        mp4_rel = _join_rel(base, stem + ".mp4")
        plan.append((avi_rel, mp4_rel, index))
    journal.append(
        {
            "op": "b_task",
            "task": "transcode",
            "files": [rel for pair in plan for rel in pair[:2]],
            "dirs": [base],
        }
    )
    _make_dirs(root, journal, [base])
    for avi_rel, mp4_rel, index in plan:
        avi = _avi_bytes(index)
        key = hashlib.sha256(b"transcode" + avi).digest()
        converted = transform_bytes(avi, key, "overwrite")
        mp4 = b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom" + converted
        _write_created(root, journal, truth, avi_rel, avi, "transcode")
        _write_created(root, journal, truth, mp4_rel, mp4, "transcode")
        journal.append({"op": "b_delete", "task": "transcode", "paths": [avi_rel]})
        safety.remove_file(root, avi_rel)
        truth.emit("delete", avi_rel)
    return base


def _task_mass_rename(root, manifest, journal, truth, records):
    known = _known_hashes(manifest, records)
    entries = []
    for entry in manifest["files"]:
        if _entry_ext(entry["path"]) in ("jpg", "jpeg", "png", "gif", "bmp", "tif"):
            if _state_known(root, entry["path"], known):
                entries.append(entry)
    if not entries:
        return None
    new_rels = []
    serial = 1
    for entry in entries:
        directory = _safe_rel_dir(entry["path"])
        ext = posixpath.splitext(entry["path"])[1]
        while True:
            candidate = _join_rel(directory, "사진_%04d%s" % (serial, ext))
            serial += 1
            if not _exists(root, candidate) and candidate not in new_rels:
                break
        new_rels.append(candidate)
    journal.append(
        {"op": "b_task", "task": "mass_rename", "files": new_rels, "dirs": []}
    )
    for entry, dst in zip(entries, new_rels):
        src = entry["path"]
        current_sha = safety.sha256_file(root, src)
        journal.created(dst)
        journal.created_done(dst, current_sha)
        journal.append({"op": "rename", "src": src, "dst": dst, "sha": current_sha})
        safety.rename_no_replace(root, src, dst)
        truth.emit("rename", dst)
    return len(entries)


def _task_move_tree(root, manifest, journal, truth, records):
    known = _known_hashes(manifest, records)
    source = None
    for directory in manifest.get("dirs", []):
        base = safety.resolve_inside(root, directory)
        if not os.path.isdir(base):
            continue
        found = False
        for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
            for name in filenames:
                full = os.path.join(dirpath, name)
                rel = os.path.relpath(full, root).replace(os.sep, "/")
                if _state_known(root, rel, known):
                    found = True
                    break
            if found:
                break
        if found:
            source = directory
            break
    if source is None:
        return None
    source_base = safety.resolve_inside(root, source)
    files = []
    for dirpath, dirnames, filenames in os.walk(source_base, followlinks=False):
        dirnames.sort()
        for name in sorted(filenames):
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            if not _state_known(root, rel, known):
                continue
            st = os.lstat(full)
            if not os.path.isfile(full) or os.path.islink(full) or safety.is_reparse(st):
                continue
            if getattr(st, "st_nlink", 1) >= 2:
                continue
            files.append(rel)
    if not files:
        return None
    base_name = posixpath.basename(source) or "파일"
    dest = _unique_dir(root, "이동한 " + base_name)
    rel_pairs = []
    for src in files:
        inside = os.path.relpath(
            safety.resolve_inside(root, src), source_base
        ).replace(os.sep, "/")
        rel_pairs.append((src, _join_rel(dest, inside)))
    dirs = _plan_dirs([dst for _src, dst in rel_pairs])
    if dest not in dirs:
        dirs = [dest] + dirs
    journal.append(
        {
            "op": "b_task",
            "task": "move_tree",
            "files": [dst for _src, dst in rel_pairs],
            "dirs": dirs,
        }
    )
    _make_dirs(root, journal, dirs)
    for src, dst in rel_pairs:
        current_sha = safety.sha256_file(root, src)
        journal.created(dst)
        journal.created_done(dst, current_sha)
        journal.append({"op": "rename", "src": src, "dst": dst, "sha": current_sha})
        safety.rename_no_replace(root, src, dst)
        truth.emit("rename", dst)
    for dirpath, dirnames, filenames in os.walk(source_base, topdown=False):
        rel_dir = os.path.relpath(dirpath, root).replace(os.sep, "/")
        if rel_dir == ".":
            continue
        try:
            safety.remove_dir(root, rel_dir)
        except (OSError, safety.SafetyError):
            pass
    return dest


def _task_log_rotate(root, manifest, journal, truth):
    base = _unique_dir(root, "logs")
    app = _join_rel(base, "app.log")
    rotated = [_join_rel(base, "app.log.%d" % index) for index in (1, 2, 3)]
    all_paths = [app] + rotated
    journal.append(
        {"op": "b_task", "task": "log_rotate", "files": all_paths, "dirs": [base]}
    )
    _make_dirs(root, journal, [base])
    _write_created(root, journal, truth, app, b"log start\n", "log_rotate")
    for cycle in range(3):
        oldest = rotated[2]
        if _exists(root, oldest):
            journal.append({"op": "b_delete", "task": "log_rotate", "paths": [oldest]})
            safety.remove_file(root, oldest)
            truth.emit("delete", oldest)
        for index in (1, 0):
            src = rotated[index]
            dst = rotated[index + 1]
            if _exists(root, src):
                current_sha = safety.sha256_file(root, src)
                journal.created(dst)
                journal.append(
                    {"op": "rename", "src": src, "dst": dst, "sha": current_sha}
                )
                journal.created_done(dst, current_sha)
                safety.rename_no_replace(root, src, dst)
                truth.emit("rename", dst)
        current_sha = safety.sha256_file(root, app)
        journal.created(rotated[0])
        journal.append(
            {"op": "rename", "src": app, "dst": rotated[0], "sha": current_sha}
        )
        journal.created_done(rotated[0], current_sha)
        safety.rename_no_replace(root, app, rotated[0])
        truth.emit("rename", rotated[0])
        line = "log cycle %d\n" % (cycle + 1)
        _write_created(root, journal, truth, app, line.encode("utf-8"), "log_rotate")
    return base


def run_benign(folder, task, truth_path=None):
    root, manifest = safety.load_manifest(folder)
    safety.check_truth_target(root, manifest, truth_path)
    journal = Journal(root)
    truth = TruthWriter(truth_path)
    try:
        records = read_journal(root, manifest.get("marker"))
        if task == "zip_make":
            _task_zip_make(root, manifest, journal, truth)
        elif task == "unzip":
            _task_unzip(root, journal, truth, records)
        elif task == "copy_tree":
            _task_copy_tree(root, manifest, journal, truth)
        elif task == "bulk_delete":
            _task_bulk_delete(root, journal, truth, records)
        elif task == "edit_docs":
            _task_edit_docs(root, manifest, journal, truth)
        elif task == "save_dance":
            _task_save_dance(root, manifest, journal, truth, records)
        elif task == "photo_batch":
            _task_photo_batch(root, manifest, journal, truth, records)
        elif task == "install_tree":
            _task_install_tree(root, manifest, journal, truth)
        elif task == "checkout_tree":
            _task_checkout_tree(root, manifest, journal, truth)
        elif task == "per_file_backup":
            _task_per_file_backup(root, manifest, journal, truth, records)
        elif task == "drm_header":
            _task_drm_header(root, manifest, journal, truth, records)
        elif task == "office_password":
            _task_office_password(root, manifest, journal, truth, records)
        elif task == "report_export":
            _task_report_export(root, manifest, journal, truth)
        elif task == "transcode":
            _task_transcode(root, manifest, journal, truth)
        elif task == "mass_rename":
            _task_mass_rename(root, manifest, journal, truth, records)
        elif task == "move_tree":
            _task_move_tree(root, manifest, journal, truth, records)
        elif task == "log_rotate":
            _task_log_rotate(root, manifest, journal, truth)
        else:
            raise safety.SafetyError("모르는 작업: %s" % task)
    finally:
        truth.close()
    return 0


def _build_parser():
    parser = argparse.ArgumentParser(
        prog="python3 -m sim.benign",
        description="모래상자 안에서만 도는 정상 작업 재현기",
    )
    parser.add_argument("folder")
    parser.add_argument("--task", required=True, choices=TASKS)
    parser.add_argument("--truth", nargs="?", const="truth.jsonl", default=None)
    return parser


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    if argv and argv[0] == "tasks":
        for name in TASKS:
            print(name)
        return 0
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        run_benign(args.folder, args.task, args.truth)
        return 0
    except safety.SafetyError as exc:
        print("safety: %s" % (exc,), file=sys.stderr)
        return 2
    except (OSError, ValueError) as exc:
        print("error: %s" % (exc,), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())