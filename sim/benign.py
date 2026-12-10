"""정상 작업 재현기. 모래상자 안의 자기 파일과 새 파일만 다룬다."""
import argparse
import hashlib
import io
import os
import posixpath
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
)

TASKS = ("zip_make", "unzip", "copy_tree", "bulk_delete", "edit_docs")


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
    for rel in files:
        if rel not in planned_files:
            raise safety.SafetyError("복사본 폴더에 모르는 파일이 있어 지우지 않습니다: %s" % rel)
        if rel not in created_sha:
            raise safety.SafetyError("만든 기록이 없는 파일은 지우지 않습니다: %s" % rel)
        if safety.sha256_file(root, rel) != created_sha[rel]:
            raise safety.SafetyError("바뀐 파일은 지우지 않습니다: %s" % rel)
    for rel in dirs:
        if rel not in planned_dirs:
            raise safety.SafetyError("복사본 폴더에 모르는 폴더가 있어 지우지 않습니다: %s" % rel)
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