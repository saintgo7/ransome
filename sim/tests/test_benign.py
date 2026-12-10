import contextlib
import io
import json
import os
import tempfile
import unittest
from unittest import mock
import zipfile
from pathlib import Path

from sim import benign, ransim, safety


class BenignTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self._env = mock.patch.dict(
            os.environ, {"RG_SIM_REGISTRY": str(self.tmp / "registry.json")}
        )
        self._env.start()
        self._box_serial = 0

    def tearDown(self):
        self._env.stop()
        self._tmp.cleanup()

    def make_box(self, files=24, dirs=3, seed=2):
        self._box_serial += 1
        box = self.tmp / ("case%d" % self._box_serial) / "a" / "b" / "box"
        box.parent.mkdir(parents=True, exist_ok=True)
        ransim.init_sandbox(str(box), files=files, dirs=dirs, seed=seed)
        return box

    def read_manifest(self, box):
        with open(os.path.join(str(box), safety.MANIFEST_NAME), encoding="utf-8") as f:
            return json.load(f)

    def latest_task(self, box, name):
        records = ransim.read_journal(str(box))
        for record in reversed(records):
            if record.get("op") == "b_task" and record.get("task") == name:
                return record
        return None

    def verify_quiet(self, box):
        with contextlib.redirect_stdout(io.StringIO()):
            return ransim.verify_sandbox(str(box))

    def test_zip_make_and_unzip_restore(self):
        box = self.make_box()
        truth = self.tmp / "zip.jsonl"
        self.assertEqual(benign.run_benign(str(box), "zip_make", str(truth)), 0)
        zip_path = box / "문서 모음.zip"
        self.assertTrue(zip_path.exists())
        with zipfile.ZipFile(str(zip_path)) as zfile:
            self.assertIsNone(zfile.testzip())
            self.assertEqual(len(zfile.namelist()), 24)
        self.assertEqual(self.verify_quiet(box), 0)
        self.assertEqual(benign.run_benign(str(box), "unzip"), 0)
        task = self.latest_task(box, "unzip")
        if task is None:
            self.fail("unzip 기록이 없습니다")
        dest = box / Path(*task["dest"].split("/"))
        self.assertTrue(dest.is_dir())
        self.assertEqual(len(task["files"]), 24)
        for rel in task["files"]:
            self.assertTrue((box / Path(*rel.split("/"))).is_file(), rel)
        self.assertEqual(self.verify_quiet(box), 0)
        self.assertEqual(ransim.restore_sandbox(str(box)), 0)
        self.assertFalse(zip_path.exists())
        self.assertFalse(dest.exists())
        self.assertEqual(self.verify_quiet(box), 0)

    def test_copy_tree_and_bulk_delete(self):
        box = self.make_box()
        self.assertEqual(benign.run_benign(str(box), "copy_tree"), 0)
        task = self.latest_task(box, "copy_tree")
        if task is None:
            self.fail("copy_tree 기록이 없습니다")
        dest = box / Path(*task["dest"].split("/"))
        self.assertTrue(dest.is_dir())
        self.assertEqual(len(task["files"]), 24)
        self.assertEqual(benign.run_benign(str(box), "bulk_delete"), 0)
        self.assertFalse(dest.exists())
        self.assertEqual(ransim.restore_sandbox(str(box)), 0)
        self.assertEqual(self.verify_quiet(box), 0)

    def test_bulk_delete_keeps_foreign_file_in_copy(self):
        box = self.make_box()
        self.assertEqual(benign.run_benign(str(box), "copy_tree"), 0)
        task = self.latest_task(box, "copy_tree")
        if task is None:
            self.fail("copy_tree 기록이 없습니다")
        dest = box / Path(*task["dest"].split("/"))
        foreign = dest / "사용자 파일.txt"
        foreign.write_bytes(b"DO NOT DELETE")
        self.assertEqual(benign.run_benign(str(box), "bulk_delete"), 0)
        self.assertEqual([p for p in dest.rglob("*") if p.is_file()], [foreign])
        self.assertEqual(foreign.read_bytes(), b"DO NOT DELETE")
        self.assertEqual(ransim.restore_sandbox(str(box)), 0)
        self.assertEqual(foreign.read_bytes(), b"DO NOT DELETE")
        self.assertEqual(self.verify_quiet(box), 0)

    def test_edit_docs_rewrites_valid_documents_and_restores(self):
        box = self.make_box(files=30, dirs=2, seed=6)
        manifest = self.read_manifest(box)
        before = {entry["path"]: entry["sha256"] for entry in manifest["files"]}
        truth = self.tmp / "edit.jsonl"
        self.assertEqual(benign.run_benign(str(box), "edit_docs", str(truth)), 0)
        self.assertNotEqual(self.verify_quiet(box), 0)
        changed = 0
        for entry in manifest["files"]:
            path = box / Path(*entry["path"].split("/"))
            data = path.read_bytes()
            if safety.sha256_bytes(data) != before[entry["path"]]:
                changed += 1
                ext = entry["path"].rsplit(".", 1)[-1]
                if ext in ("docx", "xlsx"):
                    self.assertTrue(zipfile.is_zipfile(str(path)))
                elif ext == "pdf":
                    self.assertTrue(data.startswith(b"%PDF-"))
                elif ext == "png":
                    self.assertTrue(data.startswith(b"\x89PNG\r\n\x1a\n"))
                elif ext == "jpg":
                    self.assertTrue(data.startswith(b"\xff\xd8\xff"))
                elif ext == "hwp":
                    self.assertTrue(data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"))
                elif ext in ("txt", "csv"):
                    data.decode("utf-8")
        self.assertEqual(changed, 20)
        self.assertEqual(ransim.restore_sandbox(str(box)), 0)
        self.assertEqual(self.verify_quiet(box), 0)
        for entry in manifest["files"]:
            path = box / Path(*entry["path"].split("/"))
            self.assertEqual(safety.sha256_bytes(path.read_bytes()), before[entry["path"]])

    def test_benign_requires_registry(self):
        box = self.make_box()
        os.remove(os.environ["RG_SIM_REGISTRY"])
        with self.assertRaises(safety.SafetyError):
            benign.run_benign(str(box), "zip_make")
        self.assertFalse((box / "문서 모음.zip").exists())

    def test_zip_and_copy_do_not_overwrite_existing_paths(self):
        box = self.make_box()
        foreign_zip = box / "문서 모음.zip"
        foreign_zip.write_bytes(b"USER ZIP")
        foreign_dir = box / "문서 복사본"
        foreign_dir.mkdir()
        foreign_file = foreign_dir / "user.txt"
        foreign_file.write_bytes(b"USER FILE")
        self.assertEqual(benign.run_benign(str(box), "zip_make"), 0)
        self.assertEqual(foreign_zip.read_bytes(), b"USER ZIP")
        self.assertTrue((box / "문서 모음 (2).zip").exists())
        self.assertEqual(benign.run_benign(str(box), "copy_tree"), 0)
        self.assertEqual(foreign_file.read_bytes(), b"USER FILE")
        self.assertTrue((box / "문서 복사본 (2)").is_dir())
        self.assertEqual(ransim.restore_sandbox(str(box)), 0)
        self.assertEqual(foreign_zip.read_bytes(), b"USER ZIP")
        self.assertEqual(foreign_file.read_bytes(), b"USER FILE")
        self.assertFalse((box / "문서 모음 (2).zip").exists())
        self.assertFalse((box / "문서 복사본 (2)").exists())

    def test_journal_marks_created_paths(self):
        box = self.make_box()
        self.assertEqual(benign.run_benign(str(box), "zip_make"), 0)
        records = ransim.read_journal(str(box))
        created = {
            record.get("path")
            for record in records
            if record.get("op") == "created"
        }
        self.assertIn("문서 모음.zip", created)
        self.assertEqual(ransim.restore_sandbox(str(box)), 0)


    def test_bulk_delete_keeps_replaced_copy_file(self):
        box = self.make_box()
        self.assertEqual(benign.run_benign(str(box), "copy_tree"), 0)
        task = self.latest_task(box, "copy_tree")
        if task is None:
            self.fail("copy_tree 기록이 없습니다")
        victim_rel = task["files"][0]
        victim = box / Path(*victim_rel.split("/"))
        victim.write_bytes(b"USER REPLACEMENT")
        self.assertEqual(benign.run_benign(str(box), "bulk_delete"), 0)
        self.assertEqual(victim.read_bytes(), b"USER REPLACEMENT")
        self.assertEqual(ransim.restore_sandbox(str(box)), 0)
        self.assertEqual(victim.read_bytes(), b"USER REPLACEMENT")
        self.assertEqual(self.verify_quiet(box), 0)



if __name__ == "__main__":
    unittest.main()