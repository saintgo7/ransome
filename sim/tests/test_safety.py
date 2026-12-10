import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from sim import ransim, safety
from sim.profiles import load_profile


class SafetyTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def make_box(self, files=12, dirs=2, seed=1):
        box = self.tmp / "deep" / "a" / "b" / "box"
        box.parent.mkdir(parents=True, exist_ok=True)
        ransim.init_sandbox(str(box), files=files, dirs=dirs, seed=seed)
        return box

    def read_manifest(self, box):
        with open(os.path.join(str(box), safety.MANIFEST_NAME), encoding="utf-8") as f:
            return json.load(f)

    def test_path_hash_vectors(self):
        self.assertEqual(safety.fnv1a32(b"a"), 0xE40C292C)
        self.assertEqual(safety.fnv1a32(b"foobar"), 0xBF9CF968)
        self.assertEqual(safety.path_hash("A"), safety.fnv1a32(b"a"))
        self.assertEqual(
            safety.path_hash("Foo/Bar"), safety.fnv1a32("foo\\bar".encode("utf-8"))
        )
        self.assertEqual(safety.normalize_rel_for_hash("a/B"), "a\\b")

    def test_valid_rel(self):
        self.assertTrue(safety.valid_rel("docs/report.docx"))
        self.assertTrue(safety.valid_rel("문서/📊 매출.xlsx"))
        for bad in ("", "/abs", "../up", "a/../../b", "a//b", "a/./b", "C:/x", "a:b", "a\x00b"):
            self.assertFalse(safety.valid_rel(bad), bad)

    def test_depth_check(self):
        shallow = Path(self.tmp.anchor) / "rg-shallow-check"
        with self.assertRaises(safety.SafetyError):
            safety.check_depth(str(shallow))
        deep = self.tmp / "a" / "b" / "c"
        safety.check_depth(str(deep))

    def test_home_and_standard_folders_refused(self):
        home = self.tmp / "home"
        home.mkdir()
        with mock.patch.dict(os.environ, {"HOME": str(home), "USERPROFILE": str(home)}):
            self.assertTrue(safety.is_forbidden_location(str(home)))
            for name in ("Documents", "Desktop", "Downloads", "Pictures", "문서", "사진"):
                folder = home / name
                folder.mkdir(exist_ok=True)
                self.assertTrue(safety.is_forbidden_location(str(folder)))
                with self.assertRaises(safety.SafetyError):
                    safety.check_init_target(str(folder))
            allowed = home / "sandbox"
            allowed.mkdir()
            self.assertFalse(safety.is_forbidden_location(str(allowed)))

    def test_windows_style_locations(self):
        self.assertTrue(safety.is_forbidden_location(r"C:\Users\alice"))
        self.assertTrue(safety.is_forbidden_location(r"C:\Users\alice\Documents"))
        self.assertTrue(safety.is_forbidden_location(r"C:\Users\alice\Downloads\x"))
        self.assertTrue(safety.is_forbidden_location(r"C:\Windows\System32"))
        self.assertFalse(safety.is_forbidden_location(r"D:\Data\sandbox"))
        self.assertEqual(safety.path_depth(r"C:\a\b"), 2)
        self.assertEqual(safety.path_depth(r"C:\a\b\c"), 3)
        self.assertEqual(safety.path_depth("C:"), 0)

    def test_init_requires_empty_folder(self):
        box = self.make_box()
        with self.assertRaises(safety.SafetyError):
            ransim.init_sandbox(str(box), files=1, dirs=0)

    def test_marker_required(self):
        box = self.tmp / "deep" / "a" / "plain"
        box.mkdir(parents=True)
        with self.assertRaises(safety.SafetyError):
            safety.load_manifest(str(box))
        self.assertNotEqual(ransim.verify_sandbox(str(box)), 0)

    def test_truth_target_cannot_be_protected_file(self):
        box = self.make_box()
        manifest = self.read_manifest(box)
        for name in (safety.MARKER_NAME, safety.MANIFEST_NAME, safety.JOURNAL_NAME):
            with self.assertRaises(safety.SafetyError):
                safety.check_truth_target(str(box), manifest, str(box / name))
        entry = manifest["files"][0]
        with self.assertRaises(safety.SafetyError):
            safety.check_truth_target(
                str(box), manifest, str(box / Path(*entry["path"].split("/")))
            )

    def test_marker_must_match_manifest(self):
        box = self.make_box()
        marker_path = box / safety.MARKER_NAME
        data = bytearray(marker_path.read_bytes())
        data[0] ^= 0xFF
        marker_path.write_bytes(bytes(data))
        with self.assertRaises(safety.SafetyError):
            safety.load_manifest(str(box))

    def test_symlink_outside_is_not_touched(self):
        box = self.make_box()
        outside = self.tmp / "outside.txt"
        outside.write_bytes(b"USER DATA THAT MUST STAY")
        manifest = self.read_manifest(box)
        entry = manifest["files"][0]
        target = box / Path(*entry["path"].split("/"))
        target.unlink()
        try:
            os.symlink(str(outside), str(target))
        except (OSError, NotImplementedError):
            self.skipTest("심볼릭 링크를 만들 수 없습니다")
        with self.assertRaises(safety.SafetyError):
            safety.resolve_inside(str(box), entry["path"])
        self.assertFalse(safety.entry_matches(str(box), entry))
        ransim.run_sandbox(str(box), load_profile("full_rename"), rate=0)
        self.assertEqual(outside.read_bytes(), b"USER DATA THAT MUST STAY")
        self.assertTrue(target.is_symlink())

    def test_hardlink_is_not_touched(self):
        box = self.make_box()
        manifest = self.read_manifest(box)
        entry = manifest["files"][0]
        target = box / Path(*entry["path"].split("/"))
        before = target.read_bytes()
        link = box / "hardlink.dat"
        try:
            os.link(str(target), str(link))
        except OSError:
            self.skipTest("하드 링크를 만들 수 없습니다")
        with self.assertRaises(safety.SafetyError):
            safety.check_regular_no_links(str(target))
        self.assertFalse(safety.entry_matches(str(box), entry))
        ransim.run_sandbox(str(box), load_profile("full_rename"), rate=0)
        self.assertEqual(target.read_bytes(), before)
        self.assertEqual(link.read_bytes(), before)

    def test_foreign_files_stay_byte_identical(self):
        box = self.make_box()
        foreign = box / "내 파일.bin"
        payload = bytes(range(256)) * 7
        foreign.write_bytes(payload)
        nested = box / "다른 폴더"
        nested.mkdir()
        nested_file = nested / "user.txt"
        nested_file.write_bytes("사용자 자료\n".encode("utf-8"))
        self.assertEqual(
            ransim.run_sandbox(str(box), load_profile("full_rename"), rate=0), 12
        )
        self.assertEqual(foreign.read_bytes(), payload)
        self.assertEqual(nested_file.read_bytes(), "사용자 자료\n".encode("utf-8"))
        self.assertEqual(ransim.restore_sandbox(str(box)), 0)
        self.assertEqual(foreign.read_bytes(), payload)
        self.assertEqual(nested_file.read_bytes(), "사용자 자료\n".encode("utf-8"))

    def test_file_changed_after_init_is_not_modified(self):
        box = self.make_box()
        manifest = self.read_manifest(box)
        entry = manifest["files"][0]
        target = box / Path(*entry["path"].split("/"))
        changed = target.read_bytes() + b"USER CHANGE"
        target.write_bytes(changed)
        self.assertFalse(safety.entry_matches(str(box), entry))
        ransim.run_sandbox(str(box), load_profile("head_only"), rate=0)
        self.assertEqual(target.read_bytes(), changed)
        ransim.restore_sandbox(str(box))
        self.assertEqual(target.read_bytes(), changed)


if __name__ == "__main__":
    unittest.main()