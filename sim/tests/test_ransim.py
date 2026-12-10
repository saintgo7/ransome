import contextlib
import hashlib
import io
import json
import math
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock
import zipfile
from pathlib import Path

from sim import ransim, safety
from sim.profiles import load_profile, profile_names, validate_profile

REPO_ROOT = Path(__file__).resolve().parents[2]


def shannon_entropy(data):
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    total = float(len(data))
    return -sum((count / total) * math.log2(count / total) for count in counts if count)


class SimTests(unittest.TestCase):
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

    def make_box(self, files=12, dirs=2, seed=1):
        self._box_serial += 1
        box = self.tmp / ("case%d" % self._box_serial) / "a" / "b" / "box"
        box.parent.mkdir(parents=True, exist_ok=True)
        ransim.init_sandbox(str(box), files=files, dirs=dirs, seed=seed)
        return box

    def read_manifest(self, box):
        with open(os.path.join(str(box), safety.MANIFEST_NAME), encoding="utf-8") as f:
            return json.load(f)

    def read_truth(self, path):
        with open(str(path), encoding="utf-8") as f:
            return [json.loads(line) for line in f if line.strip()]

    def verify_quiet(self, box):
        with contextlib.redirect_stdout(io.StringIO()):
            return ransim.verify_sandbox(str(box))

    def test_generated_documents_have_heads_and_sizes(self):
        box = self.make_box(files=40, dirs=4, seed=5)
        manifest = self.read_manifest(box)
        self.assertEqual(len(manifest["files"]), 40)
        self.assertEqual(len(bytes.fromhex(manifest["marker"])), 32)
        self.assertEqual(
            (box / safety.MARKER_NAME).read_bytes(), bytes.fromhex(manifest["marker"])
        )
        seen = set()
        for entry in manifest["files"]:
            path = box / Path(*entry["path"].split("/"))
            data = path.read_bytes()
            self.assertEqual(len(data), entry["size"])
            self.assertGreaterEqual(len(data), 2048)
            self.assertLessEqual(len(data), 300000)
            self.assertEqual(hashlib.sha256(data).hexdigest(), entry["sha256"])
            ext = entry["path"].rsplit(".", 1)[-1]
            seen.add(ext)
            if ext in ("docx", "xlsx"):
                self.assertTrue(zipfile.is_zipfile(str(path)), entry["path"])
                with zipfile.ZipFile(str(path)) as zfile:
                    self.assertIsNone(zfile.testzip())
            elif ext == "pdf":
                self.assertTrue(data.startswith(b"%PDF-"))
            elif ext == "png":
                self.assertTrue(data.startswith(b"\x89PNG\r\n\x1a\n"))
            elif ext == "jpg":
                self.assertTrue(data.startswith(b"\xff\xd8\xff"))
                self.assertTrue(data.endswith(b"\xff\xd9"))
            elif ext == "hwp":
                self.assertTrue(data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"))
            elif ext in ("txt", "csv"):
                data.decode("utf-8")
                self.assertLess(shannon_entropy(data), 6.0)
        self.assertEqual(seen, set(ransim.EXT_CYCLE))
        oldest = min(entry["path"] for entry in manifest["files"])
        path = box / Path(*oldest.split("/"))
        self.assertLess(path.stat().st_mtime, time.time() - 29 * 86400)

    def test_every_builtin_profile_round_trip(self):
        for name in profile_names():
            box = self.make_box(files=18, dirs=3, seed=7)
            truth = self.tmp / ("truth-" + name + ".jsonl")
            profile = load_profile(name)
            processed = ransim.run_sandbox(
                str(box), profile, rate=0, truth_path=str(truth)
            )
            self.assertEqual(processed, 18, name)
            self.assertNotEqual(self.verify_quiet(box), 0, name)
            out = []
            self.assertEqual(ransim.restore_sandbox(str(box), out=out), 0, name)
            self.assertEqual(out, ["RESTORED 18"], name)
            self.assertEqual(self.verify_quiet(box), 0, name)
            records = self.read_truth(truth)
            destroys = [r for r in records if r["op"] == "destroy"]
            self.assertEqual(len(destroys), 18, name)

    def test_custom_profiles_round_trip(self):
        customs = [
            {
                "name": "stripe_before",
                "mode": "stripe",
                "bytes": 512,
                "stride": 4096,
                "order": "random",
                "rename": "before",
                "ext": ".scr",
                "note": "first",
                "threads": 2,
                "skip_hidden": True,
            },
            {
                "name": "head_after",
                "mode": "head",
                "bytes": 1024,
                "order": "small_first",
                "rename": "after",
                "ext": ".locked",
                "note": "last",
            },
            {
                "name": "overwrite_notes",
                "mode": "overwrite",
                "order": "walk",
                "rename": "none",
                "note": "each_dir",
            },
            {
                "name": "copy_custom",
                "mode": "copy_delete",
                "ext": ".enc",
                "note": "last",
            },
        ]
        for index, raw in enumerate(customs):
            box = self.make_box(files=16, dirs=2, seed=20 + index)
            profile = validate_profile(raw)
            processed = ransim.run_sandbox(
                str(box), profile, rate=0, seed=3, truth_path=str(self.tmp / ("c%d.jsonl" % index))
            )
            self.assertEqual(processed, 16, raw["name"])
            self.assertNotEqual(self.verify_quiet(box), 0, raw["name"])
            self.assertEqual(ransim.restore_sandbox(str(box)), 0, raw["name"])
            self.assertEqual(self.verify_quiet(box), 0, raw["name"])

    def test_truth_order_and_one_destroy_per_file(self):
        box = self.make_box(files=16, dirs=3, seed=9)
        manifest = self.read_manifest(box)
        paths = {entry["path"] for entry in manifest["files"]}
        truth = self.tmp / "order.jsonl"
        ransim.run_sandbox(
            str(box), load_profile("full_rename"), rate=0, truth_path=str(truth)
        )
        records = self.read_truth(truth)
        destroys = [r for r in records if r["op"] == "destroy"]
        self.assertEqual(len(destroys), len(paths))
        self.assertEqual({r["rel"] for r in destroys}, paths)
        positions = {}
        for index, record in enumerate(records):
            positions.setdefault((record["op"], record["rel"]), []).append(index)
            self.assertEqual(record["path_hash"], safety.path_hash(record["rel"]))
            self.assertIsInstance(record["wall"], int)
        for rel in paths:
            destroy_at = positions[("destroy", rel)][0]
            rename_at = positions[("rename", rel + ".locked")][0]
            self.assertLess(destroy_at, rename_at)
        note_positions = [i for i, r in enumerate(records) if r["op"] == "note"]
        self.assertTrue(note_positions)
        self.assertGreater(min(note_positions), max(i for i, r in enumerate(records) if r["op"] != "note"))
        walls = [r["wall"] for r in records]
        self.assertEqual(walls, sorted(walls))

    def test_copy_delete_truth_order(self):
        box = self.make_box(files=10, dirs=1, seed=4)
        truth = self.tmp / "copy.jsonl"
        ransim.run_sandbox(
            str(box), load_profile("copy_delete"), rate=0, truth_path=str(truth)
        )
        records = self.read_truth(truth)
        positions = {}
        for index, record in enumerate(records):
            positions.setdefault((record["op"], record["rel"]), []).append(index)
        destroys = [r for r in records if r["op"] == "destroy"]
        self.assertEqual(len(destroys), 10)
        for record in destroys:
            rel = record["rel"]
            self.assertLess(positions[("create", rel + ".enc")][0], positions[("destroy", rel)][0])
            self.assertLess(positions[("destroy", rel)][0], positions[("delete", rel)][0])

    def test_limit_and_rate(self):
        box = self.make_box(files=12, dirs=0, seed=2)
        truth = self.tmp / "limit.jsonl"
        processed = ransim.run_sandbox(
            str(box), load_profile("head_only"), rate=0, limit=5, truth_path=str(truth)
        )
        self.assertEqual(processed, 5)
        self.assertEqual(len([r for r in self.read_truth(truth) if r["op"] == "destroy"]), 5)
        ransim.restore_sandbox(str(box))

        box2 = self.make_box(files=10, dirs=0, seed=3)
        started = time.monotonic()
        ransim.run_sandbox(str(box2), load_profile("head_only"), rate=25)
        elapsed = time.monotonic() - started
        expected = 10.0 / 25.0
        self.assertGreaterEqual(elapsed, expected * 0.8)
        self.assertLessEqual(elapsed, expected * 1.2 + 0.1)
        ransim.restore_sandbox(str(box2))

    def test_kill_mid_run_then_restore(self):
        if os.name == "nt" or not hasattr(signal, "SIGKILL"):
            self.skipTest("POSIX SIGKILL 가 필요합니다")
        box = self.make_box(files=30, dirs=3, seed=11)
        truth = self.tmp / "kill.jsonl"
        proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "sim.ransim",
                "run",
                str(box),
                "--profile",
                "full_rename",
                "--rate",
                "10",
                "--truth",
                str(truth),
            ],
            cwd=str(REPO_ROOT),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                if truth.exists() and truth.stat().st_size > 0:
                    break
                if proc.poll() is not None:
                    self.fail("run 이 일찍 끝났습니다: %s" % (proc.returncode,))
                time.sleep(0.005)
            else:
                self.fail("정답 줄이 나오지 않았습니다")
            os.kill(proc.pid, signal.SIGKILL)
            proc.wait(timeout=10)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
        self.assertNotEqual(proc.returncode, 0)
        restored = subprocess.run(
            [sys.executable, "-m", "sim.ransim", "restore", str(box)],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(restored.returncode, 0, restored.stderr)
        self.assertIn("RESTORED 30", restored.stdout)
        verified = subprocess.run(
            [sys.executable, "-m", "sim.ransim", "verify", str(box)],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(verified.returncode, 0, verified.stderr)
        self.assertFalse((box / safety.JOURNAL_NAME).exists())

    def test_seed_reproduces_contents(self):
        first = self.make_box(files=24, dirs=3, seed=99)
        second = self.make_box(files=24, dirs=3, seed=99)
        m1 = self.read_manifest(first)
        m2 = self.read_manifest(second)
        self.assertEqual(m1["seed"], 99)
        self.assertEqual(m2["seed"], 99)
        self.assertNotEqual(m1["marker"], m2["marker"])
        h1 = {
            entry["path"]: entry["sha256"]
            for entry in m1["files"]
        }
        h2 = {
            entry["path"]: entry["sha256"]
            for entry in m2["files"]
        }
        self.assertEqual(h1, h2)
        for entry in m1["files"]:
            path = first / Path(*entry["path"].split("/"))
            self.assertEqual(
                hashlib.sha256(path.read_bytes()).hexdigest(), entry["sha256"]
            )

    def test_decoys_round_trip(self):
        box = self.tmp / "decoy" / "a" / "b" / "box"
        box.parent.mkdir(parents=True)
        ransim.init_sandbox(str(box), files=6, dirs=2, seed=5, decoys=True)
        manifest = self.read_manifest(box)
        self.assertEqual(len(manifest["decoys"]), 6)
        for rel in manifest["decoys"]:
            path = box / Path(*rel.split("/"))
            self.assertEqual(path.read_bytes(), ransim.decoy_bytes())
            self.assertEqual(len(path.read_bytes()), 6144)
        self.assertEqual(
            ransim.run_sandbox(str(box), load_profile("full_rename"), rate=0),
            12,
        )
        self.assertNotEqual(self.verify_quiet(box), 0)
        self.assertEqual(ransim.restore_sandbox(str(box)), 0)
        self.assertEqual(self.verify_quiet(box), 0)
        for rel in manifest["decoys"]:
            path = box / Path(*rel.split("/"))
            self.assertEqual(path.read_bytes(), ransim.decoy_bytes())



if __name__ == "__main__":
    unittest.main()

def test_restore_keeps_user_edit(tmp_path, monkeypatch):
    monkeypatch.setenv("RG_SIM_REGISTRY", str(tmp_path / "reg.json"))
    box = tmp_path / "a" / "b" / "c" / "box"
    box.parent.mkdir(parents=True)
    assert ransim.main(["init", str(box), "--files", "12", "--dirs", "2", "--seed", "5"]) == 0
    manifest = json.loads((box / ".rg-manifest.json").read_text(encoding="utf-8"))
    mine = box / manifest["files"][0]["path"]
    mine.write_bytes(b"edited by a person")
    assert ransim.main(["run", str(box), "--profile", "full_rename", "--rate", "5000"]) == 0
    assert ransim.main(["restore", str(box)]) != 0
    assert mine.read_bytes() == b"edited by a person"
