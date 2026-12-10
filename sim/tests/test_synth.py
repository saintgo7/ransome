import io
import json
import os
import struct
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from sim import benign, ransim
from sim.extable import EXT_DOC, EXT_IDS, EXT_LOWENT
from sim.profiles import load_profile, profile_names
from sim.synth.core import (
    EVENT,
    RGL_HEADER,
    double_ext,
    ext_id_for_name,
    fnv1a,
    fnv1a_path,
    generate_run,
    load_spec,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


class SynthTests(unittest.TestCase):
    def test_c1_hash_reference_values(self):
        self.assertEqual(fnv1a(b"a"), 0xE40C292C)
        self.assertEqual(fnv1a(b"foobar"), 0xBF9CF968)
        self.assertEqual(fnv1a_path("a"), 0xE40C292C)
        self.assertEqual(fnv1a_path("foobar"), 0xBF9CF968)

    def test_ext_table_matches_contract(self):
        path = REPO_ROOT / "contracts" / "ext.tsv"
        ids = {}
        doc = {}
        lowent = {}
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split("\t")
            ext_id = int(parts[0])
            ids[parts[1]] = ext_id
            doc[ext_id] = int(parts[2])
            lowent[ext_id] = int(parts[3])
        self.assertEqual(ids, EXT_IDS)
        self.assertEqual(doc, EXT_DOC)
        self.assertEqual(lowent, EXT_LOWENT)
        self.assertEqual(ext_id_for_name("docx"), 2)
        self.assertEqual(ext_id_for_name("LOCKED"), 0)
        self.assertTrue(double_ext("a.docx.locked"))
        self.assertFalse(double_ext("a.docx"))

    def test_same_seed_same_bytes(self):
        spec = load_spec(str(REPO_ROOT / "sim" / "specs" / "attack_full_rename.json"))
        first, rec1 = generate_run(spec, 4, 0, 0)
        second, rec2 = generate_run(spec, 4, 0, 0)
        self.assertEqual(first, second)
        self.assertEqual(rec1, rec2)
        other, _rec3 = generate_run(spec, 5, 0, 0)
        self.assertNotEqual(first, other)

    def test_record_shape_and_sequence(self):
        spec = load_spec(str(REPO_ROOT / "sim" / "specs" / "attack_stripe_keep_head.json"))
        data, record = generate_run(spec, 11, 0, 0)
        self.assertEqual(data[:4], b"RGL1")
        self.assertEqual(RGL_HEADER.unpack_from(data, 0), (b"RGL1", 1, 48, 0, 0))
        self.assertEqual((len(data) - 16) % EVENT.size, 0)
        events = [
            EVENT.unpack_from(data, 16 + EVENT.size * i)
            for i in range((len(data) - 16) // EVENT.size)
        ]
        self.assertGreaterEqual(len(events), 5)
        self.assertTrue(all(event[2] == 8 for event in events))
        for index, event in enumerate(events):
            self.assertEqual((event[15] - events[0][15]) & 0xFFFF, index & 0xFFFF)
            self.assertEqual(event[16], 0)
            self.assertEqual(event[3] & 0xE000, 0)
            if not event[3] & 1:
                self.assertEqual(event[3] & 0x106, 0)
                self.assertEqual(event[11], 0xFFFF)
        self.assertEqual(record["label"], 1)
        self.assertTrue(record["destroy_ms"])
        self.assertEqual(record["destroy_ms"], sorted(record["destroy_ms"]))
        self.assertLessEqual(max(record["destroy_ms"]), record["dur_ms"])

    def test_benign_destroy_is_empty(self):
        spec = load_spec(str(REPO_ROOT / "sim" / "specs" / "benign_drm_header.json"))
        _data, record = generate_run(spec, 2, 0, 0)
        self.assertEqual(record["label"], 0)
        self.assertEqual(record["destroy_ms"], [])


class ProfileAndTaskTests(unittest.TestCase):
    def test_profile_count_and_names(self):
        names = profile_names()
        self.assertGreaterEqual(len(names), 12)
        for required in (
            "full_rename",
            "stripe_64k",
            "stripe_keep_head",
            "slow_1min",
            "multi_thread",
            "small_first",
            "selected_docs",
            "note_first",
            "random_ext",
            "skip_decoys",
            "rename_first",
            "no_rename_note_last",
        ):
            self.assertIn(required, names)
        self.assertEqual(load_profile("multi_thread")["threads"], 8)
        self.assertTrue(load_profile("stripe_keep_head")["keep_head"] >= 65536)

    def test_benign_task_list_command(self):
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(benign.main(["tasks"]), 0)
        names = out.getvalue().split()
        self.assertGreaterEqual(len(names), 12)
        self.assertIn("save_dance", names)
        self.assertIn("log_rotate", names)


if __name__ == "__main__":
    unittest.main()