"""tools/make_public_repo.py: path scrubbing and run filtering."""

import json
import tempfile
import unittest
from pathlib import Path

from tools import make_public_repo as m


D = "C:"   # kept apart so the publish scrubber does not rewrite this file's test paths


class Scrub(unittest.TestCase):
    def setUp(self):
        self.root = D + r"\Users\alice\Downloads\ContextSOC_pipeline_v4\ContextSOC"
        self.b = m.Builder(Path(self.root), Path(tempfile.gettempdir()) / "unused", "A")

    def test_project_root_becomes_relative_in_all_forms(self):
        esc = self.root.replace("\\", "\\\\")
        self.assertEqual(self.b.scrub("x", f'"inputs": "{esc}\\\\outputs\\\\a.jsonl"'),
                         '"inputs": ".\\\\outputs\\\\a.jsonl"')
        self.assertEqual(self.b.scrub("x", self.root.lower() + r"\data"), r".\data")
        self.assertEqual(self.b.scrub("x", self.root.replace("\\", "/") + "/reports"), "./reports")

    def test_other_user_paths_are_anonymised_but_placeholders_kept(self):
        self.assertEqual(self.b.scrub("x", D + r"\Users\alice\Downloads\h.zip"),
                         D + r"\Users\<user>\Downloads\h.zip")
        kept = '"' + D + r'\\Users\\you\\Downloads\\r.zip"'
        self.assertEqual(self.b.scrub("x", kept), kept)


class Runs(unittest.TestCase):
    def test_runs_with_only_transport_failures_are_skipped(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "results.jsonl"
            p.write_text("\n".join(json.dumps({"status": "call_error"}) for _ in range(3)),
                         encoding="utf-8")
            self.assertFalse(m.has_model_output(p))
            p.write_text(json.dumps({"status": "challenger_call_error"}), encoding="utf-8")
            self.assertTrue(m.has_model_output(p))
            self.assertFalse(m.has_model_output(Path(d) / "missing.jsonl"))


if __name__ == "__main__":
    unittest.main()
