"""evaluation.extra_metrics: NPV, load, clustered intervals, paired differences, stability."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from evaluation import extra_metrics as em
from tests.test_phase1 import write_key


def run_dir(base: Path, name: str, acts: dict) -> Path:
    d = base / name
    d.mkdir()
    (d / "config.json").write_text(json.dumps({"model": "m", "mode": "single_pass"}))
    with open(d / "results.jsonl", "w") as fh:
        for a, act in acts.items():
            fh.write(json.dumps({"alert_id": a, "status": "ok", "activity": act,
                                 "wall_s": 10.0}) + "\n")
    return d


class ExtraMetrics(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.b = Path(self._t.name)
        self.key = self.b / "key.csv"
        rows = [(f"a{i}", "attack_recon", "attack", "yes", f"S{i % 5}") for i in range(10)]
        rows += [(f"b{i}", "benign_examined_other", "benign", "yes", f"S{i % 5}") for i in range(10)]
        rows += [("u1", "unverified_unexamined", "unverified", "no", "S0")]
        write_key(self.key, rows)

    def tearDown(self):
        self._t.cleanup()

    def run_main(self, args):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = em.main(args + ["--key", str(self.key), "--out", str(self.b / "out")])
        self.assertEqual(rc, 0, buf.getvalue())
        return json.loads((self.b / "out/extra_metrics.json").read_text())

    def test_npv_load_and_counts(self):
        # dismiss a0 (attack) + b0..b3 (benign) + u1; everything else escalated
        acts = {f"a{i}": ("benign" if i == 0 else "malicious") for i in range(10)}
        acts.update({f"b{i}": ("benign" if i < 4 else "unknown") for i in range(10)})
        acts["u1"] = "benign"
        r = run_dir(self.b, "r", acts)
        m = self.run_main(["--run", str(r)])["runs"]["r"]
        self.assertEqual((m["attacks_missed"]["k"], m["attacks_missed"]["n"]), (1, 10))
        self.assertEqual((m["benign_closed"]["k"], m["benign_closed"]["n"]), (4, 10))
        self.assertEqual((m["npv"]["k"], m["npv"]["n"]), (4, 5))          # scored closures only
        self.assertEqual(m["load_all_rows"]["k"], 21 - 6)                  # 6 dismissed of 21
        self.assertEqual(m["per_100_alerts_all_rows"]["closed"], round(600 / 21, 1))
        self.assertIsNotNone(m["attacks_missed"]["cluster95"])

    def test_paired_difference_against_itself_is_zero(self):
        acts = {f"a{i}": "benign" if i < 3 else "malicious" for i in range(10)}
        acts.update({f"b{i}": "benign" for i in range(10)})
        r = run_dir(self.b, "r", acts)
        m = self.run_main(["--run", str(r), "--ref", str(r)])["runs"]["r"]["vs_ref"]
        self.assertEqual(m["missed_diff"], 0.0)
        self.assertEqual(m["missed_diff_cluster95"], [0.0, 0.0])

    def test_stability_counts_flips_by_label(self):
        base = {f"a{i}": "malicious" for i in range(10)}
        base.update({f"b{i}": "benign" for i in range(10)})
        r1 = run_dir(self.b, "r1", base)
        r2 = run_dir(self.b, "r2", {**base, "a3": "benign", "b5": "unknown"})
        r3 = run_dir(self.b, "r3", {**base, "a3": "benign"})
        st = self.run_main(["--stability", str(r1), str(r2), str(r3)])["stability"]
        self.assertEqual(st["alerts_with_flips"], 2)       # a3 and b5; u1 is missing in all runs, so never flips
        self.assertEqual(st["flips_by_label"].get("attack"), 1)
        self.assertEqual(st["attacks_missed_in_every_run"], [])


if __name__ == "__main__":
    unittest.main()
