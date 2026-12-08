"""triage.make_inputs: build inputs for arbitrary alerts; they run through run_batch."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from aisoc.normalise import load_scenario
from tests.test_logindex import SCEN, make_fixture
from triage import make_inputs


def quiet(argv):
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = make_inputs.main(argv)
    return rc, buf.getvalue()


class MakeInputs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._t = tempfile.TemporaryDirectory(prefix="mkinputs ")
        cls.base = Path(cls._t.name)
        make_fixture(cls.base)
        cls.alerts_dir = cls.base / "data" / "ait_ads"
        cls.alerts, _ = load_scenario(cls.alerts_dir, SCEN)

    @classmethod
    def tearDownClass(cls):
        cls._t.cleanup()

    def run_mk(self, name, *extra):
        out = self.base / "mine" / f"{name}.agent_inputs.jsonl"
        rc, txt = quiet(["--scenario", SCEN, "--alerts-dir", str(self.alerts_dir),
                         "--out", str(out), *extra])
        rows = []
        if out.exists():
            rows = [json.loads(l) for l in out.read_text().splitlines() if l.strip()]
        return rc, txt, rows

    def test_ids_filter_and_format(self):
        ids = [self.alerts[0].alert_id, self.alerts[-1].alert_id]
        rc, txt, rows = self.run_mk("ids", "--ids", ",".join(ids))
        self.assertEqual(rc, 0, txt)
        self.assertEqual(sorted(r["alert_id"] for r in rows), sorted(ids))
        self.assertEqual(rows[0]["alert"]["alert_id"], rows[0]["alert_id"])
        self.assertNotIn("labels", json.dumps(rows))

    def test_sample_is_reproducible(self):
        _, _, a = self.run_mk("s1", "--sample", "3", "--seed", "5")
        _, _, b = self.run_mk("s2", "--sample", "3", "--seed", "5")
        self.assertEqual([r["alert_id"] for r in a], [r["alert_id"] for r in b])
        self.assertEqual(len(a), 3)

    def test_source_filter_and_unknown_ids(self):
        rc, _, rows = self.run_mk("wz", "--source", "wazuh")
        self.assertEqual(rc, 0)
        self.assertTrue(rows and all(r["alert"]["source"] == "wazuh" for r in rows))
        rc, txt, _ = self.run_mk("bad", "--ids", f"{SCEN}:wazuh:999999")
        self.assertEqual(rc, 2)

    def test_refuses_evalset_and_too_many(self):
        rc, _ = quiet(["--scenario", SCEN, "--alerts-dir", str(self.alerts_dir),
                       "--out", str(self.base / "outputs" / "evalset" / "x.agent_inputs.jsonl")])
        self.assertEqual(rc, 2)
        rc, txt, _ = self.run_mk("many", "--max", "1")
        self.assertEqual(rc, 2)
        self.assertIn("REFUSED", txt)

    def test_output_runs_through_the_batch_runner_inputs_check(self):
        from aisoc.logindex import bundle as bm
        _, _, rows = self.run_mk("chk", "--sample", "2")
        self.assertEqual(len(bm.read_inputs(self.base / "mine" / "chk.agent_inputs.jsonl")), 2)


if __name__ == "__main__":
    unittest.main()
