"""Phase 1: batch runner (triage), scorer and baselines (evaluation).

    python -m unittest tests.test_phase1 -v
"""

import ast
import csv
import io
import json
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from aisoc.logindex import build
from evaluation import baselines, score
from evaluation.common import mcnemar_exact, wilson
from tests.test_logindex import SCEN, make_fixture
from triage import run_batch

ROOT = Path(__file__).resolve().parents[1]


def quiet(fn, argv):
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = fn(argv)
    return rc, buf.getvalue()


# ------------------------------------------------------------------ fake Ollama

def valid_answer(request: dict, activity: str = "benign") -> dict:
    """A schema-valid v3 answer citing the first evidence id offered."""
    ctx = json.loads(request["messages"][1]["content"])
    eid = ctx["evidence"][0]["id"]
    verdict = {"benign": "benign_true_positive", "malicious": "malicious_true_positive",
               "unknown": "inconclusive"}[activity]
    return {"alert_id": ctx["alert_id"], "verdict": verdict, "summary": "SECRET_REASONING",
            "findings": [{"claim": "The alert line was found in the log.", "references": [eid]}],
            "missing_evidence": [], "next_steps": [],
            "detector_claim": {"assessment": "supported", "explanation": "e.",
                               "references": [eid]},
            "activity": {"assessment": activity, "explanation": "SECRET_REASONING",
                         "references": [eid]}}


class FakeOllama(BaseHTTPRequestHandler):
    mode = "valid"          # investigator: valid (all benign) | mixed | garbage
    ch_mode = "benign"      # challenger: benign | unknown | garbage
    requests: list = []

    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        FakeOllama.requests.append(req)
        is_ch = req["messages"][0]["content"].startswith("You are a senior SOC analyst reviewing")
        if is_ch:
            ctx = json.loads(req["messages"][1]["content"])
            if FakeOllama.ch_mode == "garbage":
                content = "nope"
            else:
                content = json.dumps({"alert_id": ctx["alert_id"], "issues": [],
                                      "recommended_activity": FakeOllama.ch_mode,
                                      "explanation": "x."})
        elif FakeOllama.mode == "garbage":
            content = "not json"
        else:
            ctx = json.loads(req["messages"][1]["content"])
            act = "benign"
            if FakeOllama.mode == "mixed" and int(ctx["alert_id"].rsplit(":", 1)[1]) % 2:
                act = "malicious"
            content = json.dumps(valid_answer(req, act))
        body = json.dumps({"model": req["model"], "done": True, "done_reason": "stop",
                           "message": {"role": "assistant", "content": content},
                           "prompt_eval_count": 4000, "eval_count": 300}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class Runner(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(prefix="phase1 ")
        cls.base = Path(cls._tmp.name)
        make_fixture(cls.base)
        d = cls.base / "data"
        rc, out = quiet(build.main, ["--scenario", SCEN, "--lds-dir", str(d / "ait_lds"),
                                     "--context-dir", str(d / "context"),
                                     "--alerts-dir", str(d / "ait_ads"),
                                     "--out-dir", str(d / "indexes")])
        assert rc == 0, out
        from aisoc.normalise import load_scenario
        alerts, _ = load_scenario(d / "ait_ads", SCEN)
        cls.inputs = cls.base / "evalset_ixscen.agent_inputs.jsonl"
        cls.inputs.write_text("\n".join(json.dumps({"alert_id": a.alert_id, "alert": a.to_dict()})
                                        for a in alerts) + "\n", encoding="utf-8")
        cls.n_alerts = len(alerts)
        cls.server = HTTPServer(("127.0.0.1", 0), FakeOllama)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        run_batch.RETRY_SLEEP_S = 0

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls._tmp.cleanup()

    def config(self, name, **kw):
        cfg = {"run_name": name, "scenario": SCEN, "inputs": str(self.inputs),
               "index": str(self.base / "data/indexes" / f"{SCEN}.sqlite"),
               "context_dir": str(self.base / "data/context"),
               "out_root": str(self.base / "runs"), "mode": "single_pass",
               "model": "fake:1", "think": False, "temperature": 0, "seed": 1,
               "num_ctx": 16384, "num_predict": 2048, "prompt_char_cap": 36000,
               "ollama_url": f"http://127.0.0.1:{self.server.server_port}", "timeout_s": 30}
        cfg.update(kw)
        p = self.base / f"{name}.json"
        p.write_text(json.dumps(cfg), encoding="utf-8")
        return p

    def results(self, name):
        with open(self.base / "runs" / name / "results.jsonl", encoding="utf-8") as fh:
            return [json.loads(l) for l in fh if l.strip()]

    def test_every_alert_gets_one_ok_row_and_a_trace(self):
        FakeOllama.mode = "valid"
        rc, out = quiet(run_batch.main, ["--config", str(self.config("ok_run"))])
        self.assertEqual(rc, 0, out)
        rows = self.results("ok_run")
        self.assertEqual(len(rows), self.n_alerts)
        self.assertEqual({r["status"] for r in rows}, {"ok"}, rows)
        self.assertEqual(len({r["alert_id"] for r in rows}), self.n_alerts)
        self.assertEqual(len(list((self.base / "runs/ok_run/traces").iterdir())), self.n_alerts)
        req = FakeOllama.requests[-1]
        self.assertEqual(req["options"]["temperature"], 0)
        self.assertIs(req["think"], False)
        self.assertIn("Absence of attack evidence does not establish benign activity",
                      req["messages"][0]["content"])          # the v3 prompt, unchanged

    def test_existing_run_refused_and_resume_runs_nothing_new(self):
        FakeOllama.mode = "valid"
        cfg = self.config("resume_run")
        self.assertEqual(quiet(run_batch.main, ["--config", str(cfg)])[0], 0)
        self.assertEqual(quiet(run_batch.main, ["--config", str(cfg)])[0], 2)
        before = len(FakeOllama.requests)
        self.assertEqual(quiet(run_batch.main, ["--config", str(cfg), "--resume"])[0], 0)
        self.assertEqual(len(FakeOllama.requests), before)
        self.assertEqual(len(self.results("resume_run")), self.n_alerts)

    def test_resume_refused_when_config_changed(self):
        FakeOllama.mode = "valid"
        self.assertEqual(quiet(run_batch.main, ["--config", str(self.config("chg"))])[0], 0)
        cfg = self.config("chg", temperature=0.7)
        self.assertEqual(quiet(run_batch.main, ["--config", str(cfg), "--resume"])[0], 2)

    def test_garbage_output_is_a_row_not_a_crash(self):
        FakeOllama.mode = "garbage"
        rc, out = quiet(run_batch.main, ["--config", str(self.config("garbage"))])
        FakeOllama.mode = "valid"
        self.assertEqual(rc, 1, out)
        rows = self.results("garbage")
        self.assertEqual(len(rows), self.n_alerts)
        self.assertEqual({r["status"] for r in rows}, {"unparseable"})

    def test_unreachable_model_is_a_row_not_a_crash(self):
        rc, out = quiet(run_batch.main, ["--config",
                                         str(self.config("down", ollama_url="http://127.0.0.1:9"))])
        self.assertEqual(rc, 1, out)
        self.assertEqual({r["status"] for r in self.results("down")}, {"call_error"})

    def test_limit_writes_a_separate_smoke_run(self):
        FakeOllama.mode = "valid"
        rc, out = quiet(run_batch.main, ["--config", str(self.config("lim")), "--limit", "2"])
        self.assertEqual(rc, 0, out)
        self.assertEqual(len(self.results("smoke2_lim")), 2)
        self.assertFalse((self.base / "runs/lim").exists())

    def test_test_set_needs_explicit_permission(self):
        man = self.inputs.with_name("evalset_ixscen.manifest.json")
        man.write_text(json.dumps({"role": "test"}), encoding="utf-8")
        try:
            rc, out = quiet(run_batch.main, ["--config", str(self.config("t"))])
            self.assertEqual(rc, 2, out)
            self.assertIn("held-out", out)
        finally:
            man.unlink()

    def test_char_cap_trims_optional_records_only(self):
        from aisoc.logindex.store import LogStore
        v3, _ = run_batch.load_prompt_source(ROOT)
        with LogStore(self.base / "data/indexes" / f"{SCEN}.sqlite") as st:
            inv, ip2host = build.load_inventory(self.base / "data/context" / SCEN / "assets.yaml")
            aid = json.loads(self.inputs.read_text().splitlines()[0])["alert_id"]
            b = run_batch.__dict__["build_context"]   # noqa: just to be explicit
            from aisoc.logindex import bundle as bm
            bun = bm.build_bundle(st, inv, ip2host, st.alert(aid))
        ctx, reg, info = b(v3, bun, 1)                 # impossible cap
        origins = {e["origin"] for e in ctx["evidence"]}
        self.assertTrue(origins <= {"input_alert", "trigger"})
        self.assertFalse(info["fits_cap"])


    # ---------------------------------------------------------- challenge mode

    def thesis(self, name, mode):
        FakeOllama.mode = mode
        rc, out = quiet(run_batch.main, ["--config", str(self.config(name))])
        FakeOllama.mode = "valid"
        self.assertEqual(rc, 0, out)
        return str(self.base / "runs" / name)

    def test_challenge_reviews_only_dismissals_and_needs_two_benign_keys(self):
        th = self.thesis("th_mixed", "mixed")
        FakeOllama.ch_mode = "unknown"
        before = len(FakeOllama.requests)
        cfg = self.config("ch_unknown", mode="challenge", thesis_run=th)
        rc, out = quiet(run_batch.main, ["--config", str(cfg)])
        self.assertEqual(rc, 0, out)
        thesis = {r["alert_id"]: r for r in self.results("th_mixed")}
        rows = self.results("ch_unknown")
        self.assertEqual(len(rows), self.n_alerts)
        n_benign = sum(r["activity"] == "benign" for r in thesis.values())
        self.assertTrue(0 < n_benign < self.n_alerts)
        self.assertEqual(len(FakeOllama.requests) - before, n_benign)   # only dismissals
        for r in rows:
            t = thesis[r["alert_id"]]
            self.assertEqual(r["challenged"], t["activity"] == "benign")
            self.assertEqual(r["status"], "ok")
            # vetoed dismissal -> unknown (escalate); escalations unchanged
            self.assertEqual(r["activity"], "unknown" if t["activity"] == "benign"
                             else t["activity"])

    def test_challenger_agreement_keeps_the_dismissal(self):
        th = self.thesis("th_benign", "valid")
        FakeOllama.ch_mode = "benign"
        rc, out = quiet(run_batch.main, ["--config", str(self.config(
            "ch_benign", mode="challenge", thesis_run=th))])
        self.assertEqual(rc, 0, out)
        self.assertEqual({r["activity"] for r in self.results("ch_benign")}, {"benign"})

    def test_challenger_never_sees_the_investigators_reasoning(self):
        th = self.thesis("th_reason", "valid")
        FakeOllama.ch_mode = "benign"
        before = len(FakeOllama.requests)
        quiet(run_batch.main, ["--config", str(self.config(
            "ch_reason", mode="challenge", thesis_run=th))])
        reqs = FakeOllama.requests[before:]
        self.assertTrue(reqs)
        for q in reqs:
            body = q["messages"][1]["content"]
            self.assertNotIn("SECRET_REASONING", body)
            self.assertIn("cited_claims", body)
            self.assertIn("evidence_context", body)

    def test_failed_challenger_escalates(self):
        th = self.thesis("th_g", "valid")
        FakeOllama.ch_mode = "garbage"
        rc, out = quiet(run_batch.main, ["--config", str(self.config(
            "ch_garbage", mode="challenge", thesis_run=th))])
        FakeOllama.ch_mode = "benign"
        self.assertEqual(rc, 1, out)
        self.assertEqual({r["status"] for r in self.results("ch_garbage")},
                         {"challenger_unparseable"})

    def test_thesis_with_different_settings_is_refused(self):
        th = self.thesis("th_set", "valid")
        rc, out = quiet(run_batch.main, ["--config", str(self.config(
            "ch_mismatch", mode="challenge", thesis_run=th, temperature=0.7))])
        self.assertEqual(rc, 2, out)
        self.assertIn("temperature", out)

    def test_challenge_without_thesis_is_a_config_error(self):
        rc, out = quiet(run_batch.main, ["--config", str(self.config("ch_none", mode="challenge"))])
        self.assertEqual(rc, 2, out)


# ------------------------------------------------------------------ scorer

def write_key(path: Path, rows: list[tuple]):
    cols = ["alert_id", "stratum", "eval_label", "scored", "signature"]
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(cols)
        w.writerows(rows)


class Scorer(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.key = self.base / "key.csv"
        write_key(self.key, [
            ("a1", "attack_recon", "attack", "yes", "S1"),
            ("a2", "attack_recon", "attack", "yes", "S2"),
            ("a3", "attack_compromise", "attack", "yes", "S2"),
            ("b1", "benign_examined_other", "benign", "yes", "S2"),
            ("b2", "benign_examined_other", "benign", "yes", "S3"),
            ("u1", "unverified_unexamined", "unverified", "no", "S3"),
        ])

    def tearDown(self):
        self._tmp.cleanup()

    def run_dir(self, name, rows):
        d = self.base / name
        d.mkdir()
        (d / "config.json").write_text(json.dumps({"model": "m"}), encoding="utf-8")
        with open(d / "results.jsonl", "w", encoding="utf-8") as fh:
            for r in rows:
                fh.write(json.dumps(r) + "\n")
        return d

    def test_missing_and_failed_rows_escalate_and_mappings_differ(self):
        rows = [
            {"alert_id": "a1", "status": "ok", "activity": "benign", "verdict": "benign_true_positive"},
            {"alert_id": "a2", "status": "invalid_output", "activity": "benign", "verdict": None},
            # a3 missing entirely
            {"alert_id": "b1", "status": "ok", "activity": "benign", "verdict": "inconclusive"},
            {"alert_id": "b2", "status": "ok", "activity": "unknown", "verdict": "inconclusive"},
            {"alert_id": "u1", "status": "ok", "activity": "benign", "verdict": "benign_true_positive"},
        ]
        d = self.run_dir("r", rows)
        rc, out = quiet(score.main, ["--run", str(d), "--key", str(self.key)])
        self.assertEqual(rc, 0, out)
        s = json.loads((d / "score.json").read_text())
        act, ver = s["activity"], s["verdict"]
        self.assertEqual((act["attack_missed"]["k"], act["attack_missed"]["n"]), (1, 3))  # only a1
        self.assertEqual((act["benign_closed"]["k"], act["benign_closed"]["n"]), (1, 2))  # b1
        self.assertEqual(ver["benign_closed"]["k"], 0)       # b1 inconclusive by verdict
        self.assertEqual(act["status_counts"]["missing"], 1)
        self.assertEqual(act["ambiguous_signatures"], ["S2"])
        self.assertEqual((act["ambiguous_attack_missed"]["n"], act["ambiguous_benign_closed"]["n"]),
                         (2, 1))
        self.assertEqual(act["strata"]["unverified_unexamined"]["n"], 1)   # shown, not scored

    def test_results_not_in_key_are_refused(self):
        d = self.run_dir("x", [{"alert_id": "zz", "status": "ok", "activity": "benign"}])
        self.assertEqual(quiet(score.main, ["--run", str(d), "--key", str(self.key)])[0], 2)

    def test_intervals(self):
        lo, hi = wilson(0, 43)
        self.assertEqual(lo, 0.0)
        self.assertAlmostEqual(hi, 0.0819, places=3)
        self.assertAlmostEqual(mcnemar_exact(7, 15), 0.1338, places=3)
        self.assertEqual(mcnemar_exact(0, 0), 1.0)


class Baselines(unittest.TestCase):
    def test_leave_one_out_never_sees_its_own_label(self):
        with tempfile.TemporaryDirectory() as t:
            t = Path(t)
            ev = t / "evalset"
            ev.mkdir()
            # S1: one attack + one benign; S2: two benign; S3: single attack (unseen after LOO)
            rows = [("x1", "attack_recon", "attack", "yes", "S1"),
                    ("x2", "benign_examined_other", "benign", "yes", "S1"),
                    ("x3", "benign_examined_other", "benign", "yes", "S2"),
                    ("x4", "benign_examined_other", "benign", "yes", "S2"),
                    ("x5", "attack_recon", "attack", "yes", "S3")]
            write_key(ev / "evalset_sc.csv", rows)
            (ev / "evalset_sc.manifest.json").write_text(json.dumps({"role": "dev"}))
            (ev / "evalset_sc.agent_inputs.jsonl").write_text("\n".join(
                json.dumps({"alert_id": r[0], "alert": {"signature": r[4]}}) for r in rows) + "\n")
            rc, out = quiet(baselines.main, ["--scenario", "sc", "--evalset-dir", str(ev),
                                             "--out-root", str(t / "runs")])
            self.assertEqual(rc, 0, out)
            with open(t / "runs/baseline_signature_loo_sc/results.jsonl") as fh:
                pred = {r["alert_id"]: r["activity"] for r in map(json.loads, fh)}
            # x1: other S1 row is benign -> benign; x2: other is attack -> malicious;
            # x3/x4: other S2 row benign -> benign; x5: unseen -> escalate (malicious)
            self.assertEqual(pred, {"x1": "benign", "x2": "malicious", "x3": "benign",
                                    "x4": "benign", "x5": "malicious"})

    def test_signature_fit_from_dev_applied_to_test_set(self):
        with tempfile.TemporaryDirectory() as t:
            ev = Path(t)
            write_key(ev / "evalset_dev.csv", [("d1", "attack_recon", "attack", "yes", "S1"),
                                               ("d2", "benign_examined_other", "benign", "yes", "S2"),
                                               ("d3", "benign_examined_other", "benign", "yes", "S2")])
            write_key(ev / "evalset_h.csv", [("h1", "attack_recon", "attack", "yes", "S1"),
                                             ("h2", "benign_examined_other", "benign", "yes", "S2"),
                                             ("h3", "attack_recon", "attack", "yes", "S9")])
            (ev / "evalset_h.manifest.json").write_text(json.dumps({"role": "test"}))
            (ev / "evalset_h.agent_inputs.jsonl").write_text("\n".join(
                json.dumps({"alert_id": i, "alert": {"signature": s}})
                for i, s in (("h1", "S1"), ("h2", "S2"), ("h3", "S9"))) + "\n")
            rc, out = quiet(baselines.main, ["--scenario", "h", "--evalset-dir", str(ev),
                                             "--out-root", str(ev / "runs"), "--allow-test-set",
                                             "--fit-key", str(ev / "evalset_dev.csv")])
            self.assertEqual(rc, 0, out)
            self.assertFalse((ev / "runs/baseline_signature_loo_h").exists())  # no test labels used
            with open(ev / "runs/baseline_signature_fit_h/results.jsonl") as fh:
                pred = {r["alert_id"]: r["activity"] for r in map(json.loads, fh)}
            self.assertEqual(pred, {"h1": "malicious", "h2": "benign", "h3": "malicious"})


    def test_test_set_refused_without_permission(self):
        with tempfile.TemporaryDirectory() as t:
            ev = Path(t)
            write_key(ev / "evalset_h.csv", [("h1", "attack_recon", "attack", "yes", "S")])
            (ev / "evalset_h.manifest.json").write_text(json.dumps({"role": "test"}))
            (ev / "evalset_h.agent_inputs.jsonl").write_text(
                json.dumps({"alert_id": "h1", "alert": {"signature": "S"}}) + "\n")
            rc, _ = quiet(baselines.main, ["--scenario", "h", "--evalset-dir", str(ev),
                                           "--out-root", str(ev / "runs")])
            self.assertEqual(rc, 2)


class AgentSafety(unittest.TestCase):
    def test_agent_code_never_imports_evaluator_packages(self):
        for pkg in ("triage", "aisoc"):
            for f in (ROOT / pkg).rglob("*.py"):
                tree = ast.parse(f.read_text(encoding="utf-8"))
                for node in ast.walk(tree):
                    names = []
                    if isinstance(node, ast.Import):
                        names = [a.name for a in node.names]
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        names = [node.module]
                    for n in names:
                        self.assertFalse(n.split(".")[0] in ("groundtruth", "evaluation"),
                                         f"{f} imports {n}")

    def test_runner_never_opens_an_answer_key(self):
        src = (ROOT / "triage" / "run_batch.py").read_text(encoding="utf-8")
        for word in ("eval_label", "evalset_%s.csv", ".csv\"", "groundtruth_"):
            self.assertNotIn(word, src)


if __name__ == "__main__":
    unittest.main()
