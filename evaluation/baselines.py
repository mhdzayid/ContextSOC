"""Non-LLM baselines, written as runs so evaluation.score scores them identically.

    python -m evaluation.baselines --scenario russellmitchell
    python -m evaluation.baselines --scenario harrison --fit-key outputs\\evalset\\evalset_russellmitchell.csv --allow-test-set

EVALUATOR-SIDE (the signature baselines learn from answer-key labels).

BASELINES
    always_escalate      every alert to an analyst (also the majority-class
                         baseline whenever attack rows outnumber benign ones)
    always_dismiss       close everything; shows what a miss-everything system scores
    signature_loo        each row predicted from the majority label of its signature
                         among the OTHER scored rows of the same key (leave-one-out).
                         Unseen signature or a tie -> escalate. An honest in-scenario
                         estimate, unlike the manifest's resubstitution diagnostic.
    signature_fit        a signature table fitted on --fit-key (all its scored rows),
                         applied to --scenario. Same unseen/tie rule. The cross-scenario
                         number: fit on dev, apply to the held-out test set.
Outputs go to outputs\\runs\\baseline_<name>_<scenario>\\ (refused if present).
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from .common import ATTACK, BENIGN, read_key

EXIT_OK, EXIT_USAGE = 0, 2


def table(rows: list[dict]) -> dict[str, Counter]:
    t = defaultdict(Counter)
    for r in rows:
        if r["scored"] == "yes" and r["eval_label"] in (ATTACK, BENIGN):
            t[r["signature"]][r["eval_label"]] += 1
    return t


def vote(c: Counter) -> str:
    """benign only on a strict benign majority; unseen or tie -> attack (escalate)."""
    return BENIGN if c[BENIGN] > c[ATTACK] else ATTACK


def as_result(alert_id: str, label: str, name: str, note: str = "") -> dict:
    act = "malicious" if label == ATTACK else "benign"
    verdict = "malicious_true_positive" if label == ATTACK else "benign_true_positive"
    return {"alert_id": alert_id, "model": f"baseline:{name}", "mode": "baseline",
            "status": "ok", "verdict": verdict, "activity": act, "detector_claim": "supported",
            "wall_s": 0.0, "note": note}


def signatures_from_inputs(path: Path) -> dict[str, str]:
    """alert_id -> signature, from the agent-visible inputs (no labels there)."""
    out = {}
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                r = json.loads(line)
                out[r["alert_id"]] = r["alert"].get("signature") or ""
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--scenario", required=True)
    ap.add_argument("--evalset-dir", type=Path, default=Path("outputs/evalset"))
    ap.add_argument("--out-root", type=Path, default=Path("outputs/runs"))
    ap.add_argument("--fit-key", type=Path, help="answer key to fit signature_fit on")
    ap.add_argument("--allow-test-set", action="store_true")
    a = ap.parse_args(argv)

    s = a.scenario
    inputs = (a.evalset_dir / f"evalset_{s}.agent_inputs.jsonl").resolve()
    man = (a.evalset_dir / f"evalset_{s}.manifest.json").resolve()
    key_path = (a.evalset_dir / f"evalset_{s}.csv").resolve()
    for p in (inputs, man, key_path):
        if not p.is_file():
            print(f"ERROR: not found: {p}")
            return EXIT_USAGE
    role = json.loads(man.read_text(encoding="utf-8")).get("role")
    if role == "test" and not a.allow_test_set:
        print(f"REFUSED: {s} is the held-out test set. Score baselines on it once, at the "
              "end, with --allow-test-set.")
        return EXIT_USAGE
    sigs = signatures_from_inputs(inputs)
    ids = list(sigs)

    runs: dict[str, dict[str, dict]] = {
        "always_escalate": {i: as_result(i, ATTACK, "always_escalate") for i in ids},
        "always_dismiss": {i: as_result(i, BENIGN, "always_dismiss") for i in ids},
    }
    if role != "test":
        # leave-one-out needs labels of THIS scenario: never on the test set
        key = read_key(key_path)
        full = table(key)
        lab = {r["alert_id"]: r for r in key}
        loo = {}
        for i in ids:
            c = Counter(full.get(sigs[i], Counter()))
            r = lab.get(i)
            if r and r["scored"] == "yes" and r["eval_label"] in (ATTACK, BENIGN):
                c[r["eval_label"]] -= 1          # remove this row's own label
            seen = c[ATTACK] + c[BENIGN]
            loo[i] = as_result(i, vote(c), "signature_loo",
                               f"others with this signature: {dict(c)}" if seen else "unseen")
        runs["signature_loo"] = loo
    if a.fit_key:
        fit_key = read_key(a.fit_key.resolve())
        fit = table(fit_key)
        if a.fit_key.resolve() == key_path:
            print("NOTE: --fit-key is this scenario's own key: signature_fit is resubstitution.")
        runs["signature_fit"] = {i: as_result(i, vote(fit.get(sigs[i], Counter())),
                                              "signature_fit",
                                              "seen" if sigs[i] in fit else "unseen")
                                 for i in ids}

    for name, res in runs.items():
        out = (a.out_root / f"baseline_{name}_{s}").resolve()
        if out.exists():
            print(f"REFUSED: {out} exists; delete it to recompute.")
            return EXIT_USAGE
        out.mkdir(parents=True)
        cfg = {"run_name": out.name, "scenario": s, "inputs": str(inputs),
               "model": f"baseline:{name}", "mode": "baseline", "think": None,
               "temperature": None, "seed": None, "inputs_role": role,
               "fit_key": str(a.fit_key.resolve()) if name == "signature_fit" else None,
               "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds")}
        (out / "config.json").write_text(json.dumps(cfg, indent=2), encoding="utf-8")
        with open(out / "results.jsonl", "w", encoding="utf-8", newline="\n") as fh:
            for i in ids:
                fh.write(json.dumps(res[i]) + "\n")
        print(f"wrote {out}")
    print("Score them with:  python -m evaluation.score --run <dir> [--run <dir> ...]")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
