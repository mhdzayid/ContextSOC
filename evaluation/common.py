"""Shared evaluator helpers: answer key, run results, label mapping, intervals."""

from __future__ import annotations

import csv
import json
import math
from pathlib import Path

ATTACK, BENIGN, ABSTAIN = "attack", "benign", "abstain"

# PRIMARY question of the eval set: was the ACTIVITY attack-related?
# "activity" reads the model's activity assessment directly.
# "verdict" uses the manifest's four-way mapping, where an unknown detector
# claim turns any activity judgement into inconclusive.
MAPPINGS = {
    "activity": {"field": "activity",
                 "map": {"malicious": ATTACK, "benign": BENIGN, "unknown": ABSTAIN}},
    "verdict": {"field": "verdict",
                "map": {"malicious_true_positive": ATTACK, "benign_true_positive": BENIGN,
                        "false_positive": BENIGN, "inconclusive": ABSTAIN}},
}


def read_key(path: Path) -> list[dict]:
    with open(path, newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    need = {"alert_id", "stratum", "eval_label", "scored", "signature"}
    if not rows or not need <= set(rows[0]):
        raise ValueError(f"{path}: not an answer key (needs columns {sorted(need)})")
    return rows


def read_results(run_dir: Path) -> tuple[dict, dict]:
    """(alert_id -> result row, run config). Later duplicate rows are an error."""
    res = {}
    with open(run_dir / "results.jsonl", encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            if not line.strip():
                continue
            r = json.loads(line)
            if r["alert_id"] in res:
                raise ValueError(f"{run_dir}: duplicate result for {r['alert_id']} (line {n})")
            res[r["alert_id"]] = r
    cfg_path = run_dir / "config.json"
    cfg = json.loads(cfg_path.read_text(encoding="utf-8")) if cfg_path.is_file() else {}
    return res, cfg


def predicted(result: dict | None, mapping: str) -> tuple[str, str]:
    """(predicted label, reason). Anything unusable counts as abstain = escalate."""
    if result is None:
        return ABSTAIN, "missing"
    if result.get("status") != "ok":
        # An invalid but parseable answer is still NOT trusted for dismissal.
        return ABSTAIN, f"status:{result.get('status')}"
    m = MAPPINGS[mapping]
    val = result.get(m["field"])
    if val not in m["map"]:
        return ABSTAIN, f"unmapped:{val}"
    return m["map"][val], "ok"


def decision(pred: str) -> str:
    """Only an explicit benign judgement closes an alert; all else reaches an analyst."""
    return "dismiss" if pred == BENIGN else "escalate"


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float] | None:
    if n == 0:
        return None
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, c - h), min(1.0, c + h)


def mcnemar_exact(b: int, c: int) -> float:
    """Two-sided exact McNemar p-value for discordant counts b, c."""
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    tail = sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n
    return min(1.0, 2 * tail)


def fmt_rate(k: int, n: int) -> str:
    if n == 0:
        return "n/a"
    lo, hi = wilson(k, n)
    return f"{k}/{n} = {k / n:.2f} [{lo:.2f}, {hi:.2f}]"
