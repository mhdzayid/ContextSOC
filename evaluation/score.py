"""Score one or more triage runs against an answer key, per stratum.

    python -m evaluation.score --run outputs\\runs\\sp_qwen3-8b_s1
    python -m evaluation.score --run outputs\\runs\\A --run outputs\\runs\\B --out reports\\A_vs_B

EVALUATOR-ONLY (reads the answer key). Default key: the scenario's evalset CSV
named in the run's config.json.

DECISION RULE (fixed, applies to every system, baselines included)
    Only an explicit benign judgement closes (dismisses) an alert. Attack,
    unknown/inconclusive, invalid output, call errors and missing rows all
    escalate to an analyst. Abstaining is therefore never a miss, but it is
    never free either: it is counted in the analyst load and reported.

MAPPINGS (both reported; --mapping picks the headline)
    activity  the model's activity assessment (malicious / benign / unknown).
              Matches the eval set's primary question.
    verdict   the manifest's four-way verdict mapping. An unknown detector
              claim makes the verdict inconclusive whatever the activity.

WHAT IS REPORTED
    per stratum   n, escalated, dismissed, abstained, non-ok rows
    attacks       missed (dismissed) rate with 95% Wilson interval
    benign        closed rate (work an analyst is spared), 95% Wilson interval
    ambiguous     the same two rates on rows whose signature occurs with BOTH
                  labels in this key (where a signature lookup cannot decide)
    load          escalated / scored rows (depends on the sample's class mix)
    cost          wall seconds, prompt and output tokens
    pairs         exact McNemar test on per-row correctness against the first run
Never one pooled accuracy. Unverified and inconclusive-labelled rows are shown
as decision counts only.
"""

from __future__ import annotations

import argparse
import csv
import json
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

from .common import (ABSTAIN, ATTACK, BENIGN, MAPPINGS, decision, fmt_rate, mcnemar_exact,
                     predicted, read_key, read_results, wilson)

EXIT_OK, EXIT_USAGE = 0, 2


def ambiguous_signatures(key: list[dict]) -> set[str]:
    labs = defaultdict(set)
    for r in key:
        if r["scored"] == "yes" and r["eval_label"] in (ATTACK, BENIGN):
            labs[r["signature"]].add(r["eval_label"])
    return {s for s, l in labs.items() if len(l) == 2}


def score_run(key: list[dict], results: dict, mapping: str) -> dict:
    amb = ambiguous_signatures(key)
    per_row, strata = [], defaultdict(Counter)
    for r in key:
        res = results.get(r["alert_id"])
        pred, why = predicted(res, mapping)
        dec = decision(pred)
        lab = r["eval_label"]
        correct = None
        if r["scored"] == "yes" and lab in (ATTACK, BENIGN):
            correct = (dec == "escalate") if lab == ATTACK else (dec == "dismiss")
        per_row.append({"alert_id": r["alert_id"], "stratum": r["stratum"], "eval_label": lab,
                        "signature": r["signature"], "sig_ambiguous": r["signature"] in amb,
                        "pred": pred, "reason": why, "decision": dec,
                        "correct": "" if correct is None else int(correct),
                        "status": (res or {}).get("status", "missing"),
                        "verdict": (res or {}).get("verdict"),
                        "activity": (res or {}).get("activity"),
                        "trigger_status": (res or {}).get("trigger_status"),
                        "challenged": (res or {}).get("challenged"),
                        "thesis_activity": (res or {}).get("thesis_activity"),
                        "challenger_activity": (res or {}).get("challenger_activity"),
                        "wall_s": (res or {}).get("wall_s")})
        c = strata[r["stratum"]]
        c["n"] += 1
        c[dec] += 1
        c["abstain"] += pred == ABSTAIN
        c["non_ok"] += res is None or res.get("status") != "ok"
        c["label:" + lab] += 1

    def rows(pred_fn):
        return [p for p in per_row if pred_fn(p)]

    att = rows(lambda p: p["eval_label"] == ATTACK)
    ben = rows(lambda p: p["eval_label"] == BENIGN)
    scored = att + ben
    att_amb = [p for p in att if p["sig_ambiguous"]]
    ben_amb = [p for p in ben if p["sig_ambiguous"]]

    def miss(ps):
        return sum(p["decision"] == "dismiss" for p in ps), len(ps)

    def closed(ps):
        return sum(p["decision"] == "dismiss" for p in ps), len(ps)

    def ci(kn):
        w = wilson(*kn)
        return {"k": kn[0], "n": kn[1], "rate": kn[0] / kn[1] if kn[1] else None,
                "ci95": list(w) if w else None}

    res_rows = [results[p["alert_id"]] for p in per_row if p["alert_id"] in results]
    walls = [x["wall_s"] for x in res_rows if isinstance(x.get("wall_s"), (int, float))]
    ptoks = [x["prompt_tokens"] for x in res_rows if isinstance(x.get("prompt_tokens"), int)]
    otoks = [x["output_tokens"] for x in res_rows if isinstance(x.get("output_tokens"), int)]

    def med(xs):
        return round(statistics.median(xs), 1) if xs else None

    return {
        "mapping": mapping,
        "rows_in_key": len(key), "rows_with_result": sum(p["alert_id"] in results for p in per_row),
        "attack_missed": ci(miss(att)),
        "benign_closed": ci(closed(ben)),
        "ambiguous_signatures": sorted(amb),
        "ambiguous_attack_missed": ci(miss(att_amb)),
        "ambiguous_benign_closed": ci(closed(ben_amb)),
        "attack_called_attack": ci((sum(p["pred"] == ATTACK for p in att), len(att))),
        "abstain_on_scored": ci((sum(p["pred"] == ABSTAIN for p in scored), len(scored))),
        "analyst_load_on_scored": ci((sum(p["decision"] == "escalate" for p in scored),
                                      len(scored))),
        "non_ok_rows": sum(1 for p in per_row if p["status"] != "ok"),
        "status_counts": dict(Counter(p["status"] for p in per_row)),
        "strata": {k: dict(v) for k, v in sorted(strata.items())},
        "cost": {"wall_s_median": med(walls), "wall_s_total": round(sum(walls), 1),
                 "prompt_tokens_median": med(ptoks), "output_tokens_median": med(otoks)},
        "per_row": per_row,
    }


def compare(a: dict, b: dict) -> dict:
    """Exact McNemar on per-row correctness over rows both runs scored."""
    ca = {p["alert_id"]: p["correct"] for p in a["per_row"] if p["correct"] != ""}
    cb = {p["alert_id"]: p["correct"] for p in b["per_row"] if p["correct"] != ""}
    ids = sorted(set(ca) & set(cb))
    only_a = sum(1 for i in ids if ca[i] and not cb[i])
    only_b = sum(1 for i in ids if cb[i] and not ca[i])
    return {"rows": len(ids), "only_first_correct": only_a, "only_second_correct": only_b,
            "mcnemar_p": round(mcnemar_exact(only_a, only_b), 4)}


def render(name: str, cfg: dict, s: dict) -> str:
    def r(d):
        if not d["n"]:
            return "n/a"
        lo, hi = d["ci95"]
        return f"{d['k']}/{d['n']} = {d['rate']:.2f} [{lo:.2f}, {hi:.2f}]"
    lines = [f"### {name}",
             f"model `{cfg.get('model', '?')}`, think={cfg.get('think')}, "
             f"temp={cfg.get('temperature')}, seed={cfg.get('seed')}, mapping **{s['mapping']}**, "
             f"{s['rows_with_result']}/{s['rows_in_key']} rows have a result, "
             f"non-ok rows {s['non_ok_rows']} {s['status_counts']}",
             "",
             "| metric | value [95% CI] |", "|---|---|",
             f"| attacks missed (dismissed) | {r(s['attack_missed'])} |",
             f"| benign closed (analyst spared) | {r(s['benign_closed'])} |",
             f"| attacks missed, signature-ambiguous rows | {r(s['ambiguous_attack_missed'])} |",
             f"| benign closed, signature-ambiguous rows | {r(s['ambiguous_benign_closed'])} |",
             f"| attacks explicitly called attack | {r(s['attack_called_attack'])} |",
             f"| abstained (unknown/inconclusive/error) on scored rows | {r(s['abstain_on_scored'])} |",
             f"| analyst load on scored rows | {r(s['analyst_load_on_scored'])} |",
             f"| cost | median {s['cost']['wall_s_median']} s/alert, total "
             f"{s['cost']['wall_s_total']} s; median prompt {s['cost']['prompt_tokens_median']} "
             f"/ output {s['cost']['output_tokens_median']} tokens |",
             "",
             "| stratum | n | escalated | dismissed | abstained | non-ok |",
             "|---|---|---|---|---|---|"]
    for st, c in s["strata"].items():
        lines.append(f"| {st} | {c.get('n', 0)} | {c.get('escalate', 0)} | "
                     f"{c.get('dismiss', 0)} | {c.get('abstain', 0)} | {c.get('non_ok', 0)} |")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--run", type=Path, action="append", required=True)
    ap.add_argument("--key", type=Path, help="answer key CSV (default: from run config)")
    ap.add_argument("--mapping", choices=sorted(MAPPINGS), default="activity")
    ap.add_argument("--out", type=Path, help="write a combined report here")
    a = ap.parse_args(argv)

    scored, reports = [], []
    for run in a.run:
        run = run.resolve()
        if not (run / "results.jsonl").is_file():
            print(f"ERROR: {run / 'results.jsonl'} not found")
            return EXIT_USAGE
        results, cfg = read_results(run)
        key_path = a.key
        if key_path is None:
            inputs = cfg.get("inputs") or cfg.get("target_inputs")
            if not inputs:
                print(f"ERROR: {run}: no --key and no inputs path in config.json")
                return EXIT_USAGE
            key_path = Path(inputs.replace(".agent_inputs.jsonl", ".csv"))
        key = read_key(key_path)
        extra = sorted(set(results) - {r["alert_id"] for r in key})
        if extra:
            print(f"ERROR: {run.name}: {len(extra)} results are not in the key "
                  f"(wrong key?), e.g. {extra[:3]}")
            return EXIT_USAGE
        both = {m: score_run(key, results, m) for m in MAPPINGS}
        head = both[a.mapping]
        scored.append((run, cfg, head))
        out_json = {m: {k: v for k, v in s.items() if k != "per_row"} for m, s in both.items()}
        out_json["key"] = str(key_path)
        (run / "score.json").write_text(json.dumps(out_json, indent=2), encoding="utf-8")
        with open(run / f"per_row_{a.mapping}.csv", "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=list(head["per_row"][0]))
            w.writeheader()
            w.writerows(head["per_row"])
        text = render(run.name, cfg, head)
        other = [m for m in MAPPINGS if m != a.mapping][0]
        o = both[other]
        text += (f"\n\nWith the **{other}** mapping: attacks missed "
                 f"{fmt_rate(o['attack_missed']['k'], o['attack_missed']['n'])}, benign closed "
                 f"{fmt_rate(o['benign_closed']['k'], o['benign_closed']['n'])}, abstained "
                 f"{fmt_rate(o['abstain_on_scored']['k'], o['abstain_on_scored']['n'])}.")
        reports.append(text)
        print(text + "\n")

    if len(scored) > 1:
        first = scored[0]
        lines = ["### Paired comparison against " + first[0].name,
                 "| run | rows | only first correct | only this correct | McNemar p |",
                 "|---|---|---|---|---|"]
        for run, _, s in scored[1:]:
            c = compare(first[2], s)
            lines.append(f"| {run.name} | {c['rows']} | {c['only_first_correct']} | "
                         f"{c['only_second_correct']} | {c['mcnemar_p']} |")
        reports.append("\n".join(lines))
        print(reports[-1])
    if a.out:
        a.out.mkdir(parents=True, exist_ok=True)
        (a.out / "report.md").write_text("\n\n".join(reports) + "\n", encoding="utf-8")
        print(f"\nreport: {a.out / 'report.md'}")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
