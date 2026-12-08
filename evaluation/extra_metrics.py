"""Additional metrics over finished runs: NPV, load, clustered intervals, cost, stability.

    python -m evaluation.extra_metrics --run A --run B --ref C --out reports\\extra_harrison
    python -m evaluation.extra_metrics --stability R1 R2 R3 --out reports\\stability

EVALUATOR-ONLY. Reads the same run folders and answer key as evaluation.score and
applies the same fixed decision rule (only an explicit benign judgement closes an
alert; everything else escalates). It does not change, replace or re-score the
registered evaluation.score output; it adds the measurements below.

PER RUN (scored attack and benign rows; unverified/inconclusive excluded unless stated)
    attacks missed       dismissed attacks / attacks, 95% Wilson and cluster bootstrap
    benign closed        dismissed benign / benign, 95% Wilson and cluster bootstrap
    NPV                  benign / all dismissed (how often a closure was safe), Wilson
    load                 escalated / all rows in the key, and / scored rows
    per 100 alerts       closures and attack closures per 100 alerts of this sample
    cost                 wall seconds per alert (median, p90, total), reviewer calls
CLUSTER BOOTSTRAP
    Alerts are resampled in whole signatures (all rows sharing a detector
    signature stay together), 10,000 resamples, fixed seed. Reported with the
    number of clusters and the largest cluster. With fewer than ~20 clusters the
    interval is rough. Wilson intervals are kept next to it because the bootstrap
    degenerates when a cluster structure has no errors at all.
PAIRED (--ref)
    The same resamples give an interval for (run - ref) on both rates.
STABILITY (--stability)
    Several runs of one configuration (re-runs or sampled seeds): per-run rates,
    their range, and the alerts whose decision differs across runs, split by label.
"""

from __future__ import annotations

import argparse
import json
import random
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

from .common import ATTACK, BENIGN, decision, predicted, read_key, read_results, wilson

EXIT_OK, EXIT_USAGE = 0, 2
N_BOOT, BOOT_SEED = 10_000, 20261208


def key_for(run: Path, explicit: Path | None) -> Path:
    if explicit:
        return explicit
    cfg = json.loads((run / "config.json").read_text(encoding="utf-8"))
    return Path((cfg.get("inputs") or "").replace(".agent_inputs.jsonl", ".csv"))


def decisions(key: list[dict], results: dict, mapping: str = "activity") -> dict[str, str]:
    return {r["alert_id"]: decision(predicted(results.get(r["alert_id"]), mapping)[0])
            for r in key}


def rates(rows: list[dict], dec: dict[str, str]) -> tuple[float | None, float | None]:
    att = [r for r in rows if r["eval_label"] == ATTACK]
    ben = [r for r in rows if r["eval_label"] == BENIGN]
    miss = sum(dec[r["alert_id"]] == "dismiss" for r in att) / len(att) if att else None
    clo = sum(dec[r["alert_id"]] == "dismiss" for r in ben) / len(ben) if ben else None
    return miss, clo


def cluster_resamples(scored: list[dict]) -> tuple[list[list[dict]], dict]:
    by = defaultdict(list)
    for r in scored:
        by[r["signature"]].append(r)
    sigs = sorted(by)
    rng = random.Random(BOOT_SEED)
    samples = [[x for s in (rng.choice(sigs) for _ in sigs) for x in by[s]]
               for _ in range(N_BOOT)]
    info = {"clusters": len(sigs), "largest_cluster": max(len(v) for v in by.values()),
            "largest_cluster_signature": max(by, key=lambda s: len(by[s]))}
    return samples, info


def pct(xs: list[float]) -> list[float] | None:
    xs = sorted(x for x in xs if x is not None)
    if len(xs) < 100:
        return None
    return [round(xs[int(0.025 * len(xs))], 3), round(xs[int(0.975 * len(xs)) - 1], 3)]


def wil(k: int, n: int) -> dict:
    w = wilson(k, n)
    return {"k": k, "n": n, "rate": round(k / n, 3) if n else None,
            "wilson95": [round(w[0], 3), round(w[1], 3)] if w else None}


def run_metrics(key, results, cfg, samples, dec_ref=None) -> dict:
    dec = decisions(key, results)
    scored = [r for r in key if r["scored"] == "yes" and r["eval_label"] in (ATTACK, BENIGN)]
    att = [r for r in scored if r["eval_label"] == ATTACK]
    ben = [r for r in scored if r["eval_label"] == BENIGN]
    dismissed = [r for r in scored if dec[r["alert_id"]] == "dismiss"]
    boot = [rates(s, dec) for s in samples]
    out = {
        "attacks_missed": {**wil(sum(dec[r["alert_id"]] == "dismiss" for r in att), len(att)),
                           "cluster95": pct([b[0] for b in boot])},
        "benign_closed": {**wil(sum(dec[r["alert_id"]] == "dismiss" for r in ben), len(ben)),
                          "cluster95": pct([b[1] for b in boot])},
        "npv": wil(sum(r["eval_label"] == BENIGN for r in dismissed), len(dismissed)),
        "closures_that_were_attacks": wil(sum(r["eval_label"] == ATTACK for r in dismissed),
                                          len(dismissed)),
        "load_all_rows": wil(sum(dec[r["alert_id"]] == "escalate" for r in key), len(key)),
        "load_scored_rows": wil(sum(dec[r["alert_id"]] == "escalate" for r in scored),
                                len(scored)),
        "per_100_alerts_all_rows": {
            "closed": round(100 * sum(dec[r["alert_id"]] == "dismiss" for r in key) / len(key), 1),
            "closed_attacks": round(100 * sum(dec[r["alert_id"]] == "dismiss" for r in att)
                                    / len(key), 1)},
    }
    walls = sorted(x["wall_s"] for x in results.values()
                   if isinstance(x.get("wall_s"), (int, float)) and x["wall_s"] > 0)
    out["cost"] = {
        "wall_s_median": round(statistics.median(walls), 1) if walls else None,
        "wall_s_p90": walls[max(0, int(0.9 * len(walls)) - 1)] if walls else None,
        "wall_min_total": round(sum(walls) / 60, 1) if walls else None,
        "reviewer_calls": sum(1 for x in results.values() if x.get("challenged")),
        "prompt_tokens_median": (statistics.median(
            [x["prompt_tokens"] for x in results.values() if isinstance(x.get("prompt_tokens"), int)])
            if any(isinstance(x.get("prompt_tokens"), int) for x in results.values()) else None),
    }
    if dec_ref is not None:
        diffs = []
        for s in samples:
            a, b = rates(s, dec), rates(s, dec_ref)
            diffs.append((None if a[0] is None or b[0] is None else a[0] - b[0],
                          None if a[1] is None or b[1] is None else a[1] - b[1]))
        m, c = rates(scored, dec), rates(scored, dec_ref)
        out["vs_ref"] = {"missed_diff": round(m[0] - c[0], 3),
                         "missed_diff_cluster95": pct([d[0] for d in diffs]),
                         "closed_diff": round(m[1] - c[1], 3),
                         "closed_diff_cluster95": pct([d[1] for d in diffs])}
    out["model"] = cfg.get("model")
    out["mode"] = cfg.get("mode")
    return out


def fmt(d: dict, boot: bool = True) -> str:
    if not d["n"]:
        return "n/a"
    s = f"{d['k']}/{d['n']} = {d['rate']:.2f} [{d['wilson95'][0]:.2f}, {d['wilson95'][1]:.2f}]"
    if boot and d.get("cluster95"):
        s += f" (clustered [{d['cluster95'][0]:.2f}, {d['cluster95'][1]:.2f}])"
    return s


def stability(key: list[dict], runs: list[tuple[str, dict]]) -> dict:
    decs = [(name, decisions(key, res)) for name, res in runs]
    scored = [r for r in key if r["scored"] == "yes" and r["eval_label"] in (ATTACK, BENIGN)]
    per_run = {name: dict(zip(("attacks_missed", "benign_closed"), rates(scored, d)))
               for name, d in decs}
    flips = [r for r in key if len({d[r["alert_id"]] for _, d in decs}) > 1]
    return {"runs": len(decs), "per_run": per_run,
            "attacks_missed_range": [min(v["attacks_missed"] for v in per_run.values()),
                                     max(v["attacks_missed"] for v in per_run.values())],
            "benign_closed_range": [min(v["benign_closed"] for v in per_run.values()),
                                    max(v["benign_closed"] for v in per_run.values())],
            "alerts_with_flips": len(flips), "alerts_total": len(key),
            "flips_by_label": dict(Counter(r["eval_label"] for r in flips)),
            "flipped_attacks": [r["alert_id"] for r in flips if r["eval_label"] == ATTACK],
            "attacks_missed_in_every_run": [
                r["alert_id"] for r in scored if r["eval_label"] == ATTACK
                and all(d[r["alert_id"]] == "dismiss" for _, d in decs)]}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--run", type=Path, action="append", default=[])
    ap.add_argument("--ref", type=Path, help="reference run for paired differences")
    ap.add_argument("--stability", type=Path, nargs="+", help="runs of one configuration")
    ap.add_argument("--key", type=Path)
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args(argv)
    if not a.run and not a.stability:
        print("ERROR: give --run and/or --stability")
        return EXIT_USAGE
    first = (a.run or a.stability)[0]
    key_path = key_for(first, a.key)
    if not key_path.is_file():
        print(f"ERROR: answer key not found: {key_path}")
        return EXIT_USAGE
    key = read_key(key_path)
    ids = {r["alert_id"] for r in key}
    scored = [r for r in key if r["scored"] == "yes" and r["eval_label"] in (ATTACK, BENIGN)]
    samples, cinfo = cluster_resamples(scored)
    report = {"key": str(key_path), "cluster_info": cinfo, "bootstrap": N_BOOT, "runs": {}}
    lines = [f"# Extra metrics ({key_path.name})", "",
             f"Clusters = detector signatures among scored rows: {cinfo['clusters']} "
             f"(largest: {cinfo['largest_cluster']} rows, `{cinfo['largest_cluster_signature']}`). "
             f"{N_BOOT} cluster-bootstrap resamples."
             + (" Fewer than 20 clusters: treat clustered intervals as rough."
                if cinfo["clusters"] < 20 else ""), ""]

    def load(run: Path):
        res, cfg = read_results(run)
        extra = set(res) - ids
        if extra:
            raise ValueError(f"{run.name}: results not in key, e.g. {sorted(extra)[:2]}")
        return res, cfg

    try:
        dec_ref = None
        if a.ref:
            ref_res, _ = load(a.ref)
            dec_ref = decisions(key, ref_res)
        if a.run:
            lines += ["| run | attacks missed | benign closed | NPV | load (all rows) | "
                      "per 100 alerts: closed (of which attacks) | s/alert median (p90) | reviewer calls |",
                      "|---|---|---|---|---|---|---|---|"]
            for run in a.run:
                res, cfg = load(run)
                m = run_metrics(key, res, cfg, samples, dec_ref)
                report["runs"][run.name] = m
                p = m["per_100_alerts_all_rows"]
                c = m["cost"]
                lines.append(f"| {run.name} | {fmt(m['attacks_missed'])} | {fmt(m['benign_closed'])} | "
                             f"{fmt(m['npv'], False)} | {m['load_all_rows']['rate']:.2f} | "
                             f"{p['closed']} ({p['closed_attacks']}) | "
                             f"{c['wall_s_median']} ({c['wall_s_p90']}) | {c['reviewer_calls']} |")
            if a.ref:
                lines += ["", f"Paired against `{a.ref.name}` (same cluster resamples):", "",
                          "| run | missed: difference [clustered 95%] | closed: difference [clustered 95%] |",
                          "|---|---|---|"]
                for name, m in report["runs"].items():
                    v = m["vs_ref"]
                    lines.append(f"| {name} | {v['missed_diff']:+.3f} {v['missed_diff_cluster95']} | "
                                 f"{v['closed_diff']:+.3f} {v['closed_diff_cluster95']} |")
        if a.stability:
            st = stability(key, [(r.name, load(r)[0]) for r in a.stability])
            report["stability"] = st
            lines += ["", "## Stability across runs of one configuration", "",
                      "| run | attacks missed | benign closed |", "|---|---|---|"]
            for name, v in st["per_run"].items():
                lines.append(f"| {name} | {v['attacks_missed']:.3f} | {v['benign_closed']:.3f} |")
            lines += ["", f"Alerts whose decision differs across the {st['runs']} runs: "
                      f"{st['alerts_with_flips']}/{st['alerts_total']} {st['flips_by_label']}. "
                      f"Attacks missed in every run: {len(st['attacks_missed_in_every_run'])}."]
    except ValueError as e:
        print(f"ERROR: {e}")
        return EXIT_USAGE

    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / "extra_metrics.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    (a.out / "extra_metrics.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    print(f"\nwritten: {a.out / 'extra_metrics.md'}")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
