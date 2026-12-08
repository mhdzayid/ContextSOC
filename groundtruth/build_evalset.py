"""Build the frozen evaluation set for one scenario, in two physically separate files.

    python -m groundtruth.build_evalset --scenario russellmitchell

EVALUATOR-ONLY SCRIPT. Writes, under --out-dir (default outputs\\evalset):
    evalset_<scenario>.csv                 EVALUATOR-ONLY answer key
    evalset_<scenario>.agent_inputs.jsonl  WHAT THE AGENT MAY SEE: the normalised
                                           alert, nothing derived from labels
    evalset_<scenario>.manifest.json       seed, inputs, counts, checks, diagnostics

UNIT OF EVALUATION: AN EVENT, NOT AN ALERT
    Several alerts often describe one event (Wazuh and AMiner on the same log
    line; query and response packets of one DNS flow). Scoring each copy would
    count one decision several times. Alerts are grouped into events:
        same host + identical raw log line, or
        same host + same Suricata flow_id + same signature id.
    One representative per event (earliest) is given to the agent; the event's
    size is kept as `multiplicity`.

STRATA - reported separately; never pool them into one headline accuracy
    attack_compromise          publisher-labelled, compromise-stage labels; all of
                               them unless the signature floods (> 100 events)
    attack_compromise_flood    sampled from flooding compromise signatures
    attack_recon               publisher-labelled scanning/foothold; sampled
    attack_attacker_host       unlabelled, unexamined source, but involves the
                               attacker host's IP; sampled (label from that rule)
    benign_examined_confusable unlabelled in an EXAMINED source, and its signature
                               also occurs on attack events (signature alone
                               cannot decide); sampled
    benign_examined_other      unlabelled in an examined source; sampled
    unverified_unexamined      source never examined by the labelling rules, so the
                               publisher established nothing about it. eval_label
                               'unverified', NOT benign, and scored = no. Kept so the
                               agent's behaviour on such alerts can be inspected and
                               so an analyst can adjudicate them via overrides.csv.
    adjudicated_*              analyst overrides from overrides.csv (all, scored)
    Excluded and counted: ambiguous, unmatched.

WHAT IS SCORED - two different questions, kept apart
    PRIMARY, eval_label: was the activity behind the alert attack-related?
        attack | benign | inconclusive  (scored = yes)   unverified (scored = no)
        The agent's four-way output maps onto it as
            malicious_true_positive -> attack
            benign_true_positive, false_positive -> benign
            inconclusive -> inconclusive
    SECONDARY, disposition: did the DETECTOR make a correct claim? (benign
        true positive vs false positive). Left EMPTY by this script for every
        row; only rows an analyst fills are scored on it. It is never inferred
        from eval_label.

SAMPLING: seeded (--seed), spread round-robin across signatures so one
signature cannot fill a stratum. Same inputs + same seed = same output.

DEV / TEST: russellmitchell defaults to role "dev" (prompt and pipeline
iteration allowed), harrison to "test" (held out: run once, do not tune on
it). Tuning prompts against the test scenario invalidates its numbers.

Relative paths resolve from the current working directory. Exit 0 passed,
1 a critical check failed, 2 missing inputs or refused overwrite.
"""

from __future__ import annotations

import argparse
import csv
import json
import random
import re
import sys
import time
from collections import Counter, defaultdict
from dataclasses import fields as dc_fields
from datetime import datetime
from pathlib import Path

from aisoc.normalise import Alert, NormaliseError, load_scenario, sort_key

from ._io import (EXIT_CHECK_FAILED, EXIT_OK, EXIT_USAGE, Checks, abspath, banner,
                  guard_outputs, sha256_file, write_json)

COMPROMISE_LABELS = frozenset({
    "escalate", "escalated_command", "escalated_sudo_command",
    "escalated_sudo_session", "attacker_change_user", "webshell_cmd",
    "webshell_upload", "crack_passwords", "dnsteal", "dnsteal-received",
    "dnsteal-dropped", "exfiltration-service",
})
COMPROMISE_FLOOD_EVENTS = 100
TARGETS = {
    "attack_compromise_flood": 10,
    "attack_recon": 12,
    "attack_attacker_host": 8,
    "benign_examined_confusable": 15,
    "benign_examined_other": 15,
    "unverified_unexamined": 15,
}
STRATUM_ORDER = ("attack_compromise", "attack_compromise_flood", "attack_recon",
                 "attack_attacker_host", "benign_examined_confusable",
                 "benign_examined_other", "unverified_unexamined",
                 "adjudicated_attack", "adjudicated_benign", "adjudicated_inconclusive")
LABEL_SOURCE = {
    "attack_compromise": "publisher", "attack_compromise_flood": "publisher",
    "attack_recon": "publisher", "attack_attacker_host": "attacker_ip_rule",
    "benign_examined_confusable": "publisher_convention_examined",
    "benign_examined_other": "publisher_convention_examined",
    "unverified_unexamined": "none_outside_label_coverage",
}
DEFAULT_ROLE = {"russellmitchell": "dev", "harrison": "test"}
AGENT_KEYS = {f.name for f in dc_fields(Alert)} | {"timestamp_utc"}


def _num(alert_id: str) -> int:
    try:
        return int(alert_id.rsplit(":", 1)[1])
    except ValueError:
        return -1


def final_label(e: dict) -> tuple[str, str]:
    """(eval_label, label_source) for a selected event. Single source of truth."""
    o = e.get("override")
    if o:
        return o["eval_label"], "analyst_override"
    st = e["stratum"]
    if st == "unverified_unexamined":
        return "unverified", LABEL_SOURCE[st]
    return ("attack" if st.startswith("attack") else "benign"), LABEL_SOURCE[st]


def event_key(a: Alert, host: str) -> tuple:
    """What counts as ONE event: one log line, or one network TRANSACTION.

    A flow can carry several DNS or HTTP transactions, so flow + signature is
    not enough: an external review reproduced two different DNS questions in one
    flow being merged, the agent shown one question and scored on the other's
    label. The transaction's own content (DNS question, HTTP request) is part of
    the key. Alerts with no transaction content (e.g. repeated TLS errors on one
    connection) stay grouped per flow and signature: splitting them by time
    would count one connection many times. Whatever the key, a group whose
    alerts disagree on status is excluded (see below), so a representative can
    never be scored on another alert's label.
    """
    if a.raw_log:
        return ("line", host, a.raw_log)
    x = a.extra or {}
    fid = x.get("flow_id")
    if fid is not None:
        tx = (x.get("dns_query"), x.get("http_method"), x.get("http_hostname"),
              x.get("http_url"))
        return ("flow", host, fid, a.signature_id, tx)
    return ("alert", a.alert_id)


def spread_sample(events: list[dict], n: int, rng: random.Random) -> list[dict]:
    """Round-robin across signatures (alphabetical), seeded order within each."""
    by_sig: dict[str, list[dict]] = defaultdict(list)
    for e in sorted(events, key=lambda e: (e["signature"], e["timestamp"], _num(e["rep_id"]))):
        by_sig[e["signature"]].append(e)
    for sig in by_sig:
        rng.shuffle(by_sig[sig])
    out, i = [], 0
    sigs = sorted(by_sig)
    while len(out) < n and any(i < len(by_sig[s]) for s in sigs):
        for s in sigs:
            if i < len(by_sig[s]) and len(out) < n:
                out.append(by_sig[s][i])
        i += 1
    return out


def load_overrides(path: Path, scen: str) -> tuple[dict, list[str]]:
    out, problems = {}, []
    if not path.is_file():
        return out, [f"overrides file not found: {path}"]
    with open(path, newline="", encoding="utf-8") as fh:
        for n, row in enumerate(csv.DictReader(fh), 2):
            aid = (row.get("alert_id") or "").strip()
            lab = (row.get("eval_label") or "").strip()
            if not aid:
                continue
            if lab not in ("attack", "benign", "inconclusive"):
                problems.append(f"{path.name}:{n}: eval_label {lab!r} not attack|benign|inconclusive")
                continue
            if not (row.get("reason") or "").strip() or not (row.get("evidence") or "").strip():
                problems.append(f"{path.name}:{n}: reason and evidence are required")
                continue
            if aid.split(":", 1)[0] == scen:
                out[aid] = {"eval_label": lab, "reason": row["reason"].strip(),
                            "evidence": row["evidence"].strip()}
    return out, problems


def build(args) -> int:
    t0 = time.time()
    scen = args.scenario
    role = args.role or DEFAULT_ROLE.get(scen, "dev")
    gt_csv = abspath(args.gt_dir) / f"groundtruth_{scen}.csv"
    gt_json = abspath(args.gt_dir) / f"groundtruth_{scen}.summary.json"
    alerts_dir, overrides = abspath(args.alerts_dir), abspath(args.overrides)
    out_dir = abspath(args.out_dir)
    o_csv = out_dir / f"evalset_{scen}.csv"
    o_in = out_dir / f"evalset_{scen}.agent_inputs.jsonl"
    o_man = out_dir / f"evalset_{scen}.manifest.json"

    banner(f"build_evalset  scenario={scen}  role={role}  seed={args.seed}")
    for k, v in (("ground truth", gt_csv), ("gt summary", gt_json), ("alerts dir", alerts_dir),
                 ("overrides", overrides), ("answer key (eval)", o_csv),
                 ("agent inputs", o_in), ("manifest", o_man)):
        print(f"   {k:18}: {v}")
    missing = [str(p) for p in (gt_csv, gt_json, overrides) if not p.is_file()]
    if missing:
        print("\nERROR: required input(s) missing:\n   " + "\n   ".join(missing))
        return EXIT_USAGE
    backups = guard_outputs([o_csv, o_in, o_man], args.overwrite)
    checks = Checks()

    # 1. inputs must be the PASSED ground truth that matches its own summary
    summ = json.loads(gt_json.read_text(encoding="utf-8"))
    checks.add("ground truth run PASSED", summ.get("result") == "PASSED", summ.get("result", "?"))
    checks.add("ground truth CSV unchanged since its run (sha256)",
               summ.get("output_csv_sha256") == sha256_file(gt_csv))
    with open(gt_csv, newline="", encoding="utf-8") as fh:
        gt = {r["alert_id"]: r for r in csv.DictReader(fh)}
    print(f"\n[1/4] ground truth: {len(gt)} alerts")
    try:
        alerts, rep = load_scenario(alerts_dir, scen)
    except (NormaliseError, FileNotFoundError) as e:
        print(f"FAIL: {e}")
        return EXIT_CHECK_FAILED
    gi = summ.get("inputs", {})
    from aisoc.normalise import alert_files
    wz_now, am_now = alert_files(alerts_dir, scen)
    same_alerts = (gi.get("wazuh_sha256") == sha256_file(wz_now)
                   and gi.get("aminer_sha256") == sha256_file(am_now))
    checks.add("alert files byte-identical to those the ground truth was built from "
               "(sha256)", same_alerts)
    if not same_alerts:
        checks.print()
        print("\nFAILED: the alert files changed since build_groundtruth ran. "
              "Rebuild the ground truth first.")
        return EXIT_CHECK_FAILED
    ids = {a.alert_id for a in alerts}
    checks.add("alert IDs identical in ground truth and normaliser (same version)",
               ids == set(gt), f"{len(ids ^ set(gt))} differ")
    if ids != set(gt):
        checks.print()
        print("\nFAILED: rebuild the ground truth with the current aisoc/normalise.py.")
        return EXIT_CHECK_FAILED

    # 2. events
    groups: dict[tuple, list[Alert]] = defaultdict(list)
    for a in alerts:
        groups[event_key(a, gt[a.alert_id]["host"])].append(a)
    events, mixed = [], 0
    for members in groups.values():
        members.sort(key=sort_key)
        sts = {gt[m.alert_id]["gt_status"] for m in members}
        # Members that disagree are NOT resolved by picking the strongest status:
        # the representative shown to the agent might carry a different label
        # from the one scored. Such an event is excluded and counted.
        mixed += len(sts) > 1
        status = next(iter(sts)) if len(sts) == 1 else "members_disagree"
        rep_a = members[0]
        labs = sorted({x for m in members for x in gt[m.alert_id]["labels"].split("|") if x})
        events.append({"rep_id": rep_a.alert_id, "members": [m.alert_id for m in members],
                       "status": status, "statuses": sorted(sts), "labels": labs,
                       "signature": rep_a.signature, "timestamp": rep_a.timestamp,
                       "alert": rep_a, "row": gt[rep_a.alert_id]})
    print(f"[2/4] {len(alerts)} alerts -> {len(events)} events "
          f"({mixed} events whose alerts disagree on status; excluded)")
    checks.add("events: every alert in exactly one event",
               sum(len(e["members"]) for e in events) == len(alerts))
    checks.add("events: member alerts agree on status (disagreeing events are excluded)",
               mixed == 0, f"{mixed} disagree",
               critical=False)

    # 3. overrides and strata
    ovr, problems = load_overrides(overrides, scen)
    checks.add("overrides file valid", not problems, "; ".join(problems[:3]))
    member_of = {m: e for e in events for m in e["members"]}
    unknown = [aid for aid in ovr if aid not in member_of]
    checks.add("every override refers to an existing alert", not unknown,
               ", ".join(unknown) + (" (merged as a duplicate? use the surviving ID)"
                                     if unknown else ""))
    for aid, o in ovr.items():
        e = member_of.get(aid)
        if e is not None:
            if e.get("override") and e["override"]["eval_label"] != o["eval_label"]:
                problems.append(f"conflicting overrides within one event ({aid})")
            e["override"] = dict(o, alert_id=aid)

    attack_sigs = {e["signature"] for e in events if e["status"] == "attack"}
    comp_sig_events = Counter(e["signature"] for e in events
                              if e["status"] == "attack" and set(e["labels"]) & COMPROMISE_LABELS)
    pools: dict[str, list[dict]] = defaultdict(list)
    excluded = Counter()
    for e in events:
        o = e.get("override")
        if o:
            pools["adjudicated_" + o["eval_label"]].append(e)
        elif e["status"] == "attack":
            if set(e["labels"]) & COMPROMISE_LABELS:
                flood = comp_sig_events[e["signature"]] > COMPROMISE_FLOOD_EVENTS
                pools["attack_compromise_flood" if flood else "attack_compromise"].append(e)
            else:
                pools["attack_recon"].append(e)
        elif e["status"] == "unlabelled_attacker_host":
            pools["attack_attacker_host"].append(e)
        elif e["status"] == "unlabelled_examined":
            pools["benign_examined_confusable" if e["signature"] in attack_sigs
                  else "benign_examined_other"].append(e)
        elif e["status"] == "unlabelled_unexamined":
            pools["unverified_unexamined"].append(e)
        else:
            excluded[e["status"]] += 1

    picked: list[dict] = []
    print("[3/4] strata                       pool events -> selected")
    for st in STRATUM_ORDER:
        pool = pools.get(st, [])
        if st == "attack_compromise" or st.startswith("adjudicated_"):
            sel = sorted(pool, key=lambda e: (e["timestamp"], _num(e["rep_id"])))
        else:
            sel = spread_sample(pool, TARGETS[st], random.Random(f"{args.seed}:{st}"))
        for e in sel:
            e["stratum"] = st
        picked += sel
        print(f"   {st:30} {len(pool):8d} -> {len(sel)}")
    if excluded:
        print(f"   excluded (not scorable): {dict(excluded)}")
    picked.sort(key=lambda e: (e["timestamp"], _num(e["rep_id"])))

    # 4. outputs
    print("[4/4] writing")
    out_dir.mkdir(parents=True, exist_ok=True)
    cols = ["alert_id", "stratum", "eval_label", "label_source", "gt_status", "labels",
            "multiplicity", "event_members", "source", "timestamp_utc", "signature",
            "host", "log_source", "examined_source", "attacker_ip_seen",
            "override_reason", "override_evidence", "scored", "disposition"]
    with open(o_csv, "w", newline="", encoding="utf-8", errors="backslashreplace") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        for e in picked:
            r, o, st = e["row"], e.get("override"), e["stratum"]
            label, lsrc = final_label(e)
            w.writerow({
                "alert_id": e["rep_id"], "stratum": st, "eval_label": label,
                "label_source": lsrc, "gt_status": e["status"], "labels": "|".join(e["labels"]),
                "multiplicity": len(e["members"]), "event_members": "|".join(e["members"]),
                "source": r["source"], "timestamp_utc": r["timestamp_utc"],
                "signature": r["signature"], "host": r["host"], "log_source": r["log_source"],
                "examined_source": r["examined_source"], "attacker_ip_seen": r["attacker_ip_seen"],
                "override_reason": o["reason"] if o else "",
                "override_evidence": o["evidence"] if o else "",
                "scored": "no" if label == "unverified" else "yes",
                "disposition": "",
            })
    with open(o_in, "w", newline="\n", encoding="utf-8", errors="backslashreplace") as fh:
        for e in picked:
            fh.write(json.dumps({"alert_id": e["rep_id"], "alert": e["alert"].to_dict()},
                                ensure_ascii=False, sort_keys=True) + "\n")

    # leakage checks on what the agent will see
    vocab = set(summ.get("labels", {}).get("vocabulary", {}))
    bad_keys, hits = [], Counter()
    word = {v: re.compile(rf"(?<![A-Za-z0-9_-]){re.escape(v)}(?![A-Za-z0-9_-])") for v in vocab}
    with open(o_in, encoding="utf-8") as fh:
        for line in fh:
            rec = json.loads(line)
            if set(rec) != {"alert_id", "alert"} or not set(rec["alert"]) <= AGENT_KEYS:
                bad_keys.append(rec.get("alert_id"))
            for v, rx in word.items():
                if rx.search(line):
                    hits[v] += 1
    checks.add("agent inputs carry only normalised alert fields (no labels, strata, refs)",
               not bad_keys, ", ".join(map(str, bad_keys[:5])))
    checks.add("agent inputs contain no publisher label names as whole words",
               not hits, ", ".join(f"{k} x{v}" for k, v in hits.most_common()), critical=False)
    with open(o_csv, encoding="utf-8") as fh:
        n_rows = sum(1 for _ in fh) - 1
    with open(o_in, encoding="utf-8") as fh:
        n_in = sum(1 for _ in fh)
    checks.add("answer key and agent inputs have the same rows", n_rows == n_in == len(picked),
               f"{n_rows} / {n_in} / {len(picked)}")
    checks.add("no event selected twice", len({e['rep_id'] for e in picked}) == len(picked))
    checks.add("override problems", not problems, "; ".join(problems[:3]))

    # shortcut diagnostics on the scored rows: how well does one visible feature
    # predict the label if you simply take each value's majority? (resubstitution)
    scored = [e for e in picked if final_label(e)[0] in ("attack", "benign")]
    y = [final_label(e)[0] for e in scored]
    feats = {
        "source": lambda e: e["alert"].source,
        "log_source": lambda e: e["alert"].log_source or "",
        "signature": lambda e: e["signature"],
        "has_raw_log_line": lambda e: bool(e["alert"].raw_log),
        "agent_ip (host)": lambda e: e["alert"].agent_ip or "",
    }
    diag = {}
    for name, f in feats.items():
        tab = defaultdict(Counter)
        for e, lab in zip(scored, y):
            tab[f(e)][lab] += 1
        acc = sum(max(c.values()) for c in tab.values()) / max(1, len(scored))
        diag[name] = round(acc, 3)
    maj = max(Counter(y).values()) / max(1, len(y))
    diag["majority_class_baseline"] = round(maj, 3)
    for name, acc in diag.items():
        if name != "majority_class_baseline":
            checks.add(f"in-sample shortcut diagnostic: '{name}' alone separates attack/benign "
                       f"at <= 0.90 (fitted on these same rows; not a test result)",
                       acc <= 0.90, f"{acc:.3f} (majority baseline {maj:.3f})", critical=False)

    checks.print()
    failed = checks.failed_critical
    strata_counts = Counter(e["stratum"] for e in picked)
    write_json(o_man, {
        "scenario": scen, "role": role, "seed": args.seed,
        "result": "FAILED" if failed else "PASSED",
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "runtime_s": round(time.time() - t0, 1),
        "inputs": {"groundtruth_csv": str(gt_csv), "groundtruth_sha256": sha256_file(gt_csv),
                   "overrides": str(overrides), "overrides_sha256": sha256_file(overrides),
                   "alerts_dir": str(alerts_dir)},
        "events_total": len(events), "pools": {k: len(v) for k, v in pools.items()},
        "excluded": dict(excluded), "targets": TARGETS,
        "strata": {s: strata_counts.get(s, 0) for s in STRATUM_ORDER},
        "labels": dict(Counter(final_label(e)[0] for e in picked)),
        "label_sources": dict(Counter(final_label(e)[1] for e in picked)),
        "scoring": {
            "primary": "eval_label: was the activity attack-related; rows with scored=yes",
            "agent_output_mapping": {"malicious_true_positive": "attack",
                                     "benign_true_positive": "benign",
                                     "false_positive": "benign",
                                     "inconclusive": "inconclusive"},
            "secondary": "disposition (detector correctness: benign_true_positive vs "
                         "false_positive); only rows an analyst has filled",
            "not_scored": "eval_label 'unverified' (outside the publisher's label coverage)",
            "report": "per stratum; never one pooled accuracy",
        },
        "in_sample_shortcut_diagnostics": {
            "meaning": "accuracy of predicting each value's majority label, fitted on these "
                       "same rows (resubstitution). Shows how separable the set is; it is "
                       "NOT a held-out baseline result.",
            "values": diag},
        "checks": checks.items,
        "outputs": {"answer_key": str(o_csv), "answer_key_sha256": sha256_file(o_csv),
                    "agent_inputs": str(o_in), "agent_inputs_sha256": sha256_file(o_in)},
        "backups": [str(b) for b in backups],
    })
    man = json.loads(o_man.read_text(encoding="utf-8"))
    print("\nRESULT")
    print(f"   {len(picked)} events selected  labels {man['labels']}")
    print(f"   in-sample shortcut diagnostics (fitted on these rows, not a test result): {diag}")
    print(f"   answer key   {o_csv}\n      sha256 {man['outputs']['answer_key_sha256']}")
    print(f"   agent inputs {o_in}\n      sha256 {man['outputs']['agent_inputs_sha256']}")
    print(f"   manifest     {o_man}")
    for b in backups:
        print(f"   previous output kept as {b}")
    if failed:
        print(f"\nFAILED: {len(failed)} critical check(s) failed - do not use this evaluation set.")
        return EXIT_CHECK_FAILED
    print(f"\nPASSED ({len(checks.warnings)} warning(s)). "
          f"Role '{role}': " + ("iterate freely." if role == "dev" else
                                "held-out test set - run once, do not tune on it."))
    print("These files are the frozen reference: do not edit them. Detector-correctness "
          "annotations go in a separate file (README: 'Annotating dispositions').")
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build the evaluation set for one scenario.")
    ap.add_argument("--scenario", required=True)
    ap.add_argument("--gt-dir", default="outputs/groundtruth")
    ap.add_argument("--alerts-dir", default="data/ait_ads")
    ap.add_argument("--overrides", default="groundtruth/overrides.csv")
    ap.add_argument("--out-dir", default="outputs/evalset")
    ap.add_argument("--seed", type=int, default=20261007)
    ap.add_argument("--role", choices=("dev", "test"), default=None)
    ap.add_argument("--overwrite", action="store_true")
    return build(ap.parse_args(argv))


if __name__ == "__main__":
    sys.exit(main())
