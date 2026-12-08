"""Build an agent-inputs file from any alerts of a scenario, to triage your own picks.

    python -m triage.make_inputs --scenario russellmitchell --sample 20 --seed 7 --out my_inputs\\rm_sample20.agent_inputs.jsonl
    python -m triage.make_inputs --scenario russellmitchell --ids russellmitchell:wazuh:33187,russellmitchell:aminer:4040 --out my_inputs\\two.agent_inputs.jsonl
    python -m triage.make_inputs --scenario harrison --start 2022-02-08T08:30:00Z --end 2022-02-08T08:40:00Z --out my_inputs\\h_window.agent_inputs.jsonl

Then point a config's "inputs" at the file and run triage.run_batch. These runs
produce decisions, not scores: arbitrary alerts have no answer key. Scored results
come only from the frozen eval sets in outputs/evalset.

AGENT-SAFE: reads only the AIT-ADS alert files through aisoc.normalise (the same
normalised alerts the log index holds). Never reads ground truth or labels.

Filters combine (all given filters must match):
    --ids         comma-separated alert IDs, or @file with one ID per line
    --start/--end UTC time window (ISO 8601)
    --source      wazuh | suricata | aminer
    --signature   case-insensitive substring of the signature
    --sample N    then draw N at random (with --seed); otherwise all matches
    --max         refuse more than this many alerts (default 500), to avoid
                  starting a multi-hour run by accident (about 12 s per alert)
"""

from __future__ import annotations

import argparse
import json
import random
import sys
from datetime import datetime, timezone
from pathlib import Path

from aisoc.normalise import load_scenario

EXIT_OK, EXIT_USAGE = 0, 2


def parse_time(s: str) -> float:
    dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def read_ids(spec: str) -> list[str]:
    if spec.startswith("@"):
        text = Path(spec[1:]).read_text(encoding="utf-8")
        return [l.strip() for l in text.splitlines() if l.strip() and not l.startswith("#")]
    return [x.strip() for x in spec.split(",") if x.strip()]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--scenario", required=True)
    ap.add_argument("--alerts-dir", type=Path, default=Path("data/ait_ads"))
    ap.add_argument("--ids")
    ap.add_argument("--start")
    ap.add_argument("--end")
    ap.add_argument("--source", choices=["wazuh", "suricata", "aminer"])
    ap.add_argument("--signature")
    ap.add_argument("--sample", type=int)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--max", type=int, default=500)
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args(argv)

    if not a.out.name.endswith(".agent_inputs.jsonl"):
        print("ERROR: --out must end in .agent_inputs.jsonl")
        return EXIT_USAGE
    if "evalset" in a.out.resolve().parts:
        print("REFUSED: outputs/evalset holds the frozen eval sets; write elsewhere.")
        return EXIT_USAGE
    if a.out.exists():
        print(f"REFUSED: {a.out} exists; choose a new name.")
        return EXIT_USAGE

    try:
        alerts, _ = load_scenario(a.alerts_dir, a.scenario)
    except FileNotFoundError as e:
        print(f"ERROR: {e}")
        return EXIT_USAGE

    sel = alerts
    if a.ids:
        want = read_ids(a.ids)
        have = {x.alert_id for x in alerts}
        unknown = [i for i in want if i not in have]
        if unknown:
            print(f"ERROR: {len(unknown)} alert ID(s) not in {a.scenario}, e.g. {unknown[:3]}")
            return EXIT_USAGE
        keep = set(want)
        sel = [x for x in sel if x.alert_id in keep]
    if a.start:
        t0 = parse_time(a.start)
        sel = [x for x in sel if x.timestamp >= t0]
    if a.end:
        t1 = parse_time(a.end)
        sel = [x for x in sel if x.timestamp <= t1]
    if a.source:
        sel = [x for x in sel if x.source == a.source]
    if a.signature:
        needle = a.signature.lower()
        sel = [x for x in sel if needle in (x.signature or "").lower()]
    if a.sample is not None and a.sample < len(sel):
        sel = sorted(random.Random(a.seed).sample(sel, a.sample), key=lambda x: x.timestamp)

    if not sel:
        print("No alerts match these filters.")
        return EXIT_USAGE
    if len(sel) > a.max:
        print(f"REFUSED: {len(sel)} alerts match (about {len(sel) * 12 / 3600:.1f} h of GPU time). "
              f"Narrow the filters, use --sample, or raise --max.")
        return EXIT_USAGE

    a.out.parent.mkdir(parents=True, exist_ok=True)
    with open(a.out, "w", encoding="utf-8", newline="\n") as fh:
        for x in sel:
            fh.write(json.dumps({"alert_id": x.alert_id, "alert": x.to_dict()},
                                ensure_ascii=True) + "\n")
    print(f"wrote {len(sel)} alerts to {a.out} (about {len(sel) * 12 / 60:.0f} min to triage)")
    print("Next: copy configs/custom_example.json, set run_name and inputs, then\n"
          "      python -m triage.run_batch --config <your config>")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
