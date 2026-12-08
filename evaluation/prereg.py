"""Pre-registration check for the held-out test: refuse to run if anything changed.

    python -m evaluation.prereg --check     (run_phase3.ps1 does this first)
    python -m evaluation.prereg --write     (only when creating a NEW pre-registration)

PREREGISTRATION.json lists the sha256 of every file that shapes a test result:
the prompts, runner, reviewer, scorer, baselines, retrieval code, test configs
and the frozen harrison eval-set files. --check recomputes them and exits 2 on
any difference, so a test result can only come from the registered code.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

FILES = [
    "investigate_local_v3.py",
    "triage/run_batch.py", "triage/challenge.py",
    "evaluation/common.py", "evaluation/score.py", "evaluation/baselines.py",
    "aisoc/logindex/bundle.py", "aisoc/logindex/store.py", "aisoc/logindex/lines.py",
    "aisoc/logindex/parsers.py", "aisoc/normalise.py",
    "configs/test_sp_gemma4-12b.json", "configs/test_ch_gemma4-12b.json",
    "configs/test_sp_qwen3.5-9b.json", "configs/test_ch_qwen3.5-9b.json",
    "outputs/evalset/evalset_harrison.agent_inputs.jsonl",
    "outputs/evalset/evalset_harrison.csv",
    "outputs/evalset/evalset_harrison.manifest.json",
    "outputs/evalset/evalset_russellmitchell.csv",       # fit data for signature_fit
]
REG = Path("PREREGISTRATION.json")


def sha(p: Path) -> str:
    # Hash with line endings normalised, so a CRLF checkout does not count as a change.
    data = p.read_bytes().replace(b"\r\n", b"\n")
    return hashlib.sha256(data).hexdigest()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--check", action="store_true")
    g.add_argument("--write", action="store_true")
    a = ap.parse_args(argv)
    missing = [f for f in FILES if not Path(f).is_file()]
    if missing:
        print("ERROR: missing files: " + ", ".join(missing))
        return 2
    now = {f: sha(Path(f)) for f in FILES}
    if a.write:
        if REG.exists():
            print(f"REFUSED: {REG} exists. A pre-registration is written once.")
            return 2
        REG.write_text(json.dumps({"written_utc": datetime.now(timezone.utc).isoformat(
            timespec="seconds"), "sha256_lf_normalised": now}, indent=2) + "\n",
            encoding="utf-8")
        print(f"wrote {REG}")
        return 0
    reg = json.loads(REG.read_text(encoding="utf-8"))["sha256_lf_normalised"]
    diff = [f for f in FILES if reg.get(f) != now[f]]
    if diff:
        print("PRE-REGISTRATION CHECK FAILED. Changed since registration:")
        for f in diff:
            print(f"   {f}")
        return 2
    print(f"pre-registration check passed: {len(FILES)} files unchanged since "
          f"{json.loads(REG.read_text(encoding='utf-8'))['written_utc']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
