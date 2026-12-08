"""Check that every file a registered result depends on is unchanged.

    python -m evaluation.prereg --check
    python -m evaluation.prereg --write preregistration/NEW.json FILE [FILE ...]

Each JSON in preregistration/ maps file paths to sha256 hashes. Line endings are
normalised first, so a CRLF checkout on Windows is not a change.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

REG_DIR = Path("preregistration")


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def check() -> int:
    regs = sorted(REG_DIR.glob("*.json"))
    if not regs:
        print(f"ERROR: no registration files in {REG_DIR}/")
        return 2
    ok = True
    for reg in regs:
        data = json.loads(reg.read_text(encoding="utf-8"))
        hashes = data["sha256_lf_normalised"]
        changed = [f for f, h in hashes.items() if not Path(f).is_file() or sha(Path(f)) != h]
        since = f" since {data['written_utc']}" if "written_utc" in data else ""
        if changed:
            ok = False
            print(f"FAILED {reg.name}: changed{since}: " + ", ".join(changed))
        else:
            print(f"ok     {reg.name}: {len(hashes)} files unchanged{since}")
    return 0 if ok else 2


def write(out: Path, files: list[str]) -> int:
    if out.exists():
        print(f"REFUSED: {out} exists. A registration is written once.")
        return 2
    missing = [f for f in files if not Path(f).is_file()]
    if missing:
        print("ERROR: missing files: " + ", ".join(missing))
        return 2
    record = {"written_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
              "sha256_lf_normalised": {f: sha(Path(f)) for f in files}}
    out.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {out} ({len(files)} files)")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="pre-registration hash check")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--check", action="store_true")
    g.add_argument("--write", type=Path, metavar="OUT")
    ap.add_argument("files", nargs="*")
    a = ap.parse_args(argv)
    if a.check:
        return check()
    if not a.files:
        ap.error("--write needs the files to register")
    return write(a.write, a.files)


if __name__ == "__main__":
    sys.exit(main())
