"""Update a schema-4 index to schema 5 in place (no rebuild). AGENT-SAFE.

    python -m aisoc.logindex.migrate --scenario russellmitchell
    python -m aisoc.logindex.migrate --scenario russellmitchell --dry-run

WHAT CHANGES (one transaction: all of it is applied, or nothing)
    1. Adds host_families: every (host, log family) present in events, with row
       and forwarded-row counts, from one sequential scan of events. Before,
       the bundle code derived this with SELECT DISTINCT over every row on
       first use (minutes on 25 M rows, charged to the first alert).
    2. Recomputes ts_verification with the corrected fast.log pairing
       (build.fastlog_pairs): same sub-second time and unique on both sides.
       Lines, alerts, entities and every other table are not modified.
    3. Records the migration in meta and sets schema_version = 5.

CHECKS BEFORE COMMIT
    host_families row counts sum to the indexed line count (source_files),
    forwarded counts sum to the forwarded count recorded per file, and every
    host is an inventory host. Any failure rolls back and leaves the index as
    it was. --dry-run does the same work and always rolls back.

Exit status: 0 migrated (or already schema 5); 1 a check failed (rolled back);
2 usage error.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

from aisoc.logindex.build import (SCHEMA_VERSION, fastlog_pairs, fill_host_families, utc,
                                  verify_timestamps)
from aisoc.logindex.lines import from_db
from aisoc.logindex.parsers import fast_key

EXIT_OK, EXIT_FAILED, EXIT_USAGE = 0, 1, 2
VER_COLS = ("host", "family", "source", "copy", "pairs", "within_1s", "median_abs", "max_abs",
            "unmatched", "nonunique", "no_ts", "status")


def _ver_rows(db) -> dict:
    return {r[:4]: dict(zip(VER_COLS, r)) for r in db.execute(
        f"SELECT {', '.join(VER_COLS)} FROM ts_verification")}


def old_fastlog_exceptions(db) -> list[dict]:
    """Replays the schema-4 fast.log pairing (5-tuple key, alert side unique only)
    and returns its pairs more than 1 s apart, so the cause of each can be seen
    next to the corrected pairing's verdict for the same line."""
    want: dict = defaultdict(list)
    for ats, host, j in db.execute("SELECT ts, host, json FROM alerts WHERE source='suricata'"
                                   " AND host IS NOT NULL"):
        d = json.loads(j)
        if d.get("signature_id") and d.get("src_ip") and d.get("src_port") is not None:
            want[(host, str(d["signature_id"]), d["src_ip"], int(d["src_port"]), d["dst_ip"],
                  int(d["dst_port"] or 0))].append(ats)
    out = []
    for fid, host, rel, kind in db.execute("SELECT file_id, host, rel_path, kind FROM source_files"):
        if kind != "suricata_fast":
            continue
        for ln, ts, raw in db.execute("SELECT line_no, ts, raw FROM events WHERE file_id=?",
                                      (fid,)).fetchall():
            k = fast_key(from_db(raw))
            c = want.get((host, *k)) if k else None
            if c and len(set(c)) == 1 and ts is not None and abs(ts - c[0]) > 1.0:
                out.append({"ref": f"{rel}:{ln}", "host": host, "key": list(k),
                            "old_diff_s": round(ts - c[0], 3)})
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--scenario", required=True)
    ap.add_argument("--index", type=Path)
    ap.add_argument("--dry-run", action="store_true", help="do everything, then roll back")
    a = ap.parse_args(argv)
    index = (a.index or Path("data/indexes") / f"{a.scenario}.sqlite").resolve()
    print(f"index : {index}")
    if not index.is_file():
        print(f"ERROR: not found: {index}")
        return EXIT_USAGE
    db = sqlite3.connect(index, isolation_level=None)     # explicit transaction below
    try:
        meta = {k: json.loads(v) for k, v in db.execute("SELECT key, value FROM meta")}
        v = meta.get("schema_version")
        if meta.get("scenario") != a.scenario:
            print(f"ERROR: index is for scenario {meta.get('scenario')!r}")
            return EXIT_USAGE
        if v == SCHEMA_VERSION:
            print(f"already schema {v}: nothing to do")
            return EXIT_OK
        if v != 4:
            print(f"ERROR: schema {v} cannot be migrated; rebuild with aisoc.logindex.build"
                  " --overwrite")
            return EXIT_USAGE
        t_start = time.time()
        db.execute("BEGIN IMMEDIATE")
        print("scanning events once (the long step; minutes on a full scenario) ...",
              flush=True)
        db.execute("CREATE TABLE IF NOT EXISTS host_families(host TEXT, family TEXT,"
                   " events INTEGER, forwarded INTEGER, PRIMARY KEY(host, family))")
        t0 = time.time()
        hf = fill_host_families(db)
        t_hf = time.time() - t0
        print(f"host/family map: {len(hf)} pairs from one sequential scan in {t_hf:.1f}s")

        old_exc = old_fastlog_exceptions(db)
        before = _ver_rows(db)
        t0 = time.time()
        db.execute("DELETE FROM ts_verification")
        verify_timestamps(db)
        after = _ver_rows(db)
        t_ver = time.time() - t0
        print(f"timestamp verification recomputed in {t_ver:.1f}s")

        # ---------------------------------------------------------- checks
        lines, fwd = db.execute("SELECT SUM(lines), SUM(forwarded) FROM source_files").fetchone()
        inv = set(meta.get("inventory_hosts") or [])
        problems = []
        if sum(r[2] for r in hf) != lines:
            problems.append(f"host_families rows {sum(r[2] for r in hf)} != indexed lines {lines}")
        if sum(r[3] for r in hf) != (fwd or 0):
            problems.append(f"forwarded rows {sum(r[3] for r in hf)} != per-file forwarded {fwd}")
        bad = sorted({r[0] for r in hf} - inv)
        if bad:
            problems.append(f"hosts not in the inventory: {bad}")
        changed = [(k, before.get(k), after.get(k)) for k in sorted(set(before) | set(after))
                   if before.get(k) != after.get(k)]
        if any(k[2] != "suricata_alert" for k, _, _ in changed):
            problems.append("verification changed for a non-fast.log source: "
                            + ", ".join(" ".join(k) for k, _, _ in changed
                                        if k[2] != "suricata_alert"))

        print("\nVERIFICATION ROWS CHANGED (fast.log vs Suricata alerts only)")
        if not changed:
            print("   none")
        for k, b, n in changed:
            def fmt(r):
                return ("absent" if r is None else
                        f"pairs {r['pairs']} <=1s {r['within_1s']} max {r['max_abs']}"
                        f" unmatched {r['unmatched']} nonunique {r['nonunique']} {r['status']}")
            print(f"   {k[0]} {k[1]}\n      before: {fmt(b)}\n      after : {fmt(n)}")
        verdict = {r["ref"]: r for r in fastlog_pairs(db)}
        print(f"\nOLD PAIRING: {len(old_exc)} pair(s) more than 1 s apart; corrected verdict:")
        reasons = Counter()
        for e in old_exc:
            r = verdict.get(e["ref"], {})
            reasons[r.get("status", "?")] += 1
            print(f"   {e['ref']:<55} old diff {e['old_diff_s']:>12} s -> {r.get('status')}"
                  + (f" (diff {r['diff_s']:.3f} s)" if r.get("status") == "paired" else ""))
        if old_exc:
            print("   summary: " + ", ".join(f"{k} {v}" for k, v in reasons.items()))
        still = [r for r in verdict.values() if r["status"] == "paired" and abs(r["diff_s"]) > 1]
        print(f"corrected pairing: {len(still)} pair(s) still more than 1 s apart")
        for r in still[:20]:
            print(f"   {r['ref']} diff {r['diff_s']:.3f} s alert {r['alert_id']}")

        # update the build-time timestamp check to the recomputed verification
        checks = meta.get("checks") or []
        mism = [r for r in after.values() if r["status"] == "mismatch"]
        for c in checks:
            if c.get("check") == "assumed timestamps agree with Wazuh @timestamp":
                c.update(ok=not mism, detail="; ".join(
                    [f"{r['host']} {r['family']} ({r['copy']}) {r['within_1s']}/{r['pairs']}"
                     for r in mism] + ["recomputed by the schema-5 migration"]))
        record = {"from": 4, "to": SCHEMA_VERSION, "at": utc(time.time()),
                  "host_families": len(hf), "verification_rows_changed": len(changed),
                  "seconds": round(time.time() - t_start, 1),
                  "changes": ["host_families table", "fast.log pairing: same sub-second time,"
                              " unique on both sides"]}
        migrations = (meta.get("migrations") or []) + [record]
        for k, val in (("schema_version", SCHEMA_VERSION), ("checks", checks),
                       ("migrations", migrations)):
            db.execute("INSERT OR REPLACE INTO meta VALUES (?,?)", (k, json.dumps(val)))

        if problems:
            db.execute("ROLLBACK")
            print("\nFAILED (rolled back, index unchanged):\n   " + "\n   ".join(problems))
            return EXIT_FAILED
        if a.dry_run:
            db.execute("ROLLBACK")
            print("\nDRY RUN: all checks passed; rolled back, index unchanged")
            return EXIT_OK
        db.execute("COMMIT")
        print(f"\nMIGRATED to schema {SCHEMA_VERSION} in {time.time() - t_start:.1f}s")
        return EXIT_OK
    except sqlite3.OperationalError as e:
        if db.in_transaction:
            db.execute("ROLLBACK")
        if "locked" not in str(e):
            print("ERROR: rolled back, index unchanged")
            raise
        print(f"ERROR: cannot lock the index for writing ({e}); index unchanged. Close any"
              " program that has it open (a bundle run, a DB browser) and run this again.")
        return EXIT_USAGE
    except BaseException:
        if db.in_transaction:
            db.execute("ROLLBACK")
            print("ERROR: rolled back, index unchanged")
        raise
    finally:
        db.close()


if __name__ == "__main__":
    sys.exit(main())
