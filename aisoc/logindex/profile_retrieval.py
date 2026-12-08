"""Time index startup and each retrieval step, read-only. AGENT-SAFE.

    python -m aisoc.logindex.profile_retrieval --scenario russellmitchell --legacy-scan
    python -m aisoc.logindex.profile_retrieval --scenario russellmitchell --alert-ids A,B,C

Opens the index with mode=ro: nothing is written. Prints
  * the query plan of the old first-use lookup (SELECT DISTINCT host, family
    FROM events) and, with --legacy-scan, its measured time (minutes on a
    full scenario: that is the point of measuring it);
  * on a schema-5 index: startup steps (open + host/family map, inventory
    hash, inventory load) and, per alert, the total bundle time and the time
    inside each LogStore method (inclusive; nested calls such as
    neighbour_timestamps inside find_exact are also counted on their own).
"""

from __future__ import annotations

import argparse
import functools
import hashlib
import sqlite3
import sys
import time
from collections import defaultdict
from pathlib import Path

LEGACY = "SELECT DISTINCT host, family FROM events"
METHODS = ("find_exact", "by_entities", "related_alerts", "neighbours", "neighbour_timestamps",
           "near", "time_status", "families_by_host", "stats_families", "alert")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--scenario", required=True)
    ap.add_argument("--index", type=Path)
    ap.add_argument("--context-dir", type=Path, default=Path("data/context"))
    ap.add_argument("--alert-ids", default="", help="comma-separated alert ids to profile")
    ap.add_argument("--legacy-scan", action="store_true",
                    help="also time the old SELECT DISTINCT (slow on a full index)")
    a = ap.parse_args(argv)
    s = a.scenario
    index = (a.index or Path("data/indexes") / f"{s}.sqlite").resolve()
    if not index.is_file():
        print(f"ERROR: not found: {index}")
        return 2
    db = sqlite3.connect(index.as_uri() + "?mode=ro", uri=True)
    try:
        ver = db.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()[0]
        lines = db.execute("SELECT SUM(lines) FROM source_files").fetchone()[0]
        print(f"index {index}\n   {index.stat().st_size / 1e9:.2f} GB, schema {ver},"
              f" {lines} indexed lines")
        print(f"\nold first-use lookup: {LEGACY}")
        for r in db.execute("EXPLAIN QUERY PLAN " + LEGACY):
            print(f"   plan: {r[3]}")
        if a.legacy_scan:
            t0 = time.perf_counter()
            n = len(db.execute(LEGACY).fetchall())
            print(f"   measured: {n} pairs in {time.perf_counter() - t0:.1f}s")
        has_hf = db.execute("SELECT 1 FROM sqlite_master WHERE name='host_families'").fetchone()
        if has_hf:
            q = "SELECT host, family, events, forwarded FROM host_families"
            for r in db.execute("EXPLAIN QUERY PLAN " + q):
                print(f"new lookup plan: {r[3]}")
            t0 = time.perf_counter()
            n = len(db.execute(q).fetchall())
            print(f"   measured: {n} pairs in {time.perf_counter() - t0:.4f}s")
    finally:
        db.close()
    if ver != "5":
        print("\nschema is not 5: run python -m aisoc.logindex.migrate first to profile bundles")
        return 0

    from aisoc.logindex import bundle
    from aisoc.logindex.build import load_inventory
    from aisoc.logindex.store import LogStore

    assets = (a.context_dir / s / "assets.yaml").resolve()
    print("\nSTARTUP (s)")
    t0 = time.perf_counter()
    store = LogStore(index)
    print(f"   open index + host/family map  {time.perf_counter() - t0:.3f}")
    with store:
        t0 = time.perf_counter()
        h = hashlib.sha256(assets.read_bytes()).hexdigest()
        print(f"   inventory hash                {time.perf_counter() - t0:.3f}"
              + ("" if h == store.meta.get("inventory_sha256") else
                 "   WARNING: inventory differs from the one the index was built with"))
        t0 = time.perf_counter()
        inv, ip2host = load_inventory(assets)
        print(f"   load inventory                {time.perf_counter() - t0:.3f}")
        spent: dict = defaultdict(float)
        calls: dict = defaultdict(int)
        for name in METHODS:
            fn = getattr(store, name)

            @functools.wraps(fn)
            def timed(*args, _fn=fn, _name=name, **kw):
                t = time.perf_counter()
                try:
                    return _fn(*args, **kw)
                finally:
                    spent[_name] += time.perf_counter() - t
                    calls[_name] += 1
            setattr(store, name, timed)
        ids = [x.strip() for x in a.alert_ids.split(",") if x.strip()]
        if not ids:
            print("\n(no --alert-ids: startup only)")
        for aid in ids:
            spent.clear()
            calls.clear()
            al = store.alert(aid)
            if al is None:
                print(f"\n{aid}: not in the index")
                continue
            spent.clear()
            calls.clear()
            t0 = time.perf_counter()
            b = bundle.build_bundle(store, inv, ip2host, al)
            total = time.perf_counter() - t0
            print(f"\n{aid}  total {total:.3f}s  trigger {b['trigger']['status']}"
                  f"  ~{b['budget']['est_tokens']} tokens (estimate)")
            for name, sec in sorted(spent.items(), key=lambda x: -x[1]):
                print(f"   {name:<22} {sec:8.3f}s  {calls[name]:>4} call(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
