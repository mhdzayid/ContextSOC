"""Build the defender-log index for one scenario (SQLite). AGENT-SAFE.

    python -m aisoc.logindex.build --scenario russellmitchell --plan
    python -m aisoc.logindex.build --scenario russellmitchell

WHAT IS READ
    data/ait_lds/<s>/gather/<host>/logs/**   only for hosts in the sanitised
                                             inventory data/context/<s>/assets.yaml
    data/ait_ads/<s>_wazuh.json, _aminer.json (alerts, via aisoc.normalise)
    Nothing else: not labels/, rules/, dataset.yaml, the raw servers.yaml, or
    any ground truth. Reported and NOT read: directories for hosts not in the
    inventory (the attacker), files outside <host>/logs/, paths escaping logs/,
    binary files, documents/archives/images (PDF etc., recognised by their
    leading bytes), anything under <host>/logs/downloads/ (files the simulated
    users downloaded), and testbed simulation logs (the user-simulation state
    machines, sm.log): those describe the generator, not the network.

FORWARDED RECORDS
    The monitoring host stores Beats records forwarded by Logstash as JSON
    (logstash/<host.name>/<date>-<dataset>.log, no filter). Such a line is the
    collector's copy of an event on ANOTHER host. It is indexed under the source
    host named in the record, with the embedded line's own time; the collector
    host and collection time (@timestamp) are kept in separate columns.

WHAT IS WRITTEN
    data/indexes/<s>.sqlite          events, entities, alerts, coverage, checks
    data/indexes/<s>.coverage.json   the same coverage and checks, readable
    Built as <name>.partial and renamed only when complete. An existing index
    is never replaced unless --overwrite (the old one is kept as .bak).

EVERY LINE IS KEPT
    Each line of each accepted file becomes one row with its raw text and
    1-based line number, whether or not a timestamp or entities parse. Per file
    the build checks rows == lines read. Timestamps that rely on an assumption
    (no year / no zone in the line) are compared, per host and log family, with
    Wazuh alerts that carry the same line, whose @timestamp is UTC.

HOST/FAMILY MAP (schema 5)
    host_families lists every (host, log family) present in events, with
    counts of all and of forwarded rows. It is computed from the events table
    itself (one sequential scan), so forwarded records appear under the source
    host and the family of their embedded line, exactly as they are stored.
    An index built with schema 4 gets it in place with aisoc.logindex.migrate.

Exit status: 0 built and all critical checks passed; 1 a critical check failed
(index kept as .failed for inspection); 2 usage error or refused overwrite.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import sqlite3
import statistics
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

import yaml

from aisoc.logindex.lines import (family, from_db, iter_raw, location_family,
                                  looks_binary, raw_hash, sha256_new, to_db)
from aisoc.logindex.parsers import (AUDIT_TS, FileContext, fast_key, kind_of, parse_event,
                                    pivots)
from aisoc.normalise import NormaliseError, alert_files, load_scenario

EXIT_OK, EXIT_FAILED, EXIT_USAGE = 0, 1, 2
SCHEMA_VERSION = 5

# Testbed generator output, not defender telemetry. Matched by name, and by
# content for anything that looks like a state-machine log under another name.
SIMULATION_NAMES = {"sm.log"}
SIMULATION_CONTENT = re.compile(rb'kyoushi|"(?:current_state|state machine)"|state machine"'
                                rb'|Created state machine|Executing transition', re.I)

SCHEMA = """
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE source_files(
    file_id INTEGER PRIMARY KEY, host TEXT, rel_path TEXT, family TEXT, kind TEXT,
    bytes INTEGER, sha256 TEXT, sha256_of TEXT, lines INTEGER, lines_with_ts INTEGER,
    ts_methods TEXT, entities INTEGER, ts_min REAL, ts_max REAL, year_rollover INTEGER,
    forwarded INTEGER, unresolved_source INTEGER);
CREATE TABLE events(
    event_id INTEGER PRIMARY KEY, file_id INTEGER, line_no INTEGER, host TEXT,
    family TEXT, ts REAL, ts_method TEXT, msg_hash INTEGER, raw TEXT,
    via_host TEXT, collector_ts REAL, inner TEXT, wrap_hash INTEGER);
CREATE TABLE ent_values(vid INTEGER PRIMARY KEY, etype TEXT, value TEXT);
CREATE TABLE entities(event_id INTEGER, vid INTEGER, role TEXT);
CREATE TABLE alerts(
    alert_id TEXT PRIMARY KEY, source TEXT, ts REAL, host TEXT, src_host TEXT, agent_ip TEXT,
    family TEXT, signature_id TEXT, signature TEXT, src_ip TEXT, dst_ip TEXT,
    username TEXT, raw_hash INTEGER, raw_log TEXT, json TEXT);
CREATE TABLE ts_verification(
    host TEXT, family TEXT, source TEXT, copy TEXT, pairs INTEGER, within_1s INTEGER,
    median_abs REAL, max_abs REAL, unmatched INTEGER, nonunique INTEGER, no_ts INTEGER,
    status TEXT, PRIMARY KEY(host, family, source, copy));
CREATE TABLE host_families(
    host TEXT, family TEXT, events INTEGER, forwarded INTEGER, PRIMARY KEY(host, family));
"""
INDEXES = """
CREATE INDEX ix_events_host_ts ON events(host, ts);
CREATE INDEX ix_events_host_hash ON events(host, msg_hash);
CREATE INDEX ix_events_file_line ON events(file_id, line_no);
CREATE INDEX ix_events_wrap ON events(wrap_hash);
CREATE UNIQUE INDEX ix_values ON ent_values(etype, value);
CREATE INDEX ix_entities_vid ON entities(vid, event_id);
CREATE INDEX ix_alerts_ts ON alerts(ts);
CREATE INDEX ix_alerts_host_ts ON alerts(host, ts);
CREATE INDEX ix_alerts_src ON alerts(src_ip);
CREATE INDEX ix_alerts_dst ON alerts(dst_ip);
CREATE INDEX ix_alerts_user ON alerts(username);
"""


def utc(ts: float | None) -> str | None:
    if ts is None:
        return None
    return datetime.fromtimestamp(ts, timezone.utc).isoformat().replace("+00:00", "Z")


def sha256_path(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ----------------------------------------------------------------- inventory

def load_inventory(assets_yaml: Path) -> tuple[dict, dict]:
    """Sanitised assets.yaml -> (hosts, ip -> host_key)."""
    data = yaml.safe_load(Path(assets_yaml).read_text(encoding="utf-8")) or {}
    if not isinstance(data, dict) or not data:
        raise ValueError(f"{assets_yaml}: no hosts")
    ip2host = {}
    for key, rec in data.items():
        rec = rec or {}
        ips = set(map(str, rec.get("ipv4_addresses") or []))
        if rec.get("default_ipv4_address"):
            ips.add(str(rec["default_ipv4_address"]))
        for ip in ips:
            ip2host[ip] = str(key)
    return {str(k): (v or {}) for k, v in data.items()}, ip2host


def hostname_map(hosts: dict) -> dict:
    """Host names as written inside log records -> inventory key."""
    out = {}
    for key, rec in hosts.items():
        for n in (key, rec.get("hostname"), *(rec.get("fqdns") or [])):
            if n:
                out[str(n).lower()] = key
                out[str(n).lower().split(".")[0]] = key
    return out


# Files a user or browser saved under logs/downloads/ are artifacts of the
# simulated activity (manuals, pages), not telemetry the host wrote.
DOWNLOAD_DIRS = {"downloads"}
# Document / archive / media formats, recognised by their leading bytes. A PDF's
# first kilobytes often contain no NUL byte, so the binary probe alone misses it.
DOCUMENT_MAGIC = ((b"%PDF-", "PDF document"), (b"PK\x03\x04", "ZIP/Office archive"),
                  (b"\x89PNG", "PNG image"), (b"\xff\xd8\xff", "JPEG image"),
                  (b"GIF8", "GIF image"), (b"\x1f\x8b", None))   # gzip: decompressed below
DOCUMENT_SUFFIXES = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".odt",
                     ".zip", ".png", ".jpg", ".jpeg", ".gif"}


def _document_kind(f: Path) -> str | None:
    """'PDF document' etc. if the file is a document/archive/image, else None."""
    if f.suffix.lower() in DOCUMENT_SUFFIXES:
        return f"{f.suffix.lower().lstrip('.')} file"
    try:
        opener = __import__("gzip").open if f.suffix == ".gz" else open
        with opener(f, "rb") as fh:
            head = fh.read(16)
    except (OSError, EOFError):
        return None
    for magic, name in DOCUMENT_MAGIC:
        if name and head.startswith(magic):
            return name
    return None


def _is_simulation(f: Path) -> bool:
    if f.name in SIMULATION_NAMES:
        return True
    try:
        opener = __import__("gzip").open if f.suffix == ".gz" else open
        with opener(f, "rb") as fh:
            return bool(SIMULATION_CONTENT.search(fh.read(16384)))
    except (OSError, EOFError):
        return False


def scan_gather(gather: Path, hosts: dict) -> tuple[list, list, int]:
    """-> (accepted [(host, path, rel_under_logs)], rejected [(rel, reason)], ignored)."""
    accepted, rejected, ignored = [], [], 0
    for d in sorted(gather.iterdir(), key=lambda p: p.name):
        if not d.is_dir():
            rejected.append((d.name, "not a host directory"))
            continue
        if d.name not in hosts:
            n = sum(1 for p in d.rglob("*") if p.is_file())
            rejected.append((d.name + "/", f"host not in sanitised inventory ({n} files not read)"))
            continue
        logs = d / "logs"
        ignored += sum(1 for p in d.rglob("*") if p.is_file() and logs not in p.parents)
        if not logs.is_dir():
            continue
        logs_real = logs.resolve()
        for f in sorted(logs.rglob("*")):
            if not f.is_file():
                continue
            rel = f.relative_to(logs).as_posix()
            where = f"{d.name}/logs/{rel}"
            doc = _document_kind(f)
            if not f.resolve().is_relative_to(logs_real):
                rejected.append((where, "path resolves outside logs/"))
            elif rel.split("/")[0] in DOWNLOAD_DIRS:
                rejected.append((where, "downloaded artifact under logs/downloads/, not"
                                        " telemetry (original left in place)"))
            elif doc:
                rejected.append((where, f"{doc}, not a line-based log"))
            elif looks_binary(f):
                rejected.append((where, "binary (not a line-based log)"))
            elif _is_simulation(f):
                rejected.append((where, "testbed simulation log (generator state machine),"
                                        " not defender telemetry"))
            else:
                accepted.append((d.name, f, rel))
    return accepted, rejected, ignored


def print_plan(accepted, rejected, ignored) -> None:
    by = defaultdict(lambda: [0, 0])
    for host, f, rel in accepted:
        k = (host, family(rel))
        by[k][0] += 1
        by[k][1] += f.stat().st_size
    print(f"\n{'host':<22} {'family':<42} {'files':>5} {'MB':>9}  kind")
    for (h, fam), (n, b) in sorted(by.items()):
        print(f"{h:<22} {fam:<42} {n:>5} {b / 1e6:>9.2f}  {kind_of(fam)}")
    tot = sum(v[1] for v in by.values())
    print(f"\naccepted files : {len(accepted)}   total {tot / 1e6:.1f} MB")
    print(f"ignored files  : {ignored} (outside <host>/logs/: configs, facts)")
    print(f"rejected       : {len(rejected)}")
    for rel, why in rejected:
        print(f"   {rel:<60} {why}")


# ----------------------------------------------------------------- build

def build(db: sqlite3.Connection, accepted, year: int, batch: int, hn2key: dict,
          log=print) -> list[dict]:
    db.executescript(SCHEMA)
    files = []
    eid = 0
    vids: dict = {}          # (etype, value) -> vid; each distinct value stored once
    new_vals: list = []
    t0 = time.time()

    def vid_of(et, v):
        k = (et, v)
        i = vids.get(k)
        if i is None:
            i = vids[k] = len(vids) + 1
            new_vals.append((i, et, to_db(v)))
        return i

    def flush(ev_rows, en_rows):
        db.executemany("INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", ev_rows)
        db.executemany("INSERT INTO entities VALUES (?,?,?)", en_rows)
        if new_vals:
            db.executemany("INSERT INTO ent_values VALUES (?,?,?)", new_vals)
            new_vals.clear()

    for fid, (host, path, rel) in enumerate(accepted, 1):
        fam = family(rel)
        kind = kind_of(fam)
        ctx = FileContext(year)
        dig = sha256_new()
        ev_rows, en_rows = [], []
        lines = with_ts = n_ent = fwd = unresolved = 0
        methods: Counter = Counter()
        tmin = tmax = None
        ft = time.time()
        for n, text in iter_raw(path, dig):
            eid += 1
            lines += 1
            p = parse_event(kind, text, ctx)
            ev_host, via = host, None
            if p.src_hostname:
                k = hn2key.get(p.src_hostname.lower()) or hn2key.get(
                    p.src_hostname.lower().split(".")[0])
                if k and k != host:
                    ev_host, via = k, host
                    fwd += 1
                elif not k:
                    unresolved += 1
            ev_fam = p.inner_family or fam
            ev_text = p.inner if p.inner is not None else text
            if p.ts is not None:
                with_ts += 1
                methods[p.method] += 1
                tmin = p.ts if tmin is None or p.ts < tmin else tmin
                tmax = p.ts if tmax is None or p.ts > tmax else tmax
            else:
                methods["none"] += 1
            ev_rows.append((eid, fid, n, ev_host, ev_fam, p.ts, p.method, raw_hash(ev_text),
                            to_db(text), via, p.collector_ts if via or p.inner else None,
                            to_db(p.inner), raw_hash(text) if p.inner is not None else None))
            piv = pivots(p.inner_kind or kind, p.ents)
            for et, role, v in piv:
                en_rows.append((eid, vid_of(et, v), role))
            n_ent += len(piv)
            if len(ev_rows) >= batch:
                flush(ev_rows, en_rows)
                ev_rows, en_rows = [], []
        if ev_rows or new_vals:
            flush(ev_rows, en_rows)
        rec = {"file_id": fid, "host": host, "rel_path": f"{host}/logs/{rel}", "family": fam,
               "kind": kind, "bytes": path.stat().st_size, "sha256": dig.hexdigest(),
               "sha256_of": "decompressed" if path.suffix == ".gz" else "file",
               "lines": lines, "lines_with_ts": with_ts, "ts_methods": dict(methods),
               "entities": n_ent, "ts_min": tmin, "ts_max": tmax,
               "year_rollover": int(ctx.rolled), "forwarded": fwd,
               "unresolved_source": unresolved}
        db.execute("INSERT INTO source_files VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                   (fid, host, rec["rel_path"], fam, kind, rec["bytes"], rec["sha256"],
                    rec["sha256_of"], lines, with_ts, json.dumps(dict(methods)), n_ent,
                    tmin, tmax, rec["year_rollover"], fwd, unresolved))
        files.append(rec)
        extra = f"  {fwd} forwarded" if fwd else ""
        log(f"   [{fid:>4}/{len(accepted)}] {rec['rel_path']:<70} {lines:>9} lines"
            f" {100 * with_ts / max(lines, 1):5.1f}% ts  {time.time() - ft:6.1f}s{extra}")
    db.commit()
    log(f"   lines indexed: {eid}   distinct entity values: {len(vids)}"
        f"   ({time.time() - t0:.1f}s)")
    return files


def source_host(log_source: str | None, collector: str | None, hn2key: dict) -> str | None:
    """Host where the logged event happened. For a collector's copy
    (/var/log/logstash/<host.name>/...) that is the named host, not the sensor
    that raised the alert; otherwise it is the sensor's own host."""
    fam = location_family(log_source)
    if fam and fam.startswith("logstash/"):
        parts = fam.split("|")[0].split("/")
        if len(parts) > 1:
            k = hn2key.get(parts[1].lower())
            if k:
                return k
    return collector


def insert_alerts(db: sqlite3.Connection, alerts, ip2host: dict, hn2key: dict) -> Counter:
    unknown = Counter()
    rows = []
    for a in alerts:
        host = ip2host.get(a.agent_ip or "")
        if host is None:
            unknown[a.agent_ip] += 1
        d = a.to_dict()
        d.pop("raw_log", None)        # stored once, in its own column
        rows.append((a.alert_id, a.source, a.timestamp, host,
                     source_host(a.log_source, host, hn2key), a.agent_ip,
                     location_family(a.log_source), to_db(a.signature_id), to_db(a.signature),
                     to_db(a.src_ip), to_db(a.dst_ip), to_db(a.username),
                     raw_hash(a.raw_log) if a.raw_log else None, to_db(a.raw_log),
                     json.dumps(d, default=str, separators=(",", ":"))))
    db.executemany("INSERT INTO alerts VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)
    db.commit()
    return unknown


# Alert sources whose timestamps are UTC and decide a verification status.
AUTHORITATIVE = ("wazuh", "suricata_alert")


def fill_host_families(db: sqlite3.Connection) -> list[tuple]:
    """(host, family, rows, forwarded rows) for every pair present in events.

    Taken from the events rows themselves, not from source_files: a forwarded
    record is stored under its source host and its embedded line's family,
    and a JSON line with a message field can carry another family. NOT INDEXED
    forces one sequential pass; walking the (host, msg_hash) index instead
    fetches every row out of order, which took minutes on 25 M rows.
    Does not commit: the caller decides (the migration runs it in a transaction).
    """
    rows = db.execute("SELECT host, family, COUNT(*), SUM(via_host IS NOT NULL)"
                      " FROM events NOT INDEXED GROUP BY host, family").fetchall()
    db.execute("DELETE FROM host_families")
    db.executemany("INSERT INTO host_families VALUES (?,?,?,?)", rows)
    return rows


def _event_text(raw, inner) -> str:
    return from_db(inner) if inner is not None else from_db(raw)


def verify_timestamps(db: sqlite3.Connection, min_pairs: int = 5) -> list[dict]:
    """Compare indexed line times with alerts that carry the same line.

    Per HOST and family: one host's clock agreeing says nothing about another's.
    Direct copies and forwarded copies are verified separately. Only lines
    whose text is unique among that host's copies are used, so a repeated line
    (cron sessions) cannot be paired with the wrong occurrence. Wazuh
    @timestamp is UTC and decides the status; AMiner pairs are information only.
    Does not commit: the caller decides (the migration runs it in a transaction).
    """
    stats = defaultdict(lambda: {"diffs": [], "unmatched": 0, "nonunique": 0, "no_ts": 0})
    cur = db.execute("SELECT alert_id, source, ts, COALESCE(src_host, host), family, raw_hash,"
                     " raw_log FROM alerts"
                     " WHERE raw_log IS NOT NULL AND host IS NOT NULL AND family IS NOT NULL"
                     " AND source IN ('wazuh','aminer')")
    for aid, src, ats, host, fam, h, raw in cur.fetchall():
        raw = from_db(raw)
        if kind_of(fam) == "audit":
            m = AUDIT_TS.search(raw)
            if not m:
                stats[(host, fam, src, "direct")]["unmatched"] += 1
                continue
            key = f"{m['sec']}.{m['ms']}:{m['serial']}"
            rows = db.execute(
                "SELECT DISTINCT e.ts, e.via_host IS NOT NULL FROM ent_values v"
                " JOIN entities x ON x.vid = v.vid JOIN events e ON e.event_id = x.event_id"
                " WHERE v.etype='audit_event' AND v.value=? AND e.host=?", (key, host)).fetchall()
            by_copy = defaultdict(set)
            for ts, fw in rows:
                by_copy["forwarded" if fw else "direct"].add(ts)
            groups = {c: [(t,) for t in v] for c, v in by_copy.items()}
        else:
            occ = defaultdict(set)
            nth: Counter = Counter()
            # two indexed lookups (an OR across the two hash columns would scan the table)
            cands = db.execute(
                "SELECT ts, raw, inner, family, via_host, file_id, line_no FROM events"
                " WHERE host=? AND msg_hash=? UNION SELECT ts, raw, inner, family, via_host,"
                " file_id, line_no FROM events WHERE wrap_hash=? AND host=?"
                " ORDER BY 6, 7", (host, h, h, host)).fetchall()
            for ts, r, inner, f, via, fid, _ln in cands:
                if (f == fam and _event_text(r, inner) == raw) or (
                        inner is not None and from_db(r) == raw):
                    # Occurrence identity = (time, n-th such line in its file): the same
                    # line at the same time in two files (rotation overlap) is ONE
                    # occurrence; two identical lines in one file are two.
                    k = (fid, ts)
                    occ["forwarded" if via else "direct"].add((ts, nth[k]))
                    nth[k] += 1
            groups = {c: [(t,) for t, _ in v] for c, v in occ.items()}
        if not groups:
            stats[(host, fam, src, "direct")]["unmatched"] += 1
            continue
        for copy, rows in groups.items():
            st = stats[(host, fam, src, copy)]
            if len(rows) > 1:
                st["nonunique"] += 1
            elif rows[0][0] is None:
                st["no_ts"] += 1
            else:
                st["diffs"].append(rows[0][0] - ats)
    # Suricata fast.log lines vs the Suricata alerts for the same signature and
    # connection on the same sensor: the alerts' time is UTC, so this checks the
    # fast.log no-zone assumption. See fastlog_pairs for how pairs are formed.
    for r in fastlog_pairs(db):
        st = stats[(r["host"], r["family"], "suricata_alert", "direct")]
        if r["status"] == "paired":
            st["diffs"].append(r["diff_s"])
        elif r["status"] == "nonunique":
            st["nonunique"] += 1
        elif r["status"] == "no_ts":
            st["no_ts"] += 1
        else:
            st["unmatched"] += 1
    out = []
    for (host, fam, src, copy), st in sorted(stats.items()):
        d = [abs(x) for x in st["diffs"]]
        within = sum(1 for x in d if x <= 1.0)
        if src not in AUTHORITATIVE:
            status = "info"
        elif len(d) >= min_pairs:
            status = "verified" if within / len(d) >= 0.99 else "mismatch"
        elif d:
            status = "few_pairs"
        else:
            status = "no_pairs"
        out.append({"host": host, "family": fam, "source": src, "copy": copy, "pairs": len(d),
                    "within_1s": within, "median_abs": statistics.median(d) if d else None,
                    "max_abs": max(d) if d else None, "unmatched": st["unmatched"],
                    "nonunique": st["nonunique"], "no_ts": st["no_ts"], "status": status})
    db.executemany("INSERT INTO ts_verification VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                   [(r["host"], r["family"], r["source"], r["copy"], r["pairs"], r["within_1s"],
                     r["median_abs"], r["max_abs"], r["unmatched"], r["nonunique"], r["no_ts"],
                     r["status"]) for r in out])
    return out


FRACTION_TOL_S = 0.002


def _same_fraction(a: float, b: float) -> bool:
    """Same sub-second part (to 2 ms, modulo one second). A time-zone or other
    whole-second offset leaves the fraction unchanged, so this test does not
    assume the zone it is used to check."""
    d = (a - b) % 1.0
    return min(d, 1.0 - d) < FRACTION_TOL_S


def _ms_bucket(t: float) -> int:
    return int((t % 1.0) * 1000) % 1000


def _by_fraction(items) -> dict:
    """{millisecond-of-second: [item, ...]} for items whose [0] is a time."""
    out: dict = defaultdict(list)
    for it in items:
        if it[0] is not None:
            out[_ms_bucket(it[0])].append(it)
    return out


def _same_fraction_items(index: dict, t: float) -> list:
    """Items of a _by_fraction index whose time has t's sub-second part (±2 ms,
    wrapping at the second): only the neighbouring buckets are examined, so a
    key that recurs thousands of times costs no more than one that does not."""
    b = _ms_bucket(t)
    return [it for k in range(b - 3, b + 4) for it in index.get(k % 1000, ())
            if _same_fraction(t, it[0])]


def fastlog_pairs(db: sqlite3.Connection):
    """Pair each fast.log line with the Suricata alert for the same packet.

    Suricata writes the same packet time to fast.log and to the eve.json alert.
    A pair needs the same sensor, signature id and connection (src, sport, dst,
    dport) AND the same sub-second part of the time, and it must be unique on
    BOTH sides: one alert time among the candidates, and one fast.log time for
    that key and fraction (a rotation copy at the same time is the same
    occurrence). Without the fraction test, a 5-tuple re-used on another day
    (fixed ports, port reuse) could pair a line with an alert days away;
    without the fast.log-side test, two lines could both pair with one alert.
    Proximity in time is NOT used: that would assume the zone being checked.
    Yields one dict per fast.log line with a parseable key; status is one of
    paired | nonunique | unmatched | fraction_differs | no_ts.
    """
    want: dict = defaultdict(list)
    for aid, ats, host, j in db.execute("SELECT alert_id, ts, host, json FROM alerts WHERE"
                                        " source='suricata' AND host IS NOT NULL"):
        d = json.loads(j)
        if d.get("signature_id") and d.get("src_ip") and d.get("src_port") is not None:
            want[(host, str(d["signature_id"]), d["src_ip"], int(d["src_port"]), d["dst_ip"],
                  int(d["dst_port"] or 0))].append((ats, aid))
    fast_files = [(fid, host, fam, rel) for fid, host, fam, kind, rel in db.execute(
        "SELECT file_id, host, family, kind, rel_path FROM source_files")
        if kind == "suricata_fast"]
    lines: dict = defaultdict(list)
    for fid, host, fam, rel in fast_files:
        for ln, ts, raw in db.execute("SELECT line_no, ts, raw FROM events WHERE file_id=?"
                                      " ORDER BY line_no", (fid,)):
            k = fast_key(from_db(raw))
            if k is not None:
                lines[(host, fam, k)].append((ts, f"{rel}:{ln}"))
    for (host, fam, k), occ in lines.items():
        cands = want.get((host, *k), [])
        cand_ix, occ_ix = _by_fraction(cands), _by_fraction(occ)
        for ts, ref in occ:
            r = {"host": host, "family": fam, "ref": ref, "key": list(k), "ts": ts,
                 "alert_candidates_same_key": len(cands)}
            if ts is None:
                r["status"] = "no_ts"
                yield r
                continue
            same = sorted(set(_same_fraction_items(cand_ix, ts)))
            twins = {t for t, _ in _same_fraction_items(occ_ix, ts)}
            if not cands:
                r["status"] = "unmatched"
            elif not same:
                r["status"] = "fraction_differs"
            elif len({a[0] for a in same}) > 1 or len(twins) > 1:
                r["status"] = "nonunique"
            else:
                ats, aid = same[0]      # one alert time (two ids at one time: same packet)
                r.update(status="paired", alert_id=aid, alert_ts=ats, diff_s=ts - ats)
            yield r


# ----------------------------------------------------------------- main

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--scenario", required=True)
    ap.add_argument("--lds-dir", type=Path, default=Path("data/ait_lds"))
    ap.add_argument("--context-dir", type=Path, default=Path("data/context"))
    ap.add_argument("--alerts-dir", type=Path, default=Path("data/ait_ads"))
    ap.add_argument("--out-dir", type=Path, default=Path("data/indexes"))
    ap.add_argument("--year", type=int, help="year for syslog lines without one "
                    "(default: the year of the alerts)")
    ap.add_argument("--plan", action="store_true", help="list what would be indexed, then stop")
    ap.add_argument("--overwrite", action="store_true")
    ap.add_argument("--batch", type=int, default=20000)
    a = ap.parse_args(argv)

    s = a.scenario
    gather = (a.lds_dir / s / "gather").resolve()
    assets = (a.context_dir / s / "assets.yaml").resolve()
    out = (a.out_dir / f"{s}.sqlite").resolve()
    cov = out.with_suffix(".coverage.json")
    print(f"gather    : {gather}\ninventory : {assets}\nalerts    : {a.alerts_dir.resolve()}"
          f"\nindex     : {out}")
    for p, what in ((gather, "gather directory"), (assets, "sanitised inventory (run aisoc.assets)")):
        if not p.exists():
            print(f"ERROR: {what} not found: {p}")
            return EXIT_USAGE
    hosts, ip2host = load_inventory(assets)
    accepted, rejected, ignored = scan_gather(gather, hosts)
    print(f"inventory hosts: {len(hosts)}")
    print_plan(accepted, rejected, ignored)
    if a.plan:
        return EXIT_OK
    if not accepted:
        print("ERROR: no log files accepted")
        return EXIT_USAGE
    if out.exists() and not a.overwrite:
        print(f"\nREFUSED: {out} exists. Pass --overwrite (old index kept as .bak).")
        return EXIT_USAGE

    try:
        alerts, rep = load_scenario(a.alerts_dir, s)
    except (FileNotFoundError, NormaliseError) as e:
        print(f"ERROR: alerts: {e}")
        return EXIT_USAGE
    years = {datetime.fromtimestamp(x.timestamp, timezone.utc).year for x in alerts}
    if a.year is None:
        if len(years) != 1:
            print(f"ERROR: alerts span years {sorted(years)}; pass --year")
            return EXIT_USAGE
        year = years.pop()
        print(f"\nsyslog year: {year} (from alert timestamps; override with --year)")
    else:
        year = a.year
        print(f"\nsyslog year: {year} (--year)")

    out.parent.mkdir(parents=True, exist_ok=True)
    partial = out.with_name(out.name + ".partial")
    if partial.exists():
        partial.unlink()
    t_start = time.time()
    db = sqlite3.connect(partial)
    db.executescript("PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF;"
                     " PRAGMA temp_store=MEMORY; PRAGMA cache_size=-200000;")
    print("\nINDEXING")
    files = build(db, accepted, year, a.batch, hostname_map(hosts))
    unknown = insert_alerts(db, alerts, ip2host, hostname_map(hosts))
    t_idx = time.time()
    db.executescript(INDEXES)
    print(f"   secondary indexes: {time.time() - t_idx:.1f}s")
    t_hf = time.time()
    fill_host_families(db)
    print(f"   host/family map: {time.time() - t_hf:.1f}s")
    ver = verify_timestamps(db)
    db.commit()

    # ------------------------------------------------------------ checks
    checks = []

    def check(name, ok, detail="", critical=True):
        checks.append({"check": name, "ok": bool(ok), "critical": critical, "detail": detail})

    n_events = db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    per_file = dict(db.execute("SELECT file_id, COUNT(*) FROM events GROUP BY file_id"))
    bad = [f["rel_path"] for f in files if per_file.get(f["file_id"], 0) != f["lines"]]
    check("every accepted file indexed", len(files) == len(accepted),
          f"{len(files)}/{len(accepted)}")
    check("rows == lines read, per file", not bad, f"{len(bad)} mismatched" if bad else
          f"{n_events} rows")
    check("total rows == sum of lines", n_events == sum(f["lines"] for f in files))
    hosts_idx = {r[0] for r in db.execute("SELECT DISTINCT host FROM events")}
    via_idx = {r[0] for r in db.execute("SELECT DISTINCT via_host FROM events"
                                        " WHERE via_host IS NOT NULL")}
    check("only inventory hosts indexed", (hosts_idx | via_idx) <= set(hosts),
          ", ".join(sorted(hosts_idx)))
    check("only <host>/logs/ paths indexed",
          all(f["rel_path"].split("/")[1] == "logs" for f in files))
    sim = [f["rel_path"] for f in files if Path(f["rel_path"]).name in SIMULATION_NAMES]
    check("no simulation logs indexed", not sim, ", ".join(sim))
    dl = [f["rel_path"] for f in files
          if f["rel_path"].split("/")[2:3] and f["rel_path"].split("/")[2] in DOWNLOAD_DIRS]
    check("no downloaded artifacts indexed", not dl, ", ".join(dl))
    n_alerts = db.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    check("all normalised alerts stored", n_alerts == len(alerts), f"{n_alerts}/{len(alerts)}")
    check("alerts from hosts not in inventory", not unknown,
          ", ".join(f"{k}:{v}" for k, v in unknown.items()), critical=False)
    unres = sum(f["unresolved_source"] for f in files)
    check("forwarded records name a known source host", not unres,
          f"{unres} record(s) kept under their collector host", critical=False)
    fam_cov = defaultdict(lambda: [0, 0])
    for f in files:
        fam_cov[f["family"]][0] += f["lines"]
        fam_cov[f["family"]][1] += f["lines_with_ts"]
    low = {k: v for k, v in fam_cov.items() if v[0] and v[1] / v[0] < 0.95}
    check("timestamp coverage >= 95% per family", not low,
          "; ".join(f"{k}: {100 * v[1] / v[0]:.1f}%" for k, v in sorted(low.items())),
          critical=False)
    mism = [v for v in ver if v["status"] == "mismatch"]
    check("assumed timestamps agree with Wazuh @timestamp", not mism,
          "; ".join(f"{v['host']} {v['family']} ({v['copy']}) {v['within_1s']}/{v['pairs']}"
                    for v in mism), critical=False)
    if any(f["year_rollover"] for f in files):
        check("no Dec->Jan rollover inside a file", False,
              ", ".join(f["rel_path"] for f in files if f["year_rollover"]), critical=False)

    wz, am = alert_files(a.alerts_dir, s)
    meta = {"schema_version": SCHEMA_VERSION, "scenario": s, "built_at": utc(time.time()),
            "syslog_year": year, "gather": str(gather), "inventory": str(assets),
            "inventory_sha256": sha256_path(assets),
            "alert_files_sha256": {wz.name: sha256_path(wz), am.name: sha256_path(am)},
            "inventory_hosts": sorted(hosts), "rejected": rejected, "ignored_files": ignored,
            "alert_report": {"output": rep.output, "by_source": rep.by_source}}
    db.executemany("INSERT INTO meta VALUES (?,?)",
                   [(k, json.dumps(v, default=str)) for k, v in meta.items()] +
                   [("checks", json.dumps(checks))])
    db.commit()
    db.close()
    elapsed = time.time() - t_start

    # ------------------------------------------------------------ report
    print("\nTIMESTAMP VERIFICATION (indexed line time - alert time, unique lines only)")
    print(f"   {'host':<18} {'family':<34} {'src':<6} {'copy':<9} {'pairs':>6} {'<=1s':>6}"
          f" {'median':>7} {'max':>8} {'unmatch':>7} {'nonuniq':>7}  status")
    for v in ver:
        med = f"{v['median_abs']:.3f}" if v["median_abs"] is not None else "-"
        mx = f"{v['max_abs']:.3f}" if v["max_abs"] is not None else "-"
        print(f"   {v['host']:<18} {v['family']:<34} {v['source']:<6} {v['copy']:<9}"
              f" {v['pairs']:>6} {v['within_1s']:>6} {med:>7} {mx:>8} {v['unmatched']:>7}"
              f" {v['nonunique']:>7}  {v['status']}")
    print("\nCOVERAGE BY FAMILY")
    for fam, (n, t) in sorted(fam_cov.items()):
        print(f"   {fam:<46} {n:>10} lines  {100 * t / max(n, 1):5.1f}% with timestamp")
    fw = sum(f["forwarded"] for f in files)
    if fw:
        print(f"   forwarded records indexed under their source host: {fw}")
    print("\nCHECKS")
    for c in checks:
        tag = "PASS" if c["ok"] else ("FAIL" if c["critical"] else "WARN")
        print(f"   [{tag}] {c['check']}" + (f" - {c['detail']}" if c["detail"] else ""))

    failed = [c for c in checks if c["critical"] and not c["ok"]]
    size = partial.stat().st_size
    summary = {**meta, "elapsed_s": round(elapsed, 1), "db_bytes": size,
               "events": n_events, "alerts": n_alerts, "files": files,
               "family_coverage": {k: {"lines": v[0], "with_ts": v[1]} for k, v in fam_cov.items()},
               "ts_verification": ver, "checks": checks,
               "status": "FAILED" if failed else "PASSED"}
    if failed:
        dead = out.with_name(out.name + ".failed")
        if dead.exists():
            dead.unlink()
        partial.replace(dead)
        cov.write_text(json.dumps(summary, indent=2, default=str), encoding="utf-8")
        print(f"\nFAILED: {len(failed)} critical check(s). Index kept for inspection: {dead}")
        return EXIT_FAILED
    if out.exists():
        bak = out.with_name(f"{out.name}.{datetime.now():%Y%m%d-%H%M%S}.bak")
        shutil.move(str(out), str(bak))
        print(f"previous index kept as {bak}")
    partial.replace(out)
    cov.write_text(json.dumps(summary, indent=2, default=str), encoding="utf-8")
    print(f"\nPASSED  {n_events} lines, {n_alerts} alerts, {size / 1e6:.1f} MB, {elapsed:.1f}s"
          f"\n   index    : {out}\n   coverage : {cov}")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
