"""Read-only, parameterised queries over a built index. AGENT-SAFE.

These are the only ways the investigator can touch the logs. Every function
takes typed arguments and builds SQL with placeholders; nothing here accepts
SQL text from a caller (or from the model). Every search returns the total
number of matches as well as the rows it returned, so truncation is explicit,
and every search is bounded by an explicit time range.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from aisoc.logindex.lines import from_db, raw_hash, to_db
from aisoc.logindex.parsers import FileContext, kind_of, parse_event

MAX_IN = 200    # cap on values in one IN (...) list
SCHEMA_VERSION = 5


def utc(ts: float | None) -> str | None:
    if ts is None:
        return None
    return datetime.fromtimestamp(ts, timezone.utc).isoformat().replace("+00:00", "Z")


class LogStore:
    def __init__(self, path: Path):
        path = Path(path).resolve()
        if not path.is_file():
            raise FileNotFoundError(f"index not found: {path}")
        self.path = path
        self.db = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
        self.meta = {k: json.loads(v) for k, v in self.db.execute("SELECT key, value FROM meta")}
        v = self.meta.get("schema_version")
        if v != SCHEMA_VERSION:
            self.db.close()
            if v == 4:
                raise ValueError(
                    f"{path}: index schema 4 has no host_families table. Update it in place"
                    f" (no rebuild): python -m aisoc.logindex.migrate --scenario"
                    f" {self.meta.get('scenario')}")
            raise ValueError(f"{path}: index schema {v} is outdated;"
                             " rebuild with aisoc.logindex.build --overwrite")
        self._ver = {(h, f, s, c): (st, p, w) for h, f, s, c, st, p, w in self.db.execute(
            "SELECT host, family, source, copy, status, pairs, within_1s FROM ts_verification")}
        self._paths = {fid: (rel, fam) for fid, rel, fam in self.db.execute(
            "SELECT file_id, rel_path, family FROM source_files")}
        self._year = int(self.meta.get("syslog_year") or 1970)
        # (host, family) pairs present in events, written at build/migration time.
        # Reading them is a ~100-row table scan; deriving them from events was a
        # full scan of every row (minutes on the full scenario).
        self._fams: dict[str, list[str]] = {}
        self.host_family_rows: dict[tuple[str, str], tuple[int, int]] = {}
        for host, fam, n, fw in self.db.execute(
                "SELECT host, family, events, forwarded FROM host_families ORDER BY host, family"):
            self._fams.setdefault(host, []).append(fam)
            self.host_family_rows[(host, fam)] = (n, fw)

    def close(self) -> None:
        self.db.close()

    def _q(self, sql: str, params=()):
        """Every query goes through here: text parameters with non-UTF-8 bytes
        (surrogateescape) are passed as the same bytes the index stored."""
        return self.db.execute(sql, [to_db(p) if isinstance(p, str) else p for p in params])

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    # ------------------------------------------------------------ rows

    _COLS = ("e.event_id, e.file_id, e.line_no, e.host, e.family, e.ts, e.ts_method, e.raw,"
             " e.via_host, e.collector_ts, e.inner")

    def _event(self, row, around: float | None = None) -> dict:
        eid, fid, line, host, fam, ts, method, raw, via, cts, inner = row
        raw, inner = from_db(raw), from_db(inner)
        rel, file_fam = self._paths[fid]
        p = parse_event(kind_of(file_fam), raw, FileContext(self._year))
        d = {"ref": f"{rel}:{line}", "event_id": eid, "host": host, "family": fam,
             "ts": ts, "ts_utc": utc(ts), "ts_method": method,
             "entities": [{"type": t, "role": r, "value": v} for t, r, v in p.ents]}
        # A collector's copy (recorded on another host, or wrapping an original line):
        # show the original line when there is one; the full record stays at ref.
        d["text"] = inner if inner is not None else raw
        if via is not None or inner is not None:
            d["forwarded"] = {"collector_host": via or host, "collected_utc": utc(cts),
                              "wrapper": "Beats/Logstash JSON record; full record at ref"}
        if ts is None:
            lo, hi = self.neighbour_timestamps(fid, line)
            d["time"] = "unknown: no timestamp on this line"
            d["neighbouring_timestamps"] = {
                "previous_timestamped_line_utc": utc(lo), "next_timestamped_line_utc": utc(hi),
                "note": "times of the nearest timestamped lines in the same file. Context"
                        " only: file order usually follows time order, but buffered output"
                        " and several writers to one file can break that, so these are not"
                        " bounds on when this line was written."}
        if around is not None and ts is not None:
            d["dt_from_alert_s"] = round(ts - around, 3)
        d["_pos"] = (fid, line)
        return d

    def neighbour_timestamps(self, file_id: int, line_no: int
                             ) -> tuple[float | None, float | None]:
        """Times of the nearest timestamped lines before and after, in the same file.
        Observations, not bounds: an untimestamped line is never given a time, and
        nothing is excluded on the assumption that file order is time order."""
        lo = self._q("SELECT ts FROM events WHERE file_id=? AND line_no<? AND ts IS NOT NULL"
                     " ORDER BY line_no DESC LIMIT 1", (file_id, line_no)).fetchone()
        hi = self._q("SELECT ts FROM events WHERE file_id=? AND line_no>? AND ts IS NOT NULL"
                     " ORDER BY line_no LIMIT 1", (file_id, line_no)).fetchone()
        return (lo[0] if lo else None), (hi[0] if hi else None)

    def neighbours(self, file_id: int, line_no: int, before: int = 3, after: int = 15
                   ) -> list[dict]:
        """Untimestamped lines directly adjacent to a line in the same file (command
        output, continuation lines), up to the first timestamped line on each side.
        Adjacency is position only: it does not show the same process or incident."""
        rows = self._q(f"SELECT {self._COLS} FROM events e WHERE e.file_id=? AND"
                       f" e.line_no BETWEEN ? AND ? ORDER BY e.line_no",
                       (file_id, line_no - before, line_no + after)).fetchall()
        by_line = {r[2]: r for r in rows}
        out = []
        for step, rng in ((-1, range(line_no - 1, line_no - before - 1, -1)),
                          (1, range(line_no + 1, line_no + after + 1))):
            for ln in rng:
                r = by_line.get(ln)
                if r is None or r[5] is not None:     # file edge or a timestamped line
                    break
                ev = self._event(r)
                ev["position"] = ln - line_no
                out.append(ev)
        return sorted(out, key=lambda e: e["position"])

    def families_by_host(self) -> dict[str, list[str]]:
        """{host: [log families with indexed rows]}; forwarded records count under
        their source host and embedded line's family, as stored in events."""
        return self._fams

    def time_status(self, host: str, family: str | None, forwarded: bool = False) -> str:
        """'exact' | 'verified' | 'mismatch' | 'few_pairs' | 'no_pairs' |
        'consistent_with_aminer_only' for this host, family and copy."""
        if family is None:
            return "unknown"
        if kind_of(family) == "audit":
            return "exact"
        copy = "forwarded" if forwarded else "direct"
        st = self._ver.get((host, family, "wazuh", copy), ("no_pairs", 0, 0))[0]
        if st == "no_pairs":
            st = self._ver.get((host, family, "suricata_alert", copy), ("no_pairs", 0, 0))[0]
        if st in ("no_pairs", "few_pairs"):
            # No Wazuh evidence: AMiner agreement shows the detector read the same
            # time from the line, not that the zone assumption is right.
            r = self._ver.get((host, family, "aminer", copy))
            if r and r[1] >= 5 and r[2] / r[1] >= 0.99:
                return "consistent_with_aminer_only"
        return st

    # ------------------------------------------------------------ alerts

    def alert(self, alert_id: str) -> dict | None:
        r = self._q("SELECT json, raw_log FROM alerts WHERE alert_id=?",
                            (alert_id,)).fetchone()
        if not r:
            return None
        d = json.loads(r[0])
        d["raw_log"] = from_db(r[1])
        return d

    @staticmethod
    def _alert_conds(hosts=(), ips=(), users=()) -> tuple[list[str], list]:
        conds, params = [], []
        for col, vals in (("host", hosts), ("src_ip", ips), ("dst_ip", ips),
                          ("username", users)):
            vals = [v for v in vals if v][:MAX_IN]
            if vals:
                # COALESCE: a NULL column must count as "no match", also under NOT
                conds.append(f"COALESCE({col} IN ({','.join('?' * len(vals))}), 0)")
                params += vals
        return conds, params

    def related_alerts(self, t0: float, t1: float, hosts=(), ips=(), users=(),
                       exclude: str | None = None, around: float | None = None,
                       limit: int = 10, unless: dict | None = None
                       ) -> tuple[int, list[dict]]:
        """Alerts in [t0, t1] on any of `hosts`, or naming any of `ips`/`users`.
        `unless` ({hosts, ips, users}) drops alerts that also match those, so a
        weaker search can be counted apart from a stronger one. Each alert
        carries matched_on: which of host / ip / user it shares (the values are
        the alert's own fields)."""
        conds, params = self._alert_conds(hosts, ips, users)
        if not conds:
            return 0, []
        where = f"ts BETWEEN ? AND ? AND ({' OR '.join(conds)})"
        base = [t0, t1] + params
        if unless:
            uc, up = self._alert_conds(unless.get("hosts", ()), unless.get("ips", ()),
                                       unless.get("users", ()))
            if uc:
                where += f" AND NOT ({' OR '.join(uc)})"
                base += up
        if exclude:
            where += " AND alert_id != ?"
            base.append(exclude)
        total = self._q(f"SELECT COUNT(*) FROM alerts WHERE {where}", base).fetchone()[0]
        # ties (equal distance) broken by time, then stored order (= normalised order)
        order = "ABS(ts - ?), ts, rowid" if around is not None else "ts, rowid"
        rows = self._q(
            f"SELECT alert_id, source, ts, host, signature_id, signature, src_ip, dst_ip,"
            f" username FROM alerts WHERE {where} ORDER BY {order} LIMIT ?",
            base + ([around] if around is not None else []) + [limit]).fetchall()
        hs, ip_s, us = set(hosts), set(ips), set(users)
        out = []
        for a, s, ts, h, sid, sig, si, di, u in rows:
            si, di, u = from_db(si), from_db(di), from_db(u)
            why = (["host"] if h in hs else []) + (["ip"] if {si, di} & ip_s else []) + \
                  (["user"] if u in us else [])
            out.append({"alert_id": a, "source": s, "ts_utc": utc(ts), "host": h,
                        "signature_id": from_db(sid), "signature": from_db(sig), "src_ip": si,
                        "dst_ip": di, "username": u, "matched_on": why,
                        **({"dt_from_alert_s": round(ts - around, 3)}
                           if around is not None else {})})
        return total, out

    # ------------------------------------------------------------ events

    def find_exact(self, hosts, family: str | None, text: str, t0: float, t1: float,
                   around: float | None = None, limit: int = 5
                   ) -> tuple[int, list[dict], int]:
        """Occurrences, on any of `hosts`, of a line whose text equals `text`.

        Timestamped lines count when their time lies in [t0, t1]. Lines without a
        timestamp are never excluded on file order: they are all kept, ranked
        after timed ones by how close their neighbouring timestamps are to
        `around`, and marked as time unknown.

        The text may equal the event text (for a forwarded record: the embedded
        line) or the raw line (the wrapper itself, e.g. an alert on the collector's
        file). An OCCURRENCE is (time, n-th such line in its file): copies of the
        same occurrence in other files - a rotation overlap, or a collector's
        forwarded copy at the same time - are one occurrence (shown as also_at,
        direct copy preferred). A forwarded record at a different time is its own
        occurrence and is kept.
        -> (occurrences, events, duplicate_copies_folded)
        """
        hosts = [hosts] if isinstance(hosts, str) else [h for h in hosts if h]
        if not hosts:
            return 0, [], 0
        h = raw_hash(text)
        rows = []
        for r in self._q(f"SELECT {self._COLS} FROM events e WHERE e.host IN"
                         f" ({','.join('?' * len(hosts))}) AND e.msg_hash=?", (*hosts, h)):
            ev_text = from_db(r[10]) if r[10] is not None else from_db(r[7])
            if ev_text == text and (family is None or r[4] == family):
                rows.append(r)
        # an alert on the collector's own file quotes the wrapper line itself
        seen = {r[0] for r in rows}
        for r in self._q(f"SELECT {self._COLS} FROM events e WHERE e.wrap_hash=?", (h,)):
            if r[0] not in seen and from_db(r[7]) == text and (r[3] in hosts or r[8] in hosts) \
                    and (family is None or self._paths[r[1]][1] == family):
                rows.append(r)
        keep = [r for r in rows if r[5] is None or t0 <= r[5] <= t1]
        occ: dict = {}
        nth: dict = {}
        for r in sorted(keep, key=lambda r: (r[8] is not None, r[1], r[2])):
            if r[5] is None:
                k = ("pos", r[1], r[2])
            else:
                n = nth.get((r[1], r[5]), 0)
                nth[(r[1], r[5])] = n + 1
                k = ("ts", r[5], n)
            occ.setdefault(k, []).append(r)
        ref_t = around if around is not None else (t0 + t1) / 2

        def rank(g):
            r = g[0]
            if r[5] is not None:
                return (0, abs(r[5] - ref_t))
            lo, hi = self.neighbour_timestamps(r[1], r[2])
            d = [abs(x - ref_t) for x in (lo, hi) if x is not None]
            return (1, min(d) if d else 1e18)

        groups = sorted(occ.values(), key=rank)
        out = []
        for g in groups[:limit]:
            ev = self._event(g[0], around)
            if len(g) > 1:
                ev["also_at"] = [f"{self._paths[x[1]][0]}:{x[2]}" for x in g[1:]]
            out.append(ev)
        return len(occ), out, sum(len(g) - 1 for g in occ.values())

    def _vids(self, pivots) -> list[int | None]:
        out = []
        for p in pivots[:MAX_IN]:
            r = self._q("SELECT vid FROM ent_values WHERE etype=? AND value=?",
                        (p[0], p[1])).fetchone()
            out.append(r[0] if r else None)
        return out

    def by_entities(self, pivots, t0: float, t1: float, hosts: list[str] | None = None,
                    around: float | None = None, exclude_ids=(), limit: int = 40,
                    require_all: bool = False, exclude_families=(), unless_pivots=(),
                    unless_on_host: tuple | None = None) -> tuple[int, list[dict]]:
        """Events in [t0, t1] carrying ANY (or, with require_all, ALL) of the pivots.

        A pivot is (etype, value) or (etype, value, role): with a role, only
        entities in that role match (a DNS client, not the same IP as an answer).
        unless_pivots: drop events that also carry any of these (any role), so
        a weaker search is counted apart from a stronger one. unless_on_host =
        (host, pivots): the same, but only for events on that host (host-local
        identifiers such as a pid mean nothing on another machine).
        """
        vids = self._vids(pivots)
        if require_all and (not vids or None in vids):
            return 0, []
        conds, params = [], []
        for p, v in zip(pivots, vids):
            if v is None:
                continue
            if len(p) > 2 and p[2] is not None:
                conds.append("(x.vid=? AND x.role=?)")
                params += [v, p[2]]
            else:
                conds.append("x.vid=?")
                params.append(v)
        if not conds:
            return 0, []
        where = ["(" + " OR ".join(conds) + ")", "e.ts BETWEEN ? AND ?"]
        params += [t0, t1]
        if hosts:
            where.append(f"e.host IN ({','.join('?' * len(hosts))})")
            params += list(hosts)
        ex = list(exclude_ids)[:MAX_IN]
        if ex:
            where.append(f"e.event_id NOT IN ({','.join('?' * len(ex))})")
            params += ex
        xf = list(exclude_families)
        if xf:
            where.append(f"e.family NOT IN ({','.join('?' * len(xf))})")
            params += xf
        uv = [v for v in self._vids(list(unless_pivots)) if v is not None] if unless_pivots else []
        if uv:
            # correlated lookup on entities(vid, event_id): no scan of a common value
            where.append(f"NOT EXISTS (SELECT 1 FROM entities y WHERE y.event_id = e.event_id"
                         f" AND y.vid IN ({','.join('?' * len(uv))}))")
            params += uv
        if unless_on_host and unless_on_host[1]:
            lv = [v for v in self._vids(list(unless_on_host[1])) if v is not None]
            if lv:
                where.append(f"NOT (e.host = ? AND EXISTS (SELECT 1 FROM entities z WHERE"
                             f" z.event_id = e.event_id AND z.vid IN ({','.join('?' * len(lv))})))")
                params += [unless_on_host[0], *lv]
        w = " AND ".join(where)
        n_needed = len({v for v in vids if v is not None})
        having = f" HAVING COUNT(DISTINCT x.vid) = {n_needed}" if require_all else ""
        sub = (f"SELECT e.event_id FROM entities x JOIN events e ON e.event_id = x.event_id"
               f" WHERE {w} GROUP BY e.event_id{having}")
        total = self._q(f"SELECT COUNT(*) FROM ({sub})", params).fetchone()[0]
        order = "ABS(e.ts - ?)" if around is not None else "e.ts"
        rows = self._q(
            f"SELECT {self._COLS} FROM events e WHERE e.event_id IN ({sub})"
            f" ORDER BY {order} LIMIT ?",
            params + ([around] if around is not None else []) + [limit]).fetchall()
        return total, [self._event(r, around) for r in rows]

    def stats_families(self) -> list[str]:
        """Sensor statistics (counter tables): kept in the index, never shown as
        related activity."""
        return sorted({f for fams in self._fams.values() for f in fams
                       if kind_of(f) == "sensor_stats"} |
                      {fam for _, fam in self._paths.values() if kind_of(fam) == "sensor_stats"})

    def near(self, host: str, t0: float, t1: float, families: list[str] | None = None,
             around: float | None = None, exclude_ids=(), limit: int = 20
             ) -> tuple[int, list[dict]]:
        """Events on one host in [t0, t1], nearest first. Proximity only."""
        where = ["e.host=?", "e.ts BETWEEN ? AND ?"]
        params: list = [host, t0, t1]
        if families:
            where.append(f"e.family IN ({','.join('?' * len(families))})")
            params += list(families)
        ex = list(exclude_ids)[:MAX_IN]
        if ex:
            where.append(f"e.event_id NOT IN ({','.join('?' * len(ex))})")
            params += ex
        w = " AND ".join(where)
        total = self._q(f"SELECT COUNT(*) FROM events e WHERE {w}", params).fetchone()[0]
        order = "ABS(e.ts - ?)" if around is not None else "e.ts"
        rows = self._q(
            f"SELECT {self._COLS} FROM events e WHERE {w} ORDER BY {order} LIMIT ?",
            params + ([around] if around is not None else []) + [limit]).fetchall()
        return total, [self._event(r, around) for r in rows]
