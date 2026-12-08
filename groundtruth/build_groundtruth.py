"""Map every normalised alert to the publisher's line-level labels.

    python -m groundtruth.build_groundtruth --scenario russellmitchell

EVALUATOR-ONLY. Reads labels and labelling rules. Its outputs must never be
given to the SOC agent or placed in its retrieval corpus.

INPUTS (relative paths resolve from the current working directory)
    --alerts-dir  data\\ait_ads              <scenario>_wazuh.json, <scenario>_aminer.json
    --lds-dir     data\\ait_lds              <scenario>\\{labels,gather,rules,processing\\config\\servers.yaml}
OUTPUTS
    --out-dir     outputs\\groundtruth       groundtruth_<scenario>.csv
                                            groundtruth_<scenario>.summary.json

WHAT "LABEL" MEANS HERE - read before using any count
    The publisher labels individual log lines and states that events with no
    label "can be considered to be labeled as normal". Inspecting the
    publisher's own labelling rules (rules\\*.yaml) shows two limits:
      1. The rules examined only eight (host, log) sources - exactly the eight
         label files. Mail, syslog, other hosts and all network-IDS output were
         never examined. "Normal" there means "never looked at".
      2. Inside examined sources the rules match enumerated attacker actions.
         An unlisted action is left unlabelled: the reverse-shell request is
         absent from the web-shell rule's 28 (russellmitchell) / 10
         (harrison) enumerated payloads, so it is unlabelled.
    So "no label" is never collapsed into "benign". Each alert gets one status:

      attack                    matched line(s), all carry publisher labels
      unlabelled_examined       matched in an examined source; no label. Normal by
                                the publisher's convention (known gap: point 2)
      unlabelled_unexamined     source never examined by any labelling rule
      unlabelled_attacker_host  as above, but the alert involves the attacker
                                host's own IP - attack traffic outside label coverage
      ambiguous                 identical text on several lines, labels disagree
      unmatched                 should be findable in an examined source, is not

MAPPING
    audit_event_id    Wazuh joins all records of one audit event into one
                      full_log, so an audit alert that matches no single line
                      is mapped by its event id msg=audit(<time>:<serial>).
    exact_line_text   the alert's raw log line (Wazuh full_log, AMiner
                      RawLogData[0]) is matched EXACTLY against gather logs of
                      the SAME host (agent IP -> inventory) and the SAME log
                      family (location -> rotations of that log). No fuzzy or
                      cross-host fallback: a miss is reported, not guessed.
    dns_client_leg / dns_forwarded_leg
                      Suricata eve records carry no log line. DNS alerts are
                      mapped to the examined resolver log (dnsmasq) by query
                      name and time (within --dns-max-skew seconds) plus one of:
                      CLIENT LEG - the logged client is one of the alert's
                      endpoints; FORWARDED LEG - one endpoint is the resolver
                      and the other is the upstream the resolver logged
                      forwarding THIS name to ("forwarded <name> to <ip>").
                      A resolver address alone proves nothing (every client
                      query carries it). On the forwarded leg the client is
                      unknown, so every same-name query near the forward is a
                      candidate; candidates whose labels disagree make the
                      alert 'ambiguous'. Anything else is dns_unmapped.
    Line numbers are 1-based and count b'\\n' only, matching the publisher.

Exit status: 0 all critical checks passed; 1 a critical check failed (outputs
still written, marked FAILED); 2 missing inputs or refused overwrite.
"""

from __future__ import annotations

import argparse
import csv
import gzip
import json
import re
import statistics
import sys
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

try:
    import yaml
except ImportError:
    yaml = None

from aisoc.normalise import NormaliseError, alert_files, load_scenario

from ._io import (EXIT_CHECK_FAILED, EXIT_OK, EXIT_USAGE, Checks, abspath, banner,
                  guard_outputs, iter_lines, location_family, log_family,
                  sha256_file, write_json)

STATUSES = ("attack", "unlabelled_examined", "unlabelled_unexamined",
            "unlabelled_attacker_host", "ambiguous", "unmatched")
MAX_REFS = 10
_AUDIT_ID = re.compile(r"msg=audit\((\d+\.\d+:\d+)\)")
_DNS_FWD = re.compile(r"forwarded\s+(\S+)\s+to\s+(\S+)")
_DNS_QUERY = re.compile(r"query\[[A-Za-z0-9]+\]\s+(\S+)\s+from\s+(\S+)")
_SYSLOG_TS = re.compile(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})")
_MONTHS = {m: i for i, m in enumerate(
    "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}


# ----------------------------------------------------------------- inputs

def load_inventory(path: Path):
    """agent IP -> host key; plus the attacker host's IPs (evaluator-only)."""
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    ip2host, attacker_ips, clash = {}, set(), []
    for key, e in data.items():
        if not isinstance(e, dict):
            continue
        ips = {str(i) for i in (e.get("ipv4_addresses") or [])}
        if e.get("default_ipv4_address"):
            ips.add(str(e["default_ipv4_address"]))
        is_att = str(key).lower().startswith("attacker") or "attacker" in \
            [str(g).lower() for g in (e.get("groups") or [])]
        for ip in ips:
            if ip in ip2host and ip2host[ip] != key:
                clash.append(ip)
            ip2host[ip] = str(key)
            if is_att:
                attacker_ips.add(ip)
    return ip2host, attacker_ips, clash


@dataclass
class LabelSet:
    by_file: dict[str, dict[int, list[str]]] = field(default_factory=dict)
    families: set[tuple[str, tuple[str, str]]] = field(default_factory=set)
    gather_lines: dict[str, int] = field(default_factory=dict)
    vocab: Counter = field(default_factory=Counter)
    records: int = 0
    problems: list[str] = field(default_factory=list)

    def labels_at(self, rel: str, line: int) -> list[str]:
        return self.by_file.get(rel, {}).get(line, [])


def load_labels(labels_dir: Path, gather_dir: Path) -> LabelSet:
    ls = LabelSet()
    for lf in sorted(p for p in labels_dir.rglob("*") if p.is_file()):
        rel = lf.relative_to(labels_dir).as_posix()      # host/logs/...
        parts = rel.split("/")
        if len(parts) < 3 or parts[1] != "logs":
            ls.problems.append(f"{rel}: not under <host>/logs/")
            continue
        per: dict[int, list[str]] = {}
        for n, text in iter_lines(lf):
            if not text.strip():
                continue
            try:
                d = json.loads(text)
            except json.JSONDecodeError as e:
                ls.problems.append(f"{rel}:{n}: malformed JSON ({e.msg})")
                continue
            ln, labs = d.get("line") if isinstance(d, dict) else None, \
                d.get("labels") if isinstance(d, dict) else None
            if not isinstance(ln, int) or ln < 1:
                ls.problems.append(f"{rel}:{n}: 'line' is not a positive integer")
                continue
            if not isinstance(labs, list) or not labs or \
                    not all(isinstance(x, str) for x in labs):
                ls.problems.append(f"{rel}:{n}: 'labels' is not a non-empty list of strings")
                continue
            if ln in per:
                ls.problems.append(f"{rel}: duplicate record for line {ln}")
            per[ln] = labs
            ls.vocab.update(labs)
            ls.records += 1
        gf = gather_dir / rel
        if not gf.is_file():
            ls.problems.append(f"{rel}: label file has no gather log at {gf}")
            continue
        n_lines = sum(1 for _ in iter_lines(gf))
        ls.gather_lines[rel] = n_lines
        over = [x for x in per if x > n_lines]
        if over:
            ls.problems.append(f"{rel}: {len(over)} label line(s) beyond the "
                               f"{n_lines}-line gather file (first {min(over)})")
        ls.by_file[rel] = per
        ls.families.add((parts[0], log_family("/".join(parts[2:]))))
    return ls


# Rule index "<type>-<host>" -> the log family it reads, as (host dir, family).
# Taken from processing/config/servers.yaml `logs` (type -> path glob) and the
# label paths; metricsbeat data for a host is stored on the monitoring host.
INDEX_TYPE_FAMILY = {
    "apache_access": lambda h: (h, ("apache2", "*access*")),
    "apache_error": lambda h: (h, ("apache2", "*error*")),
    "audit": lambda h: (h, ("audit", "audit.log")),
    "auth": lambda h: (h, ("", "auth.log")),
    "dnsmasq": lambda h: (h, ("", "dnsmasq.log")),
    "openvpn": lambda h: (h, ("", "openvpn.log")),
    "metricsbeat": lambda h: ("monitoring", (f"logstash/{h}", "system.cpu.log")),
}


def rules_families(indices: list[str]) -> tuple[set, list[str]]:
    """Map rule indices to (host, family). Returns (families, unmapped indices)."""
    fams, unknown = set(), []
    for ix in indices:
        typ, _, host = ix.partition("-")
        f = INDEX_TYPE_FAMILY.get(typ)
        if f is None or not host:
            unknown.append(ix)
        else:
            fams.add(f(host))
    return fams, unknown


def rules_indices(rules_dir: Path) -> list[str]:
    """Log indices the publisher's labelling rules query (pcap-* excluded)."""
    found = set()

    def walk(o):
        if isinstance(o, dict):
            for k, v in o.items():
                if k == "index":
                    for x in (v if isinstance(v, list) else [v]):
                        if isinstance(x, str) and not x.startswith("pcap-"):
                            found.add(x)
                else:
                    walk(v)
        elif isinstance(o, list):
            for x in o:
                walk(x)

    for f in sorted(rules_dir.glob("*.y*ml")):
        walk(yaml.safe_load(f.read_text(encoding="utf-8")))
    return sorted(found)


def gather_families(gather_dir: Path) -> dict[tuple[str, tuple[str, str]], list[Path]]:
    out: dict = defaultdict(list)
    if not gather_dir.is_dir():
        return out
    for host_dir in sorted(p for p in gather_dir.iterdir() if p.is_dir()):
        logs = host_dir / "logs"
        if not logs.is_dir():
            continue
        for f in sorted(p for p in logs.rglob("*") if p.is_file()):
            out[(host_dir.name, log_family(f.relative_to(logs).as_posix()))].append(f)
    return out


def syslog_epoch(line: str, year: int) -> float | None:
    m = _SYSLOG_TS.match(line)
    if not m or m.group(1) not in _MONTHS:
        return None
    try:
        return datetime(year, _MONTHS[m.group(1)], int(m.group(2)), int(m.group(3)),
                        int(m.group(4)), int(m.group(5)), tzinfo=timezone.utc).timestamp()
    except ValueError:
        return None


# ----------------------------------------------------------------- core

def build(args) -> int:
    t0 = time.time()
    scen = args.scenario
    alerts_dir, lds = abspath(args.alerts_dir), abspath(args.lds_dir) / scen
    out_dir = abspath(args.out_dir)
    labels_dir, gather_dir = lds / "labels", lds / "gather"
    rules_dir, servers = lds / "rules", lds / "processing" / "config" / "servers.yaml"
    out_csv = out_dir / f"groundtruth_{scen}.csv"
    out_json = out_dir / f"groundtruth_{scen}.summary.json"
    wz, am = alert_files(alerts_dir, scen)

    banner(f"build_groundtruth  scenario={scen}")
    for k, v in (("alerts (wazuh)", wz), ("alerts (aminer)", am), ("labels", labels_dir),
                 ("gather", gather_dir), ("rules", rules_dir), ("inventory", servers),
                 ("output csv", out_csv), ("output summary", out_json)):
        print(f"   {k:16}: {v}")
    if yaml is None:
        print("\nERROR: PyYAML missing. Run: python -m pip install -r requirements.txt")
        return EXIT_USAGE
    missing = [str(p) for p in (wz, am, servers, lds / "dataset.yaml") if not p.is_file()] + \
              [str(p) for p in (labels_dir, gather_dir, rules_dir) if not p.is_dir()]
    if missing:
        print("\nERROR: required input(s) missing:\n   " + "\n   ".join(missing))
        return EXIT_USAGE
    backups = guard_outputs([out_csv, out_json], args.overwrite)

    checks = Checks()
    ds = yaml.safe_load((lds / "dataset.yaml").read_text(encoding="utf-8")) or {}
    ds_start, ds_end = str(ds.get("start", "")), str(ds.get("end", ""))
    year = int(ds_start[:4]) if ds_start[:4].isdigit() else 2022

    # 1. alerts
    print("\n[1/5] normalising alerts")
    try:
        alerts, rep = load_scenario(alerts_dir, scen, max_invalid=args.max_invalid)
    except NormaliseError as e:
        print(f"\nFAIL: {e}")
        return EXIT_CHECK_FAILED
    for line in rep.lines():
        print("   " + line)
    checks.add("alert counts reconcile (read = kept + dropped + merged)", not rep.reconcile())
    checks.add("no invalid alert records", rep.wazuh_invalid + rep.aminer_invalid == 0,
               f"{rep.wazuh_invalid + rep.aminer_invalid} invalid (limit {args.max_invalid})",
               critical=False)

    # 2. inventory, labels, rules
    print("\n[2/5] loading inventory, labels and labelling rules")
    ip2host, attacker_ips, clash = load_inventory(servers)
    checks.add("inventory: no IP assigned to two hosts", not clash, ", ".join(clash[:5]))
    ls = load_labels(labels_dir, gather_dir)
    print(f"   label files {len(ls.by_file)}, label records {ls.records}, "
          f"label names {len(ls.vocab)}")
    checks.add("label files valid (format, no duplicate lines, lines within gather file,"
               " gather file present)", not ls.problems,
               "; ".join(ls.problems[:5]))
    rules = rules_indices(rules_dir)
    fams = sorted(f"{h}:{d + '/' if d else ''}{b}" for h, (d, b) in ls.families)
    print(f"   examined sources (from label files): {len(fams)}")
    for f in fams:
        print(f"      {f}")
    print(f"   indices queried by labelling rules ({len(rules)}): {', '.join(rules)}")
    rfams, unmapped = rules_families(rules)
    only_rules = sorted(f"{h}:{'/'.join(x for x in f if x)}" for h, f in rfams - ls.families)
    only_labels = sorted(f"{h}:{'/'.join(x for x in f if x)}" for h, f in ls.families - rfams)
    # Not critical: a source the rules examined but that holds no label file
    # would be treated as UNexamined here, which is the conservative direction.
    checks.add("examined sources: the labelling rules' sources and the label files' "
               "sources are the same set",
               not (only_rules or only_labels or unmapped),
               "; ".join(filter(None, [
                   only_rules and f"rules only: {', '.join(only_rules)}",
                   only_labels and f"labels only: {', '.join(only_labels)}",
                   unmapped and f"unrecognised indices: {', '.join(unmapped)}"])),
               critical=False)
    gfam = gather_families(gather_dir)

    # 3. plan the lookups
    print("\n[3/5] locating each alert's log line")
    text_need: dict = defaultdict(set)
    dns_need: set[str] = set()
    audit_need: dict = defaultdict(set)
    plan_of: dict[str, tuple] = {}
    examined_fams = {f for _, f in ls.families}
    for a in alerts:
        host = ip2host.get(a.agent_ip or "")
        fam = location_family(a.log_source)
        dnsq = (a.extra or {}).get("dns_query")
        if a.source == "suricata" and dnsq:
            dns_need.add(dnsq)
            plan_of[a.alert_id] = ("dns", host, fam, dnsq)
        elif a.raw_log and host and fam:
            text_need[(host, fam)].add(a.raw_log)
            ids = tuple(dict.fromkeys(_AUDIT_ID.findall(a.raw_log))) \
                if fam == ("audit", "audit.log") else ()
            audit_need[(host, fam)].update(ids)
            plan_of[a.alert_id] = ("text", host, fam, ids)
        else:
            why = ("no raw log line" if not a.raw_log else
                   f"agent IP {a.agent_ip} not in inventory" if not host else
                   f"location {a.log_source!r} not under /var/log")
            plan_of[a.alert_id] = ("none", host, fam, why)

    hits: dict = defaultdict(lambda: defaultdict(list))
    audit_lines: dict = defaultdict(lambda: defaultdict(list))
    searched_files = 0
    for key, texts in text_need.items():
        ids = audit_need.get(key) or set()
        for f in gfam.get(key, []):
            searched_files += 1
            rel = f.relative_to(gather_dir).as_posix()
            bucket = hits[key]
            for n, line in iter_lines(f):
                if line in texts:
                    bucket[line].append((rel, n))
                if ids:
                    m = _AUDIT_ID.search(line)
                    if m and m.group(1) in ids:
                        audit_lines[key][m.group(1)].append((rel, n))
    dns_hits: dict = defaultdict(list)
    dns_fwd: dict = defaultdict(list)       # name -> [(epoch, upstream ip)]
    dns_fams = [k for k in ls.families if k[1] == ("", "dnsmasq.log")]
    resolver_ips = {ip for ip, h in ip2host.items() if h in {k[0] for k in dns_fams}}
    for key in dns_fams:
        for f in gfam.get(key, []):
            searched_files += 1
            rel = f.relative_to(gather_dir).as_posix()
            for n, line in iter_lines(f):
                m = _DNS_QUERY.search(line)
                if m and m.group(1) in dns_need:
                    dns_hits[m.group(1)].append((rel, n, syslog_epoch(line, year), m.group(2)))
                    continue
                m = _DNS_FWD.search(line)
                if m and m.group(1) in dns_need:
                    dns_fwd[m.group(1)].append((syslog_epoch(line, year), m.group(2)))
    print(f"   searched {searched_files} gather files; "
          f"{sum(len(v) for v in text_need.values())} distinct alert lines, "
          f"{len(dns_need)} distinct DNS query names")
    missing_fams = sorted({f"{h}:{'/'.join(x for x in fam if x)}"
                           for (h, fam) in text_need if (h, fam) not in gfam})
    if missing_fams:
        print(f"   log families with alerts but NO gather file extracted "
              f"({len(missing_fams)}): {', '.join(missing_fams[:12])}"
              + (" ..." if len(missing_fams) > 12 else ""))

    # 4. resolve
    print("\n[4/5] assigning ground-truth status")
    att_re = re.compile("|".join(rf"(?<![\d.]){re.escape(ip)}(?![\d.])"
                                 for ip in sorted(attacker_ips))) if attacker_ips else None
    rows, skews, rejected_skew = [], [], 0
    hit_lines: set = set()
    for a in alerts:
        kind, host, fam, extra = plan_of[a.alert_id]
        examined = bool(host and fam and (host, fam) in ls.families)
        status, method, reason, lines, skew = "", "", "", [], None
        if kind == "dns":
            # Two legs of one DNS lookup reach a network sensor, and they need
            # different evidence:
            #  * CLIENT LEG (client <-> resolver). The resolver logs the client,
            #    so the logged client must be one of the alert's endpoints.
            #  * FORWARDED LEG (resolver <-> upstream). The packet carries the
            #    resolver's own address, not the client's. It is accepted only if
            #    one endpoint is the resolver AND the other is the upstream the
            #    resolver log says it forwarded THIS name to ("forwarded <name>
            #    to <ip>") within the time limit. A resolver address alone does
            #    not establish forwarding: an ordinary client query also carries
            #    it (an external review reproduced another client's label being
            #    attached that way).
            # On the forwarded leg the client is genuinely unknown, so EVERY
            # same-name query near the forward is a candidate; if their labels
            # disagree the alert becomes 'ambiguous'.
            lim = args.dns_max_skew
            ends = {a.src_ip, a.dst_ip} - {None}
            named = [c for c in dns_hits.get(extra, []) if c[2] is not None]
            client = [c for c in named if c[3] in ends and abs(c[2] - a.timestamp) <= lim]
            fwd = [f for f in dns_fwd.get(extra, []) if f[0] is not None
                   and f[1] in ends and abs(f[0] - a.timestamp) <= lim]
            if client:
                method = "dns_client_leg"
                skew = min(abs(c[2] - a.timestamp) for c in client)
                lines = [(c[0], c[1]) for c in client if abs(c[2] - a.timestamp) == skew]
            elif fwd and ends & resolver_ips:
                method = "dns_forwarded_leg"
                t_fwd = min(fwd, key=lambda f: abs(f[0] - a.timestamp))[0]
                lines = [(c[0], c[1]) for c in named if abs(c[2] - t_fwd) <= lim]
                skew = abs(t_fwd - a.timestamp)
            else:
                method = "dns_unmapped"
            if lines:
                skews.append(skew)
                examined = True
            else:
                if named:
                    rejected_skew += 1
                status, reason = "unlabelled_unexamined", (
                    "network IDS alert; no resolver-log query for this name from this "
                    "client, and no logged forwarding of it to this alert's endpoint, "
                    f"within {lim:.0f}s")
        elif kind == "text":
            method = "exact_line_text"
            lines = hits.get((host, fam), {}).get(a.raw_log, [])
            if not lines and extra:
                # Wazuh joins every record of one audit event into one
                # full_log; audit.log keeps them on separate lines. The event
                # id msg=audit(<time>:<serial>) is unique per host log.
                lines = [ln for i in extra for ln in audit_lines.get((host, fam), {}).get(i, [])]
                if lines:
                    method = "audit_event_id"
            if examined and not lines:
                n_f = len(gfam.get((host, fam), []))
                status, reason = "unmatched", (
                    f"line not found in {n_f} examined {host} file(s) of this log family"
                    if n_f else f"examined log family not extracted for {host}")
            elif not examined:
                status, reason = "unlabelled_unexamined", "source not examined by labelling rules"
        else:
            method = "none"
            fam_examined_somewhere = fam in examined_fams
            if examined or (fam_examined_somewhere and not host):
                status, reason = "unmatched", str(extra)
            elif a.source == "suricata":
                status, reason = "unlabelled_unexamined", "network IDS alert (no labels cover IDS output)"
            else:
                status, reason = "unlabelled_unexamined", f"source not examined; {extra}"

        labs_union: list[str] = []
        labelled_refs: list[str] = []
        if lines and not status:
            labelled = [(r, n) for r, n in lines if ls.labels_at(r, n)]
            for r, n in lines:
                hit_lines.add((r, n))
            for r, n in labelled:
                for x in ls.labels_at(r, n):
                    if x not in labs_union:
                        labs_union.append(x)
                labelled_refs.append(f"gather/{r}:{n}")
            if len(labelled) == len(lines):
                status = "attack"
            elif not labelled:
                status = "unlabelled_examined"
            else:
                status, reason = "ambiguous", (f"text on {len(lines)} lines, "
                                               f"{len(labelled)} labelled")

        seen_att = bool(att_re and (a.src_ip in attacker_ips or a.dst_ip in attacker_ips
                                    or (a.raw_log and att_re.search(a.raw_log))))
        if status == "unlabelled_unexamined" and seen_att:
            status = "unlabelled_attacker_host"
            reason = "involves the attacker host's IP; " + reason
        rows.append({
            "alert_id": a.alert_id, "scenario": scen, "source": a.source,
            "timestamp": f"{a.timestamp:.6f}", "timestamp_utc": a.timestamp_utc,
            "signature": a.signature, "signature_id": a.signature_id or "",
            "severity": "" if a.severity is None else a.severity,
            "agent_ip": a.agent_ip or "", "host": host or "",
            "log_source": a.log_source or "",
            "log_family": "/".join(x for x in fam if x) if fam else "",
            "examined_source": int(examined), "gt_status": status,
            "labels": "|".join(labs_union), "attacker_ip_seen": int(seen_att),
            "mapping_method": method, "n_line_matches": len(lines),
            "matched_refs": "|".join(f"gather/{r}:{n}" for r, n in lines[:MAX_REFS]),
            "labelled_refs": "|".join(labelled_refs[:MAX_REFS]),
            "dns_skew_s": "" if skew is None else f"{skew:.3f}",
            "reason": reason,
        })

    # 5. verify
    print("\n[5/5] verifying")
    counts = Counter(r["gt_status"] for r in rows)
    checks.add("every alert has exactly one known status",
               len(rows) == len(alerts) and sum(counts.values()) == len(alerts)
               and set(counts) <= set(STATUSES), str(dict(counts)))
    # Independent re-read: fetch each cited line by byte offset, not via the
    # index that produced it, and compare with the alert's own text.
    by_id = {a.alert_id: a for a in alerts}
    to_check = [r for r in rows if r["gt_status"] in ("attack", "ambiguous") and r["matched_refs"]]
    others = [r for r in rows if r["gt_status"] == "unlabelled_examined" and r["matched_refs"]]
    to_check += others[:: max(1, len(others) // 2000)]
    wanted: dict = defaultdict(set)
    for r in to_check:
        for ref in r["matched_refs"].split("|"):
            path, _, n = ref.rpartition(":")
            wanted[path].add(int(n))
    fetched = {}
    for path, nums in wanted.items():
        # Deliberately NOT iter_lines(): an independent reader (whole-file
        # split on b"\n"), so a line-numbering bug in one would show up as a
        # mismatch. .gz rotations are decompressed first; reading them raw
        # compared compressed bytes and failed every .gz citation.
        raw = (lds / path).read_bytes()
        if path.endswith(".gz"):
            raw = gzip.decompress(raw)
        data = raw.split(b"\n")
        for n in nums:
            fetched[(path, n)] = data[n - 1].rstrip(b"\r").decode("utf-8", "surrogateescape") \
                if n - 1 < len(data) else None
    bad = []
    for r in to_check:
        a = by_id[r["alert_id"]]
        for ref in r["matched_refs"].split("|"):
            path, _, n = ref.rpartition(":")
            txt = fetched.get((path, int(n)))
            if txt is None:
                ok = False
            elif r["mapping_method"].startswith("dns_"):
                ok = a.extra.get("dns_query", "") in txt
            elif r["mapping_method"] == "audit_event_id":
                ok = any(f"msg=audit({i})" in a.raw_log for i in _AUDIT_ID.findall(txt))
            else:
                ok = txt == a.raw_log
            if not ok:
                bad.append(f"{r['alert_id']} -> {ref}")
    checks.add("independent re-read: every cited line matches the alert "
               f"({len(to_check)} alerts checked)", not bad, "; ".join(bad[:5]))
    if skews:
        med = statistics.median(skews)
        checks.add("DNS mapping time alignment (median skew < 5 s; a time-zone "
                   "error would show as ~3600 s)", med < 5.0,
                   f"median {med:.3f}s, max {max(skews):.1f}s over {len(skews)} mapped; "
                   f"{rejected_skew} rejected beyond {args.dns_max_skew:.0f}s")
    exam_rows = [r for r in rows if r["examined_source"] == 1]
    um = counts.get("unmatched", 0)
    checks.add("unmatched alerts in examined sources <= 1%",
               um <= 0.01 * max(1, len(exam_rows) + um),
               f"{um} unmatched vs {len(exam_rows)} mapped in examined sources",
               critical=False)
    gap = sum(1 for r in rows if r["gt_status"] == "unlabelled_examined" and r["attacker_ip_seen"])
    checks.add("no unlabelled examined-source alert involves the attacker IP",
               gap == 0, f"{gap} such alerts (possible label gaps)", critical=False)
    if ds_start and ds_end:
        t_lo = datetime.fromisoformat(ds_start).replace(tzinfo=timezone.utc).timestamp()
        t_hi = datetime.fromisoformat(ds_end).replace(tzinfo=timezone.utc).timestamp()
        outside = sum(1 for a in alerts if not (t_lo <= a.timestamp <= t_hi))
        checks.add(f"alert times within the dataset window {ds_start} .. {ds_end}",
                   outside == 0, f"{outside} outside", critical=False)
    total_labelled = sum(len(v) for v in ls.by_file.values())
    alerted = sum(1 for (r, n) in hit_lines if ls.labels_at(r, n))

    # write
    out_dir.mkdir(parents=True, exist_ok=True)
    cols = list(rows[0].keys()) if rows else []
    with open(out_csv, "w", newline="", encoding="utf-8", errors="backslashreplace") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        w.writerows(rows)
    checks.print()
    failed = checks.failed_critical
    by_src = defaultdict(Counter)
    for r in rows:
        by_src[r["gt_status"]][r["source"]] += 1
    summary = {
        "scenario": scen, "result": "FAILED" if failed else "PASSED",
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "runtime_s": round(time.time() - t0, 1),
        "inputs": {"wazuh": str(wz), "wazuh_sha256": sha256_file(wz),
                   "aminer": str(am), "aminer_sha256": sha256_file(am),
                   "lds": str(lds), "labels_dir": str(labels_dir)},
        "dataset_window": [ds_start, ds_end],
        "normalisation": rep.__dict__,
        "labels": {"files": len(ls.by_file), "records": ls.records,
                   "vocabulary": dict(ls.vocab.most_common()),
                   "labelled_lines_with_an_alert": alerted,
                   "labelled_lines_total": total_labelled},
        "examined_sources": fams, "rules_indices": rules,
        "gather_families_missing": missing_fams,
        "status_counts": {s: counts.get(s, 0) for s in STATUSES},
        "status_by_source": {k: dict(v) for k, v in by_src.items()},
        "checks": checks.items, "backups": [str(b) for b in backups],
        "output_csv": str(out_csv), "output_csv_sha256": sha256_file(out_csv),
    }
    write_json(out_json, summary)

    print("\nRESULT")
    print(f"   alerts {len(rows)}  ->  " + ", ".join(f"{s} {counts.get(s, 0)}" for s in STATUSES))
    print(f"   publisher-labelled lines that produced at least one alert: "
          f"{alerted}/{total_labelled}")
    print(f"   wrote {out_csv}")
    print(f"   sha256 {summary['output_csv_sha256']}")
    print(f"   wrote {out_json}")
    for b in backups:
        print(f"   previous output kept as {b}")
    print(f"   runtime {summary['runtime_s']}s")
    if failed:
        print(f"\nFAILED: {len(failed)} critical check(s) failed - do not use this output.")
        return EXIT_CHECK_FAILED
    print(f"\nPASSED ({len(checks.warnings)} warning(s))")
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build evaluator-only ground truth for one scenario.")
    ap.add_argument("--scenario", required=True)
    ap.add_argument("--alerts-dir", default="data/ait_ads")
    ap.add_argument("--lds-dir", default="data/ait_lds")
    ap.add_argument("--out-dir", default="outputs/groundtruth")
    ap.add_argument("--dns-max-skew", type=float, default=60.0,
                    help="seconds; default 60")
    ap.add_argument("--max-invalid", type=int, default=0,
                    help="malformed alert records tolerated before failing (default 0)")
    ap.add_argument("--overwrite", action="store_true",
                    help="replace existing outputs (old ones kept as .bak)")
    return build(ap.parse_args(argv))


if __name__ == "__main__":
    sys.exit(main())
