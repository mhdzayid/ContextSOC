"""Normalise AIT-ADS alerts from three sensors into one record type.

AGENT-SAFE. This module reads only the AIT-ADS alert files - what a SOC would
actually receive. It never reads labels, labelling rules, or ground truth, so
both the SOC agent and the evaluator can import it.

INPUT (verified against the files, both scenarios)
    <scenario>_wazuh.json   JSON Lines. Wazuh-native alerts AND Suricata alerts
                            wrapped by Wazuh (location .../suricata/eve.json and
                            .../suricata/fast.log).
    <scenario>_aminer.json  JSON Lines. AMiner anomaly-detector output.

    Wazuh @timestamp is ISO-8601 with microseconds and a 'Z' suffix, and equals
    the time written inside the original log line (measured: zero skew), so the
    replay preserved event time. AMiner timestamps are epoch seconds.

WHAT THIS MODULE CHANGES, AND WHY EACH STEP IS NECESSARY
    1. Suricata fast.log copies are dropped ONLY when an eve.json twin exists
       with the same millisecond, signature id, addresses, ports, protocol and
       reporting sensor.
       Measured: russellmitchell 9,186/9,186 fast.log records have a twin;
       harrison 67,384/67,411 do - 27 do NOT. An earlier version dropped every
       fast.log record and silently lost those 27 detections.
    2. AMiner TrainingMode records are dropped: detector warm-up, not detections
       (400 in russellmitchell, 539 in harrison).
    3. The same log line delivered through several files (mail.info + mail.log
       + syslog; user.log + syslog + messages) is collapsed to one alert per
       sensor and detector. Wazuh did this before; AMiner has the same defect
       (russellmitchell: 90 groups, 164 extra records) and now gets the same
       treatment. Different detectors on the same line are NOT merged - they
       are distinct detections.
    Everything else is a field mapping. Nothing is filtered by content.

ALERT IDS
    "<scenario>:<source>:<n>" where n is the 0-based physical line number in
    the source file (blank lines counted). Stable across runs and unchanged
    from earlier versions, so previously cited IDs remain valid - except IDs
    removed by the AMiner duplicate merge, whose survivors list them in
    extra["merged_ids"].

ERRORS ARE NEVER SILENT
    Malformed JSON and records missing required fields are recorded with line
    number and reason in NormaliseReport. load_scenario() raises
    NormaliseError when they exceed max_invalid (default 0).
"""

from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SURICATA_EVE = "/var/log/suricata/eve.json"
SURICATA_FAST = "/var/log/suricata/fast.log"

# Reading text: UTF-8 with surrogateescape keeps any non-UTF-8 byte
# round-trippable, so comparisons stay byte-exact. Never rely on the platform
# default - on Windows that is cp1252, which would corrupt or crash on log
# bytes and make exact-text joins fail only on Windows.
TEXT_ENCODING = "utf-8"
TEXT_ERRORS = "surrogateescape"


class NormaliseError(RuntimeError):
    """Raised when input records are malformed beyond the allowed limit."""


@dataclass
class Alert:
    """One normalised alert. Field names are a stable contract."""

    alert_id: str
    source: str                       # "wazuh" | "suricata" | "aminer"
    scenario: str
    timestamp: float                  # epoch seconds, UTC, fractional kept
    signature: str
    signature_id: str | None = None
    severity: int | None = None       # Wazuh rule.level; None for AMiner
    category: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    hostname: str | None = None
    agent_ip: str | None = None       # IP of the host the sensor ran on
    username: str | None = None
    log_source: str | None = None     # log file that produced the alert
    raw_log: str | None = None        # the underlying log line, if carried
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def timestamp_utc(self) -> str:
        return utc_iso(self.timestamp)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["timestamp_utc"] = self.timestamp_utc
        return d


@dataclass
class NormaliseReport:
    """Every record read is accounted for exactly once. See reconcile()."""

    scenario: str
    wazuh_file: str = ""
    aminer_file: str = ""
    # wazuh file
    wazuh_lines: int = 0
    wazuh_blank: int = 0
    wazuh_invalid: int = 0
    wazuh_native: int = 0
    suricata_eve: int = 0
    suricata_fast: int = 0
    suricata_fast_twinned: int = 0     # dropped: has an eve.json twin
    suricata_fast_orphan: int = 0      # kept: no eve.json twin
    # aminer file
    aminer_lines: int = 0
    aminer_blank: int = 0
    aminer_invalid: int = 0
    aminer_training: int = 0           # dropped: TrainingMode warm-up
    aminer_parsed: int = 0
    # duplicate collapse
    merged_wazuh: int = 0
    merged_aminer: int = 0
    divergent_rule_groups: int = 0
    # result
    output: int = 0
    by_source: dict[str, int] = field(default_factory=dict)
    timestamps_without_offset: int = 0
    invalid_examples: list[str] = field(default_factory=list)

    def note_invalid(self, file: str, line_no: int, reason: str) -> None:
        if len(self.invalid_examples) < 20:
            self.invalid_examples.append(f"{file}:{line_no + 1}: {reason}")

    def reconcile(self) -> list[str]:
        """Count identities that must hold. Returns violated identities."""
        bad = []
        w = (self.wazuh_blank + self.wazuh_invalid + self.wazuh_native
             + self.suricata_eve + self.suricata_fast)
        if self.wazuh_lines != w:
            bad.append(f"wazuh lines {self.wazuh_lines} != blank+invalid+"
                       f"native+eve+fast {w}")
        if self.suricata_fast != self.suricata_fast_twinned + self.suricata_fast_orphan:
            bad.append("fast.log records != twinned + orphan")
        a = (self.aminer_blank + self.aminer_invalid + self.aminer_training
             + self.aminer_parsed)
        if self.aminer_lines != a:
            bad.append(f"aminer lines {self.aminer_lines} != blank+invalid+"
                       f"training+parsed {a}")
        expect = (self.wazuh_native + self.suricata_eve + self.suricata_fast_orphan
                  + self.aminer_parsed - self.merged_wazuh - self.merged_aminer)
        if self.output != expect:
            bad.append(f"output {self.output} != native+eve+fast_orphan+aminer"
                       f"-merged {expect}")
        if sum(self.by_source.values()) != self.output:
            bad.append("per-source counts do not sum to output")
        return bad

    def lines(self) -> list[str]:
        return [
            f"wazuh file  : {self.wazuh_lines:>8} lines  (blank {self.wazuh_blank}, "
            f"invalid {self.wazuh_invalid})",
            f"   wazuh-native {self.wazuh_native}, suricata eve {self.suricata_eve}, "
            f"fast.log {self.suricata_fast} (dropped as eve twins "
            f"{self.suricata_fast_twinned}, kept as orphans {self.suricata_fast_orphan})",
            f"aminer file : {self.aminer_lines:>8} lines  (blank {self.aminer_blank}, "
            f"invalid {self.aminer_invalid}, training-mode dropped {self.aminer_training})",
            f"duplicates  : merged wazuh {self.merged_wazuh}, aminer {self.merged_aminer} "
            f"(groups with divergent rule ids kept apart: {self.divergent_rule_groups})",
            f"output      : {self.output} alerts  {dict(sorted(self.by_source.items()))}",
        ]


# ----------------------------------------------------------------- helpers

def utc_iso(ts: float) -> str:
    return (datetime.fromtimestamp(ts, timezone.utc)
            .isoformat(timespec="microseconds").replace("+00:00", "Z"))


_OFFSET = re.compile(r"([+-]\d{2}):?(\d{2})$")


def parse_iso_utc(s: str) -> tuple[float, bool]:
    """ISO-8601 -> (epoch seconds, had_offset). Fractional seconds kept.

    Honours any UTC offset. A timestamp without an offset is read as UTC (the
    testbed inventory declares every host UTC) and reported, not hidden.
    """
    s = s.strip()
    had = True
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    else:
        m = _OFFSET.search(s)
        if m and "T" in s and len(s) - m.start() <= 6:
            s = s[:m.start()] + f"{m.group(1)}:{m.group(2)}"
        else:
            had = False
    # Python 3.11 fromisoformat accepts up to 6 fractional digits.
    s = re.sub(r"(\.\d{6})\d+", r"\1", s)
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp(), had


def _clean_user(v: Any) -> str | None:
    """Wazuh emits usernames bare and angle-bracketed: <alyssa.hayes>."""
    if not isinstance(v, str) or not v:
        return None
    return v.strip("<>") or None


def _as_int(v: Any) -> int | None:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _dns_query(data: dict) -> str | None:
    """Queried name from a Suricata eve record: data.dns.query[0].rrname."""
    dn = (data or {}).get("dns")
    if isinstance(dn, dict):
        q = dn.get("query")
        if isinstance(q, list) and q and isinstance(q[0], dict):
            v = q[0].get("rrname")
            return v if isinstance(v, str) else None
        v = dn.get("rrname")
        return v if isinstance(v, str) else None
    return None


def _http_fields(data: dict) -> dict:
    """Suricata HTTP request detail, flattened with an http_ prefix.

    eve.json records carry no full_log, so these fields ARE the evidence for
    HTTP alerts. Absent keys are omitted rather than set to None.
    """
    h = (data or {}).get("http")
    if not isinstance(h, dict):
        return {}
    out = {}
    for src, dst in (("hostname", "http_hostname"), ("url", "http_url"),
                     ("http_user_agent", "http_user_agent"),
                     ("http_method", "http_method"), ("protocol", "http_protocol"),
                     ("status", "http_status"), ("length", "http_length"),
                     ("http_refer", "http_referer"),
                     ("http_content_type", "http_content_type")):
        if h.get(src) is not None:
            out[dst] = h[src]
    return out


# ----------------------------------------------------------------- parsers

def _from_suricata_eve(rec: dict, scenario: str, idx: int, ts: float) -> Alert:
    data = rec.get("data") or {}
    al = data.get("alert") or {}
    rule = rec.get("rule") or {}
    return Alert(
        alert_id=f"{scenario}:suricata:{idx}",
        source="suricata",
        scenario=scenario,
        timestamp=ts,
        signature=al.get("signature") or rule.get("description", ""),
        signature_id=str(al["signature_id"]) if al.get("signature_id") else None,
        severity=_as_int(rule.get("level")),
        category=al.get("category"),
        src_ip=data.get("src_ip") or data.get("srcip"),
        dst_ip=data.get("dest_ip") or data.get("dstip"),
        src_port=_as_int(data.get("src_port")),
        dst_port=_as_int(data.get("dest_port")),
        hostname=(rec.get("predecoder") or {}).get("hostname"),
        agent_ip=(rec.get("agent") or {}).get("ip"),
        log_source=SURICATA_EVE,
        raw_log=rec.get("full_log"),
        extra={
            "dns_query": _dns_query(data),
            "suricata_severity": _as_int(al.get("severity")),
            "proto": data.get("proto"),
            "app_proto": data.get("app_proto"),
            "flow_id": data.get("flow_id"),
            "action": al.get("action"),
            **_http_fields(data),
        },
    )


# 01/21/2022-00:14:21.351932  [**] [1:2013504:6] NAME [**] [Classification: X] [Priority: 3] {TCP} 1.2.3.4:5 -> 6.7.8.9:80
_FASTLOG = re.compile(
    r"^(?P<ts>\d{2}/\d{2}/\d{4}-\d{2}:\d{2}:\d{2}\.\d+)\s+\[\*\*\]\s+"
    r"\[\d+:(?P<sid>\d+):\d+\]\s+(?P<sig>.*?)\s+\[\*\*\]"
    r"(?:\s+\[Classification:\s*(?P<cls>[^\]]*)\])?"
    r"(?:\s+\[Priority:\s*(?P<pri>\d+)\])?"
    r"\s+\{(?P<proto>[^}]+)\}\s+(?P<src>\S+)\s+->\s+(?P<dst>\S+)\s*$")


def _split_hostport(s: str) -> tuple[str | None, int | None]:
    if s.count(":") == 1:
        h, p = s.rsplit(":", 1)
        return h, _as_int(p)
    return s, None   # IPv6 or no port: keep the address, drop the port


def _fast_key(ts: float, sid: str | None, src: str | None, sport: int | None,
              dst: str | None, dport: int | None, proto: str | None,
              sensor: str | None) -> tuple:
    """Twin key: the full connection identity plus the sensor that saw it.

    millisecond time, signature id, source/destination address AND port,
    protocol, and the reporting sensor (agent IP). Matching on fewer fields
    lets two different connections that trip the same rule in the same
    millisecond cancel each other out: first reproduced by an external review
    with different addresses, then again with identical addresses and
    different source ports. A field missing on BOTH sides (e.g. no ports for
    ICMP) matches as None; missing on one side only does not match, so the
    fast.log record is kept rather than silently dropped.
    Measured: on both scenarios this key gives the same twin counts as the
    looser keys did (9,186/0 and 67,384/27).
    """
    return (round(ts * 1000), sid, src, sport, dst, dport,
            (proto or "").upper() or None, sensor)


def _parse_fast(full_log: str) -> dict | None:
    m = _FASTLOG.match(full_log or "")
    if not m:
        return None
    ts = (datetime.strptime(m.group("ts"), "%m/%d/%Y-%H:%M:%S.%f")
          .replace(tzinfo=timezone.utc).timestamp())
    src, sport = _split_hostport(m.group("src"))
    dst, dport = _split_hostport(m.group("dst"))
    return {"ts": ts, "sid": m.group("sid"), "sig": m.group("sig"),
            "cls": m.group("cls"), "pri": _as_int(m.group("pri")),
            "proto": m.group("proto"), "src": src, "sport": sport,
            "dst": dst, "dport": dport}


def _from_suricata_fast(rec: dict, scenario: str, idx: int, f: dict) -> Alert:
    """A fast.log alert with no eve.json twin. Fewer fields than eve, by nature."""
    rule = rec.get("rule") or {}
    return Alert(
        alert_id=f"{scenario}:suricata:{idx}",
        source="suricata",
        scenario=scenario,
        timestamp=f["ts"],
        signature=f["sig"],
        signature_id=f["sid"],
        severity=_as_int(rule.get("level")),
        category=f["cls"],
        src_ip=f["src"], dst_ip=f["dst"], src_port=f["sport"], dst_port=f["dport"],
        hostname=(rec.get("predecoder") or {}).get("hostname"),
        agent_ip=(rec.get("agent") or {}).get("ip"),
        log_source=SURICATA_FAST,
        raw_log=rec.get("full_log"),
        extra={"suricata_severity": f["pri"], "proto": f["proto"],
               "fastlog_orphan": True},
    )


def _from_wazuh(rec: dict, scenario: str, idx: int, ts: float) -> Alert:
    data = rec.get("data") or {}
    if not isinstance(data, dict):
        data = {}
    rule = rec.get("rule") or {}
    pre = rec.get("predecoder") or {}
    return Alert(
        alert_id=f"{scenario}:wazuh:{idx}",
        source="wazuh",
        scenario=scenario,
        timestamp=ts,
        signature=rule.get("description", ""),
        signature_id=str(rule["id"]) if rule.get("id") else None,
        severity=_as_int(rule.get("level")),
        category=(rule.get("groups") or [None])[0],
        src_ip=data.get("srcip") or data.get("src_ip"),
        dst_ip=data.get("dstip") or data.get("dest_ip"),
        src_port=_as_int(data.get("srcport")),
        dst_port=_as_int(data.get("dstport")),
        hostname=pre.get("hostname"),
        agent_ip=(rec.get("agent") or {}).get("ip"),
        username=_clean_user(data.get("dstuser") or data.get("srcuser")),
        log_source=rec.get("location"),
        raw_log=rec.get("full_log"),
        extra={
            "decoder": (rec.get("decoder") or {}).get("name"),
            "rule_groups": rule.get("groups"),
            "firedtimes": rule.get("firedtimes"),
            "program_name": pre.get("program_name"),
            "wazuh_id": rec.get("id"),
            # The burst of lines that made a correlation rule fire. Without it
            # "Multiple web server 400 error codes from same source ip" carries
            # no evidence of what the burst was.
            "previous_output": rec.get("previous_output"),
            "mitre": (rule.get("mitre") or {}).get("id"),
        },
    )


def _from_aminer(rec: dict, scenario: str, idx: int) -> Alert:
    """Raises ValueError for a record missing its timestamp."""
    ac = rec.get("AnalysisComponent") or {}
    ld = rec.get("LogData") or {}
    ts = (ld.get("Timestamps") or ld.get("DetectionTimestamp") or [None])[0]
    if ts is None:
        raise ValueError("AMiner record has no LogData.Timestamps")
    raws = ld.get("RawLogData") or []
    resources = ld.get("LogResources") or []
    res = resources[0] if resources else None
    if isinstance(res, str) and res.startswith("file://"):
        res = res[len("file://"):]
    agent = (rec.get("AMiner") or {}).get("ID")
    return Alert(
        alert_id=f"{scenario}:aminer:{idx}",
        source="aminer",
        scenario=scenario,
        timestamp=float(ts),
        signature=ac.get("AnalysisComponentName") or ac.get("Message", ""),
        signature_id=ac.get("AnalysisComponentType"),
        severity=None,  # AMiner emits no severity
        category=ac.get("AnalysisComponentType"),
        agent_ip=str(agent) if agent is not None else None,
        log_source=res,
        raw_log=raws[0] if raws else None,
        extra={
            "detector": ac.get("AnalysisComponentType"),
            "message": ac.get("Message"),
            "affected_paths": ac.get("AffectedLogAtomPaths"),
            "affected_values": ac.get("AffectedLogAtomValues"),
            "log_lines_count": ld.get("LogLinesCount"),
        },
    )


# ----------------------------------------------------------------- loaders

def _iter_json_lines(path: Path):
    """(line_index, record | None, error | None, is_blank) for every line."""
    with open(path, "r", encoding=TEXT_ENCODING, errors=TEXT_ERRORS) as fh:
        for idx, line in enumerate(fh):
            if not line.strip():
                yield idx, None, None, True
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError as e:
                yield idx, None, f"malformed JSON ({e.msg})", False
                continue
            if not isinstance(rec, dict):
                yield idx, None, "JSON value is not an object", False
                continue
            yield idx, rec, None, False


def load_wazuh_file(path: Path, scenario: str, rep: NormaliseReport) -> list[Alert]:
    out: list[Alert] = []
    eve_keys: Counter = Counter()
    fast_pending: list[tuple[int, dict, dict]] = []
    rep.wazuh_file = str(path)
    for idx, rec, err, blank in _iter_json_lines(path):
        rep.wazuh_lines += 1
        if blank:
            rep.wazuh_blank += 1
            continue
        if err:
            rep.wazuh_invalid += 1
            rep.note_invalid(path.name, idx, err)
            continue
        loc = rec.get("location")
        try:
            if loc == SURICATA_FAST:
                f = _parse_fast(rec.get("full_log") or "")
                if f is None:
                    raise ValueError("fast.log line does not match the expected format")
                rep.suricata_fast += 1
                fast_pending.append((idx, rec, f))
                continue
            if "@timestamp" not in rec:
                raise ValueError("missing @timestamp")
            ts, had = parse_iso_utc(str(rec["@timestamp"]))
            if not had:
                rep.timestamps_without_offset += 1
            if loc == SURICATA_EVE:
                a = _from_suricata_eve(rec, scenario, idx, ts)
                eve_keys[_fast_key(ts, a.signature_id, a.src_ip, a.src_port, a.dst_ip,
                                   a.dst_port, a.extra.get("proto"), a.agent_ip)] += 1
                rep.suricata_eve += 1
            else:
                a = _from_wazuh(rec, scenario, idx, ts)
                rep.wazuh_native += 1
        except (ValueError, TypeError, KeyError) as e:
            rep.wazuh_invalid += 1
            rep.note_invalid(path.name, idx, str(e))
            continue
        out.append(a)
    # A fast.log alert is a duplicate only if an eve.json alert with the same
    # millisecond timestamp and signature id exists. Matched as a multiset so
    # three fast copies cannot all claim one eve twin.
    for idx, rec, f in fast_pending:
        k = _fast_key(f["ts"], f["sid"], f["src"], f["sport"], f["dst"], f["dport"],
                      f["proto"], (rec.get("agent") or {}).get("ip"))
        if eve_keys[k] > 0:
            eve_keys[k] -= 1
            rep.suricata_fast_twinned += 1
        else:
            rep.suricata_fast_orphan += 1
            out.append(_from_suricata_fast(rec, scenario, idx, f))
    return out


def load_aminer_file(path: Path, scenario: str, rep: NormaliseReport) -> list[Alert]:
    out: list[Alert] = []
    rep.aminer_file = str(path)
    for idx, rec, err, blank in _iter_json_lines(path):
        rep.aminer_lines += 1
        if blank:
            rep.aminer_blank += 1
            continue
        if err:
            rep.aminer_invalid += 1
            rep.note_invalid(path.name, idx, err)
            continue
        if (rec.get("AnalysisComponent") or {}).get("TrainingMode") is True:
            rep.aminer_training += 1
            continue
        try:
            out.append(_from_aminer(rec, scenario, idx))
            rep.aminer_parsed += 1
        except (ValueError, TypeError) as e:
            rep.aminer_invalid += 1
            rep.note_invalid(path.name, idx, str(e))
    return out


def _dup_key(a: Alert) -> tuple | None:
    """Same sensor, same detector/rule, same host, same second, same line.

    Wazuh: measured on russellmitchell, mail.info + mail.log + syslog carry
    the same 4,844 observations. signature_id stays IN the key: 5 groups pair
    rule 9705 (single invalid login) with rule 9751 (brute-force aggregate) on
    one line - two detections, not duplicates.
    AMiner: user.log + syslog + messages carry identical lines (e.g. one HORDE
    failure appearing as three alerts). Detector name stays in the key.
    """
    if not a.raw_log or a.source not in ("wazuh", "aminer"):
        return None
    return (a.source, a.agent_ip, int(a.timestamp), a.signature_id,
            a.signature, a.raw_log)


def merge_duplicates(alerts: list[Alert], rep: NormaliseReport) -> list[Alert]:
    """Collapse one observation delivered through several log files.

    The first alert in time order survives and records the others in
    extra["merged_ids"] and extra["also_seen_in"]; nothing is discarded
    without a trace.
    """
    first: dict[tuple, Alert] = {}
    out: list[Alert] = []
    divergent: set = set()
    loose: dict[tuple, str | None] = {}
    for a in alerts:
        k = _dup_key(a)
        if k is None:
            out.append(a)
            continue
        lk = (a.source, a.agent_ip, int(a.timestamp), a.raw_log)
        if lk in loose and loose[lk] != a.signature_id:
            divergent.add(lk)
        loose.setdefault(lk, a.signature_id)
        f = first.get(k)
        if f is None:
            first[k] = a
            out.append(a)
            continue
        f.extra.setdefault("merged_ids", []).append(a.alert_id)
        f.extra.setdefault("also_seen_in", []).append(a.log_source)
        if a.source == "wazuh":
            rep.merged_wazuh += 1
        else:
            rep.merged_aminer += 1
    rep.divergent_rule_groups = len(divergent)
    return out


def _numeric_id(alert_id: str) -> int:
    try:
        return int(alert_id.rsplit(":", 1)[1])
    except (IndexError, ValueError):
        return -1


SOURCE_ORDER = {"wazuh": 0, "suricata": 1, "aminer": 2}


def sort_key(a: Alert) -> tuple:
    """Deterministic total order: time, then sensor, then file position."""
    return (a.timestamp, SOURCE_ORDER.get(a.source, 9), _numeric_id(a.alert_id))


def alert_files(alerts_dir: Path, scenario: str) -> tuple[Path, Path]:
    return (Path(alerts_dir) / f"{scenario}_wazuh.json",
            Path(alerts_dir) / f"{scenario}_aminer.json")


def load_scenario(alerts_dir: Path, scenario: str, max_invalid: int = 0,
                  merge_dups: bool = True) -> tuple[list[Alert], NormaliseReport]:
    """Load, normalise and de-duplicate every alert for one scenario.

    Both files are required. Raises FileNotFoundError if either is missing and
    NormaliseError if invalid records exceed max_invalid or the counts fail to
    reconcile.
    """
    wz, am = alert_files(alerts_dir, scenario)
    missing = [str(p) for p in (wz, am) if not p.is_file()]
    if missing:
        raise FileNotFoundError("alert file(s) not found: " + "; ".join(missing))
    rep = NormaliseReport(scenario=scenario)
    alerts = load_wazuh_file(wz, scenario, rep) + load_aminer_file(am, scenario, rep)
    alerts.sort(key=sort_key)
    if merge_dups:
        alerts = merge_duplicates(alerts, rep)
    rep.output = len(alerts)
    rep.by_source = dict(Counter(a.source for a in alerts))
    invalid = rep.wazuh_invalid + rep.aminer_invalid
    if invalid > max_invalid:
        raise NormaliseError(
            f"{invalid} invalid record(s) exceed --max-invalid {max_invalid}:\n   "
            + "\n   ".join(rep.invalid_examples))
    bad = rep.reconcile()
    if bad:
        raise NormaliseError("count reconciliation failed: " + "; ".join(bad))
    return alerts, rep
