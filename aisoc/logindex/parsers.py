"""Timestamp and entity extraction for defender log lines.

Every line is indexed with its raw text whether or not anything parses. A
parser only ADDS a timestamp and typed entities (IP, user, pid, DNS name ...).
Nothing is invented: when no timestamp can be read the line keeps ts=None and
the method says why; coverage is reported per file.

TIMESTAMP METHODS (recorded per line, so every time can be traced)
    audit_epoch            msg=audit(<epoch>.<ms>:<serial>)         exact UTC
    apache_offset          [21/Jan/2022:00:00:09 +0000]             offset honoured
    iso_offset             2022-01-21T00:00:09.123Z / +00:00        offset honoured
    json_iso               "@timestamp" / "timestamp" field         offset honoured
    iso_naive_utc          2022-01-21 00:09:11 (no zone)            ASSUMED UTC
    apache_error_naive_utc [Mon Jan 24 13:01:53.940645 2022]         ASSUMED UTC
    syslog_year            Jan 21 00:00:09 (no year, no zone)       year from config, ASSUMED UTC
    syslog_year_rollover   as above, after a Dec->Jan wrap in the same file
The ASSUMED ones are checked afterwards against Wazuh alerts, whose
@timestamp is UTC (see build.verify_timestamps). A family whose assumption
fails the check is flagged in every bundle that uses it.
"""

from __future__ import annotations

import calendar
import json
import re
from dataclasses import dataclass

from aisoc.logindex.lines import location_family

MONTHS = {m: i for i, m in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1)}

_SYSLOG_TS = re.compile(
    r"^(?P<mon>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) {1,2}(?P<d>\d{1,2}) "
    r"(?P<H>\d\d):(?P<M>\d\d):(?P<S>\d\d)(?P<f>\.\d+)?(?=\s|$)")
_ISO_TS = re.compile(
    r"^(?P<Y>\d{4})-(?P<m>\d\d)-(?P<d>\d\d)[T ](?P<H>\d\d):(?P<M>\d\d):(?P<S>\d\d)"
    r"(?P<f>[.,]\d+)?(?P<tz>Z|[+-]\d\d:?\d\d)?")
_APACHE_ACCESS_TS = re.compile(
    r"\[(?P<d>\d\d)/(?P<mon>[A-Z][a-z]{2})/(?P<Y>\d{4}):(?P<H>\d\d):(?P<M>\d\d):(?P<S>\d\d)"
    r" (?P<tz>[+-]\d{4})\]")
_APACHE_ERROR_TS = re.compile(
    r"^\[[A-Z][a-z]{2} (?P<mon>[A-Z][a-z]{2}) {1,2}(?P<d>\d{1,2}) (?P<H>\d\d):(?P<M>\d\d):"
    r"(?P<S>\d\d)(?P<f>\.\d+)? (?P<Y>\d{4})\]")
_AUDIT_TS = re.compile(r"msg=audit\((?P<sec>\d+)\.(?P<ms>\d+):(?P<serial>\d+)\)")
AUDIT_TS = _AUDIT_TS

_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
MAX_ENTITIES = 24
MAX_VALUE = 1000


class FileContext:
    """Per-file state for yearless syslog timestamps."""

    def __init__(self, year: int):
        self.year = year
        self.last_month = 0
        self.rolled = False

    def resolve_year(self, month: int) -> tuple[int, bool]:
        if self.last_month and month < self.last_month - 6:   # Dec -> Jan wrap
            self.year += 1
            self.rolled = True
        self.last_month = month
        return self.year, self.rolled


def _timegm(Y: int, m: int, d: int, H: int, M: int, S: int) -> int | None:
    """calendar.timegm silently normalises Feb 30 to Mar 2; refuse impossible times."""
    if not (1 <= m <= 12 and 1 <= d <= calendar.monthrange(Y, m)[1]
            and H < 24 and M < 60 and S < 61):
        return None
    return calendar.timegm((Y, m, d, H, M, min(S, 59)))


def _tz_seconds(tz: str | None) -> int:
    if not tz or tz == "Z":
        return 0
    sign = -1 if tz[0] == "-" else 1
    t = tz[1:].replace(":", "")
    return sign * (int(t[:2]) * 3600 + int(t[2:4]) * 60)


def _frac(f: str | None) -> float:
    return float("0." + f[1:]) if f else 0.0


def ts_syslog(text: str, ctx: FileContext):
    m = _SYSLOG_TS.match(text)
    if not m:
        return None
    mon = MONTHS[m["mon"]]
    year, rolled = ctx.resolve_year(mon)
    t = _timegm(year, mon, int(m["d"]), int(m["H"]), int(m["M"]), int(m["S"]))
    if t is None:
        return None
    return t + _frac(m["f"]), ("syslog_year_rollover" if rolled else "syslog_year")


def ts_iso(text: str, _ctx=None):
    m = _ISO_TS.match(text)
    if not m:
        return None
    t = _timegm(int(m["Y"]), int(m["m"]), int(m["d"]), int(m["H"]), int(m["M"]), int(m["S"]))
    if t is None:
        return None
    f = m["f"].replace(",", ".") if m["f"] else None
    t = t + _frac(f) - _tz_seconds(m["tz"])
    return t, ("iso_offset" if m["tz"] else "iso_naive_utc")


def ts_apache_access(text: str, _ctx=None):
    m = _APACHE_ACCESS_TS.search(text, 0, 400)
    if not m or m["mon"] not in MONTHS:
        return None
    t = _timegm(int(m["Y"]), MONTHS[m["mon"]], int(m["d"]), int(m["H"]), int(m["M"]), int(m["S"]))
    if t is None:
        return None
    return t - _tz_seconds(m["tz"]), "apache_offset"


def ts_apache_error(text: str, _ctx=None):
    m = _APACHE_ERROR_TS.match(text)
    if not m or m["mon"] not in MONTHS:
        return None
    t = _timegm(int(m["Y"]), MONTHS[m["mon"]], int(m["d"]), int(m["H"]), int(m["M"]), int(m["S"]))
    if t is None:
        return None
    return t + _frac(m["f"]), "apache_error_naive_utc"


def ts_audit(text: str, _ctx=None):
    m = _AUDIT_TS.search(text, 0, 120)
    if not m:
        return None
    return int(m["sec"]) + int(m["ms"]) / 10 ** len(m["ms"]), "audit_epoch"


_FAST_TS = re.compile(r"^(?P<m>\d\d)/(?P<d>\d\d)/(?P<Y>\d{4})-(?P<H>\d\d):(?P<M>\d\d):"
                      r"(?P<S>\d\d)(?P<f>\.\d+)?")
_WGET_TS = re.compile(r"^--(?P<Y>\d{4})-(?P<m>\d\d)-(?P<d>\d\d) (?P<H>\d\d):(?P<M>\d\d):"
                      r"(?P<S>\d\d)--")


def ts_fastlog(text: str, _ctx=None):
    """Suricata fast.log: 01/20/2022-13:47:10.511567 (month first, no zone)."""
    m = _FAST_TS.match(text)
    if not m:
        return None
    t = _timegm(int(m["Y"]), int(m["m"]), int(m["d"]), int(m["H"]), int(m["M"]), int(m["S"]))
    if t is None:
        return None
    return t + _frac(m["f"]), "suricata_fast_naive_utc"


def ts_wget(text: str, _ctx=None):
    """wget progress header: --2022-01-24 03:59:22--  URL (no zone). Only this line
    carries a time; the response and progress lines after it do not."""
    m = _WGET_TS.match(text)
    if not m:
        return None
    t = _timegm(int(m["Y"]), int(m["m"]), int(m["d"]), int(m["H"]), int(m["M"]), int(m["S"]))
    if t is None:
        return None
    return t, "wget_naive_utc"


def ts_json(text: str, _ctx=None, obj=None):
    if obj is None:
        return None
    for k in ("@timestamp", "timestamp"):
        v = obj.get(k)
        if isinstance(v, str):
            r = ts_iso(v)
            if r:
                return r[0], "json_iso"
    return None


# ----------------------------------------------------------------- kinds

SYSLOG_BASES = {"syslog", "messages", "user.log", "mail.log", "mail.info", "mail.err",
                "mail.warn", "daemon.log", "kern.log", "cron.log", "debug"}


def kind_of(fam: str) -> str:
    d, _, b = fam.partition("|")
    top = d.split("/")[0]
    if top in ("apache2", "horde"):
        return {"*access*": "apache_access", "*error*": "apache_error"}.get(b, "generic")
    if top == "suricata":
        if b == "fast.log":
            return "suricata_fast"
        if b == "stats.log":
            return "sensor_stats"
    if top == "audit" or b == "audit.log":
        return "audit"
    if b == "dnsmasq.log":
        return "dnsmasq"
    if b in ("auth.log", "secure"):
        return "auth"
    if b == "openvpn.log":
        return "openvpn"
    if top.startswith("logstash") or b.endswith((".json", ".jsonl")):
        return "json"
    if top == "exim4":
        return "iso_text"
    if b in SYSLOG_BASES:
        return "syslog"
    return "generic"


_TS_ORDER = {
    "auth": (ts_syslog, ts_iso),
    "syslog": (ts_syslog, ts_iso),
    "dnsmasq": (ts_syslog, ts_iso),
    "apache_access": (ts_apache_access,),
    "apache_error": (ts_apache_error, ts_wget, ts_iso),
    "suricata_fast": (ts_fastlog,),
    "sensor_stats": (),
    "audit": (ts_audit,),
    "openvpn": (ts_iso,),
    "iso_text": (ts_iso,),
    "json": (),
    "generic": (ts_syslog, ts_iso, ts_apache_error, ts_apache_access, ts_audit, ts_fastlog,
                ts_wget),
}

# ----------------------------------------------------------------- entities

_SYSLOG_HDR = re.compile(
    r"^(?:[A-Z][a-z]{2} {1,2}\d{1,2} \d\d:\d\d:\d\d(?:\.\d+)?|\d{4}-\d\d-\d\d[T ]\S+)\s+"
    r"(?:(?P<host>[\w.-]+)\s+)?(?P<prog>[\w./@-]+?)(?:\[(?P<pid>\d+)\])?:\s?(?P<msg>.*)$")
_AUTH_PATTERNS = (
    (re.compile(r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) port \d+"),
     "auth_success"),
    (re.compile(r"Failed (?P<method>\S+) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)"
                r" port \d+"), "auth_failure"),
    (re.compile(r"Invalid user (?P<user>\S*) from (?P<ip>\S+)"), "auth_invalid_user"),
    (re.compile(r"session (?:opened|closed) for user (?P<user>[^\s(]+)(?:\(uid=\d+\))?"
                r"(?: by (?P<by>[^\s(]*)\(uid=\d+\))?"), None),
    (re.compile(r"Successful su for (?P<user>\S+) by (?P<by>\S+)"), "su_success"),
    (re.compile(r"FAILED su for (?P<user>\S+) by (?P<by>\S+)"), "su_failure"),
    (re.compile(r"^\s*(?P<by>\S+) : .*?USER=(?P<user>\S+) ; COMMAND=(?P<cmd>.*)$"), "sudo_command"),
)
_PAM_FAIL = re.compile(r"authentication failure;")
_PAM_RHOST = re.compile(r"(?<![\w])rhost=(\S+)")
_PAM_USER = re.compile(r"(?<![\w])user=(\S+)")
_PAM_RUSER = re.compile(r"(?<![\w])ruser=(\S+)")
_AUDIT_KV = re.compile(r"(?<![\w-])([A-Za-z_][\w-]*)=(?:\"([^\"]*)\"|([^\s'\"]+))")
_AUDIT_KEEP = {"type": "audit_type", "pid": "pid", "ppid": "ppid", "uid": "uid",
               "auid": "auid", "euid": "euid", "ses": "ses", "comm": "comm", "exe": "exe",
               "acct": "user", "key": "audit_key", "terminal": "terminal", "res": "result",
               "success": "result", "op": "op", "syscall": "syscall", "name": "path",
               "cwd": "cwd", "tty": "tty"}
_APACHE_ACCESS = re.compile(
    r'^(?:(?P<vhost>\S+:\d+) )?(?P<ip>\S+) \S+ (?P<ruser>\S+) \[[^\]]+\] '
    r'"(?P<req>(?:[^"\\]|\\.)*)" (?P<status>\d{3}|-) (?P<size>\S+)'
    r'(?: "(?P<ref>(?:[^"\\]|\\.)*)" "(?P<ua>(?:[^"\\]|\\.)*)")?')
_APACHE_ERR_CLIENT = re.compile(r"\[client (?P<ip>[^\]\s]+?)(?::\d+)?\]")
_APACHE_ERR_PID = re.compile(r"\[pid (?P<pid>\d+)(?::tid \d+)?\]")
_APACHE_ERR_MOD = re.compile(r"\] \[(?P<mod>[\w-]+):(?P<lvl>\w+)\]")
_DNSMASQ = re.compile(
    r"dnsmasq(?:\[\d+\])?: (?P<act>query\[(?P<qt>[A-Za-z0-9]+)\]|forwarded|reply|cached|config"
    r"|/etc/hosts|validation \S+|dnssec-query\[\w+\]) (?P<name>\S+) "
    r"(?P<rel>from|to|is) (?P<val>.+?)\s*$")
_OPENVPN = re.compile(r"^\S+ \S+ (?:(?P<user>[^/\s]+)/)?(?P<ip>\d{1,3}(?:\.\d{1,3}){3}):\d+ ")


def _ok_ip(s: str) -> bool:
    try:
        return all(0 <= int(p) <= 255 for p in s.split("."))
    except ValueError:
        return False


def _clean(v) -> str | None:
    if v is None:
        return None
    v = str(v).strip().strip("'\"")
    if v in ("", "-", "?", "(none)", "(unknown)", "unknown"):
        return None
    return v[:MAX_VALUE]


def _hexdecode(v: str) -> str | None:
    if len(v) >= 2 and len(v) % 2 == 0 and all(c in "0123456789ABCDEFabcdef" for c in v):
        try:
            return bytes.fromhex(v).replace(b"\x00", b" ").decode("utf-8", "surrogateescape")
        except ValueError:
            return None
    return None


def _dns_domain(name: str) -> str | None:
    labels = [x for x in name.rstrip(".").split(".") if x]
    return ".".join(labels[-2:]).lower() if len(labels) >= 2 else None


def ents_syslog_common(text: str, out: list) -> str:
    m = _SYSLOG_HDR.match(text)
    if not m:
        return text
    if m["prog"]:
        out.append(("program", "", m["prog"]))
    if m["pid"]:
        out.append(("pid", "", m["pid"]))
    return m["msg"] or ""


def ents_auth(text: str, out: list) -> None:
    msg = ents_syslog_common(text, out)
    for rx, event in _AUTH_PATTERNS:
        m = rx.search(msg)
        if not m:
            continue
        g = m.groupdict()
        if _clean(g.get("user")):
            out.append(("user", "target" if g.get("by") is not None else "", _clean(g["user"])))
        if _clean(g.get("by")):
            out.append(("user", "actor", _clean(g["by"])))
        if g.get("ip") and _ok_ip(g["ip"]) and _IPV4.fullmatch(g["ip"]):
            out.append(("ip", "src", g["ip"]))
        if g.get("method"):
            out.append(("auth_method", "", g["method"]))
        if g.get("cmd"):
            out.append(("cmdline", "", g["cmd"][:MAX_VALUE]))
        if event:
            out.append(("auth_event", "", event))
        return
    if _PAM_FAIL.search(msg):
        out.append(("auth_event", "", "auth_failure"))
        for rx, et, role in ((_PAM_USER, "user", "target"), (_PAM_RUSER, "user", "actor")):
            m = rx.search(msg)
            if m and _clean(m.group(1)):
                out.append((et, role, _clean(m.group(1))))
        m = _PAM_RHOST.search(msg)
        if m and _IPV4.fullmatch(m.group(1)) and _ok_ip(m.group(1)):
            out.append(("ip", "src", m.group(1)))


def ents_audit(text: str, out: list) -> None:
    m = _AUDIT_TS.search(text, 0, 120)
    if m:
        out.append(("audit_event", "", f"{m['sec']}.{m['ms']}:{m['serial']}"))
    for k, quoted, bare in _AUDIT_KV.findall(text):
        v = quoted if quoted else bare
        if k in ("proctitle", "cmd"):
            dec = _hexdecode(bare) if bare else quoted
            if dec:
                out.append(("cmdline", "", dec[:MAX_VALUE]))
            continue
        if k == "addr" and _IPV4.fullmatch(v or "") and _ok_ip(v):
            out.append(("ip", "src", v))
            continue
        et = _AUDIT_KEEP.get(k)
        if et and _clean(v) is not None:
            out.append((et, "", _clean(v)))


def ents_apache_access(text: str, out: list) -> None:
    m = _APACHE_ACCESS.match(text)
    if not m:
        return
    if _IPV4.fullmatch(m["ip"]) and _ok_ip(m["ip"]):
        out.append(("ip", "client", m["ip"]))
    if _clean(m["ruser"]):
        out.append(("user", "http_auth", _clean(m["ruser"])))
    parts = m["req"].split(" ")
    if len(parts) >= 2:
        out.append(("http_method", "", parts[0][:20]))
        out.append(("url", "", parts[1][:MAX_VALUE]))
    if m["status"] != "-":
        out.append(("http_status", "", m["status"]))
    if m["ua"] and m["ua"] != "-":
        out.append(("user_agent", "", m["ua"][:500]))
    if m["vhost"]:
        out.append(("vhost", "", m["vhost"]))


def ents_apache_error(text: str, out: list) -> None:
    for rx, et, role in ((_APACHE_ERR_CLIENT, "ip", "client"), (_APACHE_ERR_PID, "pid", "")):
        m = rx.search(text)
        if m:
            v = m.group(1)
            if et != "ip" or (_IPV4.fullmatch(v) and _ok_ip(v)):
                out.append((et, role, v))
    m = _APACHE_ERR_MOD.search(text)
    if m:
        out.append(("apache_module", "", f"{m['mod']}:{m['lvl']}"))


def ents_dnsmasq(text: str, out: list) -> None:
    ents_syslog_common(text, out)
    m = _DNSMASQ.search(text)
    if not m:
        return
    act = m["act"].split("[")[0].split(" ")[0]
    out.append(("dns_action", "", act))
    if m["qt"]:
        out.append(("dns_qtype", "", m["qt"]))
    out.append(("dns_name", "", m["name"][:MAX_VALUE]))
    dom = _dns_domain(m["name"])
    if dom:
        out.append(("dns_domain", "", dom))
    val = m["val"]
    if _IPV4.fullmatch(val) and _ok_ip(val):
        role = {"from": "client", "to": "upstream", "is": "answer"}[m["rel"]]
        out.append(("ip", role, val))
    elif m["rel"] == "is":
        out.append(("dns_answer", "", val[:200]))


def ents_openvpn(text: str, out: list) -> None:
    m = _OPENVPN.match(text)
    if m:
        if m["user"]:
            out.append(("vpn_user", "", m["user"]))
        if _ok_ip(m["ip"]):
            out.append(("ip", "remote", m["ip"]))


def ents_json(obj: dict, out: list) -> None:
    def get(path):
        cur = obj
        for p in path.split("."):
            if not isinstance(cur, dict):
                return None
            cur = cur.get(p)
        return cur
    for path, et, role in (("src_ip", "ip", "src"), ("dest_ip", "ip", "dst"),
                           ("source.ip", "ip", "src"), ("destination.ip", "ip", "dst"),
                           ("dns.rrname", "dns_name", ""), ("http.hostname", "http_host", ""),
                           ("http.url", "url", ""), ("http.http_user_agent", "user_agent", ""),
                           ("event_type", "event_type", ""), ("host.name", "hostname", ""),
                           ("user.name", "user", "")):
        v = get(path)
        if isinstance(v, (str, int)) and _clean(v):
            out.append((et, role, _clean(v)))


# Entity types stored in the index as search pivots. Everything else a parser
# extracts (program, http_status, audit op, ...) is display detail: it is
# re-derived from the raw line when a bundle is built, so it costs no space.
PIVOT_TYPES = {"ip", "user", "dns_name", "dns_domain", "audit_event", "ses", "auid", "pid",
               "ppid", "exe", "comm", "cmdline", "vpn_user", "audit_key", "path", "url",
               "user_agent"}
UNSET_IDS = {"4294967295", "-1", "unset"}
PID_KINDS = {"auth", "syslog", "audit", "apache_error"}


def pivots(kind: str, ents: list) -> list:
    """The subset of a line's entities worth an index entry."""
    out = []
    for et, role, v in ents:
        if et not in PIVOT_TYPES:
            continue
        if et in ("auid", "ses") and v in UNSET_IDS:
            continue
        if et in ("pid", "ppid") and kind not in PID_KINDS:
            continue
        out.append((et, role, v))
    return out


_FAST_LINE = re.compile(r"\[\*\*\] \[\d+:(?P<sid>\d+):\d+\] .*? \{(?P<proto>[^}]+)\} "
                        r"(?P<src>[\d.]+):(?P<sport>\d+) -> (?P<dst>[\d.]+):(?P<dport>\d+)\s*$")
_WGET_URL = re.compile(r"^--\d{4}-\d\d-\d\d \d\d:\d\d:\d\d--\s+(?P<url>\S+)")


def fast_key(text: str):
    """(sid, src, sport, dst, dport) of a fast.log line, or None."""
    m = _FAST_LINE.search(text)
    if not m:
        return None
    return m["sid"], m["src"], int(m["sport"]), m["dst"], int(m["dport"])


def ents_suricata_fast(text: str, out: list) -> None:
    m = _FAST_LINE.search(text)
    if m:
        out.append(("suricata_sid", "", m["sid"]))
        for role, ip in (("src", m["src"]), ("dst", m["dst"])):
            if _ok_ip(ip):
                out.append(("ip", role, ip))


def ents_apache_error_or_output(text: str, out: list) -> None:
    m = _WGET_URL.match(text)
    if m:
        out.append(("url", "download", m["url"][:MAX_VALUE]))
        return
    ents_apache_error(text, out)


_ENTS = {"auth": ents_auth, "syslog": ents_syslog_common, "dnsmasq": ents_dnsmasq,
         "apache_access": ents_apache_access, "apache_error": ents_apache_error_or_output,
         "suricata_fast": ents_suricata_fast,
         "audit": ents_audit, "openvpn": ents_openvpn}


INNER_KIND_BY_DATASET = {"system.auth": "auth", "system.syslog": "syslog",
                         "apache.access": "apache_access", "apache.error": "apache_error",
                         "auditd.log": "audit"}


@dataclass
class Parsed:
    """One parsed line. For a forwarded record (a Beats/Logstash JSON wrapper
    around an original log line) `inner` is that original line, `ts` is ITS
    event time and `collector_ts` the wrapper's collection time, kept apart."""
    ts: float | None
    method: str | None
    ents: list
    inner: str | None = None
    inner_family: str | None = None
    inner_kind: str | None = None
    src_hostname: str | None = None
    collector_ts: float | None = None


def _jget(obj, path):
    cur = obj
    for p in path.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(p)
    return cur


def _finish(ents: list, text: str) -> list:
    seen = {(e[0], e[2]) for e in ents if e[0] == "ip"}
    for ip in _IPV4.findall(text[:4000]):
        if ("ip", ip) not in seen and _ok_ip(ip):
            ents.append(("ip", "", ip))
            seen.add(("ip", ip))
    uniq, keys = [], set()
    for e in ents:
        k = (e[0], e[1], e[2])
        if k not in keys and e[2] is not None:
            keys.add(k)
            uniq.append(e)
        if len(uniq) >= MAX_ENTITIES:
            break
    return uniq


def _parse_plain(kind: str, text: str, ctx: FileContext):
    ts = None
    for fn in _TS_ORDER.get(kind, _TS_ORDER["generic"]):
        r = fn(text, ctx)
        if r:
            ts = r
            break
    ents: list = []
    if kind in _ENTS:
        _ENTS[kind](text, ents)
    ents = _finish(ents, text)
    return (ts[0], ts[1], ents) if ts else (None, None, ents)


def parse_event(kind: str, text: str, ctx: FileContext) -> Parsed:
    if kind == "json" or (kind == "generic" and text.startswith("{")):
        try:
            obj = json.loads(text)
        except ValueError:
            obj = None
        if isinstance(obj, dict):
            coll = ts_json(text, ctx, obj)
            coll_ts = coll[0] if coll else None
            hn = _jget(obj, "host.name") or _jget(obj, "agent.hostname") or _jget(obj, "host.hostname")
            hn = hn if isinstance(hn, str) and hn else None
            msg = obj.get("message")
            if isinstance(msg, str) and msg:
                path = _jget(obj, "log.file.path")
                fam = location_family(path) if isinstance(path, str) else None
                ik = kind_of(fam) if fam else INNER_KIND_BY_DATASET.get(
                    _jget(obj, "event.dataset") or "", "generic")
                ts, method, ents = _parse_plain(ik, msg, ctx)
                if hn:
                    ents.append(("hostname", "source", hn))
                if ts is None and coll_ts is not None:
                    ts, method = coll_ts, "collector_time_only"
                return Parsed(ts, method, ents, msg, fam, ik, hn, coll_ts)
            ents: list = []
            ents_json(obj, ents)
            return Parsed(coll_ts, "json_iso" if coll else None, _finish(ents, text),
                          src_hostname=hn, collector_ts=coll_ts)
    ts, method, ents = _parse_plain(kind, text, ctx)
    return Parsed(ts, method, ents)


def parse_line(kind: str, text: str, ctx: FileContext):
    """-> (ts or None, method or None, [(etype, role, value), ...])."""
    p = parse_event(kind, text, ctx)
    return p.ts, p.method, p.ents
