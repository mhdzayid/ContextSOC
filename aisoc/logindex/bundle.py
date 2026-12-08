"""Assemble a bounded, traceable evidence bundle for one alert. AGENT-SAFE.

    python -m aisoc.logindex.bundle --scenario russellmitchell --sample 5
    python -m aisoc.logindex.bundle --scenario russellmitchell --alert-ids russellmitchell:wazuh:123

INPUTS
    data/indexes/<s>.sqlite                       built by aisoc.logindex.build
    data/context/<s>/assets.yaml                  sanitised inventory; must be the file
                                                  the index was built with (sha256 checked)
    outputs/evalset/evalset_<s>.agent_inputs.jsonl  selects WHICH alerts to bundle.
        Every row must be {alert_id, alert}, the inner alert_id and scenario must
        agree, and the alert must equal, field for field (nested fields
        included), the alert stored in the index from the AIT-ADS files. Any
        difference - an added field such as eval_label, a changed value - is
        refused. The bundle then uses the indexed copy.

BUNDLE SECTIONS
    alert            the normalised alert
    trigger          the log line(s) the alert came from, and how they were found
    related_events   lines sharing an identifier with the alert. Network-wide
                     identifiers (IP, user, DNS name, URL) may match on the
                     alert's host and its peers; host-local ones (pid, audit
                     session, login uid, exe) only on the alert's own host.
                     Lines whose ONLY shared identifier is the address of a
                     DNS server or firewall (every client's traffic names it)
                     are listed after the others, counted separately and
                     labelled link = infrastructure_ip_only: candidate context.
    same_account_other_hosts   the alert's accounts seen on other hosts
    related_alerts   other alerts sharing host, IP or account, in a window; each
                     says what it matched on (matched_on); infrastructure-IP-only
                     matches are separate and last, as for events
    asset_context    inventory facts for the host, IPs and accounts involved
    retrieval_notes  every search made, totals vs returned, ambiguity,
                     de-duplicated collector copies, missing sources, timestamp status
    budget           measured on the exact compact JSON the model would receive;
                     token counts are chars/4 ESTIMATES, not tokenizer counts
Every "related" item is a CANDIDATE relation found by a shared identifier or
host, never a confirmed incident link.
No label, rule, stratum or expected verdict is read or written.

Every search is bounded by its window AND by a declared investigation cutoff
(alert time + CUTOFF_AFTER_S). Windows, caps, cutoff and budget below are
STARTING SETTINGS to be measured on development alerts, not tuned values.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from pathlib import Path

from aisoc.logindex.build import hostname_map, load_inventory, source_host
from aisoc.logindex.lines import location_family
from aisoc.logindex.parsers import AUDIT_TS, kind_of
from aisoc.logindex.store import LogStore, utc

EXIT_OK, EXIT_FAILED, EXIT_USAGE = 0, 1, 2
BUNDLE_VERSION = 5

WINDOW_S = {"auth": 120, "audit": 120, "web": 120, "dns": 60, "vpn": 120, "network": 120,
            "system": 120, "metrics": 120, "other": 120}
EXACT_WINDOW_S = 300          # the alert's own line must be this close to the alert time
ALERT_WINDOW_S = 600          # related alerts
ACCOUNT_WINDOW_S = 600        # same account on other hosts
CUTOFF_AFTER_S = 3600         # nothing later than alert time + this is ever retrieved
CAPS = {"trigger": 5, "related_events": 40, "proximity_events": 20, "account_events": 10,
        "related_alerts": 10, "pivots": 12, "context_triggers": 2, "context_before": 3,
        "context_after": 15, "infrastructure_events": 10, "infrastructure_alerts": 5}
MAX_TEXT_CHARS = 1500
EXCERPT_STEPS = (600, 200)    # further excerpting when the bundle is still too large
BUDGET_CHARS = 24000          # ~6,000 tokens at ~4 chars/token (heuristic; check with the model)
NOISE_IPS = {"127.0.0.1", "0.0.0.0", "::1"}
UNSET_IDS = {"4294967295", "-1", "unset"}
# Identifiers that only mean something on one machine: never matched across hosts.
HOST_LOCAL = {"pid", "ppid", "ses", "auid", "audit_event", "exe", "comm"}
# Which identifiers on the trigger line become pivots, per alert kind:
# (entity type, role); role "*" = any role.
TRIGGER_PIVOTS = {
    "auth": {("user", "*"), ("ip", "*"), ("pid", "*")},
    "audit": {("ses", "*"), ("auid", "*"), ("pid", "*"), ("user", "*"), ("ip", "*")},
    "web": {("ip", "client"), ("user", "*")},
    "dns": {("dns_name", "*"), ("ip", "client")},
    "vpn": {("vpn_user", "*"), ("ip", "remote")},
    "system": {("user", "*"), ("ip", "*"), ("pid", "*")},
    "other": {("ip", "*"), ("user", "*")},
}
# Hosts whose address appears in everyone's traffic (resolvers, gateways): an IP
# of theirs links an event to the alert no more than "used the same DNS server".
INFRASTRUCTURE_GROUPS = {"dnsservers", "firewall"}
# Timestamp methods whose zone (or epoch) is written in the line itself.
EXPLICIT_ZONE = {"audit_epoch", "apache_offset", "iso_offset", "json_iso"}
LINK_ID, LINK_INFRA = "shared_identifier", "infrastructure_ip_only"
NOT_COMPANY = "not a company asset"
ALERT_FIELDS = {"alert_id", "source", "scenario", "timestamp", "signature", "signature_id",
                "severity", "category", "src_ip", "dst_ip", "src_port", "dst_port",
                "hostname", "agent_ip", "username", "log_source", "raw_log", "extra",
                "timestamp_utc"}


def model_json(obj) -> str:
    """The representation the model receives and the budget is measured on.
    ASCII-escaped, so lines with non-UTF-8 bytes survive and read back exactly."""
    return json.dumps(obj, ensure_ascii=True, separators=(",", ":"))


def _dns_candidate_matches(event: dict, query: str) -> list[str]:
    """Recognise structured DNS-name evidence in a bounded, already retrieved row.

    Called before text excerpting. No database access, substring matching,
    answer-key access, or inference that a matching name proves one incident.
    The schema-5 index does not index nested dns.query/answers names, so inspect
    the original EVE JSON here without requiring an index migration.
    """
    if event.get("family") != "suricata|eve.json":
        return []
    try:
        obj = json.loads(event.get("text") or "")
    except (ValueError, TypeError):
        return []                 # malformed/excerpted text is not positive evidence
    if not isinstance(obj, dict) or obj.get("event_type") not in ("dns", "alert"):
        return []
    dns = obj.get("dns")
    if not isinstance(dns, dict):
        return []

    def normal(name):
        return name.rstrip(".").lower() if isinstance(name, str) else None

    wanted = normal(query)
    if not wanted:
        return []
    matches = []

    def check(name, field):
        if normal(name) == wanted and field not in matches:
            matches.append(field)

    check(dns.get("rrname"), "dns.rrname")
    queries = dns.get("query")
    if isinstance(queries, list):
        for item in queries:
            if isinstance(item, dict):
                check(item.get("rrname"), "dns.query[].rrname")
    answers = dns.get("answers")
    if isinstance(answers, list):
        for item in answers:
            if not isinstance(item, dict):
                continue
            check(item.get("rrname"), "dns.answers[].rrname")
            if str(item.get("rrtype", "")).upper() == "CNAME":
                check(item.get("rdata"), "dns.answers[].CNAME.rdata")
    grouped = dns.get("grouped")
    if isinstance(grouped, dict) and isinstance(grouped.get("CNAME"), list):
        for name in grouped["CNAME"]:
            check(name, "dns.grouped.CNAME[]")
    return matches


def _rerank_dns_candidates(strong: list[dict], weak: list[dict], query: str):
    """Promote returned infrastructure candidates with an exact structured name.

    Only the bounded returned candidates are checked; do not represent this as
    reclassifying the entire SQL candidate population. Run before dedup/budget.
    """
    promoted, remaining = [], []
    for event in weak:
        fields = _dns_candidate_matches(event, query)
        if fields:
            event["link"] = LINK_ID
            event["dns_name_match"] = {"name": query, "fields": fields}
            promoted.append(event)
        else:
            remaining.append(event)
    ranked = sorted(strong + promoted,
                    key=lambda e: (abs(e.get("dt_from_alert_s") or 0), e.get("ref", "")))
    return ranked, remaining, len(promoted)


def alert_kind(a: dict) -> str:
    if a.get("source") == "suricata":
        ex = a.get("extra") or {}
        if ex.get("dns_query"):
            return "dns"
        if ex.get("http_url") or ex.get("http_hostname"):
            return "web"
        return "network"
    fam = location_family(a.get("log_source"))
    k = kind_of(fam) if fam else "generic"
    return {"auth": "auth", "syslog": "system", "audit": "audit", "apache_access": "web",
            "apache_error": "web", "dnsmasq": "dns", "openvpn": "vpn",
            "json": "metrics"}.get(k, "other")


def _trim(ev: dict, keep_entities: bool, limit: int = MAX_TEXT_CHARS) -> dict:
    ev = dict(ev)
    txt = ev.get("text") or ""
    if len(txt) > limit:
        ev["text"] = txt[:limit] + f" ...[excerpt: {len(txt) - limit} more chars at ref]"
        ev["text_excerpted"] = True
    ev.pop("event_id", None)
    ev.pop("_pos", None)
    if not keep_entities:
        ev.pop("entities", None)
    return ev


# ----------------------------------------------------------------- assets

def is_company_asset(rec: dict) -> bool:
    """Company-operated = not in the testbed's simulated internet.

    The testbed inventory also lists simulated internet hosts (external users,
    other organisations' mail servers, the internet DNS server, employees' home
    machines) but never the attacker. Shown to the agent as-is, "IP is in the
    inventory as an internet host" vs "IP is not in the inventory" separates
    benign from attack traffic without any reasoning (measured on the dev set:
    7/7 benign vs 6/6 attack). A real company inventory lists only its own
    assets, so every IP outside them is reported the same way.
    """
    g = set(rec.get("groups") or [])
    return "internet" not in g or "firewall" in g


def _accounts(inv: dict) -> dict:
    """Account affiliation, only where a company record supports it.

    username on a company asset   -> company account (with that workstation)
    openvpn_user anywhere         -> company VPN account (issued by the company VPN)
    anything else                 -> not listed: affiliation unknown
    """
    acc: dict = {}
    for key, rec in inv.items():
        company = is_company_asset(rec)
        u = rec.get("username")
        if u and company:
            a = acc.setdefault(str(u), {"affiliation": "company account",
                                        "company_workstations": [], "vpn_account": False})
            a["affiliation"] = "company account"
            if key not in a["company_workstations"]:
                a["company_workstations"].append(key)
        v = rec.get("openvpn_user")
        if v:
            a = acc.setdefault(str(v), {"affiliation": "company VPN account",
                                        "company_workstations": [], "vpn_account": True})
            a["vpn_account"] = True
    return acc


def infrastructure_ips(inv: dict) -> set[str]:
    """Addresses of inventory hosts in INFRASTRUCTURE_GROUPS (company or not)."""
    out: set[str] = set()
    for rec in inv.values():
        if set(rec.get("groups") or []) & INFRASTRUCTURE_GROUPS:
            out |= set(map(str, rec.get("ipv4_addresses") or []))
            if rec.get("default_ipv4_address"):
                out.add(str(rec["default_ipv4_address"]))
    return out


def time_notes(store: LogStore, events: list[dict]) -> dict:
    """Per host/family/copy: verification status, and whether the zone is written
    in the line or assumed. Two separate questions: an explicit zone ("+0000",
    an epoch) removes the zone assumption but says nothing about whether that
    host's clock was right; only a cross-check against alert times does."""
    keys: dict = {}
    for e in events:
        if e.get("ts") is None:
            continue
        k = f"{e['host']} {e['family']}" + (" (forwarded)" if "forwarded" in e else "")
        d = keys.setdefault(k, {"status": store.time_status(e["host"], e["family"],
                                                            "forwarded" in e),
                                "methods": set()})
        d["methods"].add(e.get("ts_method"))
    out, groups = {}, {"zone_assumed_and_not_cross_checked": [],
                       "zone_explicit_clock_not_cross_checked": [],
                       "collection_time_only": [], "disagrees_with_alert_times": []}
    for k, d in sorted(keys.items()):
        m = sorted(x for x in d["methods"] if x)
        if m and all(x == "collector_time_only" for x in m):
            zone = "n/a: collection time only"
        elif m and all(x in EXPLICIT_ZONE for x in m):
            zone = "explicit"
        elif any(x in EXPLICIT_ZONE or x == "collector_time_only" for x in m):
            zone = "mixed"
        else:
            zone = "assumed UTC"
        st = d["status"]
        out[k] = f"{st}; zone {zone}"
        if st == "mismatch":
            groups["disagrees_with_alert_times"].append(k)
        elif st in ("verified", "exact"):
            continue
        elif zone.startswith("n/a"):
            groups["collection_time_only"].append(k)
        elif zone == "explicit":
            groups["zone_explicit_clock_not_cross_checked"].append(k)
        else:
            groups["zone_assumed_and_not_cross_checked"].append(k)
    flagged = {g: v for g, v in groups.items() if v}
    return {"per_host_family": out, **flagged,
            **({"legend": "status: line times vs alert times (no_pairs/few_pairs: too few"
                          " alerts to check). An explicit zone does not show the clock was"
                          " right."} if flagged else {})}


def _asset_view(inv: dict, ip2host: dict, host: str | None, ips: list, users: list) -> dict:
    out: dict = {"host": None, "ips": {}, "accounts": {}}
    if host and host in inv and is_company_asset(inv[host]):
        out["host"] = {"inventory_key": host, **inv[host]}
    elif host and host in inv:
        out["host"] = {"inventory_key": host, "hostname": inv[host].get("hostname"),
                       "note": "sensor host outside the company network; no asset record"}
    elif host:
        out["host"] = {"inventory_key": host, "note": NOT_COMPANY}
    for ip in ips:
        h = ip2host.get(ip)
        out["ips"][ip] = ({"inventory_key": h, "hostname": inv[h].get("hostname"),
                           "groups": inv[h].get("groups")}
                          if h and is_company_asset(inv[h]) else NOT_COMPANY)
    acc = _accounts(inv)
    for u in users:
        out["accounts"][u] = acc.get(u, {"affiliation": "unknown"})
    out["note"] = ("Inventory facts are documented asset attributes. They do not show that an"
                   " account was authorised to perform any particular action.")
    return out


# ----------------------------------------------------------------- bundle

def _occ(e: dict) -> tuple:
    return e["host"], e["family"], e["text"], e.get("ts")


def _dedupe(events: list[dict], seen: set) -> tuple[list[dict], int]:
    """Drop a collector copy only when a direct copy of the SAME occurrence (same
    host, family, text and time) is present; a forwarded record at another time
    is a separate occurrence and stays."""
    direct = {_occ(e) for e in events if "forwarded" not in e}
    direct |= seen
    out, dropped = [], 0
    for e in events:
        k = _occ(e)
        if "forwarded" in e and k in direct:
            dropped += 1
            continue
        out.append(e)
    return out, dropped


def build_bundle(store: LogStore, inv: dict, ip2host: dict, a: dict) -> dict:
    t_start = time.time()
    aid = a["alert_id"]
    t = float(a["timestamp"])
    cutoff = t + CUTOFF_AFTER_S
    kind = alert_kind(a)
    W = WINDOW_S.get(kind, 120)
    collector = ip2host.get(a.get("agent_ip") or "")          # the sensor's host
    host = source_host(a.get("log_source"), collector, hostname_map(inv))  # where it happened
    fam = location_family(a.get("log_source"))
    ex = a.get("extra") or {}
    notes: list[dict] = []
    indexed = store.families_by_host()
    dedup_dropped = 0

    def span(lo, hi):
        return t - lo, min(t + hi, cutoff)

    def note(search, **kw):
        notes.append({"search": search, **kw})

    if host != collector:
        note("host_lookup", status="event collected on another host",
             source_host=host, collector_host=collector)
    if host is None:
        note("host_lookup", status="sensor IP not in inventory", agent_ip=a.get("agent_ip"))
    elif host not in indexed:
        note("host_lookup", status="no indexed logs for this host", host=host)
    elif fam and fam not in indexed.get(host, []) and a.get("source") != "suricata":
        note("host_lookup", status="alert's log family not indexed on this host",
             host=host, family=fam, indexed_families=indexed.get(host, []))

    # ------------------------------------------------------------ trigger
    trig = {"status": "none", "method": None, "total": 0, "events": []}
    raw = a.get("raw_log")
    src = a.get("src_ip")
    if a.get("source") in ("wazuh", "aminer") and raw and host:
        if fam and kind_of(fam) == "audit" and AUDIT_TS.search(raw):
            m = AUDIT_TS.search(raw)
            key = f"{m['sec']}.{m['ms']}:{m['serial']}"
            n, evs = store.by_entities([("audit_event", key)], *span(5, 5), hosts=[host],
                                       around=t, limit=CAPS["trigger"] * 4)
            trig.update(method="audit_event_id", total=n, events=evs,
                        status="audit_event" if n else "not_found")
            note("trigger_audit_event", event=key, host=host, matched=n, returned=len(evs))
        else:
            n, evs, copies = store.find_exact([host, collector], fam, raw,
                                              *span(EXACT_WINDOW_S, EXACT_WINDOW_S),
                                              around=t, limit=CAPS["trigger"])
            dedup_dropped += copies
            st = "exact_unique" if n == 1 else ("exact_multiple" if n > 1 else "not_found")
            trig.update(method="exact_line_text", total=n, events=evs, status=st)
            note("trigger_exact_line", hosts=sorted({host, collector} - {None}), family=fam,
                 window_s=EXACT_WINDOW_S,
                 matched=n, returned=len(evs),
                 **({"source": "collector (forwarded) copy only"}
                    if evs and all("forwarded" in e for e in evs) else {}),
                 **({"ambiguity": f"{n} occurrences of this exact text; nearest in time first,"
                                  " untimestamped ones after, ranked by neighbouring timestamps"}
                    if n > 1 else {}),
                 **({"untimestamped_candidates": sum(1 for e in evs if e.get("ts") is None),
                     "caveat": "lines without a timestamp cannot be placed in time; they are"
                               " not excluded by the window or the cutoff"}
                    if any(e.get("ts") is None for e in evs) else {}))
    elif kind == "dns" and ex.get("dns_query"):
        q = ex["dns_query"]
        n1, own = (store.by_entities([("dns_name", q), ("ip", src, "client")], *span(W, W),
                                     around=t, limit=CAPS["trigger"], require_all=True)
                   if src else (0, []))
        n2, rest = store.by_entities([("dns_name", q)], *span(W, W), around=t,
                                     exclude_ids=[e["event_id"] for e in own],
                                     limit=CAPS["trigger"])
        for e in own:
            e["match"] = "name_and_client"
        for e in rest:
            e["match"] = "name_only"
        evs = (own + rest)[:CAPS["trigger"]]
        trig.update(method="dns_name_in_window", total=n1 + n2, events=evs,
                    status=("name_and_client_match" if n1 else "name_match")
                    if (n1 + n2) else "not_found")
        note("trigger_dns_name", name=q, window_s=W, client_ip=src, matched_name_and_client=n1,
             matched_name_only=n2, returned=len(evs),
             caveat="lines where the alert's source IP is the querying CLIENT are listed"
                    " first; others match on name and time only")
    elif kind == "web" and ex.get("http_url"):
        dst_host = ip2host.get(a.get("dst_ip") or "")
        web_fams = [f for f in indexed.get(dst_host, []) if f.startswith(("apache2|", "horde|"))]
        if dst_host and is_company_asset(inv.get(dst_host, {})) and web_fams:
            url = ex["http_url"]
            n1, own = (store.by_entities([("url", url), ("ip", src, "client")], *span(W, W),
                                         hosts=[dst_host], around=t, limit=CAPS["trigger"],
                                         require_all=True) if src else (0, []))
            n2, rest = store.by_entities([("url", url)], *span(W, W), hosts=[dst_host],
                                         around=t, exclude_ids=[e["event_id"] for e in own],
                                         limit=CAPS["trigger"])
            for e in own:
                e["match"] = "url_and_client"
            for e in rest:
                e["match"] = "url_only"
            evs = (own + rest)[:CAPS["trigger"]]
            trig.update(method="http_url_in_window", total=n1 + n2, events=evs,
                        status=("url_and_client_match" if n1 else "url_match")
                        if (n1 + n2) else "not_found")
            note("trigger_http_url", url=url[:300], host=dst_host, window_s=W, client_ip=src,
                 matched_url_and_client=n1, matched_url_only=n2, returned=len(evs),
                 caveat="the sensor may see a NAT or proxy address rather than the client's")
        else:
            why = ("the destination is not a company asset, so no company web-server log"
                   " can contain this request" if not dst_host or
                   not is_company_asset(inv.get(dst_host, {})) else
                   f"no web-server logs are indexed for {dst_host}")
            trig.update(method="http_url_in_window", status="web_server_log_not_searched",
                        scope="the destination web server's access log only",
                        reason=why)
            note("trigger_http_url", status="web_server_log_not_searched",
                 scope="destination web-server log lookup only; the other searches below"
                       " (sensor records, shared identifiers, related alerts) still ran",
                 reason=why, destination_ip=a.get("dst_ip"))
    else:
        note("trigger", status="no line-level counterpart searched",
             reason="network alert without DNS name or URL" if a.get("source") == "suricata"
             else "alert carries no raw line or host")
    trig["events"], d = _dedupe(trig["events"], set())
    dedup_dropped += d
    trig_ids = [e["event_id"] for e in trig["events"]]

    # ------------------------------------------------------------ trigger context
    ctx = {"note": "untimestamped lines directly adjacent to the trigger line in the same"
                   " file (e.g. command output). Position only: adjacency does not show the"
                   " same process or incident, and these lines have no time of their own.",
           "events": []}
    for e in trig["events"][:CAPS["context_triggers"]]:
        for c in store.neighbours(*e["_pos"], before=CAPS["context_before"],
                                  after=CAPS["context_after"]):
            c["adjacent_to"] = e["ref"]
            ctx["events"].append(c)
    if ctx["events"]:
        note("trigger_context", lines=len(ctx["events"]),
             max_before=CAPS["context_before"], max_after=CAPS["context_after"])

    # ------------------------------------------------------------ pivots
    own_ips = set()
    if host and host in inv:
        own_ips = set(map(str, inv[host].get("ipv4_addresses") or []))
        if inv[host].get("default_ipv4_address"):
            own_ips.add(str(inv[host]["default_ipv4_address"]))
    piv: list[tuple[str, str]] = []

    def add(et, v):
        if not v or (et == "ip" and (v in NOISE_IPS or v in own_ips)):
            return
        if et in ("auid", "ses") and v in UNSET_IDS:
            return
        if (et, v) not in piv and len(piv) < CAPS["pivots"]:
            piv.append((et, v))

    for f in ("src_ip", "dst_ip"):
        add("ip", a.get(f))
    if a.get("username"):
        add("user", a["username"])
    if ex.get("dns_query"):
        add("dns_name", ex["dns_query"])
    wanted = TRIGGER_PIVOTS.get(kind, TRIGGER_PIVOTS["other"])
    for e in trig["events"]:
        for x in e.get("entities", []):
            if (x["type"], x["role"]) in wanted or (x["type"], "*") in wanted:
                add(x["type"], x["value"])
    infra = infrastructure_ips(inv)
    local = [p for p in piv if p[0] in HOST_LOCAL]
    network = [p for p in piv if p[0] not in HOST_LOCAL and not (p[0] == "ip" and p[1] in infra)]
    infra_piv = [p for p in piv if p[0] == "ip" and p[1] in infra]

    # ------------------------------------------------------------ related events
    def scope(et, v):
        if et in HOST_LOCAL:
            return "alert host only"
        if et == "ip" and v in infra:
            return "alert host and peers; DNS server/firewall address: candidate context only"
        return "alert host and peers"

    rel = {"method": None, "pivots": [{"type": et, "value": v, "scope": scope(et, v)}
                                      for et, v in piv],
           "window_s": W, "total": 0, "events": []}
    peers = [h for h in dict.fromkeys([host, ip2host.get(src or ""),
                                       ip2host.get(a.get("dst_ip") or "")]) if h and h in indexed]
    found: dict[int, dict] = {}
    total = 0
    xf = store.stats_families()
    if network and peers:
        n, evs = store.by_entities(network, *span(W, W), hosts=peers, around=t,
                                   exclude_ids=trig_ids, limit=CAPS["related_events"],
                                   exclude_families=xf)
        total += n
        found.update({e["event_id"]: e for e in evs})
        note("related_by_network_identifier", hosts=peers, pivots=len(network), window_s=W,
             matched=n, returned=len(evs))
    if local and host in indexed:
        n, evs = store.by_entities(local, *span(W, W), hosts=[host], around=t,
                                   exclude_ids=trig_ids + list(found),
                                   limit=CAPS["related_events"], exclude_families=xf)
        total += n
        found.update({e["event_id"]: e for e in evs})
        note("related_by_host_local_identifier", host=host, pivots=len(local), window_s=W,
             matched=n, returned=len(evs))
    strong = sorted(found.values(), key=lambda e: abs(e.get("dt_from_alert_s") or 0))
    weak, n_weak = [], 0
    if infra_piv and peers:
        n_weak, weak = store.by_entities(infra_piv, *span(W, W), hosts=peers, around=t,
                                         exclude_ids=trig_ids + list(found),
                                         limit=CAPS["infrastructure_events"],
                                         exclude_families=xf, unless_pivots=network,
                                         unless_on_host=(host, local))
        for e in weak:
            e["link"] = LINK_INFRA
        note("related_by_infrastructure_ip_only", hosts=peers,
             ips=[v for _, v in infra_piv], window_s=W, matched=n_weak, returned=len(weak),
             caveat="the index matched these candidates only through a DNS server/firewall"
                    " address; structured DNS-name checks below may promote returned rows.")
    promoted = 0
    if kind == "dns" and ex.get("dns_query") and weak:
        inspected = len(weak)
        strong, weak, promoted = _rerank_dns_candidates(strong, weak, ex["dns_query"])
        note("dns_candidate_reranking", inspected_returned_candidates=inspected,
             promoted=promoted, remaining_candidates=len(weak),
             uninspected_index_candidates=max(0, n_weak - inspected),
             caveat="exact structured DNS-name matches are candidate relationships, not"
                    " proof of one transaction or incident; only returned rows were checked")
    if strong or weak:
        rel.update(method=LINK_ID if strong else LINK_INFRA, total=total + n_weak,
                   events=strong[:CAPS["related_events"]] + weak)
        if n_weak:
            # SQL counts describe indexed matches, not the bounded reranked rows.
            key = "indexed_match_totals" if promoted else "total_by_link"
            rel[key] = {LINK_ID: total, LINK_INFRA: n_weak}
        if weak:
            rel["link_note"] = ("events marked link=infrastructure_ip_only were retrieved by a DNS"
                                " server/firewall address with no stronger match established;"
                                " candidate context, listed last")
    elif host and fam and fam in indexed.get(host, []) and fam not in xf:
        # Fallback stays inside the alert's own log family: unrelated files on the
        # same host (cron sessions next to a DNS alert) would only add noise.
        n, evs = store.near(host, *span(W, W), families=[fam], around=t,
                            exclude_ids=trig_ids, limit=CAPS["proximity_events"])
        rel.update(method="time_proximity_only", total=n, events=evs)
        note("related_by_proximity", host=host, family=fam, window_s=W, matched=n,
             returned=len(evs), caveat="no shared identifier; nearness in time is not a link")
    else:
        note("related_events", status="none retrieved",
             reason="no shared identifier found and the alert's log family is not indexed"
                    " on its host")
    seen = {_occ(e) for e in trig["events"]}
    rel["events"], d = _dedupe(rel["events"], seen)
    dedup_dropped += d

    # ------------------------------------------------------------ same account elsewhere
    users = [v for et, v in piv if et in ("user", "vpn_user")]
    acct = {"users": users, "window_s": ACCOUNT_WINDOW_S, "total": 0, "events": []}
    if users:
        others = [h for h in indexed if h != host]
        n, evs = store.by_entities([("user", u) for u in users] + [("vpn_user", u) for u in users],
                                   *span(ACCOUNT_WINDOW_S, ACCOUNT_WINDOW_S), hosts=others,
                                   around=t, limit=CAPS["account_events"], exclude_families=xf)
        evs, d = _dedupe(evs, seen)
        dedup_dropped += d
        acct.update(total=n, events=evs)
        note("same_account_other_hosts", users=users, window_s=ACCOUNT_WINDOW_S, matched=n,
             returned=len(evs), caveat="the same user name on another host is not proof of"
                                       " the same person or session")

    # ------------------------------------------------------------ related alerts
    ips = [v for et, v in piv if et == "ip"]
    strong_ips = [v for v in ips if v not in infra]
    infra_ips = [v for v in ips if v in infra]
    a_hosts = sorted({host, collector} - {None})
    n_al, ral = store.related_alerts(*span(ALERT_WINDOW_S, ALERT_WINDOW_S),
                                     hosts=a_hosts, ips=strong_ips, users=users,
                                     exclude=aid, around=t, limit=CAPS["related_alerts"])
    note("related_alerts", window_s=ALERT_WINDOW_S, hosts=a_hosts, ips=strong_ips, users=users,
         matched=n_al, returned=len(ral),
         caveat="matched_on: shared host/ip/user; a candidate relation, not one incident")
    n_al_w, ral_w = 0, []
    if infra_ips:
        n_al_w, ral_w = store.related_alerts(
            *span(ALERT_WINDOW_S, ALERT_WINDOW_S), ips=infra_ips, exclude=aid, around=t,
            limit=CAPS["infrastructure_alerts"],
            unless={"hosts": a_hosts, "ips": strong_ips, "users": users})
        for x in ral_w:
            x["link"] = LINK_INFRA
        note("related_alerts_by_infrastructure_ip_only", window_s=ALERT_WINDOW_S,
             ips=infra_ips, matched=n_al_w, returned=len(ral_w),
             caveat="share only a DNS server or firewall address with the alert")
    if dedup_dropped:
        note("deduplication", dropped_collector_copies=dedup_dropped,
             reason="a forwarded copy of a line already present as a direct copy")

    # ------------------------------------------------------------ time trust
    note("timestamp_verification",
         **time_notes(store, trig["events"] + rel["events"] + acct["events"]))

    bundle = {
        "bundle_version": BUNDLE_VERSION,
        "scenario": a.get("scenario"),
        "alert_ref": aid,
        "alert": dict(a),
        "alert_context": {"host": host, "source_host": host, "collector_host": collector,
                          "log_family": fam, "kind": kind,
                          "alert_time_utc": utc(t), "investigation_cutoff_utc": utc(cutoff)},
        "trigger": {**trig, "events": [_trim(e, True) for e in trig["events"]]},
        "trigger_context": {**ctx, "events": [_trim(e, False) for e in ctx["events"]]},
        "related_events": {**rel, "events": [_trim(e, False) for e in rel["events"]]},
        "same_account_other_hosts": {**acct, "events": [_trim(e, False) for e in acct["events"]]},
        "related_alerts": {"window_s": ALERT_WINDOW_S, "total": n_al + n_al_w,
                           **({"total_by_link": {LINK_ID: n_al, LINK_INFRA: n_al_w}}
                              if n_al_w else {}),
                           "alerts": ral + ral_w},
        "asset_context": _asset_view(inv, ip2host, host,
                                     sorted(set(ips) | {x for x in (src, a.get("dst_ip")) if x}),
                                     users),
        "retrieval_notes": notes,
    }
    _enforce_budget(bundle, t_start)
    return bundle


def _enforce_budget(b: dict, t_start: float) -> None:
    """Fit the bundle into BUDGET_CHARS of model_json, or say that it does not.

    1. drop the furthest-in-time optional items (account events, related events,
       related alerts); 2. excerpt long lines (alert raw_log and trigger lines)
       to 600, then 200 characters, keeping their references; 3. if it still does
       not fit, mark the bundle "oversized". The size is measured on the final
       representation, budget and timing fields included.
    """
    dropped = {"same_account_other_hosts": 0, "trigger_context": 0, "related_events": 0,
               "related_alerts": 0}
    excerpt = None
    b["budget"] = {}
    b["timing_s"] = 0.0

    def size():
        return len(model_json(b))

    def far(lst):
        # infrastructure-IP-only items go first, then the furthest in time
        return max(range(len(lst)), key=lambda i: (lst[i].get("link") == LINK_INFRA,
                                                   abs(lst[i].get("dt_from_alert_s")
                                                       or lst[i].get("position") or 0)))

    def fill(status):
        b["timing_s"] = round(time.time() - t_start, 3)
        b["budget"] = {"status": status, "chars": 0, "est_tokens": 0,
                       "limit_chars": BUDGET_CHARS, "measured_on": "compact ASCII JSON",
                       "estimate": "chars/4 heuristic; verify with the model's tokenizer",
                       "dropped_to_fit": {k: v for k, v in dropped.items() if v},
                       "excerpted_to_chars": excerpt}
        for _ in range(8):        # the count's own digits change the size: iterate to a fixed point
            n = size()
            if b["budget"]["chars"] == n:
                break
            b["budget"]["chars"], b["budget"]["est_tokens"] = n, n // 4

    fill("within_limit")
    for sec, key in (("same_account_other_hosts", "events"), ("trigger_context", "events"),
                     ("related_events", "events"), ("related_alerts", "alerts")):
        lst = b[sec][key]
        while size() > BUDGET_CHARS and lst:
            lst.pop(far(lst))
            dropped[sec] += 1
            fill("within_limit")
    for lim in EXCERPT_STEPS:
        if size() <= BUDGET_CHARS:
            break
        excerpt = lim
        raw = b["alert"].get("raw_log")
        if raw and len(raw) > lim:
            b["alert"]["raw_log"] = raw[:lim] + f" ...[excerpt: {len(raw) - lim} more chars]"
            b["alert"]["raw_log_excerpted"] = True
        b["trigger"]["events"] = [_trim(e, True, lim) for e in b["trigger"]["events"]]
        for sec in ("related_events", "same_account_other_hosts", "trigger_context"):
            b[sec]["events"] = [_trim(e, False, lim) for e in b[sec]["events"]]
        fill("within_limit")
    fill("within_limit" if size() <= BUDGET_CHARS else "oversized")


# ----------------------------------------------------------------- inputs

def read_inputs(path: Path) -> list[dict]:
    rows = []
    with open(path, encoding="utf-8") as fh:
        for i, line in enumerate(fh, 1):
            if not line.strip():
                continue
            r = json.loads(line)
            if set(r) != {"alert_id", "alert"}:
                raise ValueError(f"{path}:{i}: keys {sorted(r)} - only alert_id and alert are"
                                 " allowed (refusing anything that could carry answers)")
            if not isinstance(r["alert"], dict):
                raise ValueError(f"{path}:{i}: alert is not an object")
            extra = set(r["alert"]) - ALERT_FIELDS
            if extra:
                raise ValueError(f"{path}:{i}: unexpected alert field(s) {sorted(extra)}")
            if r["alert"].get("alert_id") != r["alert_id"]:
                raise ValueError(f"{path}:{i}: outer alert_id {r['alert_id']!r} differs from"
                                 f" inner {r['alert'].get('alert_id')!r}")
            rows.append(r)
    return rows


def _canon(d: dict) -> str:
    return json.dumps({k: v for k, v in d.items() if k != "timestamp_utc"},
                      sort_keys=True, ensure_ascii=True, default=str)


def check_against_index(rows: list[dict], store: LogStore, scenario: str) -> list[str]:
    """Each input alert must equal the indexed alert exactly (nested fields included)."""
    errs = []
    if store.meta.get("scenario") != scenario:
        errs.append(f"index is for scenario {store.meta.get('scenario')!r}, not {scenario!r}")
    for r in rows:
        a = r["alert"]
        if a.get("scenario") != scenario:
            errs.append(f"{r['alert_id']}: scenario {a.get('scenario')!r} != {scenario!r}")
            continue
        ix = store.alert(r["alert_id"])
        if ix is None:
            errs.append(f"{r['alert_id']}: not in the index")
        elif _canon(a) != _canon(ix):
            diff = sorted(k for k in set(a) | set(ix)
                          if k != "timestamp_utc" and json.dumps(a.get(k), sort_keys=True,
                                                                 default=str)
                          != json.dumps(ix.get(k), sort_keys=True, default=str))
            errs.append(f"{r['alert_id']}: differs from the indexed alert in {diff}")
        if len(errs) >= 20:
            break
    return errs


def sample(rows: list[dict], n: int) -> list[dict]:
    """First alert of each distinct (source, kind), in file order. Label-free."""
    seen, out = set(), []
    for r in rows:
        k = (r["alert"].get("source"), alert_kind(r["alert"]))
        if k not in seen:
            seen.add(k)
            out.append(r)
        if len(out) >= n:
            break
    return out


def sha256_path(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ----------------------------------------------------------------- CLI

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--scenario", required=True)
    ap.add_argument("--index", type=Path)
    ap.add_argument("--context-dir", type=Path, default=Path("data/context"))
    ap.add_argument("--inputs", type=Path)
    ap.add_argument("--alert-ids", help="comma-separated alert ids from the inputs file")
    ap.add_argument("--sample", type=int, default=5)
    ap.add_argument("--all", action="store_true", help="every alert in the inputs file")
    ap.add_argument("--out-dir", type=Path)
    ap.add_argument("--overwrite", action="store_true")
    a = ap.parse_args(argv)
    s = a.scenario
    index = (a.index or Path("data/indexes") / f"{s}.sqlite").resolve()
    assets = (a.context_dir / s / "assets.yaml").resolve()
    inputs = (a.inputs or Path("outputs/evalset") / f"evalset_{s}.agent_inputs.jsonl").resolve()
    out = (a.out_dir or Path("outputs/bundles") / s).resolve()
    print(f"index     : {index}\ninventory : {assets}\ninputs    : {inputs}\noutput    : {out}")
    for p in (index, assets, inputs):
        if not p.is_file():
            print(f"ERROR: not found: {p}")
            return EXIT_USAGE
    try:
        rows = read_inputs(inputs)
    except ValueError as e:
        print(f"ERROR: {e}")
        return EXIT_USAGE
    startup: dict = {}
    t0 = time.perf_counter()
    try:
        store = LogStore(index)       # includes reading the host/family map
    except ValueError as e:
        print(f"ERROR: {e}")
        return EXIT_USAGE
    startup["open_index_and_host_family_map"] = time.perf_counter() - t0
    with store:
        t0 = time.perf_counter()
        inv_sha = sha256_path(assets)
        startup["inventory_hash"] = time.perf_counter() - t0
        if inv_sha != store.meta.get("inventory_sha256"):
            print("ERROR: assets.yaml differs from the inventory the index was built with."
                  " Rebuild the index (aisoc.logindex.build --overwrite).")
            return EXIT_USAGE
        t0 = time.perf_counter()
        errs = check_against_index(rows, store, s)
        startup["check_inputs_against_index"] = time.perf_counter() - t0
        if errs:
            print("ERROR: inputs do not match the indexed alerts:\n   " + "\n   ".join(errs))
            return EXIT_USAGE
        if a.alert_ids:
            want = [x.strip() for x in a.alert_ids.split(",") if x.strip()]
            byid = {r["alert_id"]: r for r in rows}
            missing = [x for x in want if x not in byid]
            if missing:
                print(f"ERROR: not in inputs: {', '.join(missing)}")
                return EXIT_USAGE
            chosen, rule = [byid[x] for x in want], "--alert-ids"
        elif a.all:
            chosen, rule = rows, "--all"
        else:
            chosen = sample(rows, a.sample)
            rule = "first alert of each distinct (source, kind) in file order"
        print(f"selected  : {len(chosen)} alert(s) - {rule}")
        if out.exists() and any(out.iterdir()) and not a.overwrite:
            print(f"REFUSED: {out} is not empty. Pass --overwrite.")
            return EXIT_USAGE
        out.mkdir(parents=True, exist_ok=True)
        provenance = {"index": str(index), "index_built_at": store.meta.get("built_at"),
                      "inventory_sha256": inv_sha, "inputs": str(inputs),
                      "inputs_sha256": sha256_path(inputs)}
        return _write_bundles(store, assets, chosen, rule, out, provenance, startup)


def _write_bundles(store: LogStore, assets: Path, chosen: list, rule: str, out: Path,
                   provenance: dict, startup: dict | None = None) -> int:
    startup = dict(startup or {})
    t0 = time.perf_counter()
    inv, ip2host = load_inventory(assets)
    startup["load_inventory"] = time.perf_counter() - t0
    startup = {k: round(v, 3) for k, v in startup.items()}
    print("startup (s): " + ", ".join(f"{k} {v}" for k, v in startup.items()))
    summary = []
    print(f"\n{'alert_id':<34} {'src':<8} {'kind':<7} {'trigger':<27} {'rel ev':>9}"
          f" {'rel al':>9} {'~tokens':>7} {'budget':>12} {'sec':>6}")
    for r in chosen:
        b = build_bundle(store, inv, ip2host, store.alert(r["alert_id"]))
        fn = out / (r["alert_id"].replace(":", "_") + ".json")   # ':' is illegal on Windows
        fn.write_text(json.dumps(b, indent=2, ensure_ascii=True), encoding="ascii")
        re_, ra = b["related_events"], b["related_alerts"]
        row = {"alert_id": r["alert_id"], "source": b["alert"].get("source"),
               "kind": b["alert_context"]["kind"], "trigger": b["trigger"]["status"],
               "trigger_total": b["trigger"]["total"],
               "related_events": f"{len(re_['events'])}/{re_['total']}",
               "related_method": re_["method"],
               "related_alerts": f"{len(ra['alerts'])}/{ra['total']}",
               "est_tokens": b["budget"]["est_tokens"], "budget": b["budget"]["status"],
               "dropped": b["budget"]["dropped_to_fit"],
               "excerpted_to": b["budget"]["excerpted_to_chars"],
               "seconds": b["timing_s"], "file": fn.name}
        summary.append(row)
        print(f"{r['alert_id']:<34} {row['source']:<8} {row['kind']:<7} {row['trigger']:<27}"
              f" {row['related_events']:>9} {row['related_alerts']:>9} {row['est_tokens']:>7}"
              f" {row['budget']:>12} {row['seconds']:>6}")
    (out / "summary.json").write_text(json.dumps(
        {"rule": rule, "provenance": provenance,
         "timing_s": {"startup": startup,
                      "per_alert": "bundles[].seconds (retrieval + budget, startup excluded)",
                      "per_alert_total": round(sum(x["seconds"] for x in summary), 3)},
         "token_counts": "est_tokens = chars/4 estimate, not a tokenizer count",
         "bundles": summary,
         "settings": {"windows_s": WINDOW_S, "exact_window_s": EXACT_WINDOW_S,
                      "cutoff_after_s": CUTOFF_AFTER_S, "caps": CAPS,
                      "budget_chars": BUDGET_CHARS}}, indent=2), encoding="utf-8")
    over = sum(1 for x in summary if x["budget"] == "oversized")
    print(f"\nwrote {len(summary)} bundle(s) + summary.json to {out}"
          + (f"\nWARNING: {over} bundle(s) exceed the budget (budget.status = oversized)"
             if over else ""))
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
