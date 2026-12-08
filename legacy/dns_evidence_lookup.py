"""Standalone, read-only DNS evidence inspection. No LLM calls or code changes.

Searches the existing LogStore on the anchor host/family, at most +/-2 seconds,
capped at the investigation cutoff and 200 candidates. Relations are pairwise
to the anchor, never assertions of mutually consistent transaction groups.
Run from the project root; requires the existing aisoc package.
"""
import argparse
import hashlib
import json
import math
import time
from datetime import datetime
from pathlib import Path

VERSION = "dns_anchor_lookup_v1"
WINDOW = 2.0
LIMIT = 200


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def write(path, value):
    with path.open("x", encoding="utf-8") as f:
        json.dump(value, f, ensure_ascii=True, indent=2, allow_nan=False)
        f.write("\n")


def timestamp(value):
    d = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if d.tzinfo is None:
        raise ValueError("Timestamp lacks explicit timezone")
    return d.timestamp()


def ident(value):
    if type(value) is int and value >= 0:
        return str(value)
    if isinstance(value, str) and value.isascii() and value.isdigit():
        return str(int(value))
    return None  # No conversion of floats or decimal-looking strings.


def facts(event):
    obj = json.loads(event["text"])
    if not isinstance(obj, dict) or obj.get("event_type") != "dns":
        return None
    d = obj.get("dns")
    if not isinstance(d, dict):
        return None
    f = {"sensor_host":event["host"], "family":event["family"],
         "timestamp":obj.get("timestamp"), "dns_type":d.get("type"),
         "proto":obj.get("proto"), "src_ip":obj.get("src_ip"),
         "dest_ip":obj.get("dest_ip"), "rrname":d.get("rrname"),
         "rrtype":d.get("rrtype"), "rcode":d.get("rcode")}
    for k in ("flow_id", "src_port", "dest_port"):
        f[k] = ident(obj.get(k))
    f["dns_id"] = ident(d.get("id"))
    f["tx_id"] = ident(d.get("tx_id", obj.get("tx_id")))
    f["epoch"] = timestamp(f["timestamp"])
    if "answers" not in d:
        f["answers_state"] = "not_supplied_in_record"
    elif not isinstance(d["answers"], list):
        f["answers_state"] = "unexpected_format"
    else:
        answers = d["answers"]
        f["answers_state"] = "present" if answers else "explicit_empty_list"
        f["answers"] = [{k:a.get(k) for k in ("rrname", "rrtype", "rdata")}
                        for a in answers[:12] if isinstance(a, dict)]
        f["answers_total"] = len(answers)
        f["answers_not_shown"] = len(answers) - len(f["answers"])
    if "grouped" in d:
        f["grouped_form_present"] = True
    return f


def compare(a, b):
    required = ("sensor_host", "family", "flow_id", "dns_id", "proto",
                "src_ip", "dest_ip", "src_port", "dest_port", "rrname", "rrtype")
    missing = [k for k in required if a.get(k) is None or b.get(k) is None]
    differences = []
    for k in required:
        if k in missing:
            continue
        x, y = a[k], b[k]
        if k == "rrname":
            x, y = x.lower().rstrip("."), y.lower().rstrip(".")
        if k in ("proto", "rrtype"):
            x, y = x.upper(), y.upper()
        if x != y:
            differences.append(k)
    if a.get("tx_id") is not None and b.get("tx_id") is not None and a["tx_id"] != b["tx_id"]:
        differences.append("tx_id")
    gap = abs(a["epoch"] - b["epoch"])
    detail = {"missing":missing, "differences":differences, "gap_seconds":round(gap, 6),
              "not_compared":["tx_id"] if a.get("tx_id") is None or b.get("tx_id") is None else []}
    # Strict orientation: mirrored endpoints are unresolved, not silently normalised.
    mirrored = (a.get("src_ip"),a.get("src_port"),a.get("dest_ip"),a.get("dest_port")) == (
        b.get("dest_ip"),b.get("dest_port"),b.get("src_ip"),b.get("src_port"))
    if mirrored or gap > WINDOW or "sensor_host" in differences or "family" in differences:
        return "unresolved", detail
    if differences:
        return "different_identifiers_or_conflict", detail
    if missing:
        return "unresolved", detail
    return "identifiers_consistent_with_anchor", detail


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--source-dir", required=True, type=Path)
    ap.add_argument("--anchor", required=True)
    ap.add_argument("--index", required=True, type=Path)
    ap.add_argument("--out-dir", required=True, type=Path)
    args = ap.parse_args()
    out = args.out_dir.resolve()
    if out.exists():
        print("REFUSED: output directory exists")
        return 1
    out.mkdir(parents=True, exist_ok=False)
    report = {"tool_version":VERSION, "status":"STARTED", "anchor_id":args.anchor,
              "script_sha256":sha(Path(__file__).read_bytes())}
    phase = "input_validation"
    try:
        rb = (args.source_dir / "references.json").read_bytes()
        qb = (args.source_dir / "request.json").read_bytes()
        refs, req = json.loads(rb.decode("utf-8-sig")), json.loads(qb.decode("utf-8-sig"))
        users = [m for m in req["messages"] if m["role"] == "user"]
        if len(users) != 1:
            raise ValueError("Expected one prepared user context")
        ctx = json.loads(users[0]["content"])
        if {e["id"]:e for e in ctx["evidence"] + ctx["guidance"]} != refs:
            raise ValueError("Request and references do not match")
        entry = refs[args.anchor]
        if not args.anchor.startswith("E") or entry["origin"] == "input_alert":
            raise ValueError("Select an event evidence reference, not an alert/guidance")
        anchor = entry["record"]
        if anchor["family"] != "suricata|eve.json":
            raise ValueError("First version supports Suricata EVE DNS anchors only")
        t = float(anchor["ts"])
        cutoff = timestamp(ctx["alert_context"]["investigation_cutoff_utc"])
        if not math.isfinite(t) or t > cutoff:
            raise ValueError("Invalid anchor timestamp or anchor after cutoff")
        lo, hi = t - WINDOW, min(t + WINDOW, cutoff)
        report.update(alert_id=ctx["alert_id"], request_sha256=sha(qb), references_sha256=sha(rb),
            index_path=str(args.index.resolve()), scope={"host":anchor["host"], "family":anchor["family"],
            "start_epoch":lo, "end_epoch":hi, "cutoff_epoch":cutoff, "candidate_limit":LIMIT})
        phase = "index_open"
        from aisoc.logindex.store import LogStore
        with LogStore(args.index) as store:
            if store.meta.get("scenario") != ctx["alert_id"].split(":", 1)[0]:
                raise ValueError("Index scenario does not match investigation")
            report["index_built_at"] = store.meta.get("built_at")
            phase = "retrieval"
            deadline = time.monotonic() + 30
            store.db.set_progress_handler(lambda: int(time.monotonic() > deadline), 10000)
            total, rows = store.near(anchor["host"], lo, hi, families=[anchor["family"]], around=t, limit=LIMIT)
            store.db.set_progress_handler(None, 0)
        # Store complete bounded retrieval separately; do not send it all to an LLM.
        write(out / "retrieved_records.json", rows)
        report["coverage"] = {"total_in_scope":total, "returned":len(rows),
            "candidate_limit_reached":total > len(rows), "time_window_seconds":WINDOW,
            "note":"Host/family/time search, not an exhaustive DNS-ID index search. Unknown-time records excluded."}
        phase = "anchor_recovery"
        matches = [e for e in rows if e["ref"] == anchor["ref"]]
        if len(matches) != 1:
            raise ValueError("Anchor not uniquely recovered in bounded results; no correlation attempted")
        full_anchor = matches[0]
        oldtext = anchor.get("text", "")
        if anchor.get("text_excerpted"):
            prefix = oldtext.split(" ...[excerpt:", 1)[0]
            if not prefix or not full_anchor["text"].startswith(prefix):
                raise ValueError("Recovered anchor does not match supplied excerpt")
        elif full_anchor["text"] != oldtext:
            raise ValueError("Recovered anchor differs from saved evidence")
        af = facts(full_anchor)
        if af is None:
            raise ValueError("Anchor is not a supported DNS record")
        if abs(af["epoch"] - t) > 0.001:
            raise ValueError("Anchor raw and indexed timestamps disagree")
        phase = "record_interpretation"
        existing = {}
        for key, val in refs.items():
            existing.setdefault(val["record"].get("ref"), []).append(key)
        records, issues = [], []
        for event in rows:
            try:
                f = facts(event)
                if f is None:
                    continue
                if not lo <= f["epoch"] <= hi:
                    raise ValueError("Raw timestamp outside permitted interval")
                relation, detail = compare(af, f)
                if event["ref"] == anchor["ref"]:
                    relation = "anchor_record"
                records.append({"lookup_record_id":"L%03d" % (len(records)+1),
                    "ref":event["ref"], "existing_evidence_ids":existing.get(event["ref"], []),
                    "new_source_record":event["ref"] not in existing,
                    "text_sha256":sha(event["text"].encode("utf-8", errors="surrogatepass")),
                    "facts":f, "relation_to_anchor":relation, "comparison":detail})
            except (ValueError, TypeError, KeyError, AttributeError) as exc:
                issues.append({"ref":event.get("ref"), "reason":str(exc)})
        report.update(status="COMPLETED_WITH_LIMITATIONS" if issues or total > len(rows) else "COMPLETED",
            anchor_facts=af, records=records, parse_or_timestamp_issues=issues,
            limitations=["Relations are pairwise to the selected event, not mutually consistent transaction groups.",
                "The selected event has not independently been proven to be the alert's triggering transaction.",
                "Equal identifiers are qualified consistency, not proof against ID reuse.",
                "Strict endpoint orientation; mirrored records remain unresolved.",
                "Same host/family is assumed to identify one sensor namespace; cross-sensor correlation is not attempted.",
                "Existing records may be recovered more completely; new_source_record does not mean new security activity.",
                "L IDs are local tool record IDs, not yet added to the investigator's E reference registry.",
                "No model call, security verdict or full output entailment validation performed."])
        write(out / "lookup.json", report)
        print(report["status"])
        print("Retrieved:",len(rows),"of",total,"in scope; DNS records:",len(records))
        print("Relations:", {r:sum(x["relation_to_anchor"]==r for x in records) for r in sorted({x["relation_to_anchor"] for x in records})})
        print("Output:",out)
        return 0
    except Exception as exc:
        report.update(status="FAILED", phase=phase, error=str(exc))
        write(out / "failure.json", report)
        print("FAILED during",phase,":",exc)
        print("Output:",out)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
