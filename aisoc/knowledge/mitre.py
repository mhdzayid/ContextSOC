"""MITRE ATT&CK Enterprise (STIX 2.1 bundle) -> technique records + lookup. AGENT-SAFE.

    python -m aisoc.knowledge.mitre --stix data/knowledge/sources/enterprise-attack-19.2.json

WHAT IS READ
    One ATT&CK STIX 2.1 bundle (pin the release: e.g. enterprise-attack-19.2.json
    from mitre-attack/attack-stix-data, sha256 recorded in the output).

WHAT IS WRITTEN  (data/knowledge/build/mitre/)
    mitre_techniques.jsonl   one record per ACTIVE technique (not revoked, not
                             deprecated): id, name, tactics (names from the
                             bundle's own tactic objects), platforms, is_sub,
                             parent, url, version, modified, stix_id, the
                             description (markup kept as text, citations
                             resolved) and the embedding text.
    mitre_lookup.json        every technique id in the bundle -> status
                             (active | revoked | deprecated) and, for revoked
                             ones, the replacing id; used to validate ids the
                             model writes.
    mitre_report.json        counts and checks (below).

CHECKS (non-zero exit when one fails)
    unique STIX ids; unique external ids among active techniques; every active
    technique has an ATT&CK external id, a name, a description and a URL;
    every active sub-technique has exactly one active parent (subtechnique-of)
    whose id is its id's prefix; no revoked/deprecated overlap is lost.

A technique record describes a behaviour. Mapping an observed event to it is a
claim the model must support with log evidence; the record itself never shows
that the behaviour occurred.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import shutil

from .common import require_output, staging_directory, publish_directory, output_hashes
from collections import Counter, defaultdict
from pathlib import Path

EXIT_OK, EXIT_FAILED, EXIT_USAGE = 0, 1, 2
ID_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
CITATION = re.compile(r"\(Citation: ([^)]+)\)")
CODE = re.compile(r"</?code>")
MD_LINK = re.compile(r"\[([^\]]+)\]\((https?://[^)\s]+)\)")
EXPECTED_SHA256 = "dc1639caa5501d720e280cf1cbd8fbe009884a0c9b3e6e9ed9d0c25166c3d8f4"


def _attack_ref(obj: dict) -> dict | None:
    for r in obj.get("external_references") or []:
        if r.get("source_name") == "mitre-attack" and r.get("external_id"):
            return r
    return None


def clean_description(text: str, refs: dict) -> tuple[str, list[dict]]:
    """Markup to plain text without losing meaning.

    <code>x</code> -> `x` (only that tag: placeholders such as <PID> are text
    and stay); [label](url) -> label; (Citation: Name) -> [Name], with Name
    resolved against the technique's own references (source name, description
    and URL kept in the returned list; an unresolved name is listed as such).
    """
    cited, seen = [], set()

    def cite(m):
        name = m.group(1).strip()
        if name not in seen:
            seen.add(name)
            r = refs.get(name)
            cited.append({"name": name, "description": (r or {}).get("description"),
                          "url": (r or {}).get("url"), "resolved": r is not None})
        return f"[{name}]"

    out = CITATION.sub(cite, text or "")
    out = CODE.sub("`", out)
    out = re.sub(r"<br\s*/?>", "\n", out)
    out = re.sub(r"</?b>", "", out)
    out = MD_LINK.sub(lambda m: m.group(1), out)
    out = re.sub(r"[ \t]+", " ", out)
    out = re.sub(r"\n{3,}", "\n\n", out).strip()
    return out, cited


def _embed_text(rec: dict) -> str:
    # Only markers explicitly produced by clean_description are citation names.
    # Regex character classes and placeholders such as /proc/[pid] stay intact.
    plain = rec["description"]
    for citation in rec.get("citations", []):
        if citation["resolved"]:
            plain = plain.replace("[" + citation["name"] + "]", "")
    plain = re.sub(r"[ \t]+", " ", plain).strip()
    return f"{rec['id']} {rec['name']}. Tactics: {', '.join(rec['tactics'])}. {plain}"


def convert(bundle: dict) -> tuple[list[dict], dict, dict]:
    """-> (active technique records, lookup, report)."""
    if not isinstance(bundle, dict) or bundle.get("type") != "bundle":
        raise ValueError("MITRE input must be a STIX bundle object")
    objs = bundle.get("objects")
    if not isinstance(objs, list) or not objs:
        raise ValueError("STIX objects must be a non-empty list")
    if any(not isinstance(o, dict) or not isinstance(o.get("id"), str)
           or not o['id'] or not isinstance(o.get('type'), str) for o in objs):
        raise ValueError("Every STIX object must have a string id and type")
    collections = [o for o in objs if o['type'] == 'x-mitre-collection']
    if len(collections) != 1 or collections[0].get('name') != 'Enterprise ATT&CK':
        raise ValueError("Expected exactly one Enterprise ATT&CK collection")
    ids = Counter(o.get("id") for o in objs)
    by_id = {o["id"]: o for o in objs if o.get("id")}
    tactics = {o.get("x_mitre_shortname"): o.get("name") for o in objs
               if o.get("type") == "x-mitre-tactic" and not o.get("revoked")
               and not o.get("x_mitre_deprecated")}
    coll = next((o for o in objs if o.get("type") == "x-mitre-collection"), {})
    techs = [o for o in objs if o.get("type") == "attack-pattern"]
    parent_of = defaultdict(list)
    revoked_by = {}
    for o in objs:
        if o.get("type") != "relationship" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        if o.get("relationship_type") == "subtechnique-of":
            parent_of[o.get("source_ref")].append(o.get("target_ref"))
        elif o.get("relationship_type") == "revoked-by":
            revoked_by[o.get("source_ref")] = o.get("target_ref")

    def active(o):
        return o and not o.get("revoked") and not o.get("x_mitre_deprecated")

    problems: list[str] = []
    lookup: dict = {}
    records: list[dict] = []
    n_rev = sum(1 for o in techs if o.get("revoked"))
    n_dep = sum(1 for o in techs if o.get("x_mitre_deprecated") and not o.get("revoked"))
    for o in techs:
        ref = _attack_ref(o)
        if not ref:
            if active(o):
                problems.append(f"{o.get('id')}: active technique without an ATT&CK id")
            continue
        tid = ref["external_id"]
        if o.get("revoked"):
            new = _attack_ref(by_id.get(revoked_by.get(o["id"]), {}) or {})
            lookup.setdefault(tid, {"status": "revoked",
                                    "replaced_by": new["external_id"] if new else None})
            continue
        if o.get("x_mitre_deprecated"):
            lookup.setdefault(tid, {"status": "deprecated"})
            continue
        refs = {r["source_name"]: r for r in o.get("external_references") or []
                if r.get("source_name")}
        desc, cited = clean_description(o.get("description") or "", refs)
        phases = [p.get("phase_name") for p in o.get("kill_chain_phases") or []
                  if p.get("kill_chain_name") == "mitre-attack"]
        unknown_tactic = [p for p in phases if p not in tactics]
        if unknown_tactic:
            problems.append(f"{tid}: tactic shortname(s) not in the bundle {unknown_tactic}")
        parents = [p for p in parent_of.get(o["id"], []) if active(by_id.get(p))]
        parent = None
        if o.get("x_mitre_is_subtechnique"):
            if len(parents) != 1:
                problems.append(f"{tid}: {len(parents)} active parents")
            else:
                pref = _attack_ref(by_id[parents[0]])
                parent = pref["external_id"] if pref else None
                if not parent or not tid.startswith(parent + "."):
                    problems.append(f"{tid}: parent {parent} is not its id prefix")
        if not ID_RE.match(tid):
            problems.append(f"{tid}: malformed id")
        if bool(o.get("x_mitre_is_subtechnique")) != ("." in tid):
            problems.append(f"{tid}: sub-technique flag disagrees with the id")
        for f, v in (("name", o.get("name")), ("description", desc), ("url", ref.get("url"))):
            if not v:
                problems.append(f"{tid}: missing {f}")
        rec = {"id": tid, "name": o.get("name"), "tactics": [tactics.get(p, p) for p in phases],
               "platforms": o.get("x_mitre_platforms") or [],
               "is_sub": bool(o.get("x_mitre_is_subtechnique")), "parent": parent,
               "url": ref.get("url"), "version": o.get("x_mitre_version"),
               "modified": o.get("modified"), "stix_id": o["id"], "description": desc,
               "citations": cited, "external_references": o.get("external_references", []),
               "raw_description": o.get("description", ""),
               "authority": "external_reference_not_company_policy"}
        rec["embed_text"] = _embed_text(rec)
        records.append(rec)
        if tid in lookup and lookup[tid]["status"] == "active":
            problems.append(f"{tid}: two active techniques share this id")
        lookup[tid] = {"status": "active"}
    dup_stix = sorted(k for k, v in ids.items() if k and v > 1)
    if dup_stix:
        problems.append(f"{len(dup_stix)} duplicate STIX ids")
    records.sort(key=lambda r: r["id"])
    if not records:
        problems.append("no active techniques produced")
    if len(records) + n_rev + n_dep != len(techs):
        problems.append("technique counts do not reconcile")
    unresolved = sum(1 for r in records for c in r["citations"] if not c["resolved"])
    report = {
        "collection": {"name": coll.get("name"), "version": coll.get("x_mitre_version"),
                       "modified": coll.get("modified")},
        "spec_version": bundle.get("spec_version") or (objs[0].get("spec_version") if objs else None),
        "objects": len(objs), "technique_objects": len(techs), "revoked": n_rev,
        "deprecated_not_revoked": n_dep, "active": len(records),
        "active_sub_techniques": sum(r["is_sub"] for r in records),
        "active_linux": sum("Linux" in r["platforms"] for r in records),
        "tactics": sorted(set(tactics.values())),
        "citations_unresolved": unresolved,
        "problems": problems,
    }
    return records, lookup, report


class MitreLookup:
    """Validate technique ids the model writes; fetch the record for one id."""

    def __init__(self, build_dir: Path):
        build_dir = Path(build_dir)
        self.status = json.loads((build_dir / "mitre_lookup.json").read_text(encoding="utf-8"))
        self.records = {}
        with open(build_dir / "mitre_techniques.jsonl", encoding="utf-8") as fh:
            for line in fh:
                r = json.loads(line)
                self.records[r["id"]] = r

    def get(self, tid: str) -> dict | None:
        return self.records.get(tid)

    def check(self, tid: str) -> dict:
        """{'id', 'status': active|revoked|deprecated|unknown|malformed, ...}"""
        if not ID_RE.match(tid or ""):
            return {"id": tid, "status": "malformed"}
        return {"id": tid, **self.status.get(tid, {"status": "unknown"})}


def sha256_path(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--stix", type=Path, required=True)
    ap.add_argument("--out-dir", type=Path, default=Path("data/knowledge/build/mitre"))
    ap.add_argument("--expected-sha256", default=EXPECTED_SHA256,
                    help="exact reviewed STIX checksum; default is the supplied v19.2 bundle")
    ap.add_argument("--expected-version", default="19.2")
    ap.add_argument("--replace", action="store_true")
    a = ap.parse_args(argv)
    stage = None
    try:
        src = a.stix.resolve()
        target = require_output(a.out_dir, a.replace)
        if not src.is_file():
            raise ValueError(f"STIX file not found: {src}")
        if not re.fullmatch(r'[0-9a-fA-F]{64}', a.expected_sha256):
            raise ValueError("Expected SHA-256 must contain 64 hexadecimal characters")
        digest = sha256_path(src)
        if digest != a.expected_sha256.lower():
            raise ValueError("STIX source differs from the expected reviewed SHA-256")
        bundle = json.loads(src.read_text(encoding="utf-8-sig"))
        records, lookup, report = convert(bundle)
        if report['collection']['version'] != a.expected_version:
            report['problems'].append(f"expected collection version {a.expected_version}")
        if report['problems']:
            print("FAILED:\n   " + "\n   ".join(report['problems']))
            return EXIT_FAILED
        report.update(schema_version=2, status='PASSED', source={
            'file': src.name, 'sha256': digest, 'expected_sha256': a.expected_sha256.lower()})
        for rec in records:
            rec['source_sha256'] = digest
            rec['collection_version'] = report['collection']['version']
        stage = staging_directory(target)
        with (stage/'mitre_techniques.jsonl').open('w', encoding='utf-8', newline='\n') as stream:
            for rec in records:
                stream.write(json.dumps(rec, ensure_ascii=False)+'\n')
        (stage/'mitre_lookup.json').write_text(json.dumps(lookup, indent=1, sort_keys=True)+'\n', encoding='utf-8')
        report['output_hashes'] = output_hashes(stage)
        (stage/'mitre_report.json').write_text(json.dumps(report, indent=2)+'\n', encoding='utf-8')
        publish_directory(stage, target, a.replace)
        stage = None
        print(f"STIX: {src}\noutput: {target}\nSHA-256: {digest}")
        print(f"PASSED: {len(records)} active techniques of {report['technique_objects']} technique objects; "
              f"{report['revoked']} revoked, {report['deprecated_not_revoked']} deprecated excluded; "
              f"{report['citations_unresolved']} unresolved citation entries retained and marked")
        return EXIT_OK
    except (OSError, ValueError, TypeError, KeyError) as exc:
        print(f"FAILED: {exc}")
        return EXIT_FAILED
    finally:
        if stage is not None:
            shutil.rmtree(stage, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
