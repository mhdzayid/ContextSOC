"""Combine an existing evidence bundle with external reference retrieval.

This produces a development preview, not a token-budgeted LLM prompt.
All relative paths resolve from the current working directory.
"""

import argparse
import hashlib
import json
from pathlib import Path
import sys

from .search import KnowledgeSearch


# Routing uses observable activity categories, never evaluation labels,
# alert IDs, particular domains, or expected verdicts.
ROUTES = {
    "dns": {
        "topics": {"network", "dns_network"},
        "guidance": (
            "Investigate DNS network activity using client and resolver "
            "addresses, queries, replies, protocols and normal traffic baselines."
        ),
        "mitre": None,
    },
    "audit": {
        "topics": {"audit_records", "auth_priv", "linux_host"},
        "guidance": (
            "Interpret Linux audit records, event identifiers, login identity, "
            "effective user, processes and executed commands."
        ),
        "mitre": None,
    },
    "auth": {
        "topics": {"auth_priv", "linux_host"},
        "guidance": (
            "Investigate Linux authentication, login failures, su, sudo and "
            "session activity; distinguish observed actions from authorisation."
        ),
        "mitre": None,
    },
    "web": {
        "topics": {"web_scan", "web_shell"},
        "guidance": (
            "Investigate web access and error logs, request patterns, client "
            "activity and legitimate explanations for unusual web behaviour."
        ),
        "mitre": None,
    },
    "system": {
        "topics": {"linux_host", "audit_records"},
        "guidance": (
            "Investigate unusual Linux processes, services and scheduled tasks "
            "using available logs and normal system behaviour."
        ),
        "mitre": None,
    },
    "metrics": {
        "topics": {"linux_host"},
        "guidance": (
            "Investigate unusual system resource usage alongside processes "
            "and logs, considering normal workloads and missing evidence."
        ),
        "mitre": None,
    },
}

FORBIDDEN_FIELDS = {
    "ground_truth",
    "groundtruth",
    "answer_key",
    "verdict",
    "disposition",
    "stratum",
    "labels",
}


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def reject_answer_fields(value, location="$"):
    """Reject explicit evaluator fields; raw log strings remain data."""
    if isinstance(value, dict):
        for key, child in value.items():
            if key.lower() in FORBIDDEN_FIELDS:
                raise ValueError(
                    f"Evaluator field found at {location}.{key}"
                )
            reject_answer_fields(child, f"{location}.{key}")
    elif isinstance(value, list):
        for number, child in enumerate(value):
            reject_answer_fields(child, f"{location}[{number}]")


def create_context(args):
    bundle_path = args.bundle.resolve()
    index_path = args.index.resolve()
    guidance_path = args.guidance.resolve()
    output_path = args.out.resolve()

    if output_path.exists():
        raise ValueError(
            f"Output already exists: {output_path}. Choose another --out."
        )

    bundle = json.loads(bundle_path.read_text(encoding="utf-8-sig"))
    reject_answer_fields(bundle)

    if bundle.get("bundle_version") != 5:
        raise ValueError("This integration expects evidence bundle version 5.")

    if bundle.get("scenario") != "russellmitchell":
        raise ValueError(
            "This development step accepts russellmitchell only."
        )

    alert = bundle.get("alert", {})
    alert_id = alert.get("alert_id")
    if not alert_id or alert_id != bundle.get("alert_ref"):
        raise ValueError("Alert identity and bundle reference disagree.")

    if alert.get("scenario") != bundle["scenario"]:
        raise ValueError("Alert and bundle scenarios disagree.")

    if bundle.get("budget", {}).get("status") != "within_limit":
        raise ValueError("The source evidence bundle is not within its budget.")

    kind = bundle.get("alert_context", {}).get("kind")
    if kind not in ROUTES:
        raise ValueError(
            f"No reviewed document route for activity kind {kind!r}. "
            "Do not silently substitute another category."
        )
    route = ROUTES[kind]

    manifest = json.loads(
        (index_path / "index_manifest.json").read_text(encoding="utf-8")
    )

    expected = manifest["inputs"]["guidance"]["files"]["chunks.jsonl"]
    if sha256(guidance_path) != expected:
        raise ValueError(
            "Prepared guidance differs from the version used by this index."
        )

    # Use the topics already assigned during document preparation.
    prepared = {}
    for number, line in enumerate(
        guidance_path.read_text(encoding="utf-8").splitlines(), 1
    ):
        if not line.strip():
            raise ValueError(f"Blank guidance record at line {number}.")
        record = json.loads(line)
        parent_id = "guidance:" + record["id"]
        if parent_id in prepared:
            raise ValueError(f"Duplicate guidance identifier: {parent_id}")
        prepared[parent_id] = record

    with KnowledgeSearch(
        index_path,
        offline=True,
        model_cache=args.model_cache,
    ) as search:
        guidance_result = search.search(
            route["guidance"],
            scope="guidance",
            purpose="triage",
            mode="hybrid",
            k=20,
        )

        accepted = []
        excluded = []
        for hit in guidance_result["results"]:
            parent = prepared[hit["parent_id"]]
            topics = set(parent.get("topics", []))
            if topics & route["topics"]:
                accepted.append({**hit, "topics": sorted(topics)})
            else:
                excluded.append(hit["chunk_id"])

        selected = accepted[:3]

        # A neutral DNS description supports exploration of DNS references.
        # It does not establish C2, exfiltration, or maliciousness.
        mitre_result = None
        if route["mitre"]:
            mitre_result = search.search(
                route["mitre"],
                scope="mitre",
                purpose="triage",
                mode="hybrid",
                k=3,
            )

    warnings = [
        "External documents are guidance, not evidence that an event occurred.",
        "Shared identifiers and nearby timestamps do not prove one incident.",
        "Topic filtering is applied after the first 20 ranked guidance hits; "
        "relevant passages outside that candidate set can be missed.",
        "Topic membership does not guarantee passage relevance.",
        "The source bundle's budget does not cover this combined output.",
        "Combined input length must be checked with the chosen LLM tokenizer.",
        "This script checks explicit evaluator field names, not every possible "
        "form of answer leakage or prompt injection.",
    ]

    if len(selected) < 3:
        warnings.append(
            f"Only {len(selected)} guidance passages survived topic filtering. "
            "No unrelated passages were added to fill the quota."
        )

    if kind == "dns":
        warnings.append(
            "This corpus does not establish the exact semantics of the "
            "Suricata TLD rule or the reputation of the queried domain."
        )

    output = {
        "context_version": 1,
        "stage": "development_preview_not_llm_ready",
        "scenario": bundle["scenario"],
        "alert_id": alert_id,
        "provenance": {
            "bundle_file": bundle_path.name,
            "bundle_sha256": sha256(bundle_path),
            "index_manifest_sha256": sha256(
                index_path / "index_manifest.json"
            ),
            "prepared_guidance_sha256": sha256(guidance_path),
        },
        "observed_evidence": bundle,
        "external_guidance": {
            "query": route["guidance"],
            "activity_kind": kind,
            "allowed_topics": sorted(route["topics"]),
            "candidates_returned": len(guidance_result["results"]),
            "candidates_matching_topics": len(accepted),
            "excluded_chunk_ids": excluded,
            "results": selected,
        },
        "attack_reference_candidates": {
            "status": (
                "hypotheses_only_not_assigned_techniques"
                if mitre_result else
                "not_searched_without_more_specific_observed_behaviour"
            ),
            "query": route["mitre"],
            "results": mitre_result["results"] if mitre_result else [],
        },
        "limitations": warnings,
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("x", encoding="utf-8") as stream:
        json.dump(output, stream, ensure_ascii=True, indent=2)
        stream.write("\n")

    print(f"Alert: {alert_id}")
    print(f"Activity kind: {kind}")
    print(
        "Guidance: "
        f"{len(selected)} selected from "
        f"{len(accepted)} topic-matching candidates out of "
        f"{len(guidance_result['results'])} returned candidates"
    )
    for hit in selected:
        print(
            f"  {hit['chunk_id']} | source={hit['source_id']} "
            f"| topics={','.join(hit['topics'])}"
        )

    candidates = output["attack_reference_candidates"]["results"]
    print(f"ATT&CK reference chunks: {len(candidates)}; no techniques assigned")
    for hit in candidates:
        print(f"  {hit['technique_id']} | {hit['title']}")

    print(f"Output: {output_path}")
    print("CREATED: integration preview; no verdict or LLM call performed.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument(
        "--index", type=Path, default=Path("data/knowledge/index")
    )
    parser.add_argument(
        "--guidance", type=Path,
        default=Path("data/knowledge/build/guidance/chunks.jsonl"),
    )
    parser.add_argument(
        "--model-cache", type=Path,
        default=Path("data/knowledge/model_cache"),
    )
    try:
        create_context(parser.parse_args())
    except Exception as error:
        print(f"FAILED: {type(error).__name__}: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())