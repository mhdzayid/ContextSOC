"""Second key for dismissal: an independent reviewer of a proposed benign verdict.

AGENT-SAFE. Used by triage.run_batch in mode "challenge".

DESIGN
    * Only a proposed dismissal (activity "benign") is reviewed. An escalation is
      left unchanged: it already reaches an analyst.
    * The reviewer runs in a fresh context. It sees the same evidence context the
      investigator saw and the proposed decision with its cited factual claims.
      It does NOT see the investigator's summary, explanations, missing-evidence
      notes or next steps (its reasoning), so it cannot simply inherit its framing.
    * The final decision is a fixed rule in code, not a third model:
          dismiss  iff  investigator says benign  AND  reviewer says benign
      Anything else escalates. Dismissal needs two independent benign judgements.

The prompt is generic SOC review practice. It names no scenario, host, account,
attack or detector, so it cannot carry answers from the development cases.
"""

from __future__ import annotations

import json

CHALLENGER_VERSION = "challenger_v1"

SYSTEM = """You are a senior SOC analyst reviewing a proposed alert DISMISSAL.

Another analyst examined the evidence below and proposes that the activity is benign. If you agree, the alert is closed and may never be reviewed by a human. A missed attack costs far more than an unnecessary escalation, so a dismissal must be earned by the evidence. You are not here to disagree by default: when the records support a benign explanation, say so.

You see the alert, the evidence records (ids such as E001) and the proposed decision with the factual claims it cites. You do not see the other analyst's reasoning. Judge only from the evidence records.

Check, in order:
1. grounding: is every cited claim supported by the records it references?
2. basis: does the dismissal rest on affirmative evidence that the activity is benign, or only on the absence of alarming signs, or on the activity looking routine or standard? Looking routine is not evidence.
3. actor: identify who or what performed the activity (account, process, service, source host or IP). Judging from the records, is this action ordinary for that kind of actor?
4. context: do other records show the same actor, source or host involved in suspicious activity close in time, such as attacks, scans, repeated failures, protocol errors or never-seen-before events? Failed or erroneous activity is not benign by itself.
5. coverage: do the records contain the event or value the detector reports? If the anomaly itself is not in the evidence, a dismissal rests on missing evidence.

Then set recommended_activity:
- benign: the records affirmatively support a benign explanation and no check found a material problem.
- malicious: the records indicate attack-related activity.
- unknown: the dismissal is not adequately supported, but the records do not show an attack.

List each material problem as an issue citing record ids. Return one JSON object that matches the schema, with no other text."""


def schema(ids: list[str]) -> dict:
    ref = {"type": "string", "enum": ids}
    return {
        "type": "object",
        "additionalProperties": False,
        "required": ["alert_id", "issues", "recommended_activity", "explanation"],
        "properties": {
            "alert_id": {"type": "string"},
            "issues": {"type": "array", "maxItems": 6, "items": {
                "type": "object", "additionalProperties": False,
                "required": ["check", "problem", "references"],
                "properties": {
                    "check": {"type": "string",
                              "enum": ["grounding", "basis", "actor", "context", "coverage"]},
                    "problem": {"type": "string"},
                    "references": {"type": "array", "minItems": 1, "maxItems": 6,
                                   "items": ref}}}},
            "recommended_activity": {"type": "string",
                                     "enum": ["benign", "malicious", "unknown"]},
            "explanation": {"type": "string"},
        },
    }


def proposed_decision(thesis: dict) -> dict:
    """What the reviewer may see of the investigator's answer: the decision and
    its cited factual claims, never its explanations or summary."""
    return {
        "activity": "benign",
        "detector_claim": (thesis.get("detector_claim") or {}).get("assessment"),
        "cited_claims": [{"claim": f.get("claim"), "references": f.get("references")}
                         for f in thesis.get("findings") or [] if isinstance(f, dict)],
    }


def messages(evidence_context: dict, thesis: dict) -> list[dict]:
    user = {"alert_id": evidence_context["alert_id"],
            "proposed_decision": proposed_decision(thesis),
            "evidence_context": evidence_context}
    return [{"role": "system", "content": SYSTEM},
            {"role": "user", "content": json.dumps(user, ensure_ascii=False,
                                                   separators=(",", ":"))}]


def validate(result: dict, alert_id: str, ids: set[str]) -> None:
    if not isinstance(result, dict):
        raise TypeError("answer is not an object")
    if result.get("alert_id") != alert_id:
        raise ValueError("alert_id mismatch")
    if result.get("recommended_activity") not in ("benign", "malicious", "unknown"):
        raise ValueError("recommended_activity invalid")
    if not str(result.get("explanation") or "").strip():
        raise ValueError("empty explanation")
    for issue in result.get("issues") or []:
        bad = [r for r in issue.get("references") or [] if r not in ids]
        if bad or not issue.get("references"):
            raise ValueError(f"issue cites unknown or no records: {bad}")
