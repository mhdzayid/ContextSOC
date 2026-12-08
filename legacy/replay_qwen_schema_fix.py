"""Qwen replay with prompt revision v1 and assessment-citation schema fix v1.
No evidence search. The original v3 source request is preserved.

Requires investigate_local_v3.py beside this file. Default: prepare only.
Only --run contacts local Ollama. No models or tokenizers are downloaded.
"""
import argparse
import copy
import hashlib
import importlib.util
import json
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

PROMPT_VERSION = "evidence_decision_requirements_v1"
SCHEMA_VERSION = "assessment_event_references_v1"
AMENDMENT = """
Additional decision requirements:
For each assessment, state the observations that justify the selected status
and any material unresolved gap, within the existing response length limits.

Activity: A familiar executable, privileged execution, or common administrative
operation alone establishes neither benign nor malicious activity. Identify
evidence for purpose and context. If supplied evidence cannot distinguish the
relevant benign and malicious interpretations, select unknown. Do not require
an approval ticket universally. Distinguish the process execution identity from
the originating actor and authorisation. Absence of manual-interaction records
does not establish automation; absent attack evidence does not establish benignity.

Detector: Separate the observed event, alert description, and actual rule
conditions. Explicitly flag differences in mechanisms described by the alert
and evidence. Do not invent a relationship to reconcile them. If unavailable
rule details prevent resolving a discrepancy, select unknown rather than infer
support or contradiction from the signature name alone. Uncertainty about
authorisation belongs to activity, not by itself to detector correctness.

Findings: Every factual detail must be supported by its cited records. Split or
shorten claims when needed. Guidance explains fields, not events. Correlate
records using supplied event identifiers and host/time scope; do not express
uncertainty about a linkage established by those identifiers. Do not invent
acronym expansions or interpret a syscall return value as process termination.

Missing evidence: Name specific unresolved information. Distinguish known
execution credentials from missing initiating-actor context. Do not put an
unsupported benign or malicious conclusion in the missing-evidence list.

Next steps: Name the uncertainty to resolve and the relevant evidence to seek.
Use supplied hosts, times, process IDs or event IDs when useful. A proposed
search has not occurred. Do not assume a source exists or that a search will
succeed. Do not default to unknown when supplied evidence does justify a
decision. Apply the existing verdict mapping without changing it.
""".strip()


def compact(obj):
    return json.dumps(obj, ensure_ascii=True, separators=(",", ":"), allow_nan=False)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def write(path, obj):
    with path.open("x", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, ensure_ascii=True, allow_nan=False)
        f.write("\n")


def load_runner():
    path = Path(__file__).resolve().with_name("investigate_local_v3.py")
    spec = importlib.util.spec_from_file_location("contextsoc_v3", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module, path


def prepare(source, refs, model, base):
    if source.get("model") != "qwen3:8b":
        raise ValueError("Use the original Qwen v3 request, not a revised or Gemma request")
    if source.get("options") != {"num_ctx":16384, "num_predict":2048, "temperature":0}:
        raise ValueError("Source settings differ from the reviewed baseline")
    if source.get("think") is not False or source.get("stream") is not False:
        raise ValueError("Expected non-thinking, non-streaming baseline")
    messages = source["messages"]
    if len(messages) != 2 or [m["role"] for m in messages] != ["system", "user"]:
        raise ValueError("Expected exactly system and user messages")
    if messages[0]["content"] != base.SYSTEM:
        raise ValueError("Baseline prompt differs from investigate_local_v3.py; inspect before proceeding")
    context = json.loads(messages[1]["content"])
    entries = context["evidence"] + context["guidance"]
    embedded = {e["id"]:e for e in entries}
    if len(embedded) != len(entries) or embedded != refs:
        raise ValueError("References do not match embedded evidence/guidance exactly")
    if source["format"] != base.schema(list(refs)):
        raise ValueError("Schema differs from baseline validator")
    request = copy.deepcopy(source)
    request["messages"][0]["content"] += "\n" + AMENDMENT + "\n"
    request["model"] = model
    # Only assessment citations change; finding citations still allow E and G.
    event_ids = [ref_id for ref_id in refs if ref_id.startswith("E")]
    if not event_ids:
        raise ValueError("No event references available for assessment")
    for field in ("detector_claim", "activity"):
        request["format"]["properties"][field]["properties"]["references"]["items"]["enum"] = event_ids
    request["options"]["num_ctx"] = 16384
    return request, context["alert_id"]


def qwen_budget(request, base, cache):
    from transformers import AutoTokenizer
    tokenizer = AutoTokenizer.from_pretrained(base.TOKENIZER_ID,
        revision=base.TOKENIZER_REV, cache_dir=str(cache.resolve()),
        local_files_only=True, trust_remote_code=False)
    ids = tokenizer.apply_chat_template(request["messages"], tokenize=True,
        add_generation_prompt=True, enable_thinking=False)
    if hasattr(ids, "keys"):
        ids = ids["input_ids"]
    if hasattr(ids, "tolist"):
        ids = ids.tolist()
    if ids and isinstance(ids[0], list):
        if len(ids) != 1:
            raise ValueError("Expected one conversation")
        ids = ids[0]
    if not isinstance(ids, list) or not ids or not all(isinstance(i, int) for i in ids):
        raise ValueError("Unexpected tokenizer output")
    counts = {"hf_message_tokens":len(ids),
              "schema_tokens_reserved":len(tokenizer.encode(compact(request["format"]), add_special_tokens=False))}
    counts["budgeted_tokens"] = sum(counts.values())
    if counts["budgeted_tokens"] + request["options"]["num_predict"] + 2048 + 128 > request["options"]["num_ctx"]:
        raise ValueError("Revised prompt exceeds Qwen input budget; evidence was NOT trimmed")
    return counts


def api(path, payload=None):
    # All evidence stays on loopback; ignore environment proxy configuration.
    req = urllib.request.Request("http://127.0.0.1:11434" + path,
        data=None if payload is None else compact(payload).encode(),
        headers={"Content-Type":"application/json"})
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=600) as response:
        return json.load(response)


def check_response(raw, request, counts):
    if raw.get("done") is not True or raw.get("done_reason") != "stop":
        raise ValueError("Incomplete generation; inspect raw_response.json")
    count = raw.get("prompt_eval_count")
    if type(count) is not int or count <= 0:
        raise ValueError("Missing/invalid input-token count")
    if count + request["options"]["num_predict"] + 2048 > request["options"]["num_ctx"]:
        raise ValueError("Insufficient context headroom")
    if counts is not None and abs(count - counts["hf_message_tokens"]) > 128:
        raise ValueError("Qwen tokenizer/runtime mismatch; inspect before accepting")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-dir", required=True, type=Path)
    parser.add_argument("--out-dir", required=True, type=Path)
    parser.add_argument("--model", default="qwen3:8b", choices=["qwen3:8b"])
    parser.add_argument("--tokenizer-cache", type=Path, default=Path("data/knowledge/qwen_tokenizer"))
    parser.add_argument("--run", action="store_true")
    args = parser.parse_args()
    out = args.out_dir.resolve()
    created = False
    manifest = {}
    try:
        if out.exists():
            raise ValueError("Output directory already exists; choose a new directory")
        base, base_path = load_runner()
        request_bytes = (args.source_dir / "request.json").read_bytes()
        ref_bytes = (args.source_dir / "references.json").read_bytes()
        source = json.loads(request_bytes.decode("utf-8-sig"))
        refs = json.loads(ref_bytes.decode("utf-8-sig"))
        request, alert_id = prepare(source, refs, args.model, base)
        counts = qwen_budget(request, base, args.tokenizer_cache)
        out.mkdir(parents=True, exist_ok=False)
        created = True
        write(out / "request.json", request)
        write(out / "references.json", refs)
        manifest = {"stage":"PREPARED", "created_utc":datetime.now(timezone.utc).isoformat(),
            "prompt_version":PROMPT_VERSION, "schema_version":SCHEMA_VERSION,
            "model":args.model, "alert_id":alert_id,
            "source_dir":str(args.source_dir.resolve()),
            "source_request_sha256":digest(request_bytes), "source_references_sha256":digest(ref_bytes),
            "request_sha256":digest((out / "request.json").read_bytes()),
            "script_sha256":digest(Path(__file__).read_bytes()), "validator_sha256":digest(base_path.read_bytes()),
            "user_message_unchanged":request["messages"][1] == source["messages"][1],
            "schema_unchanged":request["format"] == source["format"],
            "options":request["options"], "think":False, "token_counts":counts,
            "limitations":["Structure validation does not establish citation support or verdict correctness.",
                "Qwen tokenizer/runtime agreement is checked within 128 tokens, not proven exact.",
                "Relative to prompt revision v1, only assessment citation enums are narrowed to E IDs.",
                "Relative to the original v3 baseline, both the system prompt and citation schema differ.",
                "The existing verdict mapping is preserved, not redesigned."]}
        if counts:
            manifest.update(tokenizer_id=base.TOKENIZER_ID, tokenizer_revision=base.TOKENIZER_REV)
        if args.run:
            tags = api("/api/tags")
            installed = next((m for m in tags.get("models", []) if m.get("name") == args.model or m.get("model") == args.model), None)
            if installed is None:
                raise ValueError("Requested model is not installed; no download attempted")
            manifest["model_digest"] = installed.get("digest")
            write(out / "model_show.json", api("/api/show", {"model":args.model}))
            print("Running", args.model, "on", alert_id, flush=True)
            started = time.perf_counter()
            raw = api("/api/chat", request)
            manifest["wall_seconds"] = round(time.perf_counter() - started, 3)
            write(out / "raw_response.json", raw)
            manifest.update(prompt_tokens=raw.get("prompt_eval_count"), output_tokens=raw.get("eval_count"),
                done_reason=raw.get("done_reason"), timings_ns={k:v for k,v in raw.items() if k.endswith("_duration")})
            check_response(raw, request, counts)
            result = json.loads(raw["message"]["content"])
            write(out / "result_candidate.json", result)
            base.validate_result(result, alert_id, refs)
            write(out / "result.json", result)
            manifest["stage"] = "STRUCTURE_VALIDATED_REQUIRES_HUMAN_REVIEW"
            print("Verdict:", result["verdict"])
            print("Summary:", result["summary"])
        write(out / "run.json", manifest)
        print(manifest["stage"])
        print("Output:", out)
        return 0
    except Exception as exc:
        if created:
            manifest.update(stage="FAILED", error=str(exc))
            write(out / "failure.json", {"error":str(exc)})
            if not (out / "run.json").exists():
                write(out / "run.json", manifest)
        print("FAILED:", exc)
        print("Output:", out)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
