"""One non-thinking judge call from the saved investigator and completed review.

Place beside run_reviewed_cases.py in ContextSOC. Default prepares only.
--run makes exactly one local Ollama call; no searches, retries or downloads.
The proposal/review and case evidence are preserved, including any bad claims.
This is a development checkpoint, not a claim of reliable SOC classification.
"""
import argparse
import copy
import json
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import run_reviewed_cases as workflow


def prepare(case_dir, review_dir):
    read = workflow.diagnostic.read
    baseline = read(case_dir / "comparison.json")
    if baseline.get("version") != "reviewed_cases_v2" or baseline.get("model") != workflow.MODEL:
        raise ValueError("Use the resumed v2 case folder, not the original v1 run")
    folder = case_dir / "synthetic_01"
    context = read(folder / "case_evidence.json")
    fixture = workflow.diagnostic.controls()[0][0]
    if context != fixture:
        raise ValueError("This checkpoint expects the unchanged approved-maintenance fixture")
    observations = {o["id"]: o for o in context["observation_registry"]}
    original = read(folder / "investigator/result_candidate.json")
    investigator, audit = workflow.normalize_coordinates(original, "investigator", observations)
    schema = workflow.make_request("investigator", context)["format"]
    validation, values = workflow.diagnostic.validate_bindings(investigator, schema, observations, workflow.contract)
    if audit["errors"] or validation["errors"] or investigator != read(folder / "investigator/normalized_candidate.json"):
        raise ValueError("Saved investigator does not pass source/binding checks")
    request = read(review_dir / "request.json")
    old_request = read(case_dir / "synthetic_01/reviewer/request.json")
    restored = copy.deepcopy(request)
    restored["think"] = old_request["think"]
    restored["options"]["num_predict"] = old_request["options"]["num_predict"]
    if (restored != old_request or request.get("think") is not False
            or request["options"]["num_predict"] != 3072):
        raise ValueError("Review retry differs beyond the documented thinking/output-cap changes")
    payload = json.loads(request["messages"][-1]["content"])
    claims = workflow.claims_for(investigator, values)
    if payload["case_evidence"] != context or payload["claims_to_check"] != claims:
        raise ValueError("Review evidence/claims differ from saved investigator")
    raw = read(review_dir / "raw_response.json")
    if raw.get("done") is not True or raw.get("done_reason") != "stop" or raw.get("model") != workflow.MODEL:
        raise ValueError("Review did not finish normally with the expected model")
    reviewer = json.loads(raw["message"]["content"])
    reviewer, review_audit = workflow.normalize_coordinates(reviewer, "reviewer", observations)
    validation, review_values = workflow.validate_review(reviewer, request["format"], observations,
        [c["claim_id"] for c in claims])
    if review_audit["errors"] or validation["errors"]:
        raise ValueError("Review field references or schema are invalid")
    judge = workflow.make_request("judge", context, investigator, values, reviewer, review_values)
    judge["think"] = False
    judge["options"]["num_predict"] = 3072
    return judge, baseline, observations


def budget_for(request, tokenizer):
    # The shared implementation handles BatchEncoding and other mapping-like
    # containers, not only plain dict, and uses request['think'] for rendering.
    return workflow.contract.token_budget(request, tokenizer)


def run(args, api_fn=None, tokenizer_loader=None):
    api_fn = workflow.api if api_fn is None else api_fn
    loader = workflow.load_tokenizer if tokenizer_loader is None else tokenizer_loader
    out = args.out_dir.resolve()
    if out.exists():
        raise SystemExit("Output directory exists; choose a new one")
    out.mkdir(parents=True, exist_ok=False)
    write = workflow.diagnostic.write
    manifest = {"version": "saved_judge_checkpoint_v1", "stage": "PREPARING", "model_calls_attempted": 0,
        "lookup_calls": 0, "created_utc": datetime.now(timezone.utc).isoformat(),
        "semantic_review_required": True, "script_sha256": workflow.diagnostic.digest(Path(__file__).read_bytes()),
        "limitations": ["One repeatedly inspected synthetic control; not a benchmark.",
            "Prior reviewer missed unsupported prose; it is preserved for judgement, not treated as fact.",
            "Judge uses think=false and output cap 3072; original investigator used thinking.",
            "Mechanical validation verifies field selection, not prose entailment or classification.",
            "Cached review identifies the model name; this new call additionally pins the baseline model digest.",
            "No automatic response, closure or continuation to other cases."]}
    code = 0
    try:
        request, baseline, observations = prepare(args.case_dir.resolve(), args.review_dir.resolve())
        tokenizer, metadata = loader(False, revision=baseline["tokenizer_revision"])
        if any(metadata.get(k) != baseline.get(k) for k in ("tokenizer_id", "tokenizer_revision", "tokenizer_files")):
            raise ValueError("Cached tokenizer differs from the saved baseline")
        budget = budget_for(request, tokenizer)
        write(out / "request.json", request)
        write(out / "budget.json", budget)
        for name, path in {
            "previous_investigator.json": args.case_dir / "synthetic_01/investigator/result_candidate.json",
            "previous_review_response.json": args.review_dir / "raw_response.json",
            "previous_review_request.json": args.review_dir / "request.json",
            "baseline_run.json": args.case_dir / "comparison.json",
        }.items():
            (out / name).write_bytes(path.read_bytes())
        manifest.update(metadata, model=request["model"], options=request["options"], think=False,
            baseline_model_digest=baseline["model_digest"],
            input_hashes={name: workflow.diagnostic.digest((out / name).read_bytes()) for name in (
                "previous_investigator.json", "previous_review_response.json", "previous_review_request.json", "baseline_run.json")})
        if not budget["fits"]:
            raise ValueError("Input does not fit; no evidence trimming or inference")
        manifest["stage"] = "PREPARED_NO_MODEL_CALL"
        if args.run:
            tags = api_fn("/api/tags")
            if not any(m.get("name") == workflow.MODEL and m.get("digest") == baseline["model_digest"] for m in tags.get("models", [])):
                raise ValueError("Model digest differs from saved baseline; no inference")
            write(out / "model_show.json", api_fn("/api/show", {"model": workflow.MODEL}))
            manifest.update(model_digest=baseline["model_digest"], ollama_version=api_fn("/api/version").get("version"))
            print("Judge: one non-thinking assessment of the unchanged case/proposal/review...", flush=True)
            manifest["model_calls_attempted"] = 1
            raw = api_fn("/api/chat", request)
            write(out / "raw_response.json", raw)
            try:
                workflow.diagnostic.check_foundation_response(raw, request, budget)
            except ValueError as exc:
                raise ValueError(str(exc).replace("Foundation", "Judge")) from exc
            manifest.update(prompt_tokens=raw.get("prompt_eval_count"), output_tokens=raw.get("eval_count"),
                done_reason=raw.get("done_reason"), thinking_returned=bool(raw["message"].get("thinking")))
            candidate = json.loads(raw["message"]["content"])
            write(out / "result_candidate.json", candidate)
            candidate, audit = workflow.normalize_coordinates(candidate, "judge", observations)
            write(out / "normalized_candidate.json", candidate)
            write(out / "coordinate_normalization.json", audit)
            validation, resolved = workflow.diagnostic.validate_bindings(candidate, request["format"], observations, workflow.contract)
            validation["errors"].extend(audit["errors"])
            validation["field_bindings_valid"] = not validation["errors"]
            write(out / "validation.json", validation)
            write(out / "resolved_findings.json", resolved)
            manifest.update(classification=candidate.get("classification"), validation_errors=validation["errors"])
            manifest["stage"] = "REJECTED_REQUIRES_REVIEW" if validation["errors"] else "COMPLETE_REQUIRES_SEMANTIC_REVIEW"
            code = 2 if validation["errors"] else 0
    except (Exception, KeyboardInterrupt) as exc:
        manifest.update(stage="FAILED", error_type=type(exc).__name__, error=str(exc))
        write(out / "failure.json", copy.deepcopy(manifest))
        code = 1
    write(out / "run.json", manifest)
    with zipfile.ZipFile(out / "judge_checkpoint.zip", "x", compression=zipfile.ZIP_DEFLATED) as z:
        for path in sorted(out.glob("*.json")):
            z.write(path, path.name)
    print(manifest["stage"])
    if manifest.get("error"):
        print("FAILED:", manifest["error"])
    print("Upload:", out / "judge_checkpoint.zip")
    return code


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case-dir", type=Path, required=True)
    parser.add_argument("--review-dir", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--run", action="store_true")
    raise SystemExit(run(parser.parse_args()))
