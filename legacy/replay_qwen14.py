"""Replay an 8B thinking assessment on Qwen3 14B. No planner or lookup calls.
Place beside replay_qwen_schema_fix.py and investigate_local_v3.py.
Requires --run for inference. --download-tokenizer permits tokenizer files ONLY,
not model weights. Untested before delivery.
"""
import argparse
import copy
import hashlib
import json
import time
from datetime import datetime, timezone
from pathlib import Path

import replay_qwen_schema_fix as replay

MODEL = "qwen3:14b"
TOKENIZER = "Qwen/Qwen3-14B"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--source-dir", required=True, type=Path)
    ap.add_argument("--out-dir", required=True, type=Path)
    ap.add_argument("--download-tokenizer", action="store_true")
    ap.add_argument("--run", action="store_true")
    args = ap.parse_args()
    out = args.out_dir.resolve()
    if out.exists():
        print("REFUSED: output directory exists")
        return 1
    out.mkdir(parents=True, exist_ok=False)
    manifest = {"version":"qwen14_replay_v1", "stage":"PREPARING",
        "created_utc":datetime.now(timezone.utc).isoformat(), "model":MODEL,
        "script_sha256":sha(Path(__file__).read_bytes()),
        "limitations":["Untested before delivery; one development case, not a benchmark.",
            "Tokenizer requested at main; resolved commit if available and tokenizer hash are recorded.",
            "HF/Ollama templates checked within 128 tokens, not proven equivalent.",
            "Structural validation does not establish evidence support.",
            "Allocated context and generation limits match 8B; actual generation lengths may differ."]}
    try:
        src = args.source_dir.resolve()
        qb = (src / "request.json").read_bytes()
        rb = (src / "references.json").read_bytes()
        source = json.loads(qb.decode("utf-8-sig"))
        refs = json.loads(rb.decode("utf-8-sig"))
        prior = json.loads((src / "run.json").read_text(encoding="utf-8-sig"))
        if prior.get("stage") != "STRUCTURE_VALIDATED_REQUIRES_HUMAN_REVIEW":
            raise ValueError("Source is not a completed 8B thinking replay")
        if source.get("model") != "qwen3:8b" or source.get("think") is not True or source.get("stream") is not False:
            raise ValueError("Expected non-streaming qwen3:8b thinking source")
        if source.get("options") != {"num_ctx":24576,"num_predict":4096,"temperature":0}:
            raise ValueError("Source settings differ from the intended comparison")
        users = [m for m in source["messages"] if m["role"] == "user"]
        if len(users) != 1:
            raise ValueError("Expected one context message")
        ctx = json.loads(users[0]["content"])
        if {e["id"]:e for e in ctx["evidence"]+ctx["guidance"]} != refs or "lookup_result" not in ctx:
            raise ValueError("Reference/input mismatch or missing lookup feedback")
        base, basepath = replay.load_runner()
        expected = base.schema(list(refs))
        for field in ("detector_claim","activity"):
            expected["properties"][field]["properties"]["references"]["items"]["enum"] = [i for i in refs if i.startswith("E")]
        if source["format"] != expected:
            raise ValueError("Unexpected schema")
        request = copy.deepcopy(source)
        request["model"] = MODEL
        from transformers import AutoTokenizer
        tokenizer = AutoTokenizer.from_pretrained(TOKENIZER, revision="main",
            cache_dir=str(Path("data/knowledge/qwen14_tokenizer").resolve()),
            local_files_only=not args.download_tokenizer, trust_remote_code=False)
        token_ids = tokenizer.apply_chat_template(request["messages"], tokenize=True,
            add_generation_prompt=True, enable_thinking=True)
        if hasattr(token_ids,"keys"):
            token_ids = token_ids["input_ids"]
        if hasattr(token_ids,"tolist"):
            token_ids = token_ids.tolist()
        if token_ids and isinstance(token_ids[0],list):
            if len(token_ids) != 1:
                raise ValueError("Unexpected tokenizer batch")
            token_ids = token_ids[0]
        if not isinstance(token_ids,list) or not token_ids or not all(type(i) is int for i in token_ids):
            raise ValueError("Unexpected tokenizer output")
        schema_tokens = len(tokenizer.encode(replay.compact(request["format"]),add_special_tokens=False))
        counts = {"hf_message_tokens":len(token_ids), "schema_tokens_reserved":schema_tokens,
            "budgeted_tokens":len(token_ids)+schema_tokens}
        if counts["budgeted_tokens"] + 4096 + 2048 + 128 > 24576:
            raise ValueError("Input exceeds allocation; no evidence trimmed")
        manifest.update(alert_id=ctx["alert_id"], source_dir=str(src),
            source_request_sha256=sha(qb), source_references_sha256=sha(rb),
            source_model_digest=prior.get("model_digest"),
            tokenizer_id=TOKENIZER, tokenizer_revision_requested="main",
            tokenizer_commit=tokenizer.init_kwargs.get("_commit_hash"),
            tokenizer_backend_sha256=sha(tokenizer.backend_tokenizer.to_str().encode()),
            tokenizer_template_sha256=sha(replay.compact(tokenizer.chat_template).encode()),
            token_counts=counts, think=True, options=request["options"],
            messages_unchanged=request["messages"] == source["messages"],
            schema_unchanged=request["format"] == source["format"],
            validator_sha256=sha(basepath.read_bytes()))
        replay.write(out / "request.json",request)
        replay.write(out / "references.json",refs)
        if args.run:
            tags = replay.api("/api/tags")
            model = next((m for m in tags.get("models",[]) if m.get("name") == MODEL),None)
            if not model:
                raise ValueError("qwen3:14b is not installed; run ollama pull qwen3:14b separately")
            manifest["model_digest"] = model.get("digest")
            replay.write(out / "model_show.json",replay.api("/api/show",{"model":MODEL}))
            print("Qwen 14B: same final input and thinking settings; no searches...",flush=True)
            started = time.perf_counter()
            raw = replay.api("/api/chat",request)
            manifest.update(wall_seconds=round(time.perf_counter()-started,3),
                prompt_tokens=raw.get("prompt_eval_count"),output_tokens=raw.get("eval_count"),
                done_reason=raw.get("done_reason"),
                timings_ns={k:v for k,v in raw.items() if k.endswith("_duration")})
            replay.write(out / "raw_response.json",raw)
            replay.check_response(raw,request,counts)
            manifest["thinking_field_nonempty"] = bool(raw["message"].get("thinking"))
            result = json.loads(raw["message"]["content"])
            replay.write(out / "result_candidate.json",result)
            base.validate_result(result,ctx["alert_id"],refs)
            replay.write(out / "result.json",result)
            manifest["stage"] = "STRUCTURE_VALIDATED_REQUIRES_HUMAN_REVIEW"
            print("Verdict:",result["verdict"])
        else:
            manifest["stage"] = "PREPARED_NO_MODEL_CALL"
        replay.write(out / "run.json",manifest)
        print(manifest["stage"])
        print("Output:",out)
        return 0
    except Exception as exc:
        manifest.update(stage="FAILED",error=str(exc))
        replay.write(out / "failure.json",manifest)
        print("FAILED:",exc)
        print("Output:",out)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
