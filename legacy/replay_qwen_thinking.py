"""Replay only a saved bounded-controller final assessment with Qwen thinking.

No new searches, planner call, prompt edits or evidence trimming. Default prepares
without inference; --run makes one local Ollama call. Place beside
replay_qwen_schema_fix.py and investigate_local_v3.py. Untested before delivery.
"""
import argparse
import copy
import hashlib
import json
import time
from datetime import datetime, timezone
from pathlib import Path

import replay_qwen_schema_fix as replay


def sha(data):
    return hashlib.sha256(data).hexdigest()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--source-dir", required=True, type=Path,
                    help="Completed bounded-controller output directory")
    ap.add_argument("--out-dir", required=True, type=Path)
    ap.add_argument("--run", action="store_true")
    args = ap.parse_args()
    out = args.out_dir.resolve()
    if out.exists():
        print("REFUSED: output directory exists")
        return 1
    out.mkdir(parents=True, exist_ok=False)
    manifest = {"version":"qwen_thinking_replay_v1", "stage":"PREPARING",
        "created_utc":datetime.now(timezone.utc).isoformat(),
        "script_sha256":sha(Path(__file__).read_bytes()),
        "limitations":["Untested before delivery.",
            "Thinking, output budget and context allocation differ from the baseline.",
            "4096 generation tokens may still be insufficient; incomplete output is rejected.",
            "Tokenizer/runtime agreement is checked within 128 tokens, not proven exact.",
            "Structure validation is not semantic validation.",
            "Raw response may contain thinking text; it is retained locally, not printed."]}
    try:
        src = args.source_dir.resolve()
        request_bytes = (src / "assessment/request.json").read_bytes()
        reference_bytes = (src / "references.json").read_bytes()
        source = json.loads(request_bytes.decode("utf-8-sig"))
        refs = json.loads(reference_bytes.decode("utf-8-sig"))
        prior = json.loads((src / "run.json").read_text(encoding="utf-8-sig"))
        if prior.get("stage") != "STRUCTURE_VALIDATED_REQUIRES_HUMAN_REVIEW":
            raise ValueError("Source is not a completed bounded-controller run")
        if source.get("model") != "qwen3:8b" or source.get("think") is not False:
            raise ValueError("Expected qwen3:8b non-thinking source")
        if source.get("options") != {"num_ctx":16384,"num_predict":2048,"temperature":0}:
            raise ValueError("Source settings differ from the reviewed baseline")
        if source.get("stream") is not False:
            raise ValueError("Expected non-streaming source")
        users = [m for m in source["messages"] if m["role"] == "user"]
        if len(users) != 1:
            raise ValueError("Expected one model-facing context")
        ctx = json.loads(users[0]["content"])
        if {e["id"]:e for e in ctx["evidence"]+ctx["guidance"]} != refs:
            raise ValueError("Saved references differ from model input")
        if "lookup_result" not in ctx:
            raise ValueError("Source contains no lookup feedback")
        base, basepath = replay.load_runner()
        expected = base.schema(list(refs))
        for field in ("detector_claim","activity"):
            expected["properties"][field]["properties"]["references"]["items"]["enum"] = [i for i in refs if i.startswith("E")]
        if source["format"] != expected:
            raise ValueError("Unexpected assessment schema")
        request = copy.deepcopy(source)
        request["think"] = True
        request["options"].update(num_ctx=24576, num_predict=4096)
        from transformers import AutoTokenizer
        tokenizer = AutoTokenizer.from_pretrained(base.TOKENIZER_ID,
            revision=base.TOKENIZER_REV, cache_dir=str(Path("data/knowledge/qwen_tokenizer").resolve()),
            local_files_only=True, trust_remote_code=False)
        ids = tokenizer.apply_chat_template(request["messages"], tokenize=True,
            add_generation_prompt=True, enable_thinking=True)
        if hasattr(ids, "keys"):
            ids = ids["input_ids"]
        if hasattr(ids, "tolist"):
            ids = ids.tolist()
        if ids and isinstance(ids[0], list):
            if len(ids) != 1:
                raise ValueError("Unexpected tokenizer batch")
            ids = ids[0]
        if not isinstance(ids,list) or not ids or not all(type(i) is int for i in ids):
            raise ValueError("Unexpected tokenizer output")
        schema_tokens = len(tokenizer.encode(replay.compact(request["format"]), add_special_tokens=False))
        counts = {"hf_message_tokens":len(ids), "schema_tokens_reserved":schema_tokens,
                  "budgeted_tokens":len(ids)+schema_tokens}
        if counts["budgeted_tokens"] + 4096 + 2048 + 128 > 24576:
            raise ValueError("Input exceeds revised allocation; no evidence trimmed")
        manifest.update(source_dir=str(src), alert_id=ctx["alert_id"], model="qwen3:8b",
            source_request_sha256=sha(request_bytes), source_references_sha256=sha(reference_bytes),
            baseline_model_digest=prior.get("model_digest"), tokenizer_id=base.TOKENIZER_ID,
            tokenizer_revision=base.TOKENIZER_REV, token_counts=counts,
            think=True, options=request["options"],
            messages_unchanged=request["messages"] == source["messages"],
            schema_unchanged=request["format"] == source["format"],
            validator_sha256=sha(basepath.read_bytes()))
        replay.write(out / "request.json",request)
        replay.write(out / "references.json",refs)
        if args.run:
            tags = replay.api("/api/tags")
            model = next((m for m in tags.get("models",[]) if m.get("name") == "qwen3:8b"), None)
            if not model:
                raise ValueError("qwen3:8b not installed; no download attempted")
            manifest["model_digest"] = model.get("digest")
            if prior.get("model_digest") and model.get("digest") != prior["model_digest"]:
                raise ValueError("Model digest changed; not the same baseline model")
            print("Qwen thinking replay: one final assessment; no searches...",flush=True)
            started = time.perf_counter()
            raw = replay.api("/api/chat",request)
            manifest.update(wall_seconds=round(time.perf_counter()-started,3),
                prompt_tokens=raw.get("prompt_eval_count"),output_tokens=raw.get("eval_count"),
                done_reason=raw.get("done_reason"),
                timings_ns={k:v for k,v in raw.items() if k.endswith("_duration")})
            replay.write(out / "raw_response.json",raw)
            replay.check_response(raw,request,counts)
            message = raw.get("message",{})
            manifest["thinking_field_nonempty"] = bool(message.get("thinking"))
            result = json.loads(message["content"])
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
