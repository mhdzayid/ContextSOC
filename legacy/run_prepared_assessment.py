"""Execute one scope-fixed, prepared Qwen 8B assessment.
The optional qwen-thinking sampling profile changes sampling and records a seed;
messages, schema and evidence remain unchanged. Baseline is the default.
Default checks/prepares only; --run enables one local Ollama call. No searches.
Depends on investigate_local_v3.py and replay_qwen_schema_fix.py beside this file.
Untested before delivery.
"""
import argparse
import hashlib
import json
import time
from datetime import datetime, timezone
from pathlib import Path

import replay_qwen_schema_fix as replay


def sha(data):
    return hashlib.sha256(data).hexdigest()


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--prepared-dir",type=Path,required=True)
    ap.add_argument("--out-dir",type=Path,required=True)
    ap.add_argument("--sampling-profile",choices=["baseline","qwen-thinking"],default="baseline")
    ap.add_argument("--seed",type=int)
    ap.add_argument("--expected-model-digest")
    ap.add_argument("--run",action="store_true")
    args=ap.parse_args()
    out=args.out_dir.resolve()
    if out.exists():
        print("REFUSED: output directory exists")
        return 1
    out.mkdir(parents=True,exist_ok=False)
    manifest={"version":"prepared_assessment_v2","stage":"PREPARING",
        "created_utc":datetime.now(timezone.utc).isoformat(),"model_calls_attempted":0,
        "lookup_calls":0,"script_sha256":sha(Path(__file__).read_bytes()),
        "limitations":["Untested before delivery.",
            "Baseline retains temperature 0; qwen-thinking uses model-recommended sampling plus a recorded seed.",
            "Seeds aid reproducibility but do not guarantee bit-identical results across runtime/hardware changes.",
            "Structure validation does not establish citation support or correct transaction reasoning.",
            "Tokenizer/runtime agreement checked within 128 tokens, not proven equivalent."]}
    try:
        src=args.prepared_dir.resolve()
        qb=(src/"request.json").read_bytes()
        rb=(src/"references.json").read_bytes()
        request=json.loads(qb.decode("utf-8-sig"))
        refs=json.loads(rb.decode("utf-8-sig"))
        preparation=json.loads((src/"preparation.json").read_text(encoding="utf-8-sig"))
        scope=json.loads((src/"scope_table.json").read_text(encoding="utf-8-sig"))
        if preparation.get("stage")!="PREPARED_NO_MODEL_CALL":
            raise ValueError("Expected scope-fixed prepared input")
        if request.get("model")!="qwen3:8b" or request.get("think") is not True or request.get("stream") is not False:
            raise ValueError("Expected non-streaming qwen3:8b thinking request")
        if request.get("options")!={"num_ctx":24576,"num_predict":4096,"temperature":0}:
            raise ValueError("Unexpected settings; request was not changed")
        if args.sampling_profile=="qwen-thinking":
            if args.seed is None or not 0 <= args.seed <= 2147483647:
                raise ValueError("qwen-thinking requires --seed between 0 and 2147483647")
            request["options"].update(temperature=0.6,top_p=0.95,top_k=20,min_p=0,seed=args.seed)
        elif args.seed is not None:
            raise ValueError("--seed is only accepted with qwen-thinking")
        users=[m for m in request["messages"] if m["role"]=="user"]
        if len(users)!=1:raise ValueError("Expected one user context")
        ctx=json.loads(users[0]["content"])
        if {e["id"]:e for e in ctx["evidence"]+ctx["guidance"]}!=refs:
            raise ValueError("References differ from model input")
        if ctx["alert_id"]!=preparation["alert_id"]:
            raise ValueError("Preparation alert mismatch")
        expected_scope={key:value["relation"] for key,value in scope["records"].items()}
        if ctx["lookup_result"]["scope"]!=expected_scope or ctx["lookup_result"]["anchor"]!=scope["anchor"]:
            raise ValueError("Scope table and model input disagree")
        base,basepath=replay.load_runner()
        expected=base.schema(list(refs))
        for field in ("detector_claim","activity"):
            expected["properties"][field]["properties"]["references"]["items"]["enum"]=[r for r in refs if r.startswith("E")]
        if request["format"]!=expected:raise ValueError("Schema/validator mismatch")
        from transformers import AutoTokenizer
        tokenizer=AutoTokenizer.from_pretrained(base.TOKENIZER_ID,revision=base.TOKENIZER_REV,
            cache_dir=str(Path("data/knowledge/qwen_tokenizer").resolve()),local_files_only=True,trust_remote_code=False)
        ids=tokenizer.apply_chat_template(request["messages"],tokenize=True,add_generation_prompt=True,enable_thinking=True)
        if hasattr(ids,"keys"):ids=ids["input_ids"]
        if hasattr(ids,"tolist"):ids=ids.tolist()
        if ids and isinstance(ids[0],list):
            if len(ids)!=1:raise ValueError("Unexpected tokenizer batch")
            ids=ids[0]
        if not isinstance(ids,list) or not ids or not all(type(i) is int for i in ids):
            raise ValueError("Unexpected tokenizer output")
        schema_tokens=len(tokenizer.encode(replay.compact(request["format"]),add_special_tokens=False))
        counts={"hf_message_tokens":len(ids),"schema_tokens_reserved":schema_tokens,
                "budgeted_tokens":len(ids)+schema_tokens}
        if counts["budgeted_tokens"]+4096+2048+128>24576:
            raise ValueError("Context budget exceeded; nothing trimmed")
        manifest.update(model="qwen3:8b",alert_id=ctx["alert_id"],prepared_dir=str(src),
            source_request_sha256=sha(qb),references_sha256=sha(rb),
            preparation_sha256=sha((src/"preparation.json").read_bytes()),
            scope_table_sha256=sha((src/"scope_table.json").read_bytes()),
            validator_sha256=sha(basepath.read_bytes()),tokenizer_id=base.TOKENIZER_ID,
            tokenizer_revision=base.TOKENIZER_REV,token_counts=counts,think=True,options=request["options"],
            request_unchanged=args.sampling_profile=="baseline",
            sampling_profile=args.sampling_profile,seed=args.seed,
            messages_unchanged=True,schema_unchanged=True,
            allocation_unchanged=True)
        # Preserve the exact prepared request bytes for reproducible comparison.
        saved_bytes=qb if args.sampling_profile=="baseline" else (json.dumps(request,ensure_ascii=True,indent=2,allow_nan=False)+"\n").encode()
        with (out/"request.json").open("xb") as f:f.write(saved_bytes)
        manifest["request_sha256"]=sha(saved_bytes)
        with (out/"references.json").open("xb") as f:f.write(rb)
        replay.write(out/"scope_table.json",scope)
        if args.run:
            tags=replay.api("/api/tags")
            model=next((m for m in tags.get("models",[]) if m.get("name")=="qwen3:8b"),None)
            if not model:raise ValueError("qwen3:8b not installed; no download attempted")
            manifest["model_digest"]=model.get("digest")
            if args.expected_model_digest and model.get("digest")!=args.expected_model_digest:
                raise ValueError("Installed model digest differs from the baseline; no inference attempted")
            replay.write(out/"model_show.json",replay.api("/api/show",{"model":"qwen3:8b"}))
            print("Qwen 8B: one assessment; profile",args.sampling_profile,"seed",args.seed,flush=True)
            manifest["model_calls_attempted"]=1
            started=time.perf_counter()
            raw=replay.api("/api/chat",request)
            manifest.update(wall_seconds=round(time.perf_counter()-started,3),
                prompt_tokens=raw.get("prompt_eval_count"),output_tokens=raw.get("eval_count"),
                done_reason=raw.get("done_reason"),
                timings_ns={k:v for k,v in raw.items() if k.endswith("_duration")})
            replay.write(out/"raw_response.json",raw)
            replay.check_response(raw,request,counts)
            manifest["thinking_field_nonempty"]=bool(raw["message"].get("thinking"))
            result=json.loads(raw["message"]["content"])
            replay.write(out/"result_candidate.json",result)
            base.validate_result(result,ctx["alert_id"],refs)
            replay.write(out/"result.json",result)
            manifest["stage"]="STRUCTURE_VALIDATED_REQUIRES_HUMAN_REVIEW"
            print("Verdict:",result["verdict"])
        else:manifest["stage"]="READY_NO_MODEL_CALL"
        replay.write(out/"run.json",manifest)
        print(manifest["stage"])
        print("Output:",out)
        return 0
    except Exception as exc:
        manifest.update(stage="FAILED",error=str(exc))
        replay.write(out/"failure.json",manifest)
        print("FAILED:",exc)
        print("Output:",out)
        return 1


if __name__=="__main__":
    raise SystemExit(main())
