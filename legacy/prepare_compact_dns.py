"""Prepare a compact diagnostic from a frozen scope-fixed request. No inference.
Keeps original selected records verbatim and the system prompt unchanged.
The schema structure is unchanged; citation enums narrow to retained E IDs.
This is not a production retrieval change. Untested before delivery.
"""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import replay_qwen_schema_fix as replay


def sha(data):
    return hashlib.sha256(data).hexdigest()


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--source-prepared-dir",type=Path,required=True)
    ap.add_argument("--keep-ids",required=True)
    ap.add_argument("--out-dir",type=Path,required=True)
    args=ap.parse_args()
    out=args.out_dir.resolve()
    if out.exists():
        print("REFUSED: output directory exists")
        return 1
    out.mkdir(parents=True,exist_ok=False)
    report={"version":"compact_dns_diagnostic_v1","stage":"PREPARING",
        "model_calls":0,"index_queries":0,"script_sha256":sha(Path(__file__).read_bytes())}
    try:
        src=args.source_prepared_dir.resolve()
        qb=(src/"request.json").read_bytes()
        rb=(src/"references.json").read_bytes()
        request=json.loads(qb.decode("utf-8-sig"))
        refs=json.loads(rb.decode("utf-8-sig"))
        prep=json.loads((src/"preparation.json").read_text(encoding="utf-8-sig"))
        scopes=json.loads((src/"scope_table.json").read_text(encoding="utf-8-sig"))
        if prep.get("stage")!="PREPARED_NO_MODEL_CALL" or request.get("model")!="qwen3:8b" or request.get("think") is not True:
            raise ValueError("Expected scope-fixed Qwen 8B thinking preparation")
        if request.get("options")!={"num_ctx":24576,"num_predict":4096,"temperature":0}:
            raise ValueError("Unexpected baseline settings")
        positions=[i for i,m in enumerate(request["messages"]) if m["role"]=="user"]
        if len(positions)!=1:raise ValueError("Expected one input context")
        pos=positions[0]
        old=json.loads(request["messages"][pos]["content"])
        if {e["id"]:e for e in old["evidence"]+old["guidance"]}!=refs:
            raise ValueError("Input and reference registry disagree")
        keep=[s.strip() for s in args.keep_ids.split(",") if s.strip()]
        if len(keep)!=len(set(keep)) or not keep or any(k not in refs or not k.startswith("E") for k in keep):
            raise ValueError("Keep IDs must be unique supplied E references")
        anchor=old["lookup_result"]["anchor"]
        if anchor not in keep:raise ValueError("Selected anchor must remain")
        before_scope=old["lookup_result"]["scope"]
        if before_scope!={k:v["relation"] for k,v in scopes["records"].items()}:
            raise ValueError("Scope table/input mismatch")
        for relation in ("metadata","anchor","consistent","different","unresolved"):
            if not any(before_scope.get(k)==relation for k in keep):
                raise ValueError("Diagnostic must retain metadata, anchor, consistent, different and unresolved evidence")
        # Preserve relative source order, not an order chosen to favour a result.
        entries=[e for e in old["evidence"] if e["id"] in keep]
        newrefs={e["id"]:e for e in entries}
        if len(newrefs)!=len(keep):raise ValueError("Keep IDs must refer to event entries")
        omitted_ids=[k for k in refs if k not in newrefs]
        feedback=copy.deepcopy(old["lookup_result"])
        feedback["scope"]={k:v for k,v in before_scope.items() if k in newrefs}
        ctx={"alert_id":old["alert_id"],"alert_context":copy.deepcopy(old["alert_context"]),
            "evidence":copy.deepcopy(entries),"guidance":[],"lookup_result":feedback,
            "diagnostic_omissions":{"reference_ids":omitted_ids,
                "context_fields":[k for k in old if k not in ("alert_id","alert_context","evidence","guidance","lookup_result")],
                "note":"Compact diagnostic subset. Omitted evidence, asset information and guidance remain in the baseline. Do not infer absence from omission."}}
        base,basepath=replay.load_runner()
        schema=base.schema(list(newrefs))
        for field in ("detector_claim","activity"):
            schema["properties"][field]["properties"]["references"]["items"]["enum"]=list(newrefs)
        newrequest=copy.deepcopy(request)
        newrequest["messages"][pos]["content"]=replay.compact(ctx)
        newrequest["format"]=schema
        from transformers import AutoTokenizer
        tokenizer=AutoTokenizer.from_pretrained(base.TOKENIZER_ID,revision=base.TOKENIZER_REV,
            cache_dir=str(Path("data/knowledge/qwen_tokenizer").resolve()),local_files_only=True,trust_remote_code=False)
        ids=tokenizer.apply_chat_template(newrequest["messages"],tokenize=True,add_generation_prompt=True,enable_thinking=True)
        if hasattr(ids,"keys"):ids=ids["input_ids"]
        if hasattr(ids,"tolist"):ids=ids.tolist()
        if ids and isinstance(ids[0],list):
            if len(ids)!=1:raise ValueError("Unexpected tokenizer batch")
            ids=ids[0]
        ns=len(tokenizer.encode(replay.compact(schema),add_special_tokens=False))
        nt=len(ids)
        if nt+ns+4096+2048+128>24576:raise ValueError("Diagnostic still exceeds input allocation")
        newscope={"anchor":anchor,"records":{k:v for k,v in scopes["records"].items() if k in newrefs}}
        report.update(stage="PREPARED_NO_MODEL_CALL",model="qwen3:8b",alert_id=ctx["alert_id"],
            source_prepared_dir=str(src),source_request_sha256=sha(qb),source_references_sha256=sha(rb),
            validator_sha256=sha(basepath.read_bytes()),kept_ids=list(newrefs),omitted_ids=omitted_ids,
            retained_records_unchanged=all(newrefs[k]==refs[k] for k in newrefs),
            system_prompt_unchanged=newrequest["messages"][0]==request["messages"][0],
            model_settings_unchanged=newrequest["options"]==request["options"],
            schema_note="Structure unchanged; citation enums narrowed to retained IDs. No new finding fields.",
            tokenizer_id=base.TOKENIZER_ID,tokenizer_revision=base.TOKENIZER_REV,
            token_counts={"hf_message_tokens":nt,"schema_tokens_reserved":ns,"budgeted_tokens":nt+ns},
            baseline_token_counts=prep.get("token_counts"),
            limitations=["Manually selected diagnostic subset, not a production retrieval policy.",
                "This changes context composition and citation choices, not only token length.",
                "Removed context fields and full original omission records remain saved in the baseline.",
                "Retained excerpted records stay excerpted; no source text is reconstructed.",
                "No inference, execution tests or quality evaluation performed here."])
        replay.write(out/"request.json",newrequest)
        replay.write(out/"references.json",newrefs)
        replay.write(out/"scope_table.json",newscope)
        replay.write(out/"preparation.json",report)
        print("PREPARED_NO_MODEL_CALL")
        print("Retained:",list(newrefs))
        print("Budgeted tokens:",nt+ns,"Baseline:",prep.get("token_counts",{}).get("budgeted_tokens"))
        print("Output:",out)
        return 0
    except Exception as exc:
        report.update(stage="FAILED",error=str(exc))
        replay.write(out/"failure.json",report)
        print("FAILED:",exc)
        print("Output:",out)
        return 1


if __name__=="__main__":
    raise SystemExit(main())
