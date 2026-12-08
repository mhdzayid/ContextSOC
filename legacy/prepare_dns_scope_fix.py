"""Prepare-only DNS relationship fix. Never calls Ollama or changes source files.

Requires an existing thinking assessment request/references/run and the completed
DNS lookup directory. Replaces compact lookup feedback with explicit coverage of
all E records, retaining all original evidence and guidance. Untested on delivery.
Place beside dns_evidence_lookup.py and investigate_local_v3.py.
"""
import argparse
import copy
import hashlib
import json
from pathlib import Path

import dns_evidence_lookup as lookup

NOTE = """
DNS evidence scope: lookup_result.scope maps each E ID to a relation to the
selected anchor, not necessarily to the alert. anchor/consistent: transaction
identifier consistency; different: conflicting identifiers; unresolved: no
established association. metadata is the alert, outside is outside this lookup.
Only anchor/consistent records can support answers attributed to the anchor.
Other records may support explicitly separate or domain-level observations.
Every cited record must support its part of the claim; guidance cannot establish
case events or search completeness. A DNS name or address does not verify its
owner, provider, reputation or authorisation. Missing answer fields do not prove
an empty response. Do not infer an absence of payloads or anomalous activity from
DNS records alone. Return the existing assessment schema; do not force a verdict.
"""


def compact(v):
    return json.dumps(v,ensure_ascii=True,separators=(",",":"),allow_nan=False)


def sha(v):
    return hashlib.sha256(v).hexdigest()


def write(path,v):
    with path.open("x",encoding="utf-8") as f:
        json.dump(v,f,indent=2,ensure_ascii=True,allow_nan=False)
        f.write("\n")


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--assessment-dir",type=Path,required=True)
    ap.add_argument("--lookup-dir",type=Path,required=True)
    ap.add_argument("--out-dir",type=Path,required=True)
    ap.add_argument("--from-v3",action="store_true",
                    help="Accept a prepare-only v3 request and adapt it to the existing thinking/scope configuration; no inference")
    args=ap.parse_args()
    out=args.out_dir.resolve()
    if out.exists():
        print("REFUSED: output directory exists")
        return 1
    out.mkdir(parents=True,exist_ok=False)
    report={"version":"dns_scope_preparation_v1","stage":"PREPARING",
        "model_calls":0,"index_queries":0,"script_sha256":sha(Path(__file__).read_bytes())}
    try:
        src=args.assessment_dir.resolve()
        qb=(src/"request.json").read_bytes()
        rb=(src/"references.json").read_bytes()
        lb=(args.lookup_dir/"lookup.json").read_bytes()
        source=json.loads(qb.decode("utf-8-sig"))
        original_source=copy.deepcopy(source)
        refs=json.loads(rb.decode("utf-8-sig"))
        result=json.loads(lb.decode("utf-8-sig"))
        run=json.loads((src/"run.json").read_text(encoding="utf-8-sig"))
        if args.from_v3:
            if run.get("stage")!="PREPARED":
                raise ValueError("--from-v3 requires an original prepare-only v3 run")
            if result.get("request_sha256")!=sha(qb) or result.get("references_sha256")!=sha(rb):
                raise ValueError("Lookup was not generated from these exact source files")
            import replay_qwen_schema_fix as replay
            from run_bounded_dns import FINAL_NOTE
            base,_=replay.load_runner()
            source,_=replay.prepare(source,refs,"qwen3:8b",base)
            source["think"]=True
            source["options"].update(num_ctx=24576,num_predict=4096)
            source["messages"][0]["content"]=source["messages"][0]["content"].replace(
                "No external lookup or tool call has occurred.",
                "One bounded local DNS lookup occurred; its result and limits are in lookup_result.")+FINAL_NOTE
        elif run.get("stage")!="STRUCTURE_VALIDATED_REQUIRES_HUMAN_REVIEW":
            raise ValueError("Assessment directory must be a completed run, or use --from-v3 for a prepared input")
        model=source.get("model")
        if model not in ("qwen3:8b","qwen3:14b") or source.get("think") is not True:
            raise ValueError("Use an existing 8B/14B thinking assessment")
        if source.get("options")!={"num_ctx":24576,"num_predict":4096,"temperature":0}:
            raise ValueError("Unexpected baseline settings; no settings changed")
        users=[(i,m) for i,m in enumerate(source["messages"]) if m["role"]=="user"]
        if len(users)!=1 or source["messages"][0]["role"]!="system":
            raise ValueError("Unexpected conversation layout")
        idx,user=users[0]
        ctx=json.loads(user["content"])
        embedded={e["id"]:e for e in ctx["evidence"]+ctx["guidance"]}
        if embedded!=refs:
            raise ValueError("Request/references mismatch")
        oldfeedback=ctx.get("lookup_result")
        if not args.from_v3 and (not oldfeedback or oldfeedback["anchor"]!=result["anchor_id"]):
            raise ValueError("Lookup anchor differs from the assessment feedback")
        if result["alert_id"]!=ctx["alert_id"] or result["status"] not in ("COMPLETED","COMPLETED_WITH_LIMITATIONS"):
            raise ValueError("Lookup identity/status mismatch")
        anchor_id=result["anchor_id"]
        anchor=refs[anchor_id]["record"]
        af=result["anchor_facts"]
        if (af["sensor_host"],af["family"])!=(anchor["host"],anchor["family"]):
            raise ValueError("Lookup anchor scope differs")
        if result["scope"]["cutoff_epoch"]!=lookup.timestamp(ctx["alert_context"]["investigation_cutoff_utc"]):
            raise ValueError("Investigation cutoff differs")
        # Reconcile saved tool records to supplied provenance, checking full text
        # hashes or the exact prefix of excerpted evidence. Never fill missing JSON.
        byref={}
        for row in result["records"]:
            if row["ref"] in byref:
                raise ValueError("Duplicate source reference in lookup")
            byref[row["ref"]]=row
        rawrows=json.loads((args.lookup_dir/"retrieved_records.json").read_text(encoding="utf-8-sig"))
        rawbyref={e["ref"]:e for e in rawrows}
        table={}
        details={}
        relation_names={"anchor_record":"anchor", "identifiers_consistent_with_anchor":"consistent",
                        "different_identifiers_or_conflict":"different", "unresolved":"unresolved"}
        for key,entry in refs.items():
            if not key.startswith("E"):
                continue
            record=entry["record"]
            if entry["origin"]=="input_alert":
                table[key]="metadata"
                details[key]={"relation":"metadata","reason":"Alert description, not a matched DNS response"}
                continue
            family=record.get("family","")
            row=byref.get(record.get("ref"))
            if row:
                recovered=rawbyref.get(row["ref"])
                if not recovered or sha(recovered["text"].encode("utf-8",errors="surrogatepass"))!=row["text_sha256"]:
                    raise ValueError("Lookup raw record/hash mismatch: "+key)
                if (record.get("host"),family)!=(recovered.get("host"),recovered.get("family")):
                    raise ValueError("Recovered record scope mismatch: "+key)
                text=record.get("text","")
                if record.get("text_excerpted"):
                    prefix=text.split(" ...[excerpt:",1)[0]
                    if not prefix or not recovered["text"].startswith(prefix):
                        raise ValueError("Excerpt/source mismatch: "+key)
                elif text!=recovered["text"]:
                    raise ValueError("Evidence/source mismatch: "+key)
                # Recompute pairwise facts/comparison; do not trust a stored label.
                f=lookup.facts(recovered)
                rel,comparison=lookup.compare(af,f)
                if key==anchor_id:
                    rel="anchor_record"
                status=relation_names[rel]
                details[key]={"relation":status,"ref":row["ref"],"type":f.get("rrtype"),
                    "dns_id":f.get("dns_id"),"comparison":comparison}
            elif family=="suricata|eve.json" or "dnsmasq" in family:
                status="unresolved"
                details[key]={"relation":status,"ref":record.get("ref"),
                    "reason":"No verified transaction relationship from this bounded lookup"}
            else:
                status="outside"
                details[key]={"relation":status,"ref":record.get("ref"),"reason":"Outside DNS lookup coverage"}
            table[key]=status
        if table.get(anchor_id)!="anchor":
            raise ValueError("Anchor not recovered")
        updated=copy.deepcopy(ctx)
        updated["lookup_result"]={"anchor":anchor_id,"status":result["status"],
            "scope":table,"coverage":result["coverage"],
            "search_scope":result["scope"],
            "meaning":"Pairwise relationships to the selected evidence anchor; not independent verification of the alert linkage."}
        request=copy.deepcopy(source)
        request["messages"][idx]["content"]=compact(updated)
        request["messages"][0]["content"]+="\n"+NOTE
        from transformers import AutoTokenizer
        if model=="qwen3:8b":
            import investigate_local_v3 as base
            tid,revision,cache=base.TOKENIZER_ID,base.TOKENIZER_REV,"data/knowledge/qwen_tokenizer"
        else:
            tid,revision,cache="Qwen/Qwen3-14B","main","data/knowledge/qwen14_tokenizer"
        tokenizer=AutoTokenizer.from_pretrained(tid,revision=revision,cache_dir=str(Path(cache).resolve()),
            local_files_only=True,trust_remote_code=False)
        ids=tokenizer.apply_chat_template(request["messages"],tokenize=True,add_generation_prompt=True,enable_thinking=True)
        if hasattr(ids,"keys"):
            ids=ids["input_ids"]
        if hasattr(ids,"tolist"):
            ids=ids.tolist()
        if ids and isinstance(ids[0],list):
            if len(ids)!=1:raise ValueError("Unexpected token batch")
            ids=ids[0]
        nt=len(ids)
        ns=len(tokenizer.encode(compact(request["format"]),add_special_tokens=False))
        if nt+ns+4096+2048+128>24576:
            raise ValueError("Updated input does not fit; no original evidence removed")
        write(out/"request.json",request)
        write(out/"references.json",refs)
        write(out/"scope_table.json",{"anchor":anchor_id,"records":details})
        counts={s:sum(v==s for v in table.values()) for s in sorted(set(table.values()))}
        report.update(stage="PREPARED_NO_MODEL_CALL",model=model,alert_id=ctx["alert_id"],
            source_request_sha256=sha(qb),source_references_sha256=sha(rb),lookup_sha256=sha(lb),
            original_evidence_unchanged=updated["evidence"]==ctx["evidence"],
            original_guidance_unchanged=updated["guidance"]==ctx["guidance"],
            schema_unchanged=request["format"]==original_source["format"],settings_unchanged=request["options"]==original_source["options"],
            input_adapter="original_v3_to_scope_thinking" if args.from_v3 else "completed_assessment_to_scope",
            tokenizer_id=tid,tokenizer_revision=revision,token_counts={"hf_message_tokens":nt,
            "schema_tokens_reserved":ns,"budgeted_tokens":nt+ns},scope_counts=counts,
            changes=(["Adapted original v3 preparation to existing prompt revision, E-only assessment schema, thinking enabled, 24576 context and 4096 output allowance. No model call."] if args.from_v3 else [])+
                    ["Prepared explicit lookup relationship for every E ID.",
                     "Added the existing scope interpretation instructions; baseline temperature remains 0 for compatibility with the contract runner."],
            limitations=["Static preparation only; model behaviour not evaluated.",
                "Relations rely on existing conservative lookup policy; incomplete records remain unresolved.",
                "A consistent pair is not proof of activity authorisation or a globally consistent transaction group.",
                "This fixes input coverage, not semantic output validation."])
        write(out/"preparation.json",report)
        print("PREPARED_NO_MODEL_CALL")
        print("Scope counts:",counts)
        print("Budgeted input:",nt+ns)
        print("Output:",out)
        return 0
    except Exception as exc:
        report.update(stage="FAILED",error=str(exc))
        write(out/"failure.json",report)
        print("FAILED:",exc)
        print("Output:",out)
        return 1


if __name__=="__main__":
    raise SystemExit(main())
