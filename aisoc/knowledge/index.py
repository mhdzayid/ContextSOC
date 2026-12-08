"""Build a local FTS5 + NumPy semantic index from successful prepared outputs.

Run from project root. All CLI paths resolve from the current working directory.
No labels, log files or evaluation answers are read.
"""
from __future__ import annotations
import argparse
from collections import Counter
import importlib.metadata
import json
from pathlib import Path
import shutil
import sqlite3
import sys
import time
import numpy as np
from .common import sha256_path, require_output, staging_directory, publish_directory, write_json, output_hashes
from .embedding import MODEL_ID, MODEL_REVISION, MAX_INPUT_TOKENS, load_model, split_spans, token_count

SCHEMA_VERSION = 1


def verified_inputs(directory, report_name, files):
    report_path = directory/report_name
    report = json.loads(report_path.read_text(encoding='utf-8'))
    if report.get('status') != 'PASSED' or report.get('schema_version') != 2:
        raise ValueError(f'{report_path}: require a successful v2 preparation report')
    if report.get('problems'):
        raise ValueError(f'{report_path}: preparation has unresolved structural problems')
    for name in files:
        expected = report.get('output_hashes', {}).get(name)
        if not expected or sha256_path(directory/name) != expected:
            raise ValueError(f'{directory/name}: hash missing or differs from preparation report')
    return {'report_sha256':sha256_path(report_path), 'files':{name:sha256_path(directory/name) for name in files}}


def read_jsonl(path):
    records = []
    with path.open(encoding='utf-8') as f:
        for n,line in enumerate(f,1):
            if not line.strip():
                raise ValueError(f'{path}:{n}: blank record')
            try: records.append(json.loads(line))
            except ValueError as e: raise ValueError(f'{path}:{n}: {e}') from e
    if not records:
        raise ValueError(f'{path}: empty corpus')
    return records


def prepare_records(guidance, mitre):
    records=[]
    for c in guidance:
        if c.get('purpose') not in {'investigation','reference','response'} or not c.get('applicability'):
            raise ValueError(f'Incomplete guidance metadata: {c.get("id")}')
        records.append({'parent_id':'guidance:'+c['id'],'source_id':c['source_id'],'kind':'guidance',
                        'title':c['citation']['title'], 'text':c['text'], 'purpose':c['purpose'],
                        'platforms':[], 'technique_id':None, 'citation':c['citation'],
                        'applicability':c['applicability'], 'flags':c.get('flags',[]),
                        'source_sha256':c['source_sha256'], 'location':c['location'],
                        'licence':c['licence'],'redistribute':c['redistribute'],
                        'authority':'external_guidance_not_company_policy_or_event_evidence'})
    for r in mitre:
        records.append({'parent_id':'mitre:'+r['id'],'source_id':'mitre','kind':'mitre',
                        'title':r['id']+' '+r['name'],'text':r['embed_text'], 'purpose':'reference',
                        'platforms':r['platforms'],'technique_id':r['id'],
                        'citation':{'title':r['name'],'url':r['url'],'stix_id':r['stix_id'],
                                    'object_version':r['version'],'object_modified':r['modified']},
                        'applicability':'ATT&CK behaviour reference. A mapping requires actual event evidence; technique existence does not establish occurrence.',
                        'flags':[], 'source_sha256':r['source_sha256'], 'collection_version':r.get('collection_version'),
                        'full_description':r['description'], 'citations':r['citations'],
                        'parent_technique':r['parent'],'tactics':r['tactics'],
                        'authority':'external_reference_not_event_evidence'})
    if len({r['parent_id'] for r in records})!=len(records):raise ValueError('Duplicate input record identifiers')
    return records


def build(args, model=None):
    start=time.perf_counter()
    guidance, mitre, out=[p.resolve() for p in (args.guidance,args.mitre,args.out_dir)]
    require_output(out,args.replace)
    print(f'Guidance: {guidance}\nMITRE: {mitre}\nIndex: {out}',flush=True)
    inputs={'guidance':verified_inputs(guidance,'extract_report.json',['chunks.jsonl']),
            'mitre':verified_inputs(mitre,'mitre_report.json',['mitre_techniques.jsonl','mitre_lookup.json'])}
    records=prepare_records(read_jsonl(guidance/'chunks.jsonl'),read_jsonl(mitre/'mitre_techniques.jsonl'))
    model=model or load_model(offline=args.offline,cache_dir=args.model_cache)
    tokenizer=model.tokenizer
    chunks=[]
    for r in records:
        prefix=r['title']+'\n'
        spans=split_spans(r['text'],prefix,tokenizer)
        for number,(a,b) in enumerate(spans,1):
            c={**r,'chunk_id':r['parent_id']+f':part{number:03}', 'text':r['text'][a:b],
               'source_span':{'start':a,'end':b,'parent_characters':len(r['text'])},
               'part':number,'parts':len(spans)}
            if r['kind']=='guidance':c['parent_text']=r['text']
            c['embedding_text']=prefix+c['text']
            c['embedding_tokens']=token_count(tokenizer,c['embedding_text'])
            if c['embedding_tokens']>MAX_INPUT_TOKENS:raise ValueError('Embedding limit exceeded')
            chunks.append(c)
    print(f'{len(records)} prepared records -> {len(chunks)} embedding chunks; source coverage checked',flush=True)
    print(f'Embedding on CPU; max {max(c["embedding_tokens"] for c in chunks)} tokens including titles and special tokens',flush=True)
    vectors=np.asarray(model.encode([c['embedding_text'] for c in chunks],batch_size=32,
                       normalize_embeddings=True,convert_to_numpy=True,show_progress_bar=True),dtype=np.float32)
    if vectors.shape!=(len(chunks),384) or not np.isfinite(vectors).all():raise ValueError('Invalid embedding shape or values')
    if not np.allclose(np.linalg.norm(vectors,axis=1),1,atol=1e-4):raise ValueError('Embedding vectors are not normalised')
    stage=staging_directory(out)
    try:
        db=sqlite3.connect(stage/'knowledge.sqlite')
        try:
            db.execute('CREATE TABLE documents (row_id INTEGER PRIMARY KEY, chunk_id TEXT UNIQUE NOT NULL, metadata TEXT NOT NULL)')
            db.execute("CREATE VIRTUAL TABLE documents_fts USING fts5(title,text,tokenize='unicode61')")
            for i,c in enumerate(chunks,1):
                db.execute('INSERT INTO documents VALUES (?,?,?)',(i,c['chunk_id'],json.dumps(c,ensure_ascii=True)))
                db.execute('INSERT INTO documents_fts(rowid,title,text) VALUES (?,?,?)',(i,c['title'],c['text']))
            db.commit()
            if db.execute('PRAGMA integrity_check').fetchone()[0]!='ok':raise ValueError('SQLite integrity failed')
            if db.execute('SELECT count(*) FROM documents').fetchone()[0]!=len(chunks):raise ValueError('SQLite row count mismatch')
        finally:db.close()
        np.save(stage/'vectors.npy',vectors,allow_pickle=False)
        review=['# Embedding chunks', '', 'Actual token counts include title and special tokens. These are external references, not observed events.', '']
        for c in chunks:
            if c['kind']!='guidance':continue
            review += [f'## {c["chunk_id"]}',f'Embedding tokens: {c["embedding_tokens"]}; purpose: {c["purpose"]}',
                       'Citation: '+json.dumps(c['citation'],ensure_ascii=False), 'Applicability: '+c['applicability'],
                       'Flags: '+json.dumps(c['flags']), '', c['text'], '']
        (stage/'chunks_review.md').write_text('\n'.join(review),encoding='utf-8')
        report={'status':'PASSED','schema_version':SCHEMA_VERSION,'model':{'id':MODEL_ID,'revision':MODEL_REVISION,
                 'dimensions':384,'max_input_tokens':MAX_INPUT_TOKENS,'device':'cpu'},
                'inputs':inputs,'records_read':len(records),'chunks_written':len(chunks),
                'chunks_by_kind':dict(Counter(c['kind'] for c in chunks)),
                'max_embedding_tokens':max(c['embedding_tokens'] for c in chunks),
                'complete_source_span_coverage':True,
                'versions':{p:importlib.metadata.version(p) for p in ['sentence-transformers','transformers','torch','numpy']},
                'output_hashes':output_hashes(stage), 'runtime_seconds':round(time.perf_counter()-start,3),
                'limitations':['Character spans refer to prepared text, not original PDF offsets.',
                               'No LLM token budget or SOC classification has been tested.',
                               'Retrieval relevance scores are not confidence probabilities.']}
        write_json(stage/'index_manifest.json',report)
        publish_directory(stage,out,args.replace)
    finally:
        if stage.exists():shutil.rmtree(stage)
    print(json.dumps(report,indent=2),flush=True)
    return report


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--guidance',type=Path,default=Path('data/knowledge/build/guidance'))
    p.add_argument('--mitre',type=Path,default=Path('data/knowledge/build/mitre'))
    p.add_argument('--out-dir',type=Path,default=Path('data/knowledge/index'))
    p.add_argument('--model-cache',type=Path)
    p.add_argument('--offline',action='store_true');p.add_argument('--replace',action='store_true')
    args=p.parse_args(argv)
    try:build(args)
    except Exception as e:
        print(f'FAILED: {type(e).__name__}: {e}',file=sys.stderr);return 1
    return 0

if __name__=='__main__':sys.exit(main())
