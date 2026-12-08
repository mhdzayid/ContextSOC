"""Search local reference knowledge. Results are guidance, never event evidence.

Default purpose=triage excludes response recommendations. Scores are rankings,
not confidence probabilities or proof that a query is answerable.
"""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import re
import sqlite3
import sys
import time
import numpy as np
from .common import sha256_path
from .embedding import MODEL_ID, MODEL_REVISION, MAX_INPUT_TOKENS, load_model, token_count

STOP = set('a an the is are was were be been being to of for in on by with and or as it this that which what how do does can should i we our from about using when why'.split())


def lexical_expression(query):
    terms=[]
    for term in re.findall(r'[\w]+',query.lower(),flags=re.UNICODE):
        if term not in STOP and term not in terms:
            terms.append(term)
    return ' OR '.join('"'+t.replace('"','""')+'"' for t in terms[:32])


class KnowledgeSearch:
    def __init__(self,index_dir,*,offline=False,model_cache=None,model=None):
        start=time.perf_counter()
        self.root=Path(index_dir).resolve()
        self.manifest=json.loads((self.root/'index_manifest.json').read_text(encoding='utf-8'))
        m=self.manifest
        if m.get('status')!='PASSED' or m.get('schema_version')!=1:
            raise ValueError('Require a successful supported knowledge index')
        if m.get('model',{}).get('id')!=MODEL_ID or m['model'].get('revision')!=MODEL_REVISION:
            raise ValueError('Index and query embedding model revisions differ; rebuild with matching code')
        for name in ['knowledge.sqlite','vectors.npy']:
            if sha256_path(self.root/name)!=m.get('output_hashes',{}).get(name):
                raise ValueError(f'Index file changed: {name}')
        self.db=sqlite3.connect((self.root/'knowledge.sqlite').as_uri()+'?mode=ro',uri=True)
        self.db.execute('PRAGMA query_only=ON')
        rows=self.db.execute('SELECT row_id,metadata FROM documents ORDER BY row_id').fetchall()
        if [r[0] for r in rows]!=list(range(1,len(rows)+1)):
            self.db.close();raise ValueError('Document rows are not contiguous')
        self.docs=[json.loads(r[1]) for r in rows]
        self.vectors=np.load(self.root/'vectors.npy',allow_pickle=False)
        if self.vectors.shape!=(len(self.docs),384) or len(self.docs)!=m['chunks_written'] or not np.isfinite(self.vectors).all():
            self.db.close();raise ValueError('Index row/vector reconciliation failed')
        try:self.model=model or load_model(offline=offline,cache_dir=model_cache)
        except Exception:
            self.db.close();raise
        self.startup_seconds=time.perf_counter()-start

    def close(self):self.db.close()
    def __enter__(self):return self
    def __exit__(self,*_):self.close()

    def search(self,query,*,scope='all',purpose='triage',platform=None,k=5,mode='hybrid'):
        start=time.perf_counter()
        if not query.strip():raise ValueError('Query is empty')
        if scope not in {'all','guidance','mitre'} or purpose not in {'triage','response','all'}:
            raise ValueError('Unsupported scope or purpose')
        if mode not in {'hybrid','lexical','semantic'} or not 1<=k<=20:raise ValueError('Unsupported mode or result count')
        query_tokens=token_count(self.model.tokenizer,query)
        if query_tokens>MAX_INPUT_TOKENS:raise ValueError(f'Query is {query_tokens} tokens; shorten to {MAX_INPUT_TOKENS} or fewer')
        def allowed(d):
            return ((scope=='all' or d['kind']==scope) and
                    (purpose=='all' or (d['purpose']=='response' if purpose=='response' else d['purpose']!='response')) and
                    (not platform or d['kind']!='mitre' or platform in d['platforms']))
        eligible={i for i,d in enumerate(self.docs) if allowed(d)}
        lexical=[];semantic=[];cosines={};scores={};ranks={}
        expr=lexical_expression(query)
        if expr and mode!='semantic':
            rows=self.db.execute('SELECT rowid,bm25(documents_fts,4.0,1.0) AS rank FROM documents_fts WHERE documents_fts MATCH ? ORDER BY rank,rowid',(expr,)).fetchall()
            lexical=[rowid-1 for rowid,_ in rows if rowid-1 in eligible][:20]
        if mode!='lexical' and eligible:
            vec=np.asarray(self.model.encode([query],normalize_embeddings=True,convert_to_numpy=True,show_progress_bar=False),dtype=np.float32)[0]
            if vec.shape!=(384,) or not np.isfinite(vec).all():raise ValueError('Invalid query vector')
            sim=self.vectors@vec
            semantic=sorted(eligible,key=lambda i:(-float(sim[i]),i))[:20]
            cosines={i:float(sim[i]) for i in semantic}
        for name,ranking in [('lexical',lexical),('semantic',semantic)]:
            for rank,i in enumerate(ranking,1):
                scores[i]=scores.get(i,0)+1/(60+rank)
                ranks.setdefault(i,{})[name]=rank
        # Exact requested technique identifiers are navigation, not an attack mapping.
        requested=set(re.findall(r'\bT\d{4}(?:\.\d{3})?\b',query))
        exact=[i for i in eligible if self.docs[i].get('technique_id') in requested]
        for i in exact:scores.setdefault(i,0)
        ordered=sorted(scores,key=lambda i:(0 if i in exact else 1,-scores[i],i))
        chosen=[];per_parent={}
        for i in ordered:
            parent=self.docs[i]['parent_id']
            if per_parent.get(parent,0)>=(1 if self.docs[i]['kind']=='guidance' else 2):continue
            per_parent[parent]=per_parent.get(parent,0)+1
            d=self.docs[i]
            selected={key:d[key] for key in ['chunk_id','parent_id','source_id','kind','title','text','purpose',
                                             'platforms','technique_id','citation','applicability','flags','authority',
                                             'source_span','part','parts','source_sha256']}
            for key in ['licence','redistribute','location','collection_version']:
                if key in d:selected[key]=d[key]
            selected['context_text']=d.get('parent_text',d['text'])
            selected['context_scope']='complete_prepared_passage' if d['kind']=='guidance' else 'technique_chunk'
            selected.update(rank=len(chosen)+1,rrf_score=round(scores[i],6),
                            lexical_rank=ranks.get(i,{}).get('lexical'),semantic_rank=ranks.get(i,{}).get('semantic'),
                            cosine_similarity=cosines.get(i),exact_id_requested=i in exact,
                            partial_parent=d['parts']>1)
            if 'citations' in d:selected['citations']=d['citations']
            chosen.append(selected)
            if len(chosen)>=k:break
        return {'index_manifest_sha256':sha256_path(self.root/'index_manifest.json'),'query':query,'mode':mode,'scope':scope,'purpose':purpose,'platform':platform,
                'eligible_chunks':len(eligible),'candidates':{'lexical':len(lexical),'semantic':len(semantic)},
                'query_tokens':query_tokens,'results':chosen,'elapsed_seconds':round(time.perf_counter()-start,4),
                'notice':'Retrieved external references are not event evidence. Scores are not probabilities; even an unanswerable question can return similar text.'}


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--index',type=Path,default=Path('data/knowledge/index'))
    p.add_argument('--query',required=True);p.add_argument('--scope',choices=['all','guidance','mitre'],default='all')
    p.add_argument('--purpose',choices=['triage','response','all'],default='triage')
    p.add_argument('--platform');p.add_argument('--top-k',type=int,default=5)
    p.add_argument('--mode',choices=['hybrid','lexical','semantic'],default='hybrid')
    p.add_argument('--model-cache',type=Path);p.add_argument('--offline',action='store_true');p.add_argument('--out',type=Path)
    a=p.parse_args(argv)
    try:
        if a.out and a.out.exists():raise ValueError('Result output exists; choose another filename')
        with KnowledgeSearch(a.index,offline=a.offline,model_cache=a.model_cache) as search:
            result=search.search(a.query,scope=a.scope,purpose=a.purpose,platform=a.platform,k=a.top_k,mode=a.mode)
            result['startup_seconds']=round(search.startup_seconds,3)
        rendered=json.dumps(result,ensure_ascii=True,indent=2)+'\n'
        if a.out:
            a.out.parent.mkdir(parents=True,exist_ok=True)
            with a.out.open('x',encoding='utf-8') as f:f.write(rendered)
        print(rendered)
    except Exception as e:
        print(f'FAILED: {type(e).__name__}: {e}',file=sys.stderr);return 1
    return 0

if __name__=='__main__':sys.exit(main())
