"""Run fixed development retrieval probes; never reads SOC ground truth."""
import argparse
import json
from pathlib import Path
import sys
from .common import sha256_path
from .search import KnowledgeSearch


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--index',type=Path,default=Path('data/knowledge/index'))
    p.add_argument('--cases',type=Path,default=Path('data/knowledge/retrieval_checks.json'))
    p.add_argument('--out',type=Path,default=Path('outputs/knowledge_retrieval_checks.json'))
    p.add_argument('--model-cache',type=Path);p.add_argument('--offline',action='store_true')
    a=p.parse_args(argv)
    try:
        if a.out.exists():raise ValueError('Output exists; choose a new --out filename')
        cfg=json.loads(a.cases.read_text(encoding='utf-8'));cases=cfg['cases']
        if not cases:raise ValueError('No retrieval cases')
        results=[];totals={mode:0 for mode in ['lexical','semantic','hybrid']}
        with KnowledgeSearch(a.index,offline=a.offline,model_cache=a.model_cache) as s:
            for c in cases:
                for mode in totals:
                    r=s.search(c['query'],scope=c.get('scope','all'),purpose=c.get('purpose','triage'),mode=mode,k=5)
                    def match(hit):
                        return ((not c.get('expected_source') or hit['source_id']==c['expected_source']) and
                                (not c.get('expected_technique') or hit['technique_id']==c['expected_technique']) and
                                (not c.get('expected_terms') or any(t.lower() in hit['text'].lower() for t in c['expected_terms'])))
                    matched=next((h['rank'] for h in r['results'] if match(h)),None)
                    totals[mode]+=matched is not None
                    results.append({'case_id':c['id'],'category':c.get('category','unspecified'),'mode':mode,'expected_hit_rank':matched,**r})
            report={'status':'COMPLETED','description':cfg['description'],'cases_sha256':sha256_path(a.cases),
                    'index_manifest_sha256':sha256_path(a.index/'index_manifest.json'),
                    'cases_per_mode':len(cases),'hit_at_5':totals,
                    'by_category':{cat:{mode:{'hits':sum(r['expected_hit_rank'] is not None for r in results if r['category']==cat and r['mode']==mode),'cases':sum(r['category']==cat and r['mode']==mode for r in results)} for mode in totals} for cat in sorted({c.get('category','unspecified') for c in cases})},'results':results,
                    'limitations':['Source/term matching is a development smoke check, not human relevance adjudication.',
                                   'Exact technique-ID queries test navigation, not semantic understanding.',
                                   'This does not measure false-positive reduction or LLM decision quality.']}
        a.out.parent.mkdir(parents=True,exist_ok=True)
        with a.out.open('x',encoding='utf-8') as f:json.dump(report,f,ensure_ascii=True,indent=2)
        print(json.dumps({k:v for k,v in report.items() if k!='results'},indent=2))
        print(f'Wrote {a.out.resolve()}')
    except Exception as e:
        print(f'FAILED: {type(e).__name__}: {e}',file=sys.stderr);return 1
    return 0

if __name__=='__main__':sys.exit(main())
