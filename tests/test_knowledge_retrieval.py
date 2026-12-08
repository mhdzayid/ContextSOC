"""Retrieval integrity tests use a deterministic fake encoder; no downloads.
Real model/source integration results are recorded separately in verification/.
"""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import re
import tempfile
from types import SimpleNamespace
import unittest
import numpy as np
from aisoc.knowledge import embedding, index, search
from aisoc.knowledge.common import sha256_path

class Tokenizer:
    def __call__(self,text,add_special_tokens=True,**kwargs):
        spans=[m.span() for m in re.finditer(r'\w+|[^\w\s]',text)]
        return {'input_ids':list(range(len(spans)+(2 if add_special_tokens else 0))), 'offset_mapping':spans}

class Encoder:
    tokenizer=Tokenizer()
    def encode(self,texts,**kwargs):
        rows=[]
        for text in texts:
            v=np.zeros(384,dtype=np.float32)
            for word in re.findall(r'\w+',text.lower()):
                v[int(hashlib.sha256(word.encode()).hexdigest()[:8],16)%384]+=1
            v/=np.linalg.norm(v)
            rows.append(v)
        return np.array(rows)

class Chunking(unittest.TestCase):
    def test_long_technical_text_preserves_every_character_and_tail(self):
        text=('A long description /proc/[pid] [0-9a-f-]. '*100)+' LAST_QUALIFICATION'
        spans=embedding.split_spans(text,'Technique title\n',Tokenizer())
        covered=set()
        for a,b in spans:
            covered.update(range(a,b))
            self.assertLessEqual(embedding.token_count(Tokenizer(),'Technique title\n'+text[a:b]),240)
        self.assertEqual(covered,set(range(len(text))))
        self.assertIn('LAST_QUALIFICATION',text[spans[-1][0]:spans[-1][1]])
    def test_impossible_title_is_rejected(self):
        with self.assertRaises(ValueError):embedding.split_spans('body','word '*240,Tokenizer())

class Retrieval(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='knowledge paths with spaces ')
        self.root=Path(self.tmp.name); self.guidance=self.root/'guidance';self.mitre=self.root/'mitre'
        for p in [self.guidance,self.mitre]:p.mkdir()
        def guide(name,purpose,text):
            return dict(id=name,source_id='manual',purpose=purpose,text=text,applicability='Live host check unavailable; guidance only.',
                        citation={'title':'Manual','where':'p. 1','url':'https://example.invalid'},source_sha256='a'*64,
                        location={'pages':[1]},licence='test',redistribute=False,flags=[])
        guides=[guide('auth','investigation','Audit auid preserves login identity across su.'),
                guide('response','response','Isolate the host after confirmation; require human approval.')]
        tech=dict(id='T1110',name='Brute Force',embed_text='Repeated password guesses may indicate brute force.',
                  platforms=['Linux'],url='https://attack.mitre.org/techniques/T1110/',stix_id='attack-pattern--test',
                  version='1',modified='2026-01-01',description='Full description',citations=[],parent=None,tactics=['Credential Access'],source_sha256='b'*64)
        (self.guidance/'chunks.jsonl').write_text(''.join(json.dumps(g)+'\n' for g in guides))
        (self.mitre/'mitre_techniques.jsonl').write_text(json.dumps(tech)+'\n')
        (self.mitre/'mitre_lookup.json').write_text('{}')
        for folder,report,files in [(self.guidance,'extract_report.json',['chunks.jsonl']),
                                    (self.mitre,'mitre_report.json',['mitre_techniques.jsonl','mitre_lookup.json'])]:
            (folder/report).write_text(json.dumps(dict(status='PASSED',schema_version=2,output_hashes={f:sha256_path(folder/f) for f in files})))
        self.args=SimpleNamespace(guidance=self.guidance,mitre=self.mitre,out_dir=self.root/'index',replace=False,offline=True,model_cache=None)
        with contextlib.redirect_stdout(io.StringIO()):index.build(self.args,model=Encoder())
    def tearDown(self):self.tmp.cleanup()
    def open(self):return search.KnowledgeSearch(self.args.out_dir,model=Encoder())
    def test_response_is_excluded_from_triage_and_metadata_survives(self):
        with self.open() as s:
            results=s.search('Isolate host audit',scope='guidance')['results']
            self.assertTrue(results)
            self.assertEqual(results[0]['source_sha256'],'a'*64)
            self.assertFalse(results[0]['redistribute'])
            self.assertEqual(results[0]['context_scope'],'complete_prepared_passage')
            self.assertTrue(all(h['purpose']!='response' for h in results))
            self.assertTrue(all('guidance only' in h['applicability'] and h['citation']['where']=='p. 1' for h in results))
            self.assertEqual(s.search('isolate host',purpose='response')['results'][0]['purpose'],'response')
    def test_query_is_data_and_overlong_query_is_refused(self):
        with self.open() as s:
            s.search('" OR 1=1; DROP TABLE documents; --',mode='lexical')
            self.assertEqual(s.db.execute('SELECT count(*) FROM documents').fetchone()[0],3)
            with self.assertRaises(ValueError):s.search('word '*250)
    def test_exact_id_navigation_and_platform_filter(self):
        with self.open() as s:
            self.assertEqual(s.search('T1110',scope='mitre')['results'][0]['technique_id'],'T1110')
            self.assertFalse(s.search('T1110',scope='mitre',platform='Windows')['results'])
    def test_tampered_vectors_are_refused(self):
        with (self.args.out_dir/'vectors.npy').open('ab') as f:f.write(b'change')
        with self.assertRaisesRegex(ValueError,'changed'):self.open()
    def test_changed_input_cannot_replace_good_index(self):
        before=sha256_path(self.args.out_dir/'knowledge.sqlite')
        (self.guidance/'chunks.jsonl').write_text('{}\n')
        self.args.replace=True
        with self.assertRaisesRegex(ValueError,'hash'):
            with contextlib.redirect_stdout(io.StringIO()):index.build(self.args,model=Encoder())
        self.assertEqual(before,sha256_path(self.args.out_dir/'knowledge.sqlite'))
    def test_existing_output_is_not_replaced_implicitly(self):
        with self.assertRaisesRegex(ValueError,'Output exists'):index.build(self.args,model=Encoder())

if __name__=='__main__':unittest.main()
