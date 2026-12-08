"""Regression checks for the independent knowledge audit findings."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock
from aisoc.knowledge import common, extract, mitre
from tests import test_knowledge as fixtures
from tests.test_knowledge import run, bundle, ap, rel, PAGES

class Publication(unittest.TestCase):
    def test_failed_extract_keeps_previous_build(self):
        case=fixtures.Extraction('test_changed_file_is_refused');case.setUp()
        try:
            rc,_=case.extract('--pin');self.assertEqual(rc,0)
            before={p.name:p.read_bytes() for p in case.out.iterdir()}
            guide=case.manifest.parent/'sources/guide.md'
            guide.write_text(guide.read_text()+'\nchanged\n')
            rc,_=case.extract('--pin')
            self.assertEqual(rc,1)
            self.assertEqual(before,{p.name:p.read_bytes() for p in case.out.iterdir()})
        finally:case.tearDown()

    def test_failed_mitre_keeps_previous_build(self):
        with tempfile.TemporaryDirectory(prefix='knowledge test ') as d:
            p=Path(d)/'stix.json';out=Path(d)/'out'
            def invoke(value,replace=False):
                p.write_text(json.dumps(value))
                args=['--stix',str(p),'--out-dir',str(out),'--expected-version','99.1','--expected-sha256',mitre.sha256_path(p)]
                return run(mitre.main,args+(['--replace'] if replace else []))[0]
            self.assertEqual(invoke(bundle()),0)
            before={f.name:f.read_bytes() for f in out.iterdir()}
            self.assertEqual(invoke(bundle([ap('ap-orphan','T9999.001','Orphan')]),True),1)
            self.assertEqual(before,{f.name:f.read_bytes() for f in out.iterdir()})
            self.assertEqual(invoke(bundle()),1)  # no overwrite without --replace

    def test_publish_rollback_on_install_failure(self):
        with tempfile.TemporaryDirectory() as d:
            target=Path(d)/'build';target.mkdir();(target/'old').write_text('keep')
            stage=Path(d)/'stage';stage.mkdir();(stage/'new').write_text('new')
            rename=Path.rename
            def fail_install(path,to):
                if path==stage:raise OSError('simulated install failure')
                return rename(path,to)
            with mock.patch.object(Path,'rename',fail_install):
                with self.assertRaises(OSError):common.publish_directory(stage,target,True)
            self.assertEqual((target/'old').read_text(),'keep')

class InputValidation(unittest.TestCase):
    def test_empty_mitre_rejected(self):
        for value in [{},{'type':'bundle','objects':[]},[],{'type':'bundle','objects':[None]}]:
            with self.assertRaises(ValueError):mitre.convert(value)

    def test_empty_source_manifest_rejected(self):
        for value in [{},{'sources':[]},{'sources':[None]}]:
            self.assertTrue(extract.validate_manifest(value))

    def test_changed_mitre_checksum_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'stix.json';p.write_text(json.dumps(bundle()));digest=mitre.sha256_path(p)
            p.write_text(json.dumps(bundle())+' ')
            rc,text=run(mitre.main,['--stix',str(p),'--expected-sha256',digest,'--out-dir',str(Path(d)/'out')])
            self.assertEqual(rc,1);self.assertIn('SHA-256',text);self.assertFalse((Path(d)/'out').exists())

class ContentPreservation(unittest.TestCase):
    def test_no_description_tail_or_technical_brackets_lost(self):
        b=bundle();tech=next(x for x in b['objects'] if x.get('name')=='Application Layer Protocol')
        tech['description']=' '.join(['word']*200)+' /proc/[pid] [0-9a-f-] final_tail (Citation: Ref A)'
        rec=next(r for r in mitre.convert(b)[0] if r['id']=='T1071')
        for value in ['/proc/[pid]','[0-9a-f-]','final_tail']:self.assertIn(value,rec['embed_text'])
        self.assertNotIn('[Ref A]',rec['embed_text'])

    def test_inactive_parent_relationship_is_not_accepted(self):
        b=bundle()
        next(o for o in b['objects'] if o.get('relationship_type')=='subtechnique-of')['revoked']=True
        self.assertIn('T1071.004: 0 active parents',mitre.convert(b)[2]['problems'])

    def test_cross_page_sentence_stays_together(self):
        pages=['Heading\nAttackers do not know which user agents or IP addresses are\n\n',
               '\n\n typical for a web server. Administrators must consider benign explanations.']
        source={'id':'x','title':'X','publisher':'X','version_or_date':'1','url':'https://example.org',
                'licence':'test','redistribute':False,'provenance':'vendor','applicability':'Context required.',
                'selections':[{'pages':'1-2','purpose':'investigation','topics':['web']}]}
        from collections import Counter
        with mock.patch.object(extract,'pdf_pages',return_value=pages):
            chunks,problems=extract.extract_source(source,Path('x.pdf'),Counter())
        self.assertFalse(problems)
        self.assertTrue(any('addresses are typical for a web server.' in c['text'] for c in chunks))
        self.assertEqual(chunks[0]['location']['pages'],[1,2])

    def test_review_displays_applicability(self):
        case=fixtures.Extraction('test_flags_and_review_file');case.setUp()
        try:
            self.assertEqual(case.extract('--pin')[0],0)
            review=(case.out/'review.md').read_text()
            for chunk in case.chunks():self.assertIn(chunk['applicability'],review)
        finally:case.tearDown()

if __name__=='__main__':unittest.main()
