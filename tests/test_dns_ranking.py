"""Regression tests for schema-5-compatible DNS candidate reranking."""
import copy
import json
import time
import unittest
from unittest.mock import patch
from aisoc.logindex import bundle, build
from aisoc.logindex.store import LogStore
from tests import test_logindex as fixtures

QUERY = 'target.example'


def event(dns, ref='sensor/logs/suricata/eve.json:1', **extra):
    obj = {'event_type': 'dns', 'dns': dns}
    obj.update(extra)
    return {'ref': ref, 'family': 'suricata|eve.json', 'text': json.dumps(obj),
            'link': bundle.LINK_INFRA, 'dt_from_alert_s': 0}


class DNSRanking(unittest.TestCase):
    def test_nested_alert_query_is_promoted(self):
        e = event({'query': [{'rrname': QUERY}]}, event_type='alert')
        strong, weak, n = bundle._rerank_dns_candidates([], [e], QUERY)
        self.assertEqual((len(strong), len(weak), n), (1, 0, 1))
        self.assertEqual(strong[0]['link'], bundle.LINK_ID)
        self.assertEqual(strong[0]['dns_name_match']['fields'], ['dns.query[].rrname'])

    def test_cname_target_and_answer_owner_are_recognised(self):
        e = event({'answers': [{'rrname': 'start.example', 'rrtype': 'CNAME',
                                'rdata': 'TARGET.EXAMPLE.'},
                               {'rrname': QUERY, 'rrtype': 'A', 'rdata': '1.2.3.4'}]})
        self.assertEqual(bundle._dns_candidate_matches(e, QUERY),
                         ['dns.answers[].CNAME.rdata', 'dns.answers[].rrname'])
        e = event({'grouped': {'CNAME': [QUERY]}})
        self.assertEqual(bundle._dns_candidate_matches(e, QUERY), ['dns.grouped.CNAME[]'])

    def test_dns_names_are_exact_not_substrings_or_arbitrary_text(self):
        for dns in ({'rrname': 'prefix.' + QUERY}, {'rrname': QUERY + '.evil'},
                    {'answers': [{'rrtype': 'TXT', 'rdata': QUERY}]},
                    {'comment': QUERY}, {'query': 'bad shape'}):
            with self.subTest(dns=dns):
                self.assertFalse(bundle._dns_candidate_matches(event(dns), QUERY))

    def test_malformed_excerpt_and_wrong_family_are_not_promoted(self):
        for text in ('{bad json', '{"dns": ...[excerpt]', '[]', 'null'):
            e = event({}); e['text'] = text
            self.assertFalse(bundle._dns_candidate_matches(e, QUERY))
        e = event({'rrname': QUERY}); e['family'] = '|auth.log'
        self.assertFalse(bundle._dns_candidate_matches(e, QUERY))

    def test_reranking_keeps_refs_counts_and_unrelated_candidates(self):
        good = event({'query': [{'rrname': QUERY}]}, 'sensor/logs/suricata/eve.json:1')
        bad = event({'rrname': 'unrelated.example'}, 'sensor/logs/suricata/eve.json:2')
        before = copy.deepcopy([good, bad])
        strong, weak, n = bundle._rerank_dns_candidates([], [good, bad], QUERY)
        self.assertEqual(n, 1)
        self.assertEqual([x['ref'] for x in strong + weak], [x['ref'] for x in before])
        self.assertEqual([x['text'] for x in strong + weak], [x['text'] for x in before])
        self.assertEqual(weak[0]['link'], bundle.LINK_INFRA)

    def test_uploaded_dns_candidates_are_ranked_without_inventing_excerpt_content(self):
        from pathlib import Path
        fixture = json.loads((Path(__file__).parent / 'fixtures/dns_ranking_snapshot.json').read_text())
        strong, weak, n = bundle._rerank_dns_candidates([], fixture['events'], fixture['query'])
        self.assertEqual(n, 2)
        self.assertEqual({e['ref'] for e in strong}, {
            'vpn/logs/suricata/eve.json:53519', 'vpn/logs/suricata/eve.json:53518'})
        self.assertEqual({e['ref'] for e in weak}, {
            'vpn/logs/suricata/eve.json:53517', 'vpn/logs/suricata/fast.log:745'})
        # 53517 was already excerpted in the supplied export, so its complete
        # JSON cannot be verified here; the live code runs before excerpting.

    def test_budget_drops_infrastructure_before_promoted_evidence(self):
        good = event({'query': [{'rrname': QUERY}]})
        bad = event({'rrname': 'unrelated.example'}, 'sensor/logs/suricata/eve.json:2')
        good['dt_from_alert_s'] = 20  # further away but stronger evidence
        strong, weak, _ = bundle._rerank_dns_candidates([], [good, bad], QUERY)
        b = {'alert': {}, 'trigger': {'events': []}, 'trigger_context': {'events': []},
             'same_account_other_hosts': {'events': []},
             'related_events': {'events': strong + weak}, 'related_alerts': {'alerts': []}}
        # Fit the promoted row alone, but not both rows.
        one = copy.deepcopy(b); one['related_events']['events'] = strong
        bundle._enforce_budget(one, time.time())
        with patch.object(bundle, 'BUDGET_CHARS', one['budget']['chars'] + 100):
            bundle._enforce_budget(b, time.time())
        self.assertEqual([x['ref'] for x in b['related_events']['events']], [good['ref']])
        self.assertEqual(b['budget']['status'], 'within_limit')


class DNSRankingIntegration(fixtures.Base):
    def test_full_bundle_promotes_nested_name_using_existing_schema_5_index(self):
        import yaml
        from aisoc.normalise import load_scenario
        assets = self.base / 'data/context' / fixtures.SCEN / 'assets.yaml'
        inv = yaml.safe_load(assets.read_text())
        inv['inet-firewall']['groups'] = ['dnsservers', 'firewall']
        assets.write_text(yaml.safe_dump(inv))
        ads = self.base / 'data/ait_ads' / f'{fixtures.SCEN}_wazuh.json'
        records = [json.loads(line) for line in ads.read_text().splitlines()]
        for record in records:
            if (record.get('data') or {}).get('dns'):
                record['agent']['ip'] = record['data']['src_ip']
        ads.write_text(''.join(json.dumps(r) + '\n' for r in records))
        alerts, _ = load_scenario(self.base / 'data/ait_ads', fixtures.SCEN)
        a = next(x.to_dict() for x in alerts if (x.to_dict().get('extra') or {}).get('dns_query'))
        dnsname = a['extra']['dns_query']
        log = self.base / 'data/ait_lds' / fixtures.SCEN / 'gather/remote_employee_2/logs/suricata/eve.json'
        log.parent.mkdir(parents=True, exist_ok=True)
        obj = {'timestamp': a['timestamp_utc'], 'event_type': 'alert',
               'src_ip': a['src_ip'], 'dest_ip': a['dst_ip'],
               'dns': {'query': [{'rrname': dnsname}]}}
        # The real parser does not put this nested name into ent_values.
        log.write_text(json.dumps(obj) + '\n')
        self.built()
        inv, ips = build.load_inventory(assets)
        with LogStore(self.db_path) as st:
            trace = []
            st.db.set_trace_callback(trace.append)
            b = bundle.build_bundle(st, inv, ips, a)
        target = next(e for e in b['related_events']['events'] if e['ref'].endswith('suricata/eve.json:1'))
        self.assertEqual(target.get('link'), bundle.LINK_ID)
        self.assertIn('dns.query[].rrname', target['dns_name_match']['fields'])
        note = next(x for x in b['retrieval_notes'] if x['search'] == 'dns_candidate_reranking')
        self.assertEqual(note['promoted'], 1)
        self.assertIn('indexed_match_totals', b['related_events'])
        self.assertNotIn('total_by_link', b['related_events'])
        self.assertFalse(any(s.lstrip().upper().startswith(('UPDATE ', 'INSERT ', 'DELETE ', 'ALTER ')) for s in trace))
        self.assertEqual(b['budget']['chars'], len(bundle.model_json(b)))
        self.assertEqual(b['budget']['status'], 'within_limit')
