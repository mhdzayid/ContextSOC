import copy
import unittest
import investigate_local_v3 as runner


class OutputChecks(unittest.TestCase):
    def setUp(self):
        self.registry = {f'E{i:03}': {} for i in range(1, 5)}
        self.result = {
            'alert_id': 'example', 'verdict': 'inconclusive',
            'summary': 'The recorded action occurred; its authorization is unknown.',
            'findings': [{'claim': 'The log records an authentication attempt.', 'references': ['E001']}],
            'missing_evidence': ['Authorization context was not supplied.'],
            'next_steps': ['Request authorization context.'],
            'detector_claim': {'assessment': 'supported', 'explanation': 'The record supports the claimed action.', 'references': ['E001']},
            'activity': {'assessment': 'unknown', 'explanation': 'Authorization is not established.', 'references': ['E001']}}

    def validate(self, value):
        runner.validate_result(value, 'example', self.registry)

    def test_valid(self):
        self.validate(self.result)

    def test_placeholder_rejected(self):
        for placeholder in ('activity', 'detector_claim', 'Detector Claim:'):
            with self.subTest(placeholder=placeholder):
                r = copy.deepcopy(self.result)
                r['findings'][0]['claim'] = placeholder
                with self.assertRaises(ValueError):
                    self.validate(r)

    def test_citation_caps_duplicates_and_unknowns(self):
        for refs in ([], ['E001']*2, list(self.registry), ['E999']):
            for target in ('finding', 'activity', 'detector_claim'):
                with self.subTest(refs=refs, target=target):
                    r = copy.deepcopy(self.result)
                    obj = r['findings'][0] if target == 'finding' else r[target]
                    obj['references'] = refs
                    with self.assertRaises(ValueError):
                        self.validate(r)

    def test_inconsistent_verdict_rejected(self):
        self.result['verdict'] = 'false_positive'
        with self.assertRaises(ValueError):
            self.validate(self.result)

    def test_length_limits(self):
        self.result['summary'] = 'x' * 651
        with self.assertRaises(ValueError):
            self.validate(self.result)


class TokenCounting(unittest.TestCase):
    def test_mapping_and_list_tokenizer_outputs(self):
        # Reproduce the shape that caused len(BatchEncoding)==2. No tokenizer
        # download is necessary for this return-format regression test.
        class Tokenizer:
            def __init__(self, mapping):
                self.mapping = mapping
            def apply_chat_template(self, *args, **kwargs):
                ids = list(range(300))
                return {'input_ids': ids, 'attention_mask': [1]*300} if self.mapping else ids
            def encode(self, *args, **kwargs):
                return [1]*20
        bundle = {
            'scenario': 'russellmitchell', 'bundle_version': 5, 'alert_ref': 'example',
            'alert': {'alert_id': 'example'}, 'budget': {'status': 'within_limit'},
            'alert_context': {}, 'asset_context': {}, 'retrieval_notes': [],
            'trigger': {'status': 'exact_unique', 'events': []},
            'trigger_context': {'events': []}, 'related_events': {'events': []},
            'same_account_other_hosts': {'events': []}, 'related_alerts': {'alerts': []}}
        preview = {'scenario': 'russellmitchell', 'alert_id': 'example',
                   'observed_evidence': bundle, 'limitations': [],
                   'external_guidance': {'results': []}, 'attack_reference_candidates': {'results': []}}
        for mapping in (False, True):
            with self.subTest(mapping=mapping):
                _, _, _, counts = runner.prepare(preview, Tokenizer(mapping))
                self.assertEqual(counts['hf_message_tokens'], 300)
                self.assertEqual(counts['budgeted_tokens'], 320)


if __name__ == '__main__':
    unittest.main()
