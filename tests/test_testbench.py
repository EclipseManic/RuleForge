"""Regression tests for file ingestion, explicit expectations and replay."""
import base64
import copy
import os
import unittest
from types import SimpleNamespace
from decimal import Decimal
from unittest.mock import patch

from engine import dialects
from engine.log_import import import_logs, profile
from engine.pipeline import evaluate
from engine.store import RuleStore
from engine.testbench import run_validation, compare_runs, map_events
from engine.values import Refusal
from web.api import Api

RULE = """title: Failed logon
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4625
  condition: selection
"""


class ImportLogs(unittest.TestCase):
    def test_record_limit_does_not_silently_truncate(self):
        with patch("engine.log_import.MAX_EVENTS", 2):
            self.assertEqual(import_logs({"text": "a\n\nb", "format": "text"})["event_count"], 2)
            with self.assertRaises(Refusal):
                import_logs({"text": "a\nb\nc", "format": "text"})

    def test_single_json_and_wrapped_export(self):
        self.assertEqual(import_logs({'text': '{"n":1}'})['event_count'], 1)
        result = import_logs({'text': '{"Records":[{"n":1},{"n":2}]}', 'records_path': 'Records'})
        self.assertEqual(result['event_count'], 2)

    def test_jsonl_errors_keep_original_line_numbers(self):
        result = import_logs({'text': '{"n":1}\n\ninvalid\n{"n":2}', 'format': 'jsonl'})
        self.assertEqual(result['event_count'], 2)
        self.assertEqual(result['rejected_count'], 1)
        self.assertEqual(result['errors'][0]['line'], 3)

    def test_csv_quoted_multiline_and_numeric_text_preserved(self):
        result = import_logs({'text': 'id,message\n001,"hello\nworld"\n', 'filename': 'logs.csv'})
        self.assertEqual(result['events'], [{'id': '001', 'message': 'hello\nworld'}])

    def test_csv_malformed_rows_are_not_silently_skipped(self):
        result = import_logs({'text': 'a,b\n1,2\n3\n', 'format': 'csv'})
        self.assertEqual(result['rejected_count'], 1)

    def test_duplicate_csv_headers_refused(self):
        with self.assertRaises(Refusal):
            import_logs({'text': 'a,a\n1,2', 'format': 'csv'})

    def test_tsv_and_custom_delimiter(self):
        self.assertEqual(import_logs({'text': 'a\tb\n1\t2', 'format': 'tsv'})['events'][0]['a'], '1')
        self.assertEqual(import_logs({'text': 'a;b\n1;2', 'format': 'csv', 'delimiter': ';'})['event_count'], 1)

    def test_encoding_is_explicit_not_lossy(self):
        raw = 'message\ncafé'.encode('cp1252')
        body = {'content_base64': base64.b64encode(raw).decode(), 'format': 'csv'}
        with self.assertRaises(Refusal):
            import_logs(body)
        body['encoding'] = 'cp1252'
        self.assertEqual(import_logs(body)['events'][0]['message'], 'café')

    def test_utf16_bom(self):
        body = {'content_base64': base64.b64encode('{"n":1}'.encode('utf-16')).decode()}
        self.assertEqual(import_logs(body)['events'], [{'n': 1}])

    def test_syslog_headers_and_messages(self):
        result = import_logs({'text': '<34>1 2026-11-30T10:00:00Z host sshd 12 login - failed password'})
        self.assertEqual(result['format'], 'syslog')
        self.assertEqual(result['events'][0]['host'], 'host')
        result = import_logs({'text': '<34>Nov 30 10:00:00 host sshd: failed password'})
        self.assertEqual(result['events'][0]['message'], 'sshd: failed password')

    def test_unstructured_text_preserved(self):
        result = import_logs({'text': 'some application message\nsecond line'})
        self.assertEqual(result['format'], 'text')
        self.assertEqual(result['events'][0], {'message': 'some application message'})
        self.assertTrue(result['warnings'])

    def test_kv_and_duplicate_fields(self):
        result = import_logs({'text': 'user=alice message="hello world"'})
        self.assertEqual(result['events'][0]['message'], 'hello world')
        self.assertEqual(import_logs({'text': 'user=a user=b', 'format': 'kv'})['rejected_count'], 1)

    def test_windows_event_xml(self):
        text = '<Events><Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>4625</EventID><Computer>WS</Computer><TimeCreated SystemTime="2026-11-30T10:00:00Z"/></System><EventData><Data Name="TargetUserName">alice</Data></EventData></Event></Events>'
        result = import_logs({'text': text})
        self.assertEqual(result['events'][0]['EventID'], 4625)
        self.assertEqual(result['events'][0]['TargetUserName'], 'alice')

    def test_xml_entities_and_binary_refused(self):
        for body in ({'text': '<!DOCTYPE x><Events/>', 'format': 'windows_xml'},
                     {'text': '\x00binary'}, {'content_base64': 'not base64'}):
            with self.subTest(body=body), self.assertRaises(Refusal):
                import_logs(body)

    def test_evtx_header_validation(self):
        with self.assertRaises(Refusal):
            import_logs({'text': 'not evtx', 'format': 'evtx'})

    @unittest.skipUnless(os.name == 'nt', 'Windows event reader')
    def test_evtx_reader_output_and_access_denial(self):
        body = {'format': 'evtx', 'content_base64': base64.b64encode(b'ElfFile\x00fixture').decode()}
        xml = '<Event><System><EventID>4625</EventID></System></Event>'
        with patch('engine.log_import.subprocess.run', return_value=SimpleNamespace(returncode=0, stdout=xml.encode('utf-16'))):
            self.assertEqual(import_logs(body)['events'][0]['EventID'], 4625)
        with patch('engine.log_import.subprocess.run', return_value=SimpleNamespace(returncode=5, stdout=b'')):
            with self.assertRaises(Refusal) as caught:
                import_logs(body)
            self.assertEqual(caught.exception.code, 'IMPORT_EVTX_ACCESS')

    def test_nonfinite_numbers_and_duplicate_json_keys_refused(self):
        for text in ('{"n":1e999}', '{"n":[1e999]}', '{"n":1,"n":2}'):
            with self.subTest(text=text), self.assertRaises(Refusal):
                import_logs({'text': text, 'format': 'json'})

    def test_ambiguous_dotted_fields_refused_in_both_orders(self):
        for text in ('{"a.b":1,"a":{"b":2}}', '{"a":{"b":2},"a.b":1}'):
            with self.subTest(text=text), self.assertRaises(Refusal):
                import_logs({'text': text})

    def test_field_presence_null_and_mixed_types(self):
        fields = {f['name']: f for f in profile([{'a': 1}, {'a': None}, {}, {'a': 'x'}])}
        self.assertEqual(fields['a']['missing'], 1)
        self.assertEqual(fields['a']['null'], 1)
        self.assertEqual(len(fields['a']['types']), 3)


class Testbench(unittest.TestCase):
    def setUp(self):
        self.rule = dialects.lower('sigma', RULE)[0]
        self.options = {'source_confirmed': True, 'mode': 'events', 'label_field': 'expected'}
        self.events = [{'EventID': 4625, 'expected': 'matched'}, {'EventID': 4624, 'expected': 'no_match'}]

    def test_rule_cannot_read_its_own_answer(self):
        events = [{"labels": {"truth": "matched"}}]
        report = run_validation(self.rule, events, {
            "source_confirmed": True, "label_field": "labels.truth",
            "mappings": [{"source": "labels.truth", "target": "EventID"}]})
        self.assertEqual(report["status"], "inconclusive")
        self.assertEqual(report["scores"]["scored"], 0)
        self.assertEqual(events[0]["labels"]["truth"], "matched")

    def test_vendor_comparison_is_independent_of_expectations(self):
        options = dict(self.options, vendor_field="siem.result")
        events = [dict(self.events[0], siem={"result": "no_match"}),
                  dict(self.events[1], siem={"result": "no_match"}),
                  dict(self.events[0], siem={"result": "not_evaluated"}), self.events[0]]
        result = run_validation(self.rule, events, options)
        self.assertEqual(result["status"], "passed")
        self.assertEqual(result["scores"]["scored"], 4)
        self.assertEqual(result["vendor_comparison"],
                         dict(agree=1, disagree=1, missing=1, undecided=1))
        self.assertEqual(events[0]["siem"]["result"], "no_match")
        self.assertEqual(result["cases"][0]["vendor_comparison"], "disagree")

    def test_vendor_field_cannot_supply_its_own_input(self):
        result = run_validation(self.rule, [{"vendor": "matched"}], dict(
            self.options, vendor_field="vendor", mappings=[{"source": "vendor", "target": "EventID"}]))
        self.assertEqual(result["vendor_comparison"]["undecided"], 1)
        self.assertEqual(result["status"], "inconclusive")

    def test_vendor_bad_labels_and_missing_column_are_refused(self):
        for key in ("expected", "missing", "EventID"):
            with self.subTest(key=key), self.assertRaises(Refusal):
                run_validation(self.rule, self.events, dict(self.options, vendor_field=key))

    def test_scores_exclude_unlabelled_and_undecided(self):
        rows = self.events + [{"EventID": 4624, "expected": "matched"},
                              {"EventID": 4625, "expected": "no_match"},
                              {"EventID": 4625}, {"expected": "matched"}]
        report = run_validation(self.rule, rows, self.options)
        scores = report["scores"]
        self.assertEqual((scores["scored"], scores["precision"], scores["recall"]), (4, .5, .5))
        self.assertEqual(report["cases"][2]["classification"], "false_negative")
        self.assertEqual(report["cases"][3]["classification"], "false_positive")
        self.assertNotIn("classification", report["cases"][-1])
        self.assertTrue(report["expressions"])
        self.assertIs(report["cases"][0]["comparisons"][0][1], True)
        self.assertIs(report["cases"][1]["comparisons"][0][1], False)
        self.assertGreater(report["performance"]["operations"], 0)

    def test_undefined_metrics_and_scenarios(self):
        report = run_validation(self.rule, self.events[1:], self.options)
        self.assertIsNone(report["scores"]["precision"])
        self.assertIsNone(report["scores"]["recall"])
        self.assertIsNone(run_validation(self.rule, self.events, {"mode": "scenario"})["scores"])

    def test_per_event_expectations_detect_a_missed_positive(self):
        events = self.events + [{'EventID': 4624, 'expected': 'matched'}]
        result = run_validation(self.rule, events, self.options)
        self.assertEqual(result['status'], 'failed')
        self.assertEqual(result['counts']['passed'], 2)
        self.assertEqual(result['counts']['failed'], 1)

    def test_unknown_does_not_become_a_false_negative(self):
        result = run_validation(self.rule, [{'expected': 'matched'}], self.options)
        self.assertEqual(result['status'], 'inconclusive')
        self.assertEqual(result['counts']['failed'], 0)
        self.assertEqual(result['counts']['not_evaluated'], 1)

    def test_no_labels_is_observation(self):
        self.assertEqual(run_validation(self.rule, [{'EventID': 4625}], self.options)['status'], 'observed')

    def test_partial_labels_do_not_pass_whole_dataset(self):
        result = run_validation(self.rule, self.events + [{'EventID': 4624}], self.options)
        self.assertEqual(result['status'], 'partial')

    def test_invalid_label_refused(self):
        with self.assertRaises(Refusal):
            run_validation(self.rule, [{'EventID': 4625, 'expected': 'malicious'}], self.options)

    def test_numeric_mapping_and_original_evidence_unchanged(self):
        original = [{'code': '4625'}]
        result = run_validation(self.rule, original, {'source_confirmed': True, 'expected': 'matched',
            'mappings': [{'source': 'code', 'target': 'EventID', 'type': 'number'}]})
        self.assertEqual(result['status'], 'passed')
        self.assertEqual(original, [{'code': '4625'}])

    def test_mapping_collision_and_bad_conversion_refused(self):
        for events in ([{'code': 'x'}], [{'code': '4625', 'EventID': 1}]):
            with self.assertRaises(Refusal):
                map_events(events, [{'source': 'code', 'target': 'EventID', 'type': 'number'}])

    def test_nested_type_conversion_is_unambiguous_and_nonmutating(self):
        original = [{'event': {'code': '4625'}}]
        mapped = map_events(original, [{'source': 'event.code', 'target': 'event.code', 'type': 'number'}])
        self.assertEqual(mapped, [{'event': {'code': Decimal('4625')}}])
        self.assertEqual(original[0]['event']['code'], '4625')
        self.assertEqual(profile(mapped)[0]['types'], {'Decimal': 1})

    def test_aggregate_requires_scenario_and_exact_count(self):
        rule = dialects.lower('sentinel', 'events | summarize Hits=count() by Computer')[0]
        with self.assertRaises(Refusal):
            run_validation(rule, [{'Computer': 'A'}, {'Computer': 'B'}], {})
        result = run_validation(rule, [{'Computer': 'A'}, {'Computer': 'B'}],
                                {'mode': 'scenario', 'expected': 'matched', 'expected_count': 1})
        self.assertEqual(result['status'], 'failed')

    def test_comparison_requires_same_evidence_and_configuration(self):
        report = run_validation(self.rule, self.events, self.options)
        first = {'dataset_hash': 'a', 'testbench': report}
        second = copy.deepcopy(first)
        second['testbench']['cases'][0]['agrees'] = False
        second['testbench']['cases'][0]['verdict'] = 'no_match'
        self.assertEqual(compare_runs(first, second)['regressions'], 1)
        second['dataset_hash'] = 'b'
        with self.assertRaises(Refusal):
            compare_runs(first, second)

    def test_source_filter_count_equality_cannot_claim_confident_negative(self):
        rule = dialects.lower('splunk', 'index=security | stats count as n | where n == 1')[0]
        self.assertEqual(evaluate(rule, [{'index': 'security'}, {'index': 'other'}]).verdict, 'not_evaluated')

    def test_top_row_filter_cannot_claim_confident_negative(self):
        rule = dialects.lower('splunk', 'index=security | head 1 | where n == 1')[0]
        self.assertEqual(evaluate(rule, [{'n': 0}, {'n': 1}]).verdict, 'not_evaluated')


class TestbenchApi(unittest.TestCase):
    def setUp(self):
        self.store = RuleStore(':memory:')
        self.api = Api(store=self.store)

    def tearDown(self):
        self.store.close()

    def test_reuse_is_exact_and_preserves_versions(self):
        body = {"filename": "logs.json", "text": '{"EventID":4625}'}
        first = self.api.import_save(body)
        again = self.api.import_save(body)
        self.assertFalse(first["reused"])
        self.assertTrue(again["reused"])
        self.assertEqual(first["id"], again["id"])
        changed = self.api.import_save(dict(body, text='{"EventID":4624}'))
        renamed = self.api.import_save(dict(body, name="separate evidence"))
        self.assertNotEqual(changed["id"], first["id"])
        self.assertNotEqual(renamed["id"], first["id"])
        self.assertEqual(self.api.datasets({})["total"], 3)
        self.assertEqual(self.store.dataset(first["id"]).events(), [{"EventID": 4625}])

    def test_clear_only_confirmed_reports_and_keep_later_runs(self):
        data = self.api.import_save({"text": '{"EventID":4625}', "name": "log"})
        request = {"dataset_id": data["id"], "dialect": "sigma", "text": RULE}
        first = self.api.testbench_run(request)
        snapshot = self.store.validation_history()
        self.assertEqual(snapshot, {"total": 1, "through_id": first["id"]})
        with self.assertRaises(Refusal):
            self.api.clear_validation_history(snapshot)
        later = self.api.testbench_run(request)
        self.assertEqual(self.api.clear_validation_history(dict(snapshot, confirm=True)), {"deleted": 1})
        self.assertEqual(self.store.test_run(later["id"]).dataset_id, data["id"])
        self.assertEqual(self.store.dataset_count(), 1)
        self.assertEqual(self.store.test_run_count(), 1)

    def test_worker_returns_actionable_scenario_refusal(self):
        data = self.api.import_save({"text": '{"Computer":"A"}', "name": "import"})
        request = {"dataset_id": data["id"], "dialect": "sentinel",
                   "text": "events | summarize Hits=count() by Computer"}
        with self.assertRaises(Refusal) as caught:
            self.api.testbench_run(request)
        self.assertEqual(caught.exception.code, "TESTBENCH_SCENARIO_REQUIRED")
        self.assertEqual(caught.exception.where, "testbench")
        self.assertIn("whole-dataset", caught.exception.message)
        self.assertEqual(self.api.test_runs({})["total"], 0)

    def test_large_history_lists_do_not_load_payloads(self):
        data = self.api.import_save({"text": '{"EventID":4625}', "name": "import"})
        run = self.api.testbench_run({"dataset_id": data["id"], "dialect": "sigma", "text": RULE})
        self.assertEqual(self.store.datasets(summaries_only=True)[0].events_json, "")
        self.assertEqual(self.store.test_runs(summaries_only=True)[0].result_json, "")
        self.assertEqual(self.api.test_runs({})["test_runs"][0]["rule_hash"], run["rule_hash"])
        self.assertEqual(self.api.datasets({})["datasets"][0]["content_hash"], data["content_hash"])
        self.assertEqual(self.api.test_run(run["id"])["result"], run["result"])

    def test_rejected_lines_cannot_be_saved(self):
        with self.assertRaises(Refusal):
            self.api.import_save({'text': '{"n":1}\nbroken', 'format': 'jsonl'})
        self.assertEqual(self.store.dataset_count(), 0)

    def test_import_evaluate_save_reload_compare(self):
        dataset = self.api.import_save({'text': '[{"EventID":4625}]', 'name': 'fixture'})
        request = {'dataset_id': dataset['id'], 'dialect': 'sigma', 'text': RULE,
                   'options': {'source_confirmed': True, 'expected': 'matched'}}
        run = self.api.testbench_run(request)
        self.assertEqual(run['result']['testbench']['status'], 'passed')
        self.assertTrue(run['evaluator_version'].startswith('testbench-1:'))
        request['text'] = RULE.replace('4625', '4624')
        after = self.api.testbench_run(request)
        self.assertEqual(self.api.testbench_compare({'before': run['id'], 'after': after['id']})['regressions'], 1)
        self.assertEqual(self.store.test_run_count(), 2)


if __name__ == '__main__':
    unittest.main()
