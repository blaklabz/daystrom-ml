"""Positive, negative, ambiguous backup evidence and exact-task recovery fixtures."""
import json
import unittest
from dataclasses import replace
from pathlib import Path
from daystrom.backup_evidence import backup_evidence
from daystrom.attention import log_signals
from test_attention import NOW, event

CASES = json.loads((Path(__file__).parent/'fixtures/phase0-backups.json').read_text())


class BackupIntegrityTests(unittest.TestCase):
    def test_all_outcome_fixtures(self):
        for case in CASES:
            with self.subTest(case=case):
                result = backup_evidence(case['text'], case['record'])
                self.assertEqual(result.state, case['state'])

    def test_failure_and_nonfailure_fixtures_through_real_log_detector(self):
        for case in CASES:
            with self.subTest(case=case):
                record = {**case['record'], 'message':case['text']}
                found = log_signals([event(json.dumps(record))], 'backups', NOW)
                self.assertEqual(any(i['kind']=='backup_failed' for i in found), case['state']=='failure')
                if case['state']=='failure':
                    self.assertEqual(found[0]['severity'], 'critical')
                    self.assertEqual(found[0]['state'], 'reported')

    def test_success_zero_errors_recovers_same_task_only(self):
        failure = event(json.dumps({'message':'backup failed', 'task_id':'A'}), 10)
        success = event(json.dumps({'message':'backup completed successfully; errors=0', 'task_id':'A'}), 2)
        found = log_signals([success, failure], 'backups', NOW)
        self.assertEqual(len(found),1)
        self.assertEqual((found[0]['state'],found[0]['severity']),('recovered','info'))
        for changed in ({'task_id':'B'},{'service':'other'},{'host':'other'},{'vmid':'other'}):
            row = event(json.dumps({'message':'backup completed successfully; errors=0','task_id':'A',**changed}),2)
            self.assertEqual(log_signals([failure,row],'backups',NOW)[0]['state'],'reported')

    def test_zero_errors_or_ambiguous_text_cannot_recover(self):
        failure = event(json.dumps({'message':'backup failed','task_id':'A'}),10)
        for text in ['backup errors=0','backup has no errors','backup completed successfully? unconfirmed','backup status unknown']:
            with self.subTest(text=text):
                row = event(json.dumps({'message':text,'task_id':'A'}),2)
                self.assertEqual(log_signals([failure,row],'backups',NOW)[0]['state'],'reported')

    def test_no_task_no_later_success_no_recovery(self):
        failure=event(json.dumps({'message':'backup failed','task_id':'A'}),2)
        for minutes,task in [(3,'A'),(2,'A'),(1,'B'),(1,None)]:
            success=event(json.dumps({'message':'backup completed successfully; errors=0','task_id':task}),minutes)
            self.assertEqual(log_signals([failure,success],'backups',NOW)[0]['state'],'reported')

    def test_failure_beats_success_text_and_duplicate_records_count_once(self):
        row=event(json.dumps({'message':'backup completed successfully but archive verification failed','task_id':'A'}))
        found=log_signals([row,row], 'backups',NOW)
        self.assertEqual(found[0]['state'],'reported')
        self.assertEqual(found[0]['count'],1)
        self.assertEqual(found[0]['severity'],'critical')

    def test_guest_identity_and_real_proxmox_failure_remain_supported(self):
        row=replace(event('ERROR: Backup of VM 500 failed - tar exited with code 2'),
                    app='proxmox',labels={'filename':'/var/log/vzdump/qemu-500.log'})
        self.assertIn('guest 500', log_signals([row],'backups',NOW)[0]['context'])

    def test_start_request_success_cannot_recover_a_failed_task(self):
        failure=event(json.dumps({'message':'backup failed','task_id':'A'}),10)
        start=event(json.dumps({'event':'backup.started','status':'OK','task_id':'A'}),2)
        self.assertEqual(log_signals([failure,start],'backups',NOW)[0]['state'],'reported')
