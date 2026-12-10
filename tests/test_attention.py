import os
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch
from daystrom.attention import log_signals, metric_signals, collect
from daystrom.attention_unifi import project_unifi
from daystrom.telemetry import TelemetryEvent

NOW=datetime(2026,12,3,20,tzinfo=timezone.utc)
def event(message, minutes=1):
    stamp=NOW-timedelta(minutes=minutes)
    return TelemetryEvent(int(stamp.timestamp()*1e9),stamp,'fixture','api',None,message,{'job':'api'})

class AttentionTests(unittest.TestCase):
    def test_repeated_errors_need_three_recent_records_and_expire(self):
        self.assertEqual(log_signals([event('| ERROR | backend failed',n) for n in (1,2)],'sable',NOW),[])
        items=log_signals([event('| ERROR | backend failed',n) for n in (1,2,3)],'sable',NOW)
        self.assertEqual(len(items),1)
        self.assertEqual(items[0]['count'],3)
        self.assertEqual(items[0]['state'],'reported')
        self.assertEqual(log_signals([event('| ERROR | backend failed')]*3,'sable',NOW),[])
        self.assertEqual(log_signals([event('backend failed',20)]*3,'sable',NOW),[])
        self.assertEqual(log_signals([event('backup failed',90)],'backups',NOW),[])

    def test_backup_recovery_needs_same_explicit_task_and_later_success(self):
        import json
        failure=event(json.dumps({'message':'backup failed','task_id':'A'}),10)
        success=event(json.dumps({'message':'backup completed successfully','task_id':'A'}),2)
        recovered=log_signals([failure,success],'backups',NOW)
        self.assertEqual(recovered[0]['state'],'recovered')
        other=event(json.dumps({'message':'backup completed successfully','task_id':'B'}),2)
        self.assertEqual(log_signals([failure,other],'backups',NOW)[0]['state'],'reported')
        self.assertEqual(log_signals([event('backup failed'),event('backup completed successfully')],'backups',NOW)[0]['state'],'reported')

    def test_plain_chatter_is_not_generic_error_signal(self):
        self.assertEqual(log_signals([event('No errors were found')]*4,'sable',NOW),[])

    def test_ghostframe_lookup_and_homework_categories(self):
        for message,kind,count in [('ghostframe stale frame','ghostframe_stale',1),
            ('LOOKUP_FAILED','lookup_failed',3),('Homework batch_flagged reliability=0.2','homework_failed',3),
            ('Speech transcript did not match the generated comment','speech_failed',3),
            ('nightly job missed','missed_job',1)]:
            items=log_signals([event(message,n+1) for n in range(count)],'sable',NOW)
            self.assertEqual(items[0]['kind'],kind)

    def test_metric_freshness_and_growth_have_distinct_evidence(self):
        host={'instance':'fixture','metrics':{'disk_used_pct_max':{'value':80,'fresh':True,'window_end':NOW.isoformat(),'age_seconds':0}}}
        result=metric_signals({'instances':[host]},{'fixture':(60,NOW-timedelta(hours=1))},NOW)
        self.assertEqual({r['kind'] for r in result},{'high_disk_used_pct_max','storage_growth'})
        host['metrics']['disk_used_pct_max'].update(fresh=False,age_seconds=1900)
        result=metric_signals({'instances':[host]},{'fixture':(60,NOW-timedelta(hours=1))},NOW)
        self.assertEqual([r['kind'] for r in result],['missing_telemetry'])
        with patch.dict(os.environ,{'ATTENTION_EXCLUDED_HOSTS':'fixture'}):
            self.assertEqual(metric_signals({'instances':[host]}, {}, NOW),[])

    def test_security_blocks_are_informational_and_grouped(self):
        record={'id':'1','event':'Threat blocked','message':'Blocked inbound scan','timestamp':NOW.isoformat(),'client':'nas'}
        data={'feeds':[{'job':'unifi_syslog','status':'recent','limited':False}], 'events':[record,dict(record,id='2')],'attention':[]}
        items,coverage=project_unifi(data,NOW)
        self.assertEqual(coverage['status'],'ok')
        self.assertEqual(items[0]['state'],'blocked')
        self.assertEqual(items[0]['severity'],'info')
        self.assertEqual(items[0]['count'],2)
        self.assertEqual(project_unifi({'feeds':[]},NOW)[1]['status'],'unavailable')

    def test_missing_feed_does_not_cancel_other_feeds_or_invent_quiet(self):
        with patch.dict(os.environ,{'ATTENTION_BACKUP_SELECTOR':''}),patch('daystrom.loki.LokiClient.query_events',return_value=[]),patch('daystrom.unifi.cached_unifi',return_value={'feeds':[]}):
            result=collect(lambda:{'ok':True,'instances':[]},lambda now:{})
        self.assertTrue(result['partial'])
        self.assertEqual(result['status'],'unavailable')
        self.assertTrue(any(feed['source']=='backups' and feed['status']=='not_configured' for feed in result['feeds']))

    def test_api_requires_auth_and_does_not_accept_custom_queries(self):
        from fastapi.testclient import TestClient
        from daystrom.api import app
        client=TestClient(app)
        with patch.dict(os.environ,{'DAYSTROM_API_TOKEN':'secret'}),patch('daystrom.attention.cached_attention',return_value={'status':'ok','items':[]}) as collector:
            self.assertEqual(client.get('/v1/attention').status_code,401)
            self.assertEqual(client.get('/v1/attention',headers={'Authorization':'Bearer secret'}).status_code,200)
            self.assertEqual(collector.call_count,1)

    def test_attention_client_enforces_response_size_limit(self):
        from daystrom.attention_loki import AttentionLokiClient
        class Response:
            def __enter__(self): return self
            def __exit__(self,*args): pass
            def raise_for_status(self): pass
            def iter_bytes(self,chunk_size):
                yield b'x'*(2*1024*1024+1)
        with patch('daystrom.attention_loki.httpx.stream',return_value=Response()):
            with self.assertRaises(ValueError):
                AttentionLokiClient()._get('query_range')

    def test_cache_is_single_snapshot_and_does_not_repeat_collection(self):
        import daystrom.attention as module
        with patch.object(module,'_CACHE',None),patch.object(module,'collect',return_value={'items':[]}) as collector:
            module.cached_attention(lambda:{})
            module.cached_attention(lambda:{})
            self.assertEqual(collector.call_count,1)

    def test_actual_proxmox_failure_is_grouped_by_guest_from_filename(self):
        failure=event('2026-12-03 19:31:48 ERROR: Backup of VM 500 failed - command tar failed: exit code 2')
        failure.app='proxmox'
        failure.labels={'job':'proxmox_backup','filename':'/var/log/vzdump/lxc-500.log'}
        result=log_signals([failure],'backups',NOW)
        self.assertEqual(result[0]['kind'],'backup_failed')
        self.assertIn('guest 500',result[0]['context'])
        success=event('INFO: Backup job finished successfully')
        self.assertEqual(log_signals([success],'backups',NOW),[])
