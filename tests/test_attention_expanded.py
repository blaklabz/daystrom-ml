import json
import unittest
from datetime import timedelta
from unittest.mock import patch
from fastapi.testclient import TestClient
from daystrom.api import app
from daystrom.attention import log_signals, metric_signals, metric_coverage
from test_attention import NOW, event


def repeated(record):
    text=json.dumps(record) if isinstance(record,dict) else record
    return [event(text,n) for n in (1,2,3)]


class LogDetectors(unittest.TestCase):
    def test_rejected_bot_contact_is_informational_and_requires_structured_receipt(self):
        row=event(json.dumps({'event':'security.bot_message_rejected','reason':'unapproved_bot_or_webhook'}))
        found=log_signals([row],'vesper',NOW)
        self.assertEqual(found[0]['kind'],'unapproved_bot_contact')
        self.assertEqual(found[0]['severity'],'info')
        self.assertEqual(found[0]['state'],'reported')
        self.assertIn('does not establish malicious intent',found[0]['detail'])
        self.assertEqual(log_signals([event('security.bot_message_rejected')],'vesper',NOW),[])
        self.assertEqual(log_signals([row],'system',NOW),[])

    def test_expected_valheim_rejection_is_exactly_scoped(self):
        from dataclasses import replace
        record = {'event':'security.bot_message_rejected',
                  'reason':'unapproved_bot_or_webhook',
                  'author_id':'1442597516318343168', 'channel_id':'680386796303024135'}
        row = replace(event(json.dumps(record)), host='a-bot-named-discord', app='vesper')
        self.assertEqual(log_signals([row], 'vesper', NOW), [])
        self.assertEqual(log_signals([replace(row, host='a-bot-named-discord.blaklabz.io')], 'vesper', NOW), [])
        for field, value in (('author_id','1565331362104479824'),
                             ('channel_id','1232029053452812329'),
                             ('reason','different_reason'), ('author_id',None)):
            changed = replace(row, message=json.dumps({**record, field:value}))
            self.assertEqual(log_signals([changed], 'vesper', NOW)[0]['kind'], 'unapproved_bot_contact')
        for changed, feed in ((replace(row,host='other-host'),'vesper'),
                              (replace(row,app='other-app'),'vesper'), (row,'sable')):
            self.assertEqual(log_signals([changed], feed, NOW)[0]['kind'], 'unapproved_bot_contact')
        # Expected traffic must not hide another sender in the same bounded sample.
        unknown = replace(row, message=json.dumps({**record,'author_id':'unknown'}))
        self.assertEqual(log_signals([row,unknown], 'vesper', NOW)[0]['count'], 1)

    def test_ssh_failures_are_daemon_scoped_and_not_a_compromise_verdict(self):
        from dataclasses import replace
        rows=[replace(event('Failed password for invalid user test from 192.0.2.1 port 1234 ssh2',n),
                      app='sshd',labels={'job':'host_auth','log_type':'authentication'}) for n in (1,2,3)]
        self.assertEqual(log_signals(rows[:2],'authentication',NOW),[])
        found=log_signals(rows,'authentication',NOW)
        self.assertEqual([r['kind'] for r in found],['ssh_auth_failed'])
        self.assertEqual(found[0]['state'],'reported')
        self.assertEqual(found[0]['count'],3)
        self.assertEqual(log_signals(rows,'vesper',NOW),[])
        self.assertEqual(log_signals([replace(r,app='vesper') for r in rows],'authentication',NOW),[])
        self.assertEqual(log_signals([rows[0]]*3,'authentication',NOW),[])
        self.assertEqual(log_signals([replace(r,timestamp=NOW-timedelta(minutes=20)) for r in rows],'authentication',NOW),[])
        for text in ('Accepted publickey for user from 192.0.2.1 port 1234 ssh2',
                     'Example: Failed password for invalid user test',
                     'Connection closed by authenticating user test'):
            self.assertEqual(log_signals([replace(r,message=text) for r in rows],'authentication',NOW),[])

    def test_manager_unit_and_kernel_evidence_retain_host_identity(self):
        from daystrom.telemetry import TelemetryEvent
        stamp=str(int((NOW-timedelta(minutes=1)).timestamp()*1e9))
        row=TelemetryEvent.from_loki({'host':'fixture','app':'systemd','unit':'worker.service',
            'job':'system_journal','log_type':'system'},stamp,'worker.service: Start request repeated too quickly.')
        found=log_signals([row],'system',NOW)
        self.assertEqual(found[0]['context'],'fixture / worker.service')
        self.assertEqual(found[0]['kind'],'service_restart_loop')

    def test_actual_sable_and_vesper_events_get_specific_categories(self):
        cases=[('generation.rejected reason=incomplete_generation','generation_failed'),
               ('facts.answer_rejected reason=missing_source_link','answer_unsupported'),
               ('facts.support_checked accepted=False rewritten=True','answer_unsupported'),
               ({'event':'facts.support_checked','accepted':False,'rewritten':True},'answer_unsupported'),
               ({'event':'synthesis.failed','level':'error','reason':'Speech service returned HTTP 429.'},'speech_failed'),
               ({'event':'transcription.failed','level':'error'},'speech_failed'),
               ({'event':'capture.decode_failed','level':'error'},'speech_failed'),
               ({'event':'playback.finished','reason':'error','error':{'message':'Decoder failed'}},'speech_failed'),
               ('ghostwebz.completed status=unavailable code=LOOKUP_TIMEOUT','lookup_failed'),
               ('too many clients already','database_failed')]
        for record,kind in cases:
            with self.subTest(record=record):
                items=log_signals(repeated(record),'vesper',NOW)
                self.assertEqual([r['kind'] for r in items],[kind])
                self.assertEqual(items[0]['count'],3)
                self.assertEqual(items[0]['state'],'reported')
                self.assertEqual(log_signals(repeated(record)[:2],'vesper',NOW),[])

    def test_success_and_normal_cancellations_are_quiet(self):
        for record in ({'event':'playback.finished','reason':'completed','error':None},
                       {'event':'playback.finished','reason':'interrupted','error':None},
                       {'event':'llm.failed','canceled':True,'level':'error'},
                       {'event':'synthesis.failed','reason':'Speech canceled.','level':'error'},
                       {'event':'observation.discarded','reason':'context_changed_or_expired'},
                       {'event':'facts.support_checked','accepted':False,'rewritten':False},
                       'facts.support_checked accepted=True rewritten=True',
                       '[assistant] generation.rejected backup failed',
                       '2026 | INFO | sable.prompt | [user] backup failed',
                       {'logger':'sable.prompt','message':'backup failed'},
                       {'role':'assistant','content':'backup failed'}):
            with self.subTest(record=record):
                self.assertEqual(log_signals(repeated(record),'sable',NOW),[])

    def test_single_important_reports_and_no_false_recovery(self):
        for text,kind in [('kernel: Out of memory: Killed process 55','out_of_memory'),
                          ('No space left on device','storage_full'),
                          ('watch.startup_failed','watch_startup_failed'),
                          ('Journal moments omitted: model validation failed; deterministic counts remain available','journal_moments_unavailable'),
                          ('systemd: service: Start request repeated too quickly.','service_restart_loop'),
                          ('Scheduled restart job, restart counter is at 10.','service_restart_loop')]:
            items=log_signals([event(text)],'system',NOW)
            self.assertEqual(items[0]['kind'],kind)
            self.assertEqual(items[0]['state'],'reported')
        self.assertEqual(log_signals([event('Scheduled restart job, restart counter is at 1.')],'system',NOW),[])


class MetricDetectors(unittest.TestCase):
    def host(self,metric,value,age=0,**extra):
        reading={'value':value,'age_seconds':age,'fresh':True,'window_end':(NOW-timedelta(seconds=age)).isoformat()}
        reading.update(extra)
        return {'instance':'node','metrics':{metric:reading}}

    def test_warning_critical_bounds_and_stale_samples(self):
        for metric,warning,critical in [('cpu_used_pct',85,95),('memory_used_pct',85,95),('disk_used_pct_max',75,90)]:
            for value,severity in [(warning-0.1,None),(warning,'warning'),(critical,'critical')]:
                items=metric_signals({'instances':[self.host(metric,value)]},{},NOW)
                self.assertEqual([i['severity'] for i in items],[] if severity is None else [severity])
                if items:
                    self.assertEqual(items[0]['timestamp'],NOW.isoformat())
                    self.assertIn('snapshot',items[0]['detail'])
            self.assertEqual(metric_signals({'instances':[self.host(metric,critical,901)]},{},NOW),[])
            self.assertEqual(metric_signals({'instances':[self.host(metric,critical,window_end=(NOW-timedelta(hours=1)).isoformat())]},{},NOW),[])

    def test_invalid_samples_and_retired_hosts_do_not_alert(self):
        for value in (None,True,float('nan'),float('inf'),-1,101):
            self.assertEqual(metric_signals({'instances':[self.host('memory_used_pct',value)]},{},NOW),[])
        with patch.dict('os.environ',{'ATTENTION_EXCLUDED_HOSTS':'node'}):
            self.assertEqual(metric_signals({'instances':[self.host('cpu_used_pct',99)]},{},NOW),[])
        self.assertEqual(metric_signals({'instances':[self.host('cpu_used_pct',99,window_end='no timestamp')]},{},NOW),[])
        self.assertEqual(metric_signals({'instances':[self.host('cpu_used_pct',99,window_end=NOW.replace(tzinfo=None).isoformat())]},{},NOW),[])

    def test_partial_coverage_is_not_healthy(self):
        data={'ok':True,'instances':[self.host('cpu_used_pct',1)]}
        self.assertEqual(metric_coverage(data,NOW)['status'],'partial')
        self.assertEqual(metric_coverage(data,NOW)['fresh_primary_metrics'],1)
        data['instances'][0]['metrics'].update(self.host('memory_used_pct',1)['metrics'])
        data['instances'][0]['metrics'].update(self.host('disk_used_pct_max',1)['metrics'])
        self.assertEqual(metric_coverage(data,NOW)['status'],'ok')
        self.assertEqual(metric_coverage({'ok':True,'instances':[]},NOW)['status'],'no_recent_data')
        self.assertEqual(metric_coverage({'ok':False,'instances':[]},NOW)['status'],'unavailable')


class CatalogueTests(unittest.TestCase):
    def test_rule_catalogue_is_authenticated_and_does_not_query_logs(self):
        client=TestClient(app)
        with patch.dict('os.environ',{'DAYSTROM_API_TOKEN':'fixture'}),patch('daystrom.attention.collect') as collect:
            self.assertEqual(client.get('/v1/attention/rules').status_code,401)
            response=client.get('/v1/attention/rules',headers={'Authorization':'Bearer fixture'})
            self.assertEqual(response.status_code,200)
            data=response.json()
            self.assertIn('generation_failed',{r['kind'] for r in data['log_rules']})
            self.assertIn('not_inferred',data)
            collect.assert_not_called()
