"""Full-sample detection, evidence retention and explicit presentation boundaries."""
import json
import unittest
from datetime import timedelta
from unittest.mock import patch
from daystrom.telemetry import TelemetryEvent
from daystrom.unifi import summarize_batches, parse_syslog
from daystrom.attention_unifi import project_unifi, FINDING_LIMIT, EVIDENCE_LIMIT
from daystrom.attention import collect
from test_attention import NOW


def batches(count=500, position=151, all_findings=False, same_subject=False):
    records=[]
    for i in range(count):
        stamp=NOW-timedelta(seconds=i)
        title='Device Offline' if all_findings or i==position-1 else 'Client Connected'
        ap='shared' if same_subject else 'ap'+str(i)
        text=f'CEF:0|Ubiquiti|UniFi Network|1|code|{title}|2|UNIFIlastConnectedToDeviceName={ap} msg=fixture-{i}'
        records.append(TelemetryEvent.from_loki({'host':'fixture','app':'unifi'},str(int(stamp.timestamp()*1e9)),text))
    return {'unifi_syslog':{'events':records},'unifi_ipfix':{'events':[]}}


class UniFiIntegrityTests(unittest.TestCase):
    def test_findings_survive_positions_1_100_101_200_500_and_json_roundtrip(self):
        for position in [1,100,101,200,500]:
            with self.subTest(position=position):
                source=batches(position=position)
                expected=parse_syslog(source['unifi_syslog']['events'][position-1])
                data=summarize_batches(source,60,now=NOW)
                serialized=json.loads(json.dumps(data))
                items,coverage=project_unifi(serialized,NOW)
                self.assertEqual(len(items),1)
                self.assertEqual(items[0]['evidence'][0]['id'],expected['id'])
                self.assertEqual(items[0]['evidence'][0]['message'],expected['message'])
                self.assertEqual(items[0]['state'],'reported')
                self.assertEqual(data['finding_summary']['evaluated_events'],500)
                self.assertEqual(data['presentation']['events'],{'available':500,'returned':100,'omitted':400})
                self.assertTrue(data['presentation_truncated'])
                self.assertFalse(data['processing_truncated'])
                self.assertFalse(coverage['limited'])

    def test_501_processing_boundary_is_not_silently_treated_as_full_coverage(self):
        for position in [500,501]:
            with self.subTest(position=position):
                data=summarize_batches(batches(count=501,position=position),60,now=NOW)
                items,coverage=project_unifi(data,NOW)
                self.assertEqual(bool(items),position==500)
                self.assertTrue(data['processing_truncated'])
                self.assertTrue(coverage['limited'])
                self.assertTrue(coverage['processing_limited'])
                self.assertEqual(data['feeds'][0]['queried_records'],501)
                self.assertEqual(data['feeds'][0]['received_records'],500)
                self.assertEqual(data['finding_summary']['evaluated_events'],500)

    def test_attention_and_finding_display_limits_do_not_limit_detection(self):
        data=summarize_batches(batches(all_findings=True),60,now=NOW)
        self.assertEqual(len(data['attention']),20)
        self.assertEqual(data['presentation']['attention']['available'],500)
        self.assertEqual(data['finding_summary'],{'evaluated_events':500,'detected':500,'returned':40,'omitted':460})
        items,coverage=project_unifi(data,NOW)
        self.assertEqual(len(items),FINDING_LIMIT)
        self.assertTrue(coverage['presentation_limited']);self.assertTrue(coverage['limited'])
        self.assertEqual(coverage['findings_omitted'],460)
        self.assertTrue(all(i['evidence'] for i in items))
        self.assertEqual([i['evidence'][0]['ap'] for i in items],['ap'+str(i) for i in range(40)])

    def test_grouped_evidence_is_retained_bounded_and_omissions_disclosed(self):
        data=summarize_batches(batches(all_findings=True,same_subject=True),60,now=NOW)
        finding=data['findings'][0]
        self.assertEqual(finding['count'],500)
        self.assertEqual(finding['evidence_available'],500)
        self.assertEqual(len(finding['evidence']),EVIDENCE_LIMIT)
        self.assertEqual(finding['evidence_omitted'],497)
        self.assertEqual(data['presentation']['finding_evidence_omitted'],497)
        self.assertEqual(finding['evidence'][0]['message'],'fixture-0')
        self.assertEqual(len(json.loads(json.dumps(data))['findings']),1)

    def test_all_disconnect_clients_are_evaluated_not_only_top_ten(self):
        source=batches(count=33,position=-1)
        rows=source['unifi_syslog']['events']
        for i,row in enumerate(rows):
            row.message=row.message.replace('Client Connected','WiFi Client Disconnected')+f' UNIFIclientAlias=client-{i//3}'
        data=summarize_batches(source,60,now=NOW)
        self.assertEqual(data['finding_summary']['detected'],11)
        self.assertTrue(all(i['kind']=='repeated_disconnects' and i['count']==3 for i in data['findings']))
        self.assertTrue(all(len(i['evidence'])==3 for i in data['findings']))

    def test_legacy_incomplete_summary_is_explicitly_limited(self):
        data=summarize_batches(batches(count=200,position=151),60,now=NOW)
        for key in ['findings','finding_summary']:data.pop(key)
        items,coverage=project_unifi(data,NOW)
        self.assertEqual(items,[])
        self.assertTrue(coverage['limited']);self.assertTrue(coverage['evidence_input_incomplete'])

    def test_cached_findings_expire_without_becoming_recovery(self):
        data=summarize_batches(batches(count=1,position=1),60,now=NOW)
        self.assertEqual(project_unifi(data,NOW+timedelta(hours=2))[0],[])
        self.assertEqual(data['findings'][0]['state'],'reported')

    def test_processing_limit_propagates_to_global_attention_partial(self):
        data=summarize_batches(batches(count=501,position=501),60,now=NOW)
        with patch('daystrom.loki.LokiClient.query_events',return_value=[]),patch('daystrom.unifi.cached_unifi',return_value=data):
            result=collect(lambda:{'ok':True,'instances':[]},lambda now:{})
        self.assertTrue(result['partial']);self.assertTrue(result['limited'])
        self.assertTrue(any(f['source']=='unifi' and f['limited'] for f in result['feeds']))

    def test_duplicate_normalized_records_do_not_multiply_evidence(self):
        source=batches(count=1,position=1)
        source['unifi_syslog']['events']*=3
        data=summarize_batches(source,60,now=NOW)
        self.assertEqual(data['findings'][0]['count'],1)
        self.assertEqual(data['finding_summary']['evaluated_events'],1)

    def test_evidence_growth_respects_sable_wire_budget_and_discloses_display_changes(self):
        from daystrom.unifi import SUMMARY_BYTE_LIMIT
        from fastapi.testclient import TestClient
        from daystrom.api import app
        source=batches(all_findings=True,same_subject=False)
        for i,row in enumerate(source['unifi_syslog']['events']):
            # Non-ASCII evidence makes bytes diverge from character counts.
            row.message=row.message.replace('msg=fixture-'+str(i), 'msg='+('界'*690))
            row.message=row.message.replace('UNIFIlastConnectedToDeviceName=ap'+str(i)+' ', 'UNIFIlastConnectedToDeviceName='+('界'*145)+str(i)+' ')
            row.message+=' UNIFIhost='+('界'*150)
            row.message+=' UNIFIclientAlias='+('界'*150)+str(i//3)
            row.message+=' UNIFIwifiName='+('界'*150)
        data=summarize_batches(source,60,now=NOW)
        self.assertEqual(data['finding_summary']['evaluated_events'],500)
        self.assertEqual(data['finding_summary']['detected'],500)
        self.assertLessEqual(len(json.dumps(data,ensure_ascii=False,separators=(',',':')).encode()),SUMMARY_BYTE_LIMIT)
        self.assertTrue(data['presentation_truncated'])
        self.assertGreater(data['presentation']['finding_evidence_excerpted'],0)
        self.assertLess(len(data['events']),100)
        self.assertEqual(data['presentation']['events']['returned'],len(data['events']))
        with patch.dict('os.environ',{'DAYSTROM_API_TOKEN':'fixture'}),patch('daystrom.unifi.cached_unifi',return_value=data):
            response=TestClient(app).get('/v1/unifi?window_minutes=60',headers={'Authorization':'Bearer fixture'})
        self.assertEqual(response.status_code,200)
        self.assertLessEqual(len(response.content),512*1024)
        self.assertEqual(len(response.json()['findings']),FINDING_LIMIT)
