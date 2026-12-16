"""Shared timestamp semantics; periodic-host policy remains a separate assumption."""
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock, patch
from daystrom.evidence_time import assess_timestamp, timestamp_contract
from daystrom.presence import presence, host_presence
from daystrom.attention import fresh_metric, metric_signals, metric_coverage
from daystrom.api import list_instances
from test_attention import NOW


def inventory(stamp):
    session=MagicMock()
    row=SimpleNamespace(instance='node',metric_name='cpu_used_pct',value=99.,window_end=stamp,collected_at=NOW)
    session.scalars.side_effect=[SimpleNamespace(all=lambda:['node']),SimpleNamespace(all=lambda:[row])]
    factory=MagicMock();factory.return_value.__enter__.return_value=session
    class Clock:
        @staticmethod
        def now(tz):return NOW
    with patch('daystrom.api.get_session_factory',return_value=factory),patch('daystrom.api.datetime',Clock):
        result=list_instances(limit=100,include_deleted=False)
    session.execute.assert_not_called();session.commit.assert_not_called()
    return result


class TimestampIntegrityTests(unittest.TestCase):
    def test_shared_clock_boundaries_and_presence_policy(self):
        for age,quality,fresh,state in [(0,'valid',True,'reporting'),(900,'valid',True,'reporting'),
                (901,'valid',False,'assumed_off'),(-.001,'clock_skew',False,'reporting'),
                (-30,'clock_skew',False,'reporting'),(-30.001,'future',False,'unknown'),
                (-7200,'future',False,'unknown'),(30*86400,'valid',False,'assumed_deleted')]:
            with self.subTest(age=age):
                stamp=NOW-timedelta(seconds=age)
                e=assess_timestamp(stamp,NOW)
                self.assertEqual((e.quality,e.fresh),(quality,fresh))
                self.assertEqual(presence(stamp,NOW)['state'],state)
                data=inventory(stamp);host=data['instances'][0];reading=host['metrics']['cpu_used_pct']
                self.assertEqual((reading['timestamp_quality'],reading['fresh']),(quality,fresh))
                self.assertEqual(host['presence']['state'],state)
                self.assertEqual(fresh_metric(reading,NOW) is not None,fresh)
                self.assertEqual(bool(metric_signals(data,{},NOW)),fresh)
                if age<0:
                    self.assertLess(reading['signed_age_seconds'],0)
                    self.assertEqual(reading['freshness'],'future')
                self.assertEqual(data['timestamp_contract'],timestamp_contract())

    def test_invalid_naive_missing_and_offset_timestamps(self):
        for stamp,quality in [(None,'missing'),('','missing'),('not-a-date','invalid'),
                              (NOW.replace(tzinfo=None),'naive')]:
            with self.subTest(stamp=stamp):
                reading=inventory(stamp)['instances'][0]['metrics']['cpu_used_pct']
                self.assertEqual(reading['timestamp_quality'],quality);self.assertFalse(reading['fresh'])
                e=assess_timestamp(stamp,NOW)
                self.assertEqual(e.quality,quality);self.assertFalse(e.fresh)
                host={'metrics':{'cpu_used_pct':{'window_end':stamp}}}
                self.assertEqual(host_presence(host,NOW)['state'],'unknown')
                reading={'value':99,'fresh':True,'age_seconds':0,'window_end':stamp}
                self.assertIsNone(fresh_metric(reading,NOW))
        e=assess_timestamp('2026-12-03T15:00:00-05:00',NOW)
        self.assertEqual(e.stamp,NOW);self.assertTrue(e.fresh)
        with self.assertRaises(ValueError):assess_timestamp(NOW,NOW.replace(tzinfo=None))

    def test_forged_fresh_metadata_cannot_override_future_timestamp(self):
        for offset in [1,30,31,7200]:
            reading={'value':99,'fresh':True,'age_seconds':0,'timestamp_quality':'valid',
                     'window_end':(NOW+timedelta(seconds=offset)).isoformat()}
            self.assertIsNone(fresh_metric(reading,NOW))
        self.assertFalse(assess_timestamp(NOW-timedelta(seconds=900.001),NOW).fresh)

    def test_presence_can_use_other_valid_metric_without_claiming_future_metric_fresh(self):
        host={'instance':'node','metrics':{'cpu_used_pct':{'value':99,'fresh':False,'age_seconds':0,
                 'window_end':(NOW+timedelta(hours=2)).isoformat()},
                'memory_used_pct':{'value':50,'fresh':True,'age_seconds':0,'window_end':NOW.isoformat()}}}
        self.assertEqual(host_presence(host,NOW)['state'],'reporting')
        self.assertEqual(metric_coverage({'ok':True,'instances':[host]},NOW)['status'],'partial')
        self.assertEqual(metric_signals({'instances':[host]},{},NOW),[])

    def test_latest_invalid_metric_is_exposed_not_rewritten_to_previous_evidence(self):
        row=inventory(NOW+timedelta(hours=2))['instances'][0]
        self.assertEqual(row['presence']['timestamp_quality'],'future')
        self.assertFalse(row['metrics']['cpu_used_pct']['fresh'])
        self.assertEqual(row['metrics']['cpu_used_pct']['value'],99.)
