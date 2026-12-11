import unittest
from datetime import timedelta
from unittest.mock import MagicMock, patch
from types import SimpleNamespace
from sqlalchemy.dialects import postgresql
from daystrom.presence import presence, host_presence
from daystrom.attention import metric_signals, metric_coverage
from daystrom.api import list_instances
from test_attention import NOW


def host(age):
    stamp=NOW-timedelta(seconds=age)
    return {'instance':'periodic-server','metrics':{key:{'value':99,'fresh':age<=900,
            'age_seconds':age,'window_end':stamp.isoformat()} for key in
            ('cpu_used_pct','memory_used_pct','disk_used_pct_max')}}


class PresenceTests(unittest.TestCase):
    def test_boundaries_and_unknown_do_not_invent_last_seen(self):
        for age,state in [(0,'reporting'),(900,'reporting'),(901,'assumed_off'),
                          (30*86400-1,'assumed_off'),(30*86400,'assumed_deleted')]:
            self.assertEqual(presence(NOW-timedelta(seconds=age),NOW)['state'],state)
        self.assertEqual(presence(None,NOW)['state'],'unknown')
        self.assertEqual(host_presence({'metrics':{}},NOW)['state'],'unknown')
        self.assertEqual(presence(NOW+timedelta(days=1),NOW)['state'],'unknown')

    def test_returning_host_reappears_from_new_observation_without_reset(self):
        old=host(31*86400)
        self.assertEqual(host_presence(old,NOW)['state'],'assumed_deleted')
        old['metrics']['cpu_used_pct'].update(window_end=NOW.isoformat(),age_seconds=0,fresh=True)
        self.assertEqual(host_presence(old,NOW)['state'],'reporting')
        self.assertTrue(metric_signals({'instances':[old]},{},NOW))
        self.assertEqual(metric_coverage({'ok':True,'instances':[old]},NOW)['status'],'partial')

    def test_offline_is_quiet_and_excluded_from_active_coverage(self):
        off=host(2*86400)
        active=host(0);active['instance']='active'
        self.assertEqual(metric_signals({'instances':[off]},{},NOW),[])
        coverage=metric_coverage({'ok':True,'instances':[off,active]},NOW)
        self.assertEqual(coverage['status'],'ok')
        self.assertEqual(coverage['assumed_off_hosts'],1)
        self.assertEqual(coverage['expected_primary_metrics'],3)
        self.assertEqual(coverage['monitored_hosts'],1)

    def test_original_observation_time_not_backfill_collection_time(self):
        old=host(31*86400)
        for reading in old['metrics'].values():reading['collected_at']=NOW.isoformat()
        self.assertEqual(host_presence(old,NOW)['state'],'assumed_deleted')

    def test_default_query_filters_deleted_before_pagination_and_never_writes(self):
        for include_deleted in (False,True):
            session=MagicMock();session.scalars.return_value.all.return_value=[]
            factory=MagicMock();factory.return_value.__enter__.return_value=session
            with patch('daystrom.api.get_session_factory',return_value=factory):
                result=list_instances(limit=1,include_deleted=include_deleted)
            sql=str(session.scalars.call_args.args[0].compile(dialect=postgresql.dialect())).upper()
            self.assertIn('GROUP BY',sql)
            self.assertEqual('HAVING' in sql,not include_deleted)
            self.assertIn('LIMIT',sql)
            session.execute.assert_not_called()
            session.commit.assert_not_called()
            self.assertFalse(result['presence_policy']['historical_observations_deleted'])
            self.assertEqual(result['presence_policy']['include_deleted'],include_deleted)
