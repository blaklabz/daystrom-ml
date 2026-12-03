"""Authenticated UniFi route contracts, with no Loki or database access."""
import os
import unittest
from unittest.mock import patch
from fastapi.testclient import TestClient
from daystrom.api import app

class UniFiApiTests(unittest.TestCase):
    def test_unconfigured_missing_and_invalid_tokens_are_rejected(self):
        client=TestClient(app)
        with patch.dict(os.environ,{'DAYSTROM_API_TOKEN':''}):
            self.assertEqual(client.get('/v1/unifi').status_code,503)
        with patch.dict(os.environ,{'DAYSTROM_API_TOKEN':'test-secret'}):
            self.assertEqual(client.get('/v1/unifi').status_code,401)
            self.assertEqual(client.get('/v1/unifi',headers={'Authorization':'Bearer wrong'}).status_code,401)

    def test_only_fixed_windows_reach_collector(self):
        client=TestClient(app)
        with patch.dict(os.environ,{'DAYSTROM_API_TOKEN':'test-secret'}),patch('daystrom.unifi.cached_unifi',return_value={'ok':True,'feeds':[],'events':[]}) as fetch:
            response=client.get('/v1/unifi?window_minutes=60',headers={'Authorization':'Bearer test-secret'})
            self.assertEqual(response.status_code,200)
            fetch.assert_called_once_with(60)
            for value in ('6','-1','9999','not-a-number'):
                self.assertEqual(client.get('/v1/unifi?window_minutes='+value,headers={'Authorization':'Bearer test-secret'}).status_code,422)
            self.assertEqual(fetch.call_count,1)
