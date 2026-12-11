import os
import subprocess
import tempfile
from pathlib import Path
from unittest.mock import patch
import unittest
from fastapi.testclient import TestClient
from daystrom.runtime_health import capture_release
from daystrom.api import app


class HealthTests(unittest.TestCase):
    def test_exact_startup_git_identity_and_dirty_detection(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            def git(*args):
                return subprocess.check_output(['git','-C',str(root),*args],stderr=subprocess.DEVNULL,text=True).strip()
            git('init');git('config','user.name','fixture');git('config','user.email','fixture@example.invalid')
            file=root/'code.py';file.write_text('VALUE=1\n')
            git('add','.');git('commit','-m','fixture')
            self.assertEqual(capture_release(root),{'revision':git('rev-parse','HEAD'),'tracked_dirty':False})
            (root/'runtime.cache').write_text('untracked runtime data')
            self.assertFalse(capture_release(root)['tracked_dirty'])
            file.write_text('VALUE=2\n')
            self.assertTrue(capture_release(root)['tracked_dirty'])
        self.assertIsNone(capture_release('/nonexistent/daystrom')['revision'])

    def test_health_requires_auth_and_never_returns_credentials(self):
        client=TestClient(app)
        payload={'status':'ok','revision':'a'*40,'tracked_dirty':False,'pid':42,'started_at':'now'}
        with patch.dict(os.environ,{'DAYSTROM_API_TOKEN':'private-fixture'}),patch('daystrom.api.release_health',return_value=payload):
            self.assertEqual(client.get('/healthz').status_code,401)
            result=client.get('/healthz',headers={'Authorization':'Bearer private-fixture'})
            self.assertEqual(result.status_code,200)
            self.assertEqual(result.json()['revision'],'a'*40)
            self.assertNotIn('private-fixture',result.text)
        with patch.dict(os.environ,{'DAYSTROM_API_TOKEN':'private-fixture'}),patch('daystrom.api.release_health',return_value={'status':'not_ready'}):
            self.assertEqual(client.get('/healthz',headers={'Authorization':'Bearer private-fixture'}).status_code,503)
