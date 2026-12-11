import json, os, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
from fastapi.testclient import TestClient
from daystrom.api import app
from daystrom.release_notice import read_notice

SHA='a'*40
EVENT={'service':'Daystrom','id':SHA,'commit':SHA,'revision_verified':True,'updates':['A verified feature.'],'burst_count':1}


class ReleaseTests(unittest.TestCase):
    def test_only_current_verified_root_style_notice_is_read(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'notice.json'
            for changed in ({},{'commit':'b'*40},{'revision_verified':False},{'updates':['@everyone bad']},{'service':'Other'}):
                path.write_text(json.dumps(EVENT|changed));path.chmod(0o644)
                value=read_notice(SHA,path=path,owner_uid=os.getuid())
                self.assertEqual(value is not None,not changed)
            path.write_text(json.dumps(EVENT));path.chmod(0o666)
            self.assertIsNone(read_notice(SHA,path=path,owner_uid=os.getuid()))
            path.chmod(0o644)
            link=Path(directory)/'link';link.symlink_to(path)
            self.assertIsNone(read_notice(SHA,path=link,owner_uid=os.getuid()))
            self.assertIsNone(read_notice('b'*40,path=path,owner_uid=os.getuid()))

    def test_route_requires_auth_and_never_reports_an_old_process_as_new(self):
        client=TestClient(app)
        with patch.dict(os.environ,{'DAYSTROM_API_TOKEN':'secret'}),patch('daystrom.api.release_health',return_value={'status':'ok','revision':SHA}),patch('daystrom.release_notice.read_notice',return_value=EVENT) as reader:
            self.assertEqual(client.get('/v1/releases/latest').status_code,401)
            result=client.get('/v1/releases/latest',headers={'Authorization':'Bearer secret'})
            self.assertEqual(result.json()['release']['commit'],SHA)
            reader.assert_called_once_with(SHA)
        with patch.dict(os.environ,{'DAYSTROM_API_TOKEN':'secret'}),patch('daystrom.api.release_health',return_value={'status':'not_ready'}),patch('daystrom.release_notice.read_notice') as reader:
            self.assertIsNone(client.get('/v1/releases/latest',headers={'Authorization':'Bearer secret'}).json()['release'])
            reader.assert_not_called()
