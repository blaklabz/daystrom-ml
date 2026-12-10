import contextlib
import importlib.util
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

class SmokeTests(unittest.TestCase):
    def module(self):
        path=Path(__file__).resolve().parents[1]/'scripts/check-attention.py'
        spec=importlib.util.spec_from_file_location('attention_smoke',path)
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        return module

    def test_token_is_sent_but_not_printed(self):
        module=self.module()
        with tempfile.TemporaryDirectory() as directory:
            env=Path(directory)/'api.env';env.write_text("DAYSTROM_API_TOKEN='fixture-secret'\n")
            out=io.StringIO()
            with patch('sys.argv',['check','--env-file',str(env)]),patch.object(module,'urlopen',return_value=io.BytesIO(json.dumps({'status':'ok','feeds':[],'items':[]}).encode())) as request,contextlib.redirect_stdout(out):
                module.main()
            self.assertNotIn('fixture-secret',out.getvalue())
            self.assertEqual(request.call_args.args[0].get_header('Authorization'),'Bearer fixture-secret')
            self.assertEqual(json.loads(out.getvalue())['status'],'ok')

    def test_no_token_means_no_request(self):
        module=self.module()
        with tempfile.TemporaryDirectory() as directory:
            env=Path(directory)/'api.env';env.write_text('# empty\n')
            with patch('sys.argv',['check','--env-file',str(env)]),patch.object(module,'urlopen') as request,self.assertRaises(SystemExit):
                module.main()
            request.assert_not_called()

    def test_summary_options_show_catalogue_or_bounded_reports_without_raw_logs(self):
        module=self.module()
        with tempfile.TemporaryDirectory() as directory:
            env=Path(directory)/'api.env';env.write_text('DAYSTROM_API_TOKEN=fixture-secret\n')
            for flag,payload in [('--rules',{'version':2,'log_rules':[]}),
                                 ('--show-items',{'status':'ok','items':[{'kind':'speech_failed','detail':'raw-content-never-print'}],'feeds':[]})]:
                out=io.StringIO()
                with patch('sys.argv',['check','--env-file',str(env),flag]),patch.object(module,'urlopen',return_value=io.BytesIO(json.dumps(payload).encode())) as req,contextlib.redirect_stdout(out):
                    module.main()
                self.assertNotIn('fixture-secret',out.getvalue())
                self.assertNotIn('raw-content-never-print',out.getvalue())
                if flag=='--rules':self.assertTrue(req.call_args.args[0].full_url.endswith('/v1/attention/rules'))
                else:self.assertEqual(json.loads(out.getvalue())['reports'][0]['kind'],'speech_failed')
