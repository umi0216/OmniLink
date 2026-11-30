import contextlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import types
import unittest
from unittest import mock

spec=importlib.util.spec_from_file_location('drivers',Path(__file__).resolve().parents[2]/'deploy/certificates/dns_drivers.py')
drivers=importlib.util.module_from_spec(spec);spec.loader.exec_module(drivers)

class DriverTests(unittest.TestCase):
    def config(self):
        return {'provider':'webhook','zone':'example.com','credentials':{'endpoint':'https://dns.example.com/v1','token':'secret-value'}}

    def test_unknown_parameters_and_capabilities_fail_closed(self):
        with self.assertRaises(ValueError): drivers.validate_config({**self.config(),'command':'whoami'})
        with self.assertRaises(ValueError): drivers.validate_config({**self.config(),'credentials':{'endpoint':'https://dns.example.com','token':'secret','exec':'whoami'}})
        with self.assertRaises(ValueError): drivers.execute({'version':0,'operation':'catalog'})
        with self.assertRaises(ValueError): drivers.execute({'version':1,'operation':'delete-zone','config':self.config()})

    def test_webhook_checks_capabilities_and_rejects_insecure_urls(self):
        for url in ['http://dns.example.com','https://u:p@dns.example.com','https://dns.example.com/#fragment']:
            c=self.config();c['credentials']['endpoint']=url
            with self.assertRaises(ValueError):drivers.webhook(c,'check','','','')
        response=mock.MagicMock();opener=mock.Mock();opener.open.return_value=response
        with mock.patch.object(drivers.urllib.request,'build_opener',return_value=opener):
            response.__enter__.return_value.read.return_value=json.dumps({'version':1,'ok':True,'capabilities':['present']}).encode()
            with self.assertRaisesRegex(ValueError,'capability_mismatch'):drivers.webhook(self.config(),'check','','','')
            response.__enter__.return_value.read.return_value=json.dumps({'version':1,'ok':True,'capabilities':drivers.CAPABILITIES}).encode()
            drivers.webhook(self.config(),'check','','','')
        request=opener.open.call_args.args[0]
        self.assertNotIn('secret',request.full_url)
        self.assertNotIn('secret',request.data.decode())
        self.assertEqual(request.get_header('Authorization'),'Bearer secret-value')

    def test_redirection_is_never_followed(self):
        with self.assertRaises(RuntimeError):drivers.NoRedirect().redirect_request(None,None,302,'',{},'https://other.example.com')

    def test_unrelated_txt_survives_bad_provider_filter(self):
        provider=mock.Mock()
        provider.list_records.return_value=[{'id':'ours','type':'TXT','name':'_acme-challenge.example.com.','content':'A'*43}, {'id':'other-token','type':'TXT','name':'_acme-challenge.example.com','content':'B'*43}, {'id':'other-name','type':'TXT','name':'other.example.com','content':'A'*43}]
        discovery=types.ModuleType('lexicon._private.discovery');discovery.load_provider_module=lambda _:types.SimpleNamespace(Provider=lambda _:provider)
        config=types.ModuleType('lexicon.config');config.ConfigResolver=mock.Mock()
        c={**self.config(),'provider':'lexicon:test'}
        with mock.patch.dict(sys.modules,{'lexicon._private.discovery':discovery,'lexicon.config':config}):
            drivers.lexicon(c,'cleanup','_acme-challenge.example.com','A'*43,'')
        provider.delete_record.assert_called_once_with('ours','TXT','_acme-challenge.example.com','A'*43)
        provider.cleanup.assert_called_once()

    def test_same_token_retry_is_idempotent_and_zone_changes_identity(self):
        a=drivers.request_key('example.com','_acme-challenge.example.com','A'*43)
        self.assertEqual(a,drivers.request_key('example.com','_acme-challenge.example.com','A'*43))
        self.assertNotEqual(a,drivers.request_key('other.com','_acme-challenge.example.com','A'*43))

    def test_provider_logs_do_not_enter_protocol_response(self):
        def noisy(_):
            print('secret credential');print('secret header',file=sys.stderr)
            return {'version':1,'ok':True}
        stdin=types.SimpleNamespace(buffer=io.BytesIO(b'{}'))
        output=io.StringIO()
        with mock.patch.object(drivers.sys,'stdin',stdin),mock.patch.object(drivers,'execute',side_effect=noisy),contextlib.redirect_stdout(output):
            drivers.main()
        self.assertEqual(json.loads(output.getvalue()),{'version':1,'ok':True})

if __name__=='__main__':unittest.main()
