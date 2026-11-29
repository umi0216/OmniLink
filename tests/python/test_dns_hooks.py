import sys
from pathlib import Path
sys.path.append(str(Path(__file__).resolve().parents[2]/"scripts"))
import base64
import hashlib
import hmac
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import time
import threading
import unittest
from unittest import mock
import urllib.parse

spec=importlib.util.spec_from_file_location('dns_hooks',Path(__file__).resolve().parents[2]/'deploy/certificates/stun_turn_dns.py')
dns=importlib.util.module_from_spec(spec);spec.loader.exec_module(dns)

class DNSHooksTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name)
        for attr in ('CREDENTIALS','JOBS','RECORDS'):
            patch=mock.patch.object(dns,attr,self.root/attr.lower());patch.start();self.addCleanup(patch.stop)
        self.credentials={'provider':'alidns','zone':'example.com','access_key_id':'LTAIExampleKeyId','access_key_secret':'ExampleSecretNotReal012345'}

    def test_configuration_validates_before_storing_and_masks_key(self):
        with mock.patch.object(dns.AliDNS,'call',return_value={'DomainName':'example.com'}):
            metadata=dns.configure(self.credentials)
        stored=dns.credential_path('example.com')
        self.assertEqual(stored.stat().st_mode&0o777,0o600)
        self.assertEqual(json.loads(stored.read_text())['access_key_secret'],self.credentials['access_key_secret'])
        self.assertNotIn(self.credentials['access_key_id'],json.dumps(metadata))
        self.assertNotIn(self.credentials['access_key_secret'],json.dumps(metadata))
        with mock.patch.object(dns.AliDNS,'call',side_effect=RuntimeError('Forbidden')):
            with self.assertRaisesRegex(RuntimeError,'Forbidden'):
                dns.configure({**self.credentials,'zone':'other.example.com'})
        self.assertFalse(dns.credential_path('other.example.com').exists())

    def test_signed_post_does_not_put_secret_in_url_or_body(self):
        response=mock.MagicMock();response.__enter__.return_value.read.return_value=b'{"DomainName":"example.com"}'
        opener=mock.Mock();opener.open.return_value=response
        with mock.patch.object(dns.urllib.request,'build_opener',return_value=opener):
            dns.AliDNS(self.credentials).call('DescribeDomainInfo',DomainName='example.com')
        request=opener.open.call_args.args[0]
        self.assertEqual(request.full_url,'https://alidns.aliyuncs.com/')
        self.assertNotIn(self.credentials['access_key_secret'].encode(),request.data)
        parameters=dict(urllib.parse.parse_qsl(request.data.decode()));signature=parameters.pop('Signature')
        canonical=urllib.parse.urlencode(sorted(parameters.items()),quote_via=urllib.parse.quote,safe='-_.~')
        signed='POST&%2F&'+urllib.parse.quote(canonical,safe='-_.~')
        expected=base64.b64encode(hmac.new((self.credentials['access_key_secret']+'&').encode(),signed.encode(),hashlib.sha1).digest()).decode()
        self.assertEqual(signature,expected)

    def test_create_and_cleanup_only_our_record(self):
        dns.atomic_json(dns.credential_path('example.com'),self.credentials)
        value='A'*43
        with mock.patch.object(dns.AliDNS,'call',return_value={'RecordId':'created-id'}) as api,mock.patch.object(dns,'txt_values',return_value=[value]),mock.patch.object(dns.time,'sleep'):
            dns.auth_alidns('api.example.com',value,'example.com')
            api.assert_called_once_with('AddDomainRecord',DomainName='example.com',RR='_acme-challenge.api',Type='TXT',Value=value,TTL=600)
            dns.cleanup_alidns('api.example.com',value,'example.com')
            self.assertEqual(api.call_args,mock.call('DeleteDomainRecord',RecordId='created-id'))
        self.assertFalse(dns.record_path('api.example.com',value).exists())
        with mock.patch.object(dns.AliDNS,'call') as api:
            dns.cleanup_alidns('api.example.com','B'*43,'example.com');api.assert_not_called()

    def test_failed_propagation_cleans_up_created_record(self):
        dns.atomic_json(dns.credential_path('example.com'),self.credentials)
        with mock.patch.object(dns.AliDNS,'call',return_value={'RecordId':'created-id'}) as api,mock.patch.object(dns.time,'sleep'),mock.patch.object(dns.time,'monotonic',side_effect=[0,301]):
            with self.assertRaisesRegex(RuntimeError,'传播检查超时'):
                dns.auth_alidns('example.com','A'*43,'example.com')
            self.assertEqual(api.call_args,mock.call('DeleteDomainRecord',RecordId='created-id'))

    def test_manual_confirm_requires_current_matching_txt(self):
        job='a'*48;path=dns.job_path(job);path.mkdir(parents=True)
        challenge={'id':'b'*32,'status':'waiting_dns','deadline_epoch':int(time.time()+300),'record_name':'_acme-challenge.example.com','record_value':'A'*43}
        dns.atomic_json(path/'challenge.json',challenge)
        with mock.patch.object(dns,'txt_values',return_value=[]):
            with self.assertRaisesRegex(RuntimeError,'尚未查询到'):
                dns.confirm(job,challenge['id'])
        self.assertFalse((path/'confirmed.json').exists())
        with mock.patch.object(dns,'txt_values',return_value=['A'*43]):
            self.assertTrue(dns.confirm(job,challenge['id'])['ok'])
        self.assertEqual(json.loads((path/'confirmed.json').read_text())['id'],challenge['id'])
        with self.assertRaisesRegex(RuntimeError,'已过期或已更新'):
            dns.confirm(job,'c'*32)

    def test_manual_renewal_fails_immediately_without_interactive_session(self):
        with mock.patch.dict(dns.os.environ,{},clear=True):
            with self.assertRaisesRegex(RuntimeError,'不能自动续期'):
                dns.auth_manual('example.com','A'*43,'a'*48)

    def test_manual_hook_waits_for_confirmation_and_can_be_cancelled(self):
        real_sleep=time.sleep
        for cancelled in (False,True):
            job=('c' if cancelled else 'd')*48;path=dns.job_path(job);path.mkdir(parents=True)
            dns.atomic_json(path/'job.json',{'domain':'example.com'})
            failures=[]
            def authenticate():
                try:dns.auth_manual('example.com','A'*43,job)
                except Exception as error:failures.append(str(error))
            with mock.patch.dict(dns.os.environ,{'ST_DNS_INTERACTIVE':'1'}),mock.patch.object(dns.os,'fchown'),mock.patch.object(dns.grp,'getgrnam',return_value=mock.Mock(gr_gid=0)),mock.patch.object(dns.time,'sleep',side_effect=lambda seconds:real_sleep(min(seconds,.01))):
                worker=threading.Thread(target=authenticate);worker.start()
                deadline=time.monotonic()+2
                while not (path/'challenge.json').exists() and time.monotonic()<deadline:real_sleep(.01)
                self.assertTrue((path/'challenge.json').exists())
                challenge=json.loads((path/'challenge.json').read_text());self.assertEqual(challenge['status'],'waiting_dns');self.assertTrue(worker.is_alive())
                if cancelled:dns.cancel(job)
                else:
                    with mock.patch.object(dns,'txt_values',return_value=['A'*43]):dns.confirm(job,challenge['id'])
                worker.join(2);self.assertFalse(worker.is_alive())
            if cancelled:self.assertIn('已取消',failures[0])
            else:self.assertEqual(failures,[]);self.assertEqual(json.loads((path/'challenge.json').read_text())['status'],'validating')

    def test_job_and_domain_path_validation(self):
        for job in ('../../etc/passwd','x'*48,'a'*47):
            with self.assertRaisesRegex(RuntimeError,'任务 ID 无效'):dns.job_path(job)
        self.assertFalse(dns.belongs('example.com.evil.test','example.com'))
        self.assertTrue(dns.belongs('api.example.com','example.com'))

    def test_prepare_job_remains_group_readable_under_service_umask(self):
        dns.JOBS.mkdir()
        old_umask=os.umask(0o077)
        try:
            with mock.patch.object(dns.os,'chown'),mock.patch.object(dns.os,'fchown'),mock.patch.object(dns.grp,'getgrnam',return_value=mock.Mock(gr_gid=os.getgid())):
                path=dns.prepare_job('a'*48,'example.com','dns_manual')
        finally:os.umask(old_umask)
        self.assertEqual(path.stat().st_mode&0o777,0o750)
        self.assertEqual((path/'job.json').stat().st_mode&0o777,0o640)
        self.assertEqual(json.loads((path/'job.json').read_text())['domain'],'example.com')

if __name__=='__main__':unittest.main()
