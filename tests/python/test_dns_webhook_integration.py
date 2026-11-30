"""Real TLS/API exercise of the provider-neutral driver contract; no public CA."""
import importlib.util
import json
from pathlib import Path
import ssl
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock
import urllib.error

spec=importlib.util.spec_from_file_location('dns_driver',Path(__file__).resolve().parents[2]/'deploy/certificates/dns_drivers.py')
driver=importlib.util.module_from_spec(spec);spec.loader.exec_module(driver)

class WebhookIntegration(unittest.TestCase):
    def test_tls_concurrent_challenges_renewal_and_exact_cleanup(self):
        with tempfile.TemporaryDirectory() as directory:
            cert=Path(directory)/'cert.pem';key=Path(directory)/'key.pem'
            subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost','-keyout',str(key),'-out',str(cert)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            records={};lock=threading.Lock();seen=[]
            class Handler(BaseHTTPRequestHandler):
                def log_message(self,*args):pass
                def do_POST(self):
                    self.assert_auth=self.headers.get('Authorization')=='Bearer secret'
                    if not self.assert_auth:self.send_error(403);return
                    body=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                    with lock:
                        seen.append(body);identity=body['idempotency_key'];op=body['operation']
                        if op=='present':records[identity]=(body['name'],body['value'])
                        if op=='cleanup':records.pop(identity,None)
                    result={'version':1,'ok':True,'capabilities':driver.CAPABILITIES,'receipt':identity}
                    raw=json.dumps(result).encode();self.send_response(200);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(raw)));self.end_headers();self.wfile.write(raw)
            server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(cert,key)
            server.socket=ctx.wrap_socket(server.socket,server_side=True)
            worker=threading.Thread(target=server.serve_forever);worker.start()
            try:
                config={'provider':'webhook','zone':'example.com','credentials':{'endpoint':f'https://localhost:{server.server_port}/dns','token':'secret'}}
                with self.assertRaises(urllib.error.URLError):driver.webhook(config,'check','','','')
                trust=ssl.create_default_context(cafile=str(cert))
                with mock.patch.object(ssl,'_create_default_https_context',return_value=trust):
                    driver.webhook(config,'check','','','')
                    name='_acme-challenge.app.example.com'
                    a=driver.webhook(config,'present',name,'A'*43,'')['receipt']
                    driver.webhook(config,'present',name,'A'*43,'')
                    b=driver.webhook(config,'present',name,'B'*43,'')['receipt']
                    self.assertEqual(len(records),2)
                    driver.webhook(config,'cleanup',name,'A'*43,a)
                    driver.webhook(config,'cleanup',name,'A'*43,a)
                    self.assertEqual(list(records.values()),[(name,'B'*43)])
                    driver.webhook(config,'cleanup',name,'B'*43,b)
                    self.assertEqual(records,{})
                    # A later renewal uses the identical protocol with a fresh token.
                    driver.webhook(config,'present',name,'C'*43,'')
                    driver.webhook(config,'cleanup',name,'C'*43,'')
                    self.assertEqual(records,{})
                self.assertTrue(all('secret' not in json.dumps(v) for v in seen))
            finally:
                server.shutdown();server.server_close();worker.join()

if __name__=='__main__':unittest.main()
