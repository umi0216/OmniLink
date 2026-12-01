import datetime
import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from cryptography import x509
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

spec=importlib.util.spec_from_file_location('tls_helper',Path(__file__).resolve().parents[2]/'deploy/certificates/certificate-helper.py')
helper=importlib.util.module_from_spec(spec);spec.loader.exec_module(helper)

class TLSResourceTests(unittest.TestCase):
    def setUp(self):
        patcher=mock.patch.object(helper,'probe_tls');patcher.start();self.addCleanup(patcher.stop)

    def material(self,domain='panel.example.com'):
        key=ec.generate_private_key(ec.SECP256R1());now=datetime.datetime.now(datetime.timezone.utc)
        subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,domain)])
        cert=x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-datetime.timedelta(minutes=1)).not_valid_after(now+datetime.timedelta(days=90)).add_extension(x509.SubjectAlternativeName([x509.DNSName(domain)]),False).sign(key,hashes.SHA256())
        return {'certificate':cert.public_bytes(serialization.Encoding.PEM).decode(),'private_key':key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()).decode()}

    def test_csr_signing_uses_generic_hooks_without_private_key(self):
        from cryptography.hazmat.primitives import hashes
        key=ec.generate_private_key(ec.SECP256R1())
        csr=x509.CertificateSigningRequestBuilder().subject_name(x509.Name([])).add_extension(x509.SubjectAlternativeName([x509.DNSName('panel.example.com')]),False).sign(key,hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode()
        dns=mock.Mock();dns.belongs.return_value=True;dns.credential_path.return_value.exists.return_value=True
        with tempfile.TemporaryDirectory() as directory:
            real_temp=tempfile.TemporaryDirectory
            def run(args,**kwargs):
                self.assertIn('--manual-auth-hook=/usr/local/libexec/stun_turn_dns.py auth api example.com',args)
                self.assertIn('--manual-cleanup-hook=/usr/local/libexec/stun_turn_dns.py cleanup api example.com',args)
                self.assertFalse(any('private' in a or '--key-path' in a for a in args))
                path=Path(next(a.split('=',1)[1] for a in args if a.startswith('--fullchain-path=')));path.write_text('signed-certificate')
                return ''
            with mock.patch.object(helper,'dns_module',return_value=dns),mock.patch.object(helper,'run',side_effect=run),mock.patch('builtins.open',mock.mock_open()),mock.patch.object(helper.fcntl,'flock'),mock.patch.object(helper.tempfile,'TemporaryDirectory',side_effect=lambda **kw:real_temp(dir=directory)):
                result=helper.issue_csr({'domain':'panel.example.com','zone':'example.com','email':'admin@example.com','csr':csr})
            self.assertEqual(result,{'certificate':'signed-certificate'})
        with mock.patch.object(helper,'run') as runner:
            with self.assertRaisesRegex(RuntimeError,'CSR names'):
                helper.issue_csr({'domain':'other.example.com','zone':'example.com','email':'admin@example.com','csr':csr})
            runner.assert_not_called()

    def test_managed_site_rollback_and_foreign_port(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);(root/'conf').mkdir();real_path=Path
            def mapped(path):
                return root/'conf' if path=='/etc/nginx/conf.d' else root/'tls' if path=='/var/lib/omnilink-tls' else real_path(path)
            data={'scope':'a'*48,'bindings':[{'domain':'panel.example.com','port':18443,'secure':True,'material':self.material()}]}
            with mock.patch.object(helper,'Path',side_effect=mapped),mock.patch.object(helper,'run',return_value=''):
                self.assertEqual(helper.sync_tls(data,True),{'ok':True});self.assertFalse((root/'tls').exists())
                helper.sync_tls(data)
                config=next((root/'conf').glob('*.conf'));original=config.read_bytes()
                self.assertIn(b'proxy_pass https://127.0.0.1:18443',original)
                private=list((root/'tls').rglob('privkey.pem'));self.assertEqual(len(private),1);self.assertEqual(private[0].stat().st_mode&0o777,0o600)
            changed={**data,'bindings':[{**data['bindings'][0],'port':18444}]};failed=False
            def run(args,*unused,**kwargs):
                nonlocal failed
                if args[:2]==['/usr/sbin/nginx','-t'] and not failed:
                    failed=True;raise RuntimeError('invalid nginx')
                return ''
            with mock.patch.object(helper,'Path',side_effect=mapped),mock.patch.object(helper,'run',side_effect=run):
                with self.assertRaisesRegex(RuntimeError,'invalid nginx'):helper.sync_tls(changed)
                self.assertEqual(config.read_bytes(),original)
            with mock.patch.object(helper,'Path',side_effect=mapped),mock.patch.object(helper,'run',return_value='LISTEN 0 1 *:443 *:* users:(("other-service",pid=100,fd=1))'):
                with self.assertRaisesRegex(RuntimeError,'443'):helper.sync_tls(data,True)
                self.assertEqual(config.read_bytes(),original)
            config.write_text('# foreign site\n')
            with mock.patch.object(helper,'Path',side_effect=mapped),mock.patch.object(helper,'run',return_value=''):
                with self.assertRaisesRegex(RuntimeError,'another manager'):helper.sync_tls(data,True)
                self.assertEqual(config.read_text(),'# foreign site\n')


    def test_legacy_issue_does_not_create_conflicting_listener(self):
        with tempfile.TemporaryDirectory() as directory:
            p=Path(directory)/'site.conf'
            with mock.patch.object(helper,'Path',return_value=p),mock.patch.object(helper,'foreign_https_listener',return_value=True),mock.patch.object(helper,'run') as runner:
                result=helper.install_nginx('panel.example.com','st-owned')
                self.assertFalse(result['installed']);self.assertIn('443',result['ingress_error']);self.assertFalse(p.exists());runner.assert_not_called()

    def test_reload_acknowledgement_does_not_mean_activation(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);(root/'conf').mkdir();real_path=Path
            def mapped(path):return root/'conf' if path=='/etc/nginx/conf.d' else root/'tls' if path=='/var/lib/omnilink-tls' else real_path(path)
            data={'scope':'a'*48,'bindings':[{'domain':'panel.example.com','port':18443,'secure':True,'material':self.material()}]}
            with mock.patch.object(helper,'Path',side_effect=mapped),mock.patch.object(helper,'run',return_value=''),mock.patch.object(helper,'probe_tls',side_effect=RuntimeError('not activated')):
                with self.assertRaisesRegex(RuntimeError,'not activated'):helper.sync_tls(data)
            self.assertEqual(list((root/'conf').glob('*.conf')),[])
    def test_legacy_renewal_cannot_overwrite_selected_certificate(self):
        with tempfile.TemporaryDirectory() as directory:
            p=Path(directory)/'site.conf';p.write_text('# Managed by OmniLink TLS '+('a'*48)+'\n')
            with mock.patch.object(helper,'Path',return_value=p),mock.patch.object(helper,'run') as runner:
                helper.install_nginx('panel.example.com','st-owned')
                runner.assert_not_called()
            self.assertTrue(p.read_text().startswith('# Managed by OmniLink TLS '))
