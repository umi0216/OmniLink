import sys
from pathlib import Path
sys.path.append(str(Path(__file__).resolve().parents[2]/"scripts"))
import importlib.util
import io
from pathlib import Path
import tempfile
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location("helper", Path(__file__).resolve().parents[2] / "deploy/certificates/certificate-helper.py")
helper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helper)

class CertificateHelperTests(unittest.TestCase):
    def setUp(self):
        patcher=mock.patch.object(helper,'probe_tls');patcher.start();self.addCleanup(patcher.stop)

    def test_rejects_domain_injection_before_commands(self):
        with mock.patch.object(helper.os, "geteuid", return_value=0), mock.patch.object(helper.sys, "argv", ["helper","issue","example.com;reboot","a@example.com"]), mock.patch.object(helper, "run") as runner:
            with self.assertRaisesRegex(RuntimeError,"invalid domain"):
                helper.main()
            runner.assert_not_called()

    def test_certificate_name_has_fixed_safe_length(self):
        name = helper.certificate_name("app.example.com")
        self.assertRegex(name,r"^st-[a-f0-9]{24}$")
        self.assertNotEqual(name,helper.certificate_name("other.example.com"))

    def test_nginx_install_and_rollback(self):
        with tempfile.TemporaryDirectory() as directory:
            destination=Path(directory)/"test.conf"
            real_path=Path
            def redirect(value):
                if str(value).startswith("/etc/nginx/conf.d/stun-turn-tls-"):
                    return destination
                return real_path(value)
            with mock.patch.object(helper,"Path",side_effect=redirect),mock.patch.object(helper,"run",return_value="") as runner:
                helper.install_nginx("app.example.com","st-test")
                self.assertIn("server_name app.example.com;",destination.read_text())
                self.assertEqual(runner.call_count,3)
            old=destination.read_bytes()
            with mock.patch.object(helper,"Path",side_effect=redirect),mock.patch.object(helper,"run",side_effect=RuntimeError("nginx failed")):
                with self.assertRaisesRegex(RuntimeError,"nginx failed"):
                    helper.install_nginx("other.example.com","st-other")
            self.assertEqual(destination.read_bytes(),old)

    def test_dns_issuance_persists_provider_hooks_for_renewal(self):
        for mode,reference in [('issue-dns-manual','a'*48),('issue-dns-api','example.com')]:
            argv=['helper',mode,'*.example.com','a@example.com',reference]
            if mode=='issue-dns-api':argv.append('b'*48)
            module=mock.Mock();module.valid_domain.return_value=True;module.belongs.return_value=True;module.credential_path.return_value.exists.return_value=True
            with mock.patch.object(helper.os,'geteuid',return_value=0),mock.patch.object(helper.sys,'argv',argv),mock.patch.object(helper,'dns_module',return_value=module),mock.patch('builtins.open',mock.mock_open()),mock.patch.object(helper.fcntl,'flock'),mock.patch.object(helper,'run',return_value='') as runner,mock.patch.object(helper,'install_nginx'),mock.patch.object(helper,'inspect',return_value={'expires_at':'2027-01-01T00:00:00Z'}),mock.patch.object(helper,'authentication_changed',return_value=False),mock.patch('sys.stdout',io.StringIO()):
                helper.main()
            arguments=runner.call_args.args[0]
            provider='manual' if mode=='issue-dns-manual' else 'api'
            self.assertIn('--manual-auth-hook=/usr/local/libexec/stun_turn_dns.py auth '+provider+' '+reference,arguments)
            self.assertIn('--manual-cleanup-hook=/usr/local/libexec/stun_turn_dns.py cleanup '+provider+' '+reference,arguments)
            self.assertNotIn('--webroot',arguments)
            if mode=='issue-dns-manual':self.assertEqual(runner.call_args.kwargs['extra_env'],{'ST_DNS_INTERACTIVE':'1'})
            else:self.assertEqual(runner.call_args.kwargs['extra_env'],{})

if __name__=="__main__":
    unittest.main()
