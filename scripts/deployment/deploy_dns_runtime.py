#!/usr/bin/env python3
"""Install the pinned DNS driver runtime on an explicitly selected, allowed node."""
import argparse
import io
from pathlib import Path
import shlex
import sys
import tarfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from deployment.policy import assert_update_allowed
from deployment.deploy_connectivity import remote

ROOT = Path(__file__).resolve().parents[2]


def deploy(target, ssh_config=None):
    assert_update_allowed(target, ssh_config)
    # Read-only preflight: preserve existing certificates and refuse to replace
    # a legacy active solver without a reviewed credential migration.
    probe = '''import json,pathlib,shutil
root=pathlib.Path('/etc/stun-turn/dns-credentials')
legacy=any(json.loads(p.read_text()).get('provider')=='alidns' for p in root.glob('*.json'))
assert not legacy, 'Legacy DNS credentials require explicit migration before replacing hooks'
assert shutil.disk_usage('/opt').free > 2*1024**3, 'At least 2 GiB free is required for the full DNS runtime'
print('DNS runtime preflight passed')
'''
    remote(target, ssh_config, 'sudo python3 -c ' + shlex.quote(probe))
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w:gz') as archive:
        for directory, names in [('certificates', ['install-runtime.sh', 'requirements.lock', 'certificate-helper.py', 'stun_turn_dns.py', 'dns_drivers.py']), ('systemd', ['omnilink-dns-recovery.service', 'omnilink-dns-recovery.timer'])]:
            for name in names:
                source = ROOT / 'deploy' / directory / name
                if source.is_symlink():
                    raise RuntimeError('Refusing symlink in DNS deployment')
                archive.add(source, arcname=directory+'/'+name, recursive=False)
    remote(target, ssh_config, 'sudo install -d -m 700 /opt/omnilink-dns-install && sudo tar xzf - --no-same-owner -C /opt/omnilink-dns-install', buf.getvalue())
    remote(target, ssh_config, 'sudo bash /opt/omnilink-dns-install/certificates/install-runtime.sh >&2', timeout=1800)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target', required=True)
    parser.add_argument('--ssh-config')
    args = parser.parse_args()
    deploy(args.target, args.ssh_config)
