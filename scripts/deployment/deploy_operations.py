#!/usr/bin/env python3
"""Enable ordinary-account remote operations on the current lab and one client.

Existing enrollment, connectivity settings and unrelated services are preserved.
No firewall, route, cloud security group or root shell permission is changed.
"""
# Support both direct execution and import through the compatibility entry point.
import sys as _sys
from pathlib import Path as _Path
_sys.path.append(str(_Path(__file__).resolve().parents[1]))

import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess

from lib.source_install import source_install_command
from deploy import ROOT, source_archive
from deploy_connectivity import remote, put
from deployment_policy import assert_update_allowed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inventory', default='.local/current-inventory.json')
    parser.add_argument('--client-inventory', required=True)
    args = parser.parse_args()
    inv = json.loads((ROOT / args.inventory).read_text())
    node = json.loads((ROOT / args.client_inventory).read_text())
    if inv.get('mode') != 'standalone-lab':
        raise RuntimeError('This updater requires the standalone lab inventory')
    private = (ROOT / inv['private_directory'] / 'operations-backup').resolve()
    if not private.is_relative_to((ROOT / '.local').resolve()):
        raise RuntimeError('Backups must remain in .local')
    private.mkdir(parents=True, mode=0o700, exist_ok=True)
    targets = [(inv['gateway']['ssh'], inv['gateway'].get('ssh_config', inv.get('ssh_config')), 'stun-turn', 'gateway'),
               (node['ssh'], node.get('ssh_config'), 'stun-turn-client', 'client')]
    snapshots = []
    for host, ssh_config, prefix, role in targets:
        assert_update_allowed(host, ssh_config)
        service = 'stun-turn-gateway' if role == 'gateway' else 'stun-turn-client'
        status = remote(host, ssh_config, 'systemctl is-active ' + service).strip()
        user = remote(host, ssh_config, 'systemctl show ' + service + ' -p User --value').strip()
        if status != b'active' or user != b'stunturn':
            raise RuntimeError('Requires an active service running as stunturn')
        raw = remote(host, ssh_config, 'sudo cat /etc/' + prefix + '/' + role + '.json')
        config = json.loads(raw)
        if role == 'client':
            config['operations'] = {'enabled': True, 'directory': '/var/lib/stun-turn-client/files'}
        backup = private / (role + '.json')
        if not backup.exists():
            fd = os.open(backup, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(fd, 'wb') as stream:
                stream.write(raw)
        snapshots.append((raw, config))
    subprocess.run(['bash', 'scripts/build.sh'], cwd=ROOT, check=True)
    binary = (ROOT / 'bin/stun-turn').read_bytes()
    source = source_archive()
    version = subprocess.check_output([str(ROOT / 'bin/stun-turn'), '-version'], text=True).strip()
    checksum = hashlib.sha256(binary).hexdigest()
    for (host, ssh_config, prefix, role), (raw, config) in zip(targets, snapshots):
        assert_update_allowed(host, ssh_config)
        service = 'stun-turn-gateway' if role == 'gateway' else 'stun-turn-client'
        base = '/opt/' + prefix
        configpath = '/etc/' + prefix + '/' + role + '.json'
        # Complete uploads before changing the running configuration.
        remote(host, ssh_config, source_install_command(base + '/src'), source)
        put(host, ssh_config, base + '/bin/stun-turn.new.gz', gzip.compress(binary), 0o644, 'root')
        remote(host, ssh_config, 'sudo sh -c ' + shlex.quote('gzip -dc ' + base + '/bin/stun-turn.new.gz > ' + base + '/bin/stun-turn.new && chmod 755 ' + base + '/bin/stun-turn.new'))
        actual = remote(host, ssh_config, 'sha256sum ' + base + '/bin/stun-turn.new').decode().split()[0]
        if actual != checksum:
            raise RuntimeError('Staged binary checksum mismatch')
        remote(host, ssh_config, 'sudo cp ' + base + '/bin/stun-turn ' + base + '/bin/stun-turn.before-operations')
        nginxpath = '/etc/nginx/conf.d/stun-turn-lab.conf'
        nginx_before = None
        try:
            if role == 'gateway':
                nginx_before = remote(host, ssh_config, 'sudo cat ' + nginxpath)
                nginx = nginx_before.decode()
                template = (ROOT / 'deploy/nginx/nginx-lab.conf').read_text()
                block = template[template.index('    location /api/operations/'):template.index('    location /node-api/')]
                if '    location /node-api/' not in nginx:
                    raise RuntimeError('Unexpected console Nginx layout')
                if '    location /api/operations/' in nginx:
                    start = nginx.index('    location /api/operations/')
                    end = nginx.index('    }', start) + len('    }\n')
                    nginx = nginx[:start] + block + nginx[end:]
                else:
                    nginx = nginx.replace('    location /node-api/', block + '    location /node-api/', 1)
                put(host, ssh_config, nginxpath, nginx.encode(), 0o644, 'root')
                remote(host, ssh_config, 'sudo nginx -t')
            else:
                remote(host, ssh_config, 'sudo install -d -o stunturn -g stunturn -m 700 /var/lib/stun-turn-client/files')
            put(host, ssh_config, configpath, json.dumps(config, indent=2).encode())
            remote(host, ssh_config, 'sudo mv ' + base + '/bin/stun-turn.new ' + base + '/bin/stun-turn && sudo systemctl restart ' + service)
            remote(host, ssh_config, 'systemctl is-active ' + service)
            if role == 'gateway':
                remote(host, ssh_config, 'sudo systemctl reload nginx')
        except Exception:
            put(host, ssh_config, configpath, raw)
            if nginx_before is not None:
                put(host, ssh_config, nginxpath, nginx_before, 0o644, 'root')
            remote(host, ssh_config, 'sudo cp ' + base + '/bin/stun-turn.before-operations ' + base + '/bin/stun-turn && sudo systemctl restart ' + service)
            raise
        manifest = {'version': version, 'sha256': checksum, 'remote_operations': True, 'peer_services': True}
        put(host, ssh_config, base + '/release.json', json.dumps(manifest, indent=2).encode(), 0o644, 'root')
        print(role + ' deployed: ' + version, flush=True)
    print('Remote operations enabled. Service account, identity and network policies retained.')


if __name__ == '__main__':
    main()
