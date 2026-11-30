#!/usr/bin/env bash
# Run on an explicitly authorized node after copying the source package.
set -euo pipefail
umask 022
cd "$(dirname "$0")"
[ "$(id -u)" -eq 0 ] || { echo 'Run this installer as root on the selected node.' >&2; exit 1; }
command -v python3 >/dev/null
python3 -c 'import sys; assert sys.version_info >= (3,12), "Python 3.12+ required"'
if ! id omnilink-dns >/dev/null 2>&1; then
    useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin omnilink-dns
fi
# Versioned runtime: installation failure never replaces the last working one.
dns_digest=$(sha256sum requirements.lock | cut -c1-16)
dns_release="/opt/omnilink-dns-runtimes/$dns_digest"
if [ ! -f "$dns_release/.complete" ]; then
    install -d -m 755 /opt/omnilink-dns-runtimes
    python3 -m venv "$dns_release"
    "$dns_release/bin/python" -m pip install --disable-pip-version-check --require-hashes -r requirements.lock
    "$dns_release/bin/python" -m pip check
    touch "$dns_release/.complete"
fi
install -d -m 755 /usr/local/libexec
install -m 755 dns_drivers.py /usr/local/libexec/.omnilink-dns-driver.next
runuser -u omnilink-dns -- "$dns_release/bin/python" -I /usr/local/libexec/.omnilink-dns-driver.next <<<'{"version":1,"operation":"catalog"}' > "$dns_release/.catalog.json"
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d.get("version")==1 and d.get("drivers")' "$dns_release/.catalog.json"
if [ -e /opt/omnilink-dns ] && [ ! -L /opt/omnilink-dns ]; then
    echo '/opt/omnilink-dns exists and is not a managed symbolic link' >&2; exit 1
fi
ln -sfn "$dns_release" /opt/.omnilink-dns.next
mv -Tf /opt/.omnilink-dns.next /opt/omnilink-dns
install -d -m 755 /usr/local/libexec
mv -f /usr/local/libexec/.omnilink-dns-driver.next /usr/local/libexec/dns_drivers.py
install -m 755 stun_turn_dns.py /usr/local/libexec/stun_turn_dns.py
install -m 755 certificate-helper.py /usr/local/libexec/stun-turn-cert
install -m 644 ../systemd/omnilink-dns-recovery.service /etc/systemd/system/
install -m 644 ../systemd/omnilink-dns-recovery.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now omnilink-dns-recovery.timer
/usr/local/libexec/stun-turn-cert dns-drivers >/dev/null
