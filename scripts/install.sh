#!/usr/bin/env bash
# Fresh Linux installation. Advanced topology continues to use deployment scripts.
set -Eeuo pipefail
if [[ ${EUID} -ne 0 ]]; then echo '请使用 sudo 运行安装脚本' >&2; exit 1; fi
if [[ $# -ne 1 ]]; then echo '用法：sudo bash scripts/install.sh /path/to/omnilink' >&2; exit 1; fi
omnilink_binary=$(readlink -f -- "$1")
[[ -x "$omnilink_binary" ]] || { echo '二进制不可执行' >&2; exit 1; }
command -v systemctl >/dev/null
command -v runuser >/dev/null
command -v flock >/dev/null
exec 9>/run/omnilink-install.lock
flock -n 9 || { echo '另一个安装进程正在运行' >&2; exit 1; }
# Refuse to replace an existing installation, user, state or unit.
for path in /etc/omnilink /var/lib/omnilink /usr/local/bin/omnilink /etc/systemd/system/omnilink.service; do
 if [[ -e "$path" || -L "$path" ]]; then echo "已存在 $path；拒绝覆盖，请使用既有升级流程" >&2; exit 1; fi
done
if getent passwd omnilink >/dev/null || getent group omnilink >/dev/null; then echo 'omnilink 用户或组已存在，拒绝接管' >&2; exit 1; fi
if systemctl cat omnilink.service >/dev/null 2>&1; then echo 'OmniLink 服务已存在，拒绝覆盖' >&2; exit 1; fi
"$omnilink_binary" -version
# Cancelling the wizard removes only paths created by this fresh install.
omnilink_created_user=0
omnilink_published=0
cleanup(){
 omnilink_result=$?
 if ((omnilink_result != 0 && omnilink_published)); then
  systemctl disable --now omnilink.service >/dev/null 2>&1 || true
  rm -f /etc/systemd/system/omnilink.service /usr/local/bin/omnilink
  rm -rf /etc/omnilink /var/lib/omnilink
  systemctl daemon-reload
 fi
 if ((omnilink_result != 0 && omnilink_created_user)); then userdel omnilink; fi
}
trap cleanup EXIT
# Final paths are reserved only after all existing-install checks have passed.
omnilink_published=1
install -d -m 700 /etc/omnilink
"$omnilink_binary" init -config /etc/omnilink/node.json -state-dir /var/lib/omnilink -listen 0.0.0.0:18443
useradd --system --user-group --home-dir /var/lib/omnilink --shell /usr/sbin/nologin omnilink
omnilink_created_user=1
chown root:omnilink /etc/omnilink /etc/omnilink/node.json
chmod 750 /etc/omnilink
chmod 640 /etc/omnilink/node.json
chown -R omnilink:omnilink /var/lib/omnilink
install -m 755 "$omnilink_binary" /usr/local/bin/omnilink
cat > /etc/systemd/system/omnilink.service <<'UNIT'
[Unit]
Description=OmniLink node
After=network-online.target
Wants=network-online.target
[Service]
User=omnilink
Group=omnilink
ExecStart=/usr/local/bin/omnilink -role node -config /etc/omnilink/node.json
Restart=on-failure
RestartSec=5
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/omnilink
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now omnilink.service
sleep 2
systemctl is-active --quiet omnilink.service
# Verify the actual listener as the service account, not just a starting process.
runuser -u omnilink -- timeout 10 bash -c 'until echo > /dev/tcp/127.0.0.1/18443; do sleep 1; done' 2>/dev/null
printf '\n安装完成。面板地址：\n'
for omnilink_address in $(hostname -I); do
 if [[ $omnilink_address == *:* ]]; then printf '  https://[%s]:18443\n' "$omnilink_address"; else printf '  https://%s:18443\n' "$omnilink_address"; fi
done
printf '使用刚才设置的账号登录；网络规则请自行配置。\n'
