# 公网端与内网客户端分别部署

本教程适用于**新装、独立用途的 Ubuntu 24.04 / 26.04 服务器，使用 systemd**。公网端安装 Gateway、Nginx、WireGuard 和证书组件；内网端只安装 Agent 与 WireGuard。两端可以分别操作，不需要部署时互相 SSH，也不需要服务器安装 Go。

本文保留手工 WireGuard 部署方式。希望在公网面板生成入网码、内网面板注册加入时，请使用 [面板入网教程](node-enrollment.md)，不需要手工配置 WireGuard。

现有 `scripts/deployment/deploy.py` 是从工作区同时连接两端的部署方式，需要提供自己的服务器清单。本教程不运行它，也不会部署任何业务代理规则。已有 Nginx、WireGuard `st0` 或同名服务的机器，应先核对配置和端口，不要直接套用首次安装步骤。

## 1. 先确认网络与端口

实际链路：

```text
浏览器 → 公网 Nginx → Gateway → WireGuard → 内网 Agent → 业务服务
```

本文不提供具体环境 IP。以下均为角色或地址占位说明，执行前填入自己的值：

| 项目 | 填写内容 |
| --- | --- |
| 公网 IP | 公网服务器对外可达的实际 IPv4 |
| 公网 WireGuard 地址 | 自行分配的公网端隧道私有 IPv4 |
| 内网 Agent WireGuard 地址 | 同一规划中独立分配的内网端隧道私有 IPv4 |
| Agent ID | 自定义唯一节点 ID，例如 `internal-node` |
| 实际业务地址 | 之后在控制台填写 `http://内网业务IP:业务端口/` |

WireGuard 地址和实际局域网地址是两回事。隧道地址必须避开两端已有的局域网、VPN、容器网络及路由，从未使用的 RFC1918 私有地址范围分配。先用 `ip -4 address`、`ip -4 route show table all` 检查。

防火墙和云安全组由你配置，本教程不修改规则：

| 位置 | 需要的网络权限 |
| --- | --- |
| 公网服务器 | UDP `51820` 入站，供内网主动建联 |
| 公网服务器 | TCP `8443` 入站，访问控制台，建议限制管理来源 |
| 公网服务器 | TCP `80` / `443`，发布域名服务时使用 |
| 公网服务器 | TCP `9443` 等，选用哪个 IP 业务入口就开放哪个 |
| 内网服务器 | 允许向公网 IP 的 UDP `51820` 出站及返回流量 |
| 两端 WireGuard 接口 | 允许 Agent → Gateway TCP `9080`、Gateway → Agent TCP `9081` |
| 内网服务器 | 能访问所选业务 IP 和端口 |

`8080`、`8081`、`9090` 只监听公网机器回环地址，不需要公网开放。`9080`、`9081` 只监听 WireGuard 地址，也不需要公网开放。内网不需要公网 IP 或端口映射；此方案不需要开启 `ip_forward` 或配置 NAT 转发。

**当前没有 UDP 被阻断时的 TCP 回退。** 若新环境不允许 UDP 出站，需要先解决出口限制，或另外设计隧道传输方式。

## 2. 在工作区制作同一份安装包

以下在开发机的项目根目录执行，需要 Go 1.24+、Python 3、tar。将 `/path/to/stun_turn` 替换为你的源码目录。编译脚本也能使用项目已有的 `.local/toolchain/go/bin/go`。

```bash
cd /path/to/stun_turn
bash scripts/build.sh
file bin/stun-turn
make package
gzip -dc "bin/omnilink-source-$(python3 scripts/build/source_version.py).tar.gz" > .local/stun-turn-release.tar
tar -rf .local/stun-turn-release.tar bin/stun-turn bin/omnilink
gzip -f .local/stun-turn-release.tar
sha256sum .local/stun-turn-release.tar.gz
```

当前构建脚本默认生成 **Linux amd64 / x86_64**，支持 `GOOS` / `GOARCH`。用服务器的 `uname -m` 确认：`x86_64` 使用默认包；`aarch64` 先执行以下命令，再从 `make package` 开始打包，为不同架构分别保留安装包：

```bash
GOARCH=arm64 bash scripts/build.sh
```

安装包包含源码、部署文件和二进制，明确排除本地凭据、Go 工具链、Git 数据。用 SCP 或你自己的文件传输方式，把对应架构的包分别放到两端的 `/tmp/stun-turn-release.tar.gz`。例如，在开发机执行，替换 SSH 用户和地址：

```bash
scp .local/stun-turn-release.tar.gz 公网用户@公网服务器:/tmp/stun-turn-release.tar.gz
scp .local/stun-turn-release.tar.gz 内网用户@内网服务器:/tmp/stun-turn-release.tar.gz
```

接下来各个服务器代码块都在该机器上执行。安装命令使用 `sudo -i` 进入的 root shell；每次重新连接都要重新进入 root shell。

## 3. 两端分别完成基础准备

先在**公网端**执行：

```bash
sudo -i
apt-get update
apt-get install -y --no-install-recommends \
  python3 sudo wireguard-tools nginx certbot openssl dnsutils ca-certificates
```

再在**内网端**执行：

```bash
sudo -i
apt-get update
apt-get install -y --no-install-recommends python3 wireguard-tools ca-certificates
```

以下代码在**两端各执行一次**：

```bash
set -e
if ! id stunturn >/dev/null 2>&1; then
  useradd --system --home-dir /var/lib/stun-turn --shell /usr/sbin/nologin stunturn
fi
install -d -m 755 /opt/stun-turn/bin /opt/stun-turn/src /usr/local/libexec
install -d -m 750 -o root -g stunturn /etc/stun-turn
install -d -m 700 -o stunturn -g stunturn /var/lib/stun-turn
install -d -m 700 /etc/wireguard
tar xzf /tmp/stun-turn-release.tar.gz --no-same-owner -C /opt/stun-turn/src
chown -R root:root /opt/stun-turn/src
chmod -R go-w /opt/stun-turn/src
install -m 755 /opt/stun-turn/src/bin/stun-turn /opt/stun-turn/bin/stun-turn
/opt/stun-turn/bin/stun-turn -version
if [ ! -s /etc/wireguard/st0.key ]; then
  (umask 077; wg genkey > /etc/wireguard/st0.key)
fi
wg pubkey < /etc/wireguard/st0.key
```

最后输出的是该机器的 **WireGuard 公钥**。记下内网端的公钥，下一步要填到公网端。私钥始终留在各自的 `/etc/wireguard/st0.key`，不要复制私钥到另一端。

## 4. 公网端生成配置和客户端接入文件

在公网端 root shell 执行下面代码。**先填写 `PUBLIC_IP`、`GATEWAY_IP`、`AGENT_IP` 和 `AGENT_PUBLIC_KEY`**。前者是公网对外 IP，中间两项是自己规划的隧道私有 IPv4，最后一项填第 3 步内网机器输出的公钥。三个 IP 占位符都必须替换；本机回环绑定通过 `localhost` 解析获得，无需填写环境地址。

这是首次初始化步骤。已有配置时会拒绝覆盖，避免重置密码和节点凭据。

```bash
python3 - <<'PY'
import base64
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess

PUBLIC_IP = "替换成你的公网IPv4"
AGENT_PUBLIC_KEY = "替换成内网端的WireGuard公钥"
GATEWAY_IP = "替换为公网端隧道IPv4"
AGENT_IP = "替换为内网端隧道IPv4"
NODE_ID = "internal-node"
WG_PORT = 51820

ipaddress.IPv4Address(PUBLIC_IP)
assert re.fullmatch(r"[a-z][a-z0-9-]{0,62}", NODE_ID), "节点 ID 格式错误"
assert len(base64.b64decode(AGENT_PUBLIC_KEY, validate=True)) == 32, "公钥格式错误"
assert GATEWAY_IP != AGENT_IP
assert all(ipaddress.IPv4Address(ip).is_private for ip in (GATEWAY_IP, AGENT_IP))
loopback_ip = socket.gethostbyname("localhost")
assert ipaddress.IPv4Address(loopback_ip).is_loopback, "localhost 必须解析到回环地址"
for filename in ("/etc/stun-turn/gateway.json", "/etc/wireguard/st0.conf",
                 "/root/stun-turn-agent-join.json", "/root/stun-turn-console-login.txt"):
    assert not Path(filename).exists(), f"已存在，停止首次初始化：{filename}"

os.umask(0o077)
token = secrets.token_urlsafe(32)
password = secrets.token_urlsafe(24)
salt = secrets.token_hex(16)
private_key = Path("/etc/wireguard/st0.key").read_text().strip()
public_key = subprocess.check_output(["wg", "pubkey"], input=(private_key + "\n").encode()).decode().strip()
config = {
    "public_listen": loopback_ip + ":8080", "ip_listen": loopback_ip + ":8081",
    "console_listen": loopback_ip + ":9090", "control_listen": GATEWAY_IP + ":9080",
    "lease_seconds": 30, "admin_token": secrets.token_urlsafe(32),
    "state_path": "/var/lib/stun-turn/state.json", "public_ip": PUBLIC_IP,
    "password_salt": salt,
    "password_hash": hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 210000).hex(),
    "certificate_helper": "/usr/local/libexec/stun-turn-cert",
    "dns_jobs_path": "/var/lib/stun-turn-dns-jobs",
    "nodes": {NODE_ID: {"token": token, "agent_url": "http://" + AGENT_IP + ":9081"}},
}
p = Path("/etc/stun-turn/gateway.json")
p.write_text(json.dumps(config, indent=2) + "\n")
shutil.chown(p, user="root", group="stunturn")
p.chmod(0o640)
Path("/etc/wireguard/st0.conf").write_text(
    f"[Interface]\nAddress = {GATEWAY_IP}/32\nListenPort = {WG_PORT}\n"
    f"PrivateKey = {private_key}\nMTU = 1380\n\n[Peer]\n"
    f"PublicKey = {AGENT_PUBLIC_KEY}\nAllowedIPs = {AGENT_IP}/32\n")
join = {"public_ip": PUBLIC_IP, "wireguard_port": WG_PORT,
        "gateway_ip": GATEWAY_IP, "gateway_public_key": public_key,
        "agent_ip": AGENT_IP, "node_id": NODE_ID, "token": token}
Path("/root/stun-turn-agent-join.json").write_text(json.dumps(join, indent=2) + "\n")
Path("/root/stun-turn-console-login.txt").write_text(
    f"控制台：https://{PUBLIC_IP}:8443\n用户名：admin\n密码：{password}\n")
print("配置已生成；接入文件和登录信息保存在 /root/，没有输出密钥或密码。")
PY
```

公网机器尚未安装 Agent 时，先启动 Gateway 也没有问题，面板会显示节点离线。

## 5. 公网端安装控制台、代理和证书组件

在公网端 root shell 执行：

```bash
set -e
cd /opt/stun-turn/src
install -m 644 deploy/systemd/stun-turn-gateway.service /etc/systemd/system/
install -m 755 deploy/certificates/certificate-helper.py /usr/local/libexec/stun-turn-cert
install -m 755 deploy/certificates/stun_turn_dns.py /usr/local/libexec/stun_turn_dns.py
install -d -m 700 /etc/stun-turn/dns-credentials /var/lib/letsencrypt/stun-turn-dns-records
install -d -m 750 -o root -g stunturn /var/lib/stun-turn-dns-jobs
install -d -m 755 /var/lib/stun-turn/acme \
  /var/lib/stun-turn/acme/.well-known \
  /var/lib/stun-turn/acme/.well-known/acme-challenge \
  /etc/letsencrypt/renewal-hooks/deploy
chmod 711 /var/lib/stun-turn
printf '%s\n' 'stunturn ALL=(root) NOPASSWD: /usr/local/libexec/stun-turn-cert' \
  > /etc/sudoers.d/stun-turn-cert
chmod 440 /etc/sudoers.d/stun-turn-cert
visudo -cf /etc/sudoers.d/stun-turn-cert

public_ip=$(python3 -c 'import json; print(json.load(open("/etc/stun-turn/gateway.json"))["public_ip"])')
openssl req -x509 -newkey rsa:2048 -noenc -days 365 \
  -subj "/CN=$public_ip" -addext "subjectAltName=IP:$public_ip" \
  -keyout /etc/stun-turn/console.key -out /etc/stun-turn/console.crt
chmod 600 /etc/stun-turn/console.key
chmod 644 /etc/stun-turn/console.crt
chmod 755 /etc/stun-turn

# 仅适用于新装 Nginx：保存发行版默认站点链接，避免 default_server 冲突。
if [ -L /etc/nginx/sites-enabled/default ]; then
  mv -n /etc/nginx/sites-enabled/default /etc/nginx/sites-available/stun-turn-original-default-link
fi
install -m 644 deploy/nginx/nginx.conf /etc/nginx/conf.d/stun-turn.conf
cat > /etc/letsencrypt/renewal-hooks/deploy/stun-turn-nginx <<'HOOK'
#!/bin/sh
/usr/sbin/nginx -t && /usr/bin/systemctl reload nginx
HOOK
chmod 755 /etc/letsencrypt/renewal-hooks/deploy/stun-turn-nginx

nginx -t
systemctl daemon-reload
systemctl enable --now wg-quick@st0
systemctl enable --now stun-turn-gateway nginx certbot.timer
systemctl reload nginx
systemctl is-active wg-quick@st0 stun-turn-gateway nginx
```

访问 `https://你的公网IP:8443`。查看 `/root/stun-turn-console-login.txt` 获取用户名和密码，仅在自己的可信终端查看，不粘贴到聊天或日志。

首次安装是 IP 自签名证书，先通过 SSH 核对指纹，再决定在浏览器中信任：

```bash
openssl x509 -in /etc/stun-turn/console.crt -noout -fingerprint -sha256
```

这个自签名证书有效期 365 天，不由 Certbot 自动续期。域名业务证书单独在控制台申请；阿里云 API DNS-01 可自动续期，手动 TXT 需要人工续期。Nginx 配置预先监听 `9443–9452`，只需在防火墙开放实际分配的端口；未分配端口不转发业务。

## 6. 把接入文件交给内网端

`/root/stun-turn-agent-join.json` 包含节点共享令牌，按密码文件保管。它不包含两端的 WireGuard 私钥。

可以通过你的加密文件传输工具，将它送到内网端 `/tmp/stun-turn-agent-join.json`。若开发机能 SSH 到两端，也可在**开发机**执行以下命令；替换用户和地址。输出被重定向到私有文件，不显示令牌：

```bash
cd /path/to/stun_turn
umask 077
ssh 公网用户@公网服务器 'sudo cat /root/stun-turn-agent-join.json' > .local/agent-join.json
chmod 600 .local/agent-join.json
scp .local/agent-join.json 内网用户@内网服务器:/tmp/stun-turn-agent-join.json
```

这条 SSH 命令要求远端用户能非交互执行 sudo。若需要输入 sudo 密码，改用你自己的安全文件传输方式。两端不在同一网络时，也可分别传输安装包和接入文件，不要求两端直接 SSH。

## 7. 内网端安装并启动 Agent

在内网端 root shell 执行。第 3 步生成的内网公钥必须与第 4 步填写的一致。

```bash
set -e
install -m 600 /tmp/stun-turn-agent-join.json /root/stun-turn-agent-join.json
python3 - <<'PY'
import json
import os
from pathlib import Path
import shutil

for filename in ("/etc/stun-turn/agent.json", "/etc/wireguard/st0.conf"):
    assert not Path(filename).exists(), f"已存在，停止首次初始化：{filename}"
os.umask(0o077)
j = json.loads(Path("/root/stun-turn-agent-join.json").read_text())
private_key = Path("/etc/wireguard/st0.key").read_text().strip()
Path("/etc/wireguard/st0.conf").write_text(
    f"[Interface]\nAddress = {j['agent_ip']}/32\nPrivateKey = {private_key}\nMTU = 1380\n\n"
    f"[Peer]\nPublicKey = {j['gateway_public_key']}\n"
    f"Endpoint = {j['public_ip']}:{j['wireguard_port']}\n"
    f"AllowedIPs = {j['gateway_ip']}/32\nPersistentKeepalive = 25\n")
config = {"node_id": j["node_id"], "node_name": j["node_id"],
          "listen": j["agent_ip"] + ":9081", "token": j["token"],
          "heartbeat_seconds": 10, "gateways": [{"url": "http://" + j["gateway_ip"] + ":9080"}]}
p = Path("/etc/stun-turn/agent.json")
p.write_text(json.dumps(config, indent=2) + "\n")
shutil.chown(p, user="root", group="stunturn")
p.chmod(0o640)
print("Agent 配置已生成。")
PY
install -m 644 /opt/stun-turn/src/deploy/systemd/stun-turn-agent.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now wg-quick@st0
systemctl enable --now stun-turn-agent
systemctl is-active wg-quick@st0 stun-turn-agent
journalctl -u stun-turn-agent -n 30 --no-pager
```

成功时日志出现 `gateway registered`，控制台约十秒内显示节点在线。内网不需要安装 Nginx、Certbot，不需要开启业务监听端口到公网。

确认安装完成后，删除两端临时传输位置 `/tmp/` 下的接入文件，并将 `/root/` 和开发机 `.local/` 下的副本放入你的私密备份管理；不要上传 Git。

## 8. 分层检查，然后才配置业务

1. **隧道**：两端执行 `wg show st0 latest-handshakes`、`wg show st0 transfer`。握手时间为 `0` 表示尚未完成握手；检查公网 IP、UDP、两端公钥和已有路由冲突。
2. **Agent 注册**：内网执行 `journalctl -u stun-turn-agent -n 50 --no-pager`；公网执行 `journalctl -u stun-turn-gateway -n 50 --no-pager`。隧道已通但节点离线时，检查节点 ID、共享 token、`9080/9081` 监听地址以及隧道接口防火墙。
3. **实际业务**：在运行 Agent 的机器执行 `curl -v --connect-timeout 5 http://业务IP:端口/`。这一步不通，先处理局域网互通、业务监听或业务主机防火墙。
4. **面板配置**：在「反向代理」选择该节点，填写上一步成功的目标 URL，健康检查选返回 `200–399` 的路径。Vite 服务通常关闭「保留原始 Host」。目标目前只支持私有/回环 IP 的 HTTP(S) 地址。
5. **公网访问**：选域名，或选择 IP 入口 `9443`，也可为唯一一条规则启用 IP 标准 `443`。确认对应端口已放行，再访问浏览器入口。安装后没有规则，业务端口返回未匹配/404 是预期行为。

**目标地址从 Agent 的视角填写。** 回环 IP 表示 Agent 所在的网络环境；业务不在同一机器就填业务的局域网 IP。Agent 不会自动发现或打通其他 VLAN，也不会让公网服务器直接访问整个内网。

HTTPS 后端需要可信证书及匹配目标 IP 的 SAN。若使用自己的 LAN CA，在 **Agent 机器**安装经过核对的 CA 公共证书，然后重启 Agent：

```bash
# 将你自己的 CA 公共证书先放在 /tmp/your-lan-ca.crt；不是服务器私钥。
install -m 644 /tmp/your-lan-ca.crt /usr/local/share/ca-certificates/your-lan-ca.crt
update-ca-certificates
systemctl restart stun-turn-agent
```

不要用关闭 TLS 校验代替安装可信 CA。`no route to host`、连接超时属于网络问题，安装 CA 不能解决。

## 9. 换网络、迁移机器和新增节点

### 只换内网网络

公网 IP 没变，内网机器也没换：通常不改 WireGuard 和 Agent 配置。保证它仍能向公网 UDP `51820` 建联；在控制台把业务目标改成新网络实际可达的地址。内网 SSH IP 不写在 Agent 配置里，不会因为 SSH 地址变化而失效。

### 内网 Agent 换到另一台机器

建议新机器使用新的节点 ID、WireGuard 地址、独立 token 和独立密钥，新增后端验证成功，再停用旧节点。新增时需要管理员在公网配置中授权，目前不支持在面板动态注册节点：

- 公网 `/etc/wireguard/st0.conf` 增加一个 `[Peer]`，填写新 Agent 公钥和唯一的 `/32` 地址。
- 公网 `/etc/stun-turn/gateway.json` 的 `nodes` 增加该 ID，配置独立随机 token 和 `http://新隧道IP:9081`。新 token 可在可信终端用 `python3 -c 'import secrets; print(secrets.token_urlsafe(32))'` 生成。
- 新 Agent 的 `node_id`、`token`、`listen` 与上述授权一致，`gateways` 仍指向公网隧道地址。
- 公网执行 `systemctl restart wg-quick@st0 stun-turn-gateway`，新客户端按第 7 步启动。公网重启 WireGuard 会短暂影响已有节点，安排好时间。

若必须沿用原节点 ID：先停止旧 Agent 和旧隧道；保留原 token 和隧道 IP，但把公网 `[Peer]` 的公钥换成新机器公钥。两台机器不要同时使用同一身份。不要重新运行第 4 步重置整个公网配置。

### 公网端换服务器

重新独立安装会得到一套空控制台；要保留原规则和证书，先对旧公网节点做私密备份：

- `/var/lib/stun-turn/state.json`：规则、证书任务信息、事件等，复制时先停止 `stun-turn-gateway`，避免复制到一半的状态。
- `/etc/stun-turn/`：节点授权、密码哈希、IP 证书及 DNS API 凭据。
- `/etc/wireguard/`：隧道配置和私钥，仅用于明确的身份迁移，不要让新旧服务器同时使用同一私钥。
- `/etc/letsencrypt/`：ACME 账户、域名证书和续期配置，完整保留符号链接。
- `/etc/nginx/conf.d/stun-turn*.conf`、`/etc/letsencrypt/renewal-hooks/deploy/stun-turn-nginx`：代理和续期重载配置。

在新机器安装依赖和程序后，恢复数据及原来的所有权/权限，尤其状态文件 `stunturn:stunturn`、DNS 凭据 root `0600`、任务目录 root:stunturn `0750`。恢复路径不运行第 4 步首次初始化。确认 `nginx -t` 通过再启动。

公网 IP 改了，还需要更新 Gateway 的 `public_ip`、各 Agent 的 WireGuard `Endpoint`、域名 DNS 和新云安全组；重新生成带新 IP SAN 的控制台证书并重载 Nginx。若隧道地址和公钥不变，Agent 的 `gateways` 不用改。若公钥也变了，则每个 Agent 的 `[Peer] PublicKey` 一起更新。修改 Agent 的 WireGuard 配置后执行 `systemctl restart wg-quick@st0 stun-turn-agent`。

### 后续只更新程序

在工作区重新构建打包，把包送到对应机器。两端可分别更新；涉及协议变更时需按变更要求配套更新。保留 `/etc/` 和 `/var/lib/`，不要重复首次配置生成步骤。在目标机器 root shell 执行：

```bash
# 安装包须与该机器架构匹配。
tar xzf /tmp/stun-turn-release.tar.gz --no-same-owner -C /opt/stun-turn/src
chown -R root:root /opt/stun-turn/src
chmod -R go-w /opt/stun-turn/src
install -m 755 /opt/stun-turn/src/bin/stun-turn /opt/stun-turn/bin/stun-turn.new
mv /opt/stun-turn/bin/stun-turn.new /opt/stun-turn/bin/stun-turn
# 公网机器执行下面这一条；更新会中断已有代理连接。
systemctl restart stun-turn-gateway
# 内网机器则执行 systemctl restart stun-turn-agent
/opt/stun-turn/bin/stun-turn -version
```

这是仅更新二进制的流程。若改动涉及 systemd、Nginx 或证书辅助脚本，也需要安装对应文件并完成相应校验/重载；正在申请证书时先等待任务结束。

## 10. 当前能力范围

支持 HTTP/HTTPS 反向代理、WebSocket、节点选择、多个业务后端负载均衡、域名和 IP 入口。内网 Agent 可访问多个局域网服务，不需要一个服务装一个 Agent。

本教程部署的正式链路尚未接入 STUN/ICE 打洞、TURN 中继或 UDP 阻断回退；独立实验的结果和复现方式见 [ICE / STUN / TURN 技术验证](../validation/ice-turn-validation.md)。目前也没有通用 TCP/UDP 端口映射及跨公网 Gateway 的控制台/证书/规则自动同步。Agent 配置多个 Gateway 只是多端注册能力，不能直接等同于公网入口自动故障转移。
