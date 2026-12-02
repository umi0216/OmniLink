# 从面板加入内网节点

当前版本支持公网面板生成入网码，内网面板填写公网地址、节点名称和入网码注册加入。新节点通过主动发起的 HTTPS 长连接转发业务，不需要内网公网 IP、端口映射或手工配置 WireGuard。原有静态 WireGuard 节点保持兼容。

## 在已部署的两端操作

1. 打开 `https://公网服务器:8443`，登录后进入「接入节点」，点击「生成入网码」。复制弹窗中的公网面板地址和入网码。
2. 打开内网设备的 `https://内网服务器:18443`，使用该设备独立的面板账号登录。
3. 在「加入集群」填写刚才的公网面板地址、节点名称和入网码，点击「注册并加入集群」。地址必须使用 HTTPS，并保留控制台端口，不添加路径。
4. 等待内网面板显示「已连接」，公网面板中对应节点也会显示在线，连接方式为「HTTPS」。
5. 在公网「反向代理」创建规则，选择该节点，填写从该节点能访问的业务地址，例如 `http://内网业务IP:业务端口/`；需要 IP 入口时选择空闲业务端口并按自己的规则放行。

内网设备只负责访问业务目标，不需要每个业务分别安装客户端。健康检查、负载均衡、HTTP、HTTPS 后端和 WebSocket 转发沿用公网代理规则。目标仍要求使用私有或回环 IP，HTTPS 后端需要可信证书与匹配的证书名称。

公网生成的入网码十分钟内有效，授权一台设备加入；码中的入口证书指纹用于校验公网身份。码的明文不保存在公网状态文件，持久化的是摘要和使用状态。节点生成独立设备密钥，注册响应丢失时允许同一设备凭身份签名重试，其他设备无法重复兑换已使用的码。

## 登录信息与跨网络访问

当前工作区的部署凭据保存在私有目录，均不进入源码包：

- 公网面板：`.local/current-lab/console-login.txt`。
- 内网面板：`.local/current-lab/client/panel-login.txt`。
- 内网面板公共证书：`.local/current-lab/client/panel.crt`。

初次访问实验面板使用自签名证书，先通过可信 SSH 通道核对证书指纹再信任。内网面板的 HTTPS 端口只需向你的管理网络放行，由管理员配置防火墙；本项目不修改规则。

如果本设备已经切换到另一个网络，不能直接访问原内网地址，可以通过已准备的 SSH 管理通道把面板转到本机端口。示例在项目根目录执行，要求此前已配置 `.local/ice-lab/roaming-ssh-config`：

```bash
ssh -F .local/ice-lab/roaming-ssh-config -N \
  -o ExitOnForwardFailure=yes -o ServerAliveInterval=15 -o ServerAliveCountMax=3 \
  -L localhost:18543:localhost:18443 ice-lab-internal-roaming
```

保持该命令运行，再打开 `https://localhost:18543`。关闭转发只会停止本机访问内网面板，不会停止内网客户端到公网入口的业务连接。

## 在另一台内网设备安装面板

以下部署方式适用于 Linux amd64、systemd 和非交互 SSH/sudo；构建在开发机完成，内网设备无需 Go。每台设备使用独立私有凭据目录。

```bash
# 在项目根目录执行，复制后修改 SSH 地址、面板端口和私有目录。
cp deploy/examples/client-inventory.example.json .local/client-inventory.json
chmod 600 .local/client-inventory.json
python3 scripts/deployment/deploy_client.py --inventory .local/client-inventory.json
```

脚本只部署内网面板和客户端，不自动注册节点、不创建业务规则。安装后由管理员在内网面板填写公网地址和入网码。设备已有客户端配置和身份时，后续更新保留它们。

| 内网位置 | 用途 |
| --- | --- |
| `/opt/stun-turn-client/bin/stun-turn` | 客户端二进制，与公网主程序来自同一份构建 |
| `/opt/stun-turn-client/src/` | 工作区源码副本 |
| `/etc/stun-turn-client/client.json` | 面板监听、密码哈希与证书路径 |
| `/etc/stun-turn-client/panel.crt`、`panel.key` | 内网面板 TLS 证书和私钥 |
| `/var/lib/stun-turn-client/client-state.json` | 设备私钥、节点身份、公网地址与独立接入令牌，权限为 `0600` |
| `stun-turn-client.service` | 开机启动、异常重启、出站建联与内网面板 |

不要把客户端状态文件复制给另一台机器，否则两台设备会使用同一身份并互相替换连接。新设备应各自初始化、各自使用一个入网码。

## 连接管理

- **重新连接：**在内网面板点击「重新连接」，保留节点身份并重新建立连接。网络中断或公网程序重启后，客户端也会自动重试。
- **清除本机接入信息：**断开当前连接并清除本机公网接入信息，保留设备密钥；公网节点记录与代理规则保留，节点显示离线。用新入网码重新加入同一公网入口时，会保留该设备原节点 ID 并轮换接入令牌。
- **移除公网节点：**先删除代理中引用该节点的后端，再从公网节点详情中移除。服务端会关闭连接并拒绝原令牌；内网端需重新注册才能恢复。
- **更换内网地址：**一般无需重新注册，确认仍能主动访问公网控制台 HTTPS 端口，并在公网更新业务目标地址。若内网面板 IP 改变，检查其自签名证书 SAN 并按新地址重新配置证书。

公网重启保留节点授权和代理配置；内网重启保留身份和公网地址。重连期间可能中断业务请求和 WebSocket，非幂等写请求不会自动重放。更换公网 TLS 证书会改变当前固定指纹，需要通过新入网码重新信任入口。

## 能力边界

新入网节点保留 HTTPS / WebSocket 反向通道。公网启用 [连接内核](connectivity-kernel.md) 后，可自动建立 WireGuard + ICE 直连或 TURN 中继业务路径，也可在节点详情强制选择。公网负责转发并消耗公网带宽。当前「集群」是同一公网控制台管理的节点集合，不包含多公网控制台状态同步、节点间通用 VPN 或跨公网自动故障转移。

实现依据：[coder/websocket](https://github.com/coder/websocket)、[yamux](https://github.com/hashicorp/yamux)。

内部 Raft 成员 ID 在首次 Shell 安装时自动生成，在「账号与节点」查看。设备入网与 Raft 成员准入分别授权：普通入网不创建 Controller，不增加投票成员；后续启用控制面时使用安装时生成的稳定 ID，见[首次安装](initial-setup.md#raft-成员-id)。
