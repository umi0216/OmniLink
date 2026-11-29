# OmniLink：统一节点、节点反代与控制面集群

产品最终名称为 **OmniLink**。`scripts/build.sh` 生成 `bin/omnilink`，同时保留相同内容的 `bin/stun-turn`。历史配置路径、systemd 单元名、JSON 字段和 Go 模块名继续兼容，已有设备无需因改名重新注册。

## 任意节点托管反向代理

在控制台「节点反代」选择托管节点，或进入该节点的本地面板：

1. 在提供方声明固定 TCP 服务，并授权托管节点访问；本机服务可以直接使用。
2. 新增入口，设置明确的监听 IP 与 1024–65535 端口。监听 `127.0.0.1` 仅限本机；监听 `0.0.0.0` 接受该节点可达网络的请求。端口由设备管理员放行。
3. 设置可选域名与路径，例如 `app.example.com`、`/erp`。勾选移除前缀后，`/erp/users` 转到后端 `/users`。前端应用仍需正确配置资源 base、前端路由及 WebSocket URL。
4. 添加一个或多个已授权后端，设置 HTTP/HTTPS 和权重。健康检查请求后端 `/`，失败后暂停选取。
5. HTTPS 入口使用托管节点面板的证书；证书必须覆盖入口域名/IP，并由客户端信任。后端 HTTPS 严格验证证书，可指定证书名称。

支持 HTTP 流式传输与 WebSocket 升级。配置写入托管节点自己的状态文件；中央面板通过已认证管理通道操作。节点重启会恢复入口；端口冲突会显示错误并重试，本地管理面板仍可用于修复。撤销授权、停用或删除入口后，相应连接会关闭。

入口配置和 TLS 私钥属于托管设备，不会因另一个协调节点接管而自动在新设备上开放相同端口。公网流量入口的 DNS/VIP 切换需要单独配置。

## 整机出口：Linux IPv4 TCP/UDP

提供方声明「整机 IPv4 TCP/UDP 出口」，公网目标填写 `*`。允许端口可列举，留空允许全部 TCP/UDP 端口。私有、回环、链路本地和保留目标仍被出口端拒绝。

在「节点互访」选择该出口，指定访问节点与本地入口（例如 `127.0.0.1:18090`），协议选择「整机 IPv4 TCP/UDP」。传输仍使用 WireGuard 加密，并按授权策略通过 ICE 直连、TURN 或 HTTPS 中继。路径变化需要重连，现有连接不会无缝迁移。

设备管理员再配置本机路由；远程授权本身不会修改设备默认路由：

```bash
# 先查看计划；示例地址应替换为实际目标网段
python3 scripts/runtime/whole_exit.py plan \
  --cidr 203.0.113.0/24 --endpoint 127.0.0.1:18090

# 目标确认后运行；二进制路径可通过 --binary 指定
sudo python3 scripts/runtime/whole_exit.py run \
  --user omnilink --binary /opt/omnilink/bin/omnilink \
  --cidr 203.0.113.0/24 --endpoint 127.0.0.1:18090
```

上述示例地址属于文档保留网段，真实出口不会访问它；请替换为实际公网目标网段。服务账号要使用安装时实际创建的普通账号。

默认出口示例：

```bash
sudo python3 scripts/runtime/whole_exit.py run \
  --user omnilink --binary /opt/omnilink/bin/omnilink \
  --default --endpoint 127.0.0.1:18090 \
  --bypass 管理端公网地址/32 --bypass 协调节点公网地址/32 \
  --ssh-port SSH监听端口
```

`--bypass` 与 `--ssh-port` 可重复。默认模式必须显式保留管理地址和 SSH 监听端口。已有局域网和更具体的静态路由保持原路径；OmniLink 服务账号自身绕过出口，防止连接套回自身。此模式接管普通应用的默认公网 IPv4 流量，不表示强制接管已有特定路由或服务账号自身流量。

脚本只创建独占 TUN、路由表和策略路由，不修改防火墙、转发 sysctl 或系统 DNS 配置。核心进程仍以普通服务账号运行。程序退出或失联期间，所选路由保留并丢弃流量，避免退回原公网出口；正常停止 supervisor 后恢复原路由。supervisor 被强制杀死后，确认它不再运行，再执行 `sudo python3 scripts/runtime/whole_exit.py recover` 清理本次记录的规则。

这是显式启动的临时配置，重启设备后不会自动启用。不要把它当作永久强制断网策略。支持 IPv4 TCP、UDP 和通过 UDP/TCP 的 DNS；不转发 ICMP、IPv6 或 IP 分片。默认模式阻断 IPv6 默认路由，特定 IPv6 路由和服务账号的 IPv6 保持原样。需要跨平台、完整 IP 协议和持久化启动策略时，应继续扩展，不能把本版当成完整 VPN 协议覆盖。

## 三投票节点控制面

本节保留 **schema v1 历史部署说明**，其中跟随 Leader、固定证书执行位置和静态成员配置描述仅适用于旧模式。schema v2 已接入独立角色、动态成员管理、Active-Active 和显式证书归属，当前使用方式见[控制面 v2 指南](control-plane-v2.md)，状态与验收见[统一总方案](../architecture/control-data-separation.md)。下列示例不是新版部署建议。

使用 HashiCorp Raft 复制入网码、节点身份、互访授权、代理元数据和审计记录。三台设备各保存自己的 Raft 日志与快照，至少两票在线才能提交配置。两台可托管协调控制台，第三台可以仅投票，并主动向两个有地址的节点建立独立 WSS 通道；该通道不依赖业务连接或当前主节点。

在 `-role node` 的配置中加入 `cluster`：

```json
{
  "schema_version": 1,
  "local_config": "/etc/omnilink/local.json",
  "coordinator_config": "/etc/omnilink/coordinator.json",
  "coordinator_tls_listen": "0.0.0.0:8443",
  "cluster": {
    "id": "coordinator-a",
    "network": "replace-with-a-unique-network-id",
    "directory": "/var/lib/omnilink/raft",
    "bootstrap": true,
    "peers": [
      {"id":"coordinator-a","url":"https://node-a.example.com:18443","pin":"SHA256_OF_NODE_CERTIFICATE","public_key":"BASE64URL_ED25519_PUBLIC_KEY","control_url":"https://node-a.example.com:8443","control_pin":"SHA256_OF_CONTROL_CERTIFICATE"},
      {"id":"coordinator-b","url":"https://node-b.example.com:18443","pin":"SHA256_OF_NODE_CERTIFICATE","public_key":"BASE64URL_ED25519_PUBLIC_KEY","control_url":"https://node-b.example.com:8443","control_pin":"SHA256_OF_CONTROL_CERTIFICATE"},
      {"id":"witness","public_key":"BASE64URL_ED25519_PUBLIC_KEY"}
    ]
  }
}
```

每台修改自己的 `id` 和目录。只有首次建立集群的一个协调节点设置 `bootstrap: true`。投票见证不配置 `coordinator_config` 或 `coordinator_tls_listen`。公钥取自本机持久节点 Ed25519 身份，证书 pin 为 DER 证书的 SHA-256 十六进制值；不要把私钥当作公钥复制。三个节点的成员列表和 network ID 必须一致，时钟需同步。已有单机迁移时先备份，将一致的初始控制状态安全复制到新副本，再启动集群，保留节点原身份。

`coordinator_tls_listen` 可选：使用本节点面板证书直接提供 HTTPS 控制台；已有 Nginx TLS 入口的节点不需要配置它。所有成员、pin 和管理员账号配置当前由部署配置维护，不支持面板动态增删投票成员。

普通节点通过已固定证书的协调入口学习其他入口与主节点，保存后自动故障转移。浏览器可以打开任一协调控制台，在「控制面集群」查看主节点并前往该地址；浏览器登录会话不跨设备复制。主节点故障后业务连接会重建，不保证现有 TCP 会话连续。

证书私钥、DNS API 凭据、文件收发目录与正在运行的 Shell 会话不通过 Raft 复制。证书操作固定在成员列表中的首个协调节点，该节点还需处于主节点状态；可以在集群页转移领导权。节点反代继续使用托管设备自己的证书。这是控制面配置高可用，不是公网 IP、TLS 私钥或文件存储的自动迁移。

参考：[Raft 实现](https://pkg.go.dev/github.com/hashicorp/raft)、[Linux TUN/TAP](https://docs.kernel.org/networking/tuntap.html)。
