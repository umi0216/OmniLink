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

A 在「提供服务」发布网络出口，选择 TCP/UDP、IPv4 能力并授权给 B；B 在「使用服务」创建 IP 包接入，预览后启用。当前步骤见[服务发布与接入](resource-services.md)。这与 Proxy 接入使用相同的服务和授权模型。

只有包入口建立后，才可通过下面的兼容工具显式接入宿主 TUN。包入口本身不会修改路由。本工具的面板管理后续与路由表、防火墙、PBR 一起建设。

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

## 控制面与部署拓扑

schema v2 支持单机和可选 Raft，投票身份与 Controller、Coordinator、Gateway、Relay 等角色独立。协调入口 Active-Active，不因 Leader 改变而停用网络能力；失去多数派拒绝权威写入，业务在有效授权缓存范围内继续，到期关闭。

成员通过受支持的加入、追赶、提升、移除和端点更新 API 管理，不能覆盖配置重新初始化集群。当前配置与升级步骤见[控制面 v2](control-plane-v2.md)，测试范围见[运行时验收](../validation/control-runtime.md)。

控制权切换不会自动迁移公网 IP、TLS 私钥、文件或已有业务会话。证书按显式所属节点执行；入口故障转移与控制面故障转移分别设计。旧 schema v1 仅作兼容，不具有全部 v2 保证。
