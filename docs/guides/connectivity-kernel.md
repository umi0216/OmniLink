# 连接内核：WireGuard、ICE/TURN 与 HTTPS 业务路径

本功能面向通过入网码加入的 `client` 节点。既有静态 WireGuard `agent` 保持兼容。总体演进方向见 [统一连接平台设计](../architecture/connectivity-platform.md)。

## 真实业务链路

```text
公网 HTTP(S) / WebSocket 入口
    → Gateway 选择已验证路径
    → yamux 业务流 → 用户态 TCP/IP → WireGuard 加密数据报
    → ICE 选中的直连或 TURN 中继
    → 内网节点解密 → 内网 HTTP(S) 服务

自动模式的备用路径：Gateway → WSS / yamux → 内网节点
```

注册、信令、心跳使用固定入口证书的 HTTPS。节点身份验证通过后才协商 ICE 凭据和临时 WireGuard 公钥；私钥不出设备。WireGuard 加密保护 Gateway 到节点的业务，中继只转发密文。公网 HTTP 反代本身仍在 Gateway 终止，不宣称浏览器到后端全链路不可见。

内核使用独立用户态 IP 栈，当前只给本程序的复用业务通道使用。内层 MTU 为 1200，给 WireGuard 及外层 IPv6/UDP 留出空间。它不创建宿主虚拟网卡，不添加宿主路由，不桥接物理 LAN，也不是已经完成的通用 Mesh VPN。

## 连接策略

公网「接入节点 → 详情」可以查看实际连接、候选类型、中继承载、链路字节数及路径错误，选择并保存策略。

| 策略 | 行为 |
| --- | --- |
| 自动 `auto` | HTTPS 始终保留；验证成功的新业务优先使用 WireGuard/ICE，路径失败时新连接可回退 HTTPS |
| 仅 HTTPS `https` | 不协商加速路径，业务使用现有 WSS 反向通道 |
| 仅直连 `direct` | WireGuard + ICE host/srflx；禁止 TURN 和 HTTPS 业务回退 |
| TURN UDP `turn-udp` | 两端仅使用 TURN UDP relay 候选，WireGuard 加密，禁止 HTTPS 业务回退 |
| TURN TCP `turn-tcp` | 两端到 TURN 使用 TCP，业务仍由 WireGuard 加密 |
| TURN TLS `turn-tls` | 两端到 TURN 使用验证证书的 TLS，业务仍由 WireGuard 加密 |

保存策略会重建节点连接，已有长连接可能中断。强制模式保留 HTTPS 控制通道，但不允许业务偷偷使用该备用通道；没有选中所需路径时业务可能返回 502/503。控制通道在线与业务路径可用是两个状态。

自动模式当前按可用性选择已验证路径，不是按带宽、成本和丢包评分的完整调度器。存量 HTTP 连接池在路径变化时清理空闲连接，正在进行的连接不自动搬迁，也不重放写请求。

## 在当前实验设备启用

先完成公网与内网安装、节点注册及经过认证的 TURN 配置。已有独立实验环境可复用自己的 TURN 服务。开发机真实清单仍存放在忽略目录，执行：

```sh
python3 scripts/deployment/deploy_connectivity.py \
  --inventory .local/current-inventory.json \
  --client-inventory .local/current-lab/client-inventory.json
```

脚本核对当前部署保护策略，只更新指定公网与内网设备；保存旧二进制和初始配置用于回滚，同步工作区源码和新二进制，核对 SHA-256。保留已注册身份、已有规则以及与本项目无关的程序，不修改防火墙或路由。

公网需存在 `ice_inventory` 对应的有效 TURN 密钥和公共证书。脚本将 TURN REST 密钥放入仅服务账户可读的文件；客户端仅收到十分钟有效的临时凭据。TLS 信任通过服务专用 CA 文件配置，包含系统根与实验公共证书，不关闭 TLS 校验。证书到期/更新后须更新该信任文件并重启相应服务。

## 手动配置

公网 `gateway.json` 可增加以下配置，将占位名称替换为自己的公网地址：

```json
{
  "connectivity": {
    "enabled": true,
    "urls": [
      "stun:公网服务器:3478",
      "turn:公网服务器:3478?transport=udp",
      "turn:公网服务器:3478?transport=tcp",
      "turns:公网服务器:5349?transport=tcp"
    ],
    "turn_secret_file": "/etc/stun-turn/connectivity-turn-secret",
    "interface": "公网网卡名称",
    "port_min": 49210,
    "port_max": 49249
  }
}
```

`interface` 可留空；公网多网卡时建议选择对外网卡。以上片段合并进原配置，不能覆盖原有身份和监听配置。默认 `enabled=false`，旧配置不会被自动改动。

| 端口 | 用途 |
| --- | --- |
| TCP 8443 | 控制台、注册、信令、HTTPS 备用业务通道 |
| UDP 49210–49249 | 本方案主程序的公网 ICE 候选池 |
| UDP/TCP 3478 | STUN/TURN |
| TCP 5349 | TURN TLS |
| TURN 自身配置的 UDP 中继端口池 | relay 分配；与主程序候选池不同 |

内网主动出站；具体网络放行由管理员配置。TURN TCP/TLS 是端点到中继的承载，中继侧仍使用 UDP。支持这些模式并不等于任意受限网络都可达。入口已有其他程序占用标准端口时须独立规划，脚本不抢占现有监听。

## 验证标准与限制

本地集成测试覆盖真实 TLS 注册、WireGuard/ICE 业务通道、512 KiB 内容一致性、WebSocket、HTTPS 回退、强制模式禁止回退、认证与 CSRF；WireGuard 适配测试限制外层数据报大小。以 `go test -race ./...` 执行。

设备验收逐模式检查真实 HTTP 上传/下载、流式响应、WebSocket、选中候选类型和加密链路计数。私有报告保存在当前设备清单的私有目录中，验收临时代理与服务在完成后删除。需要将结果与版本对应核对，不能仅根据节点在线判断业务测试通过。

一期边界：

- 新业务选路与自动重连已接入；存量 TCP/WebSocket 无损迁移尚未实现。
- 每入口最多同时协商/保持 16 条加速路径；TURN 端口池与配额也会限制容量，超限时自动模式保留 HTTPS。
- TURN 凭据有时限；长时间会话在中继续租失败时可能重建，不能用短时验收宣称长期无中断。
- 本文描述 Gateway 到节点的路径，公网反代始终消耗入口带宽。已授权的节点间 TCP 互访也已接入相同连接内核，详见[服务互访](peer-services.md)；完整 Mesh 和站点互联未实现。
- 固定 TCP 服务、统一资源授权与控制面 v2 已接入。通用 UDP 端口发布、TAP/MAC 学习、IPv6 虚拟地址未实现；TUN 命令行与系统管理边界见[当前能力](capabilities.md)。
- 实际阻断 UDP、长时间浸泡、低带宽压测、多个中继同时故障等需单独记录，不由强制 TURN 模式推断已验证。

停用加速功能可把节点改为「仅 HTTPS」，或将公网 `connectivity.enabled` 改为 `false` 后重启相应服务。节点身份与服务声明保留。策略变更可能重建通道，已有业务连接可能中断。

升级回退必须核对状态格式。已启用 schema v2 和独立资源状态的环境，不可直接换回旧二进制、覆盖旧配置或恢复旧 Raft 快照；优先使用兼容当前格式的前向修复。版本门槛和恢复边界见[独立资源验收](../validation/egress-resources.md)。
