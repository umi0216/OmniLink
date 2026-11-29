# 出口接入解耦：第二阶段

承接[基础改造](egress-foundation.md)与[统一方案](../architecture/egress-access-separation.md)。本文记录 E3 的接入适配与现有协议组合；后续 E4 已实现独立持久资源与迁移 API，见[独立资源验收](egress-resources.md)。Network Manager 系统执行器和 E5 界面/设备交付仍未完成。

## 本轮行为

A 保留一个服务 ID 和目标策略。B 可以建立多个接入入口，各自选择本地流量接入方式；不同入口继续引用 A 的同一服务，停止一个入口不删除 A 的服务，也不关闭另一个入口。

| A 的既有声明 | B 的接入 | 实际执行方式 |
| --- | --- | --- |
| `exit`：TCP | HTTP / SOCKS5 | B 解析代理请求，保留目标域名交给 A 解析与校验，通过既有目标流协议转发 |
| 同一个 `exit` | IPv4 TCP 包入口，供现有 TUN 客户端连接 | B 的用户态 TCP 栈把 IP/TCP 转为目标流请求，A 仍使用同一流执行器；不提供 UDP、IPv6 包、ICMP |
| `network-exit`：IPv4 TCP/UDP | HTTP / SOCKS5 | 使用同一个 A 服务的 TCP 能力；不因选择代理而获得 IPv6 或 SOCKS UDP |
| 同一个 `network-exit` | IPv4 TCP/UDP 包入口 | 沿用既有包承载与 A 的包执行器；仍明确标识适配而非原生 IP 路由 |

旧声明在内部归一为 `egress`；本轮没有自动合并已有 ID，也没有增加一种与它们并行的出口服务。磁盘仍保存旧声明格式，界面仍保留旧类型名称。

所有新组合均须显式提交协议、地址族和允许的适配器。TCP-only 出口不能接受请求 UDP 的配置。包流量不能证明原始域名，因此只有域名白名单的出口不会被规划为可用包入口；不存在通过反向解析补出授权的行为。当前包入口仍限定既有源地址 `198.18.88.2` 与 IPv4 格式，不接管宿主路由。

## 模块职责

- `internal/access`：HTTP/SOCKS5 解析、本机回环监听、入口调度。接入 Session 通过目标流拨号或包通道回调使用连接；不能自行创建系统 TUN、路由或授予出口权限。
- `internal/transport/ipstack`：从旧包执行器提取的 IPv4 用户态栈，可在 A 执行旧包出口，也可在 B 适配 TCP-only 包入口。它接受目标检查和拨号回调，不拥有策略、共识或系统网络配置。
- `internal/egress`：A 的出口请求处理与统一策略。服务策略、授权快照、协商协议/地址族范围同时生效，独立包执行器保留。
- `internal/connectivity/access_plan.go`：用服务能力与 B 的显式接入需求构造计划，再匹配双方认证的能力清单。`ipv4-tcp-to-target-stream-v1` 只适配本地数据，不引入新的远端通信协议。
- `internal/app/access.go`：组合现有身份、授权租约、资源预算、接入模块和 WireGuard 通道；新增只读计划 API。

原生 Packet/Frame 执行器无需经过用户态 TCP 栈。当前选择这一适配器是具体能力组合，不是所有后续协议的强制入口。Raft、ICE/TURN/HTTPS 和现有身份体系继续复用。

## API 与启用边界

沿用 `coordinator.resource_contracts` 的升级门槛。所有权威副本先升级，再统一启用；参与两端还必须报告 `access-bindings-v1` 与所选执行能力。缺失能力、未知组合或无显式适配同意时拒绝，不回退成旧规则。

`POST /api/peers/plan` 是已登录管理员的只读预览接口，沿用 Cookie/CSRF 保护；不会提交权威状态、启动监听或创建系统网卡。`POST /api/peers` 再次读取声明和能力后保存规则，不能凭预览绕过授权提交或多数派检查。

HTTP 入口请求示例：

```json
{
  "name": "出口接入",
  "provider": "node-a",
  "consumer": "node-b",
  "service": "service-id",
  "mode": "auto",
  "enabled": true,
  "access": {
    "mode": "proxy",
    "protocol": "http",
    "listen": "127.0.0.1:18080",
    "networks": ["tcp"],
    "families": ["ipv4"]
  }
}
```

同一服务的 IPv4 TCP 包入口，将 `access` 替换为：

```json
{
  "mode": "packet-listener",
  "protocol": "ipv4",
  "listen": "127.0.0.1:18090",
  "networks": ["tcp"],
  "families": ["ipv4"],
  "adapters": ["ipv4-tcp-to-target-stream-v1"]
}
```

如果 A 原本允许 IPv4 TCP/UDP，则包入口可显式请求 `networks: ["tcp", "udp"]`，并选择 `adapters: ["ipv4-packet-over-stream-v1"]`。HTTP/SOCKS5 接入仍只请求 TCP。

`access.protocol` 是本地入口协议；顶层旧 `protocol` 由服务端兼容层确定，用于旧执行分派。两者不应在客户端重复推导。旧 `listen` 与 `access.listen` 若同时提供必须相同。计划返回 `execution`、`wire_protocol`、`service_revision`，并固定 `preview_only: true`、`listener_created: false`、`network_applied: false`。

已有 TUN 客户端可以连接该包入口，但本轮仅测试包接口，不在开发机自动建立网卡/修改路由。TCP-only 模式不转发 UDP DNS，DNS 需使用独立可达路径；本轮不自动配置 DNS 绕行。系统配置仍由现有受控脚本或用户管理，未来由独立 Network Manager 接手；提交 `network_plan` 不会被当成已应用路由。

在本阶段的兼容 API 中，新 `access` 保存在 PeerRule 中；后续 E4 已另行提供独立本地持久 Binding 与复用 Grant 的正式 API。这是 E4 的迁移边界，不能宣称已经完成存储解耦。旧规则摘要算法保持不变；新摘要额外绑定接入参数，旧能力节点不能接入新组合。旧格式编辑请求也不能抹掉已有的 `access` 字段，把包入口意外改为代理入口；删除规则仍可使用原接口。

## 验收

- `TestOneExitSupportsIndependentAccessPlans`：同一服务规划 Proxy 和包入口；缺少适配器、UDP/地址族不支持、未知入口、域名猜测和系统计划均拒绝。
- `TestOneServiceProxyAndPacketAccessOverAuthenticatedPath`：真实入网、API 预览与授权、WireGuard over HTTPS；同一 A 服务同时承载 B 的代理与包流量。TCP-only 模式拒绝 UDP；TCP/UDP 模式回传两类数据。停止代理入口后包入口仍可传输，撤销 A 服务后已建立流停止。
- `TestAccessBindingSurvivesControlFaultUntilLeaseExpiry`：三投票节点，已协商接入在切主后继续传输；失去多数派时拒绝权威写入，缓存内新旧连接可用，到期停止。
- `TestNegotiatedFlowScopeCannotExpandServiceCapabilities`：即使 A 服务支持更多能力，当前入口也不能绕过已选协议/地址族和域名语义上限。
- `TestAccessExecutionBindsLocalSpecAndPreservesLegacyDigest`：改动接入参数不能复用旧计划，旧 v1 信令摘要保持兼容。
- 原有代理解析、包出口、直连/中继、资源/授权与控制故障回归继续执行。

端到端用例中的节点、认证、WireGuard、TCP/UDP 包和接入入口是真实运行；最终公网目标拨号注入本地回显连接以避免依赖外部网站。该测试不能证明实际公网出口 IP、不同 NAT 环境或宿主 TUN/路由已正确部署。现有面板只做兼容回归，不代表新操作流程已上线。

源码验收使用 `make check`；原始日志保存到忽略目录 `.local/control-refactor/access-*.log`。迁移 API 见 E4 验收；设备升级和异网验证继续按 E5 推进，不改用户防火墙。
