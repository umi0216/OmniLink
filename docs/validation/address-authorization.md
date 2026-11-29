# 新版地址授权验收

本文记录地址模型首版（IPv4 执行阶段）；后续 IPv6 范围见[双栈验收](dual-stack.md)。

本轮直接采用可信源集合，不发布旧固定源映射。本文记录实际验证范围，完整设计仍以[地址方案](../architecture/address-authorization.md)为准。

## 已实现

- 权威 AddressAllocation：节点/路由域、多个 IPv4/IPv6 CIDR、代次、到期及撤销；同域不重叠，撤销保留记录，不自动复用。
- Grant 引用地址分配并限制源范围；服务/Grant/Binding 不因接入方式再拆分。
- Packet v2 能力声明及会话摘要绑定源策略；旧包路径拒绝执行，端口/Proxy 独立保留。
- 独立 PacketEndpoint、逐包源/目标校验、返回流隔离；原源地址不改写。当前执行器仍为 IPv4 TCP/UDP 用户态终止，非原生内核路由。
- TUN 可配置多个获准 IPv4 地址，也可不分配接口地址；创建网卡不产生远端地址权限。
- 控制台地址分配/撤销、Grant 选择源授权；本机网络预览与应用重新校验当前授权。

## 自动化证据

| 验收 | 测试/证据 | 边界 |
| --- | --- | --- |
| 合法多源、CIDR、伪造源与跨网络拒绝 | `TestSourceSetRejectsSpoofingAndAmbiguousRanges`、`TestResolveSourceAuthorizationFromOwnership` | IPv6 模型可表示，未启用 IPv6 执行 |
| 所有权不可变、撤销/到期与禁止过早复用 | `TestAddressAuthorityOwnershipRevocationAndFencedReuse` | 当前不提供地址释放或再分配 |
| 管理权限、CSRF、请求幂等 | `TestAddressResourceAPIRequiresAuthorityAndIdempotence` | 已登录管理员发起权威操作 |
| 新旧读取节点门槛 | `TestAddressSchemaActivationRequiresEveryAuthorityReader` | 真实三投票 Raft 测试，旧读取版本拒绝激活 |
| 多源返回、伪造源在拨号前拒绝 | `TestPacketExitTCPUDPAndPrivateDenied` | 同一个真实用户态 IP 栈包会话，两源使用相同端口；TCP/UDP、目标收紧与私网目标拒绝 |
| 回复隔离、校验和、撤销/超时、无隐式改写 | `TestPacketGuardPreservesMultipleSourcesAndIsolatesReplies`、`TestPacketGuardRefusesUnsupportedFrames` | 每个 Endpoint 独立回复状态；未请求入站拒绝 |
| TUN 地址不产生权限 | `TestNetworkPlanUsesSourceAuthorityNotInterfaceAddress` | 多地址/无地址接受，越权地址、旧修订、撤销和失效缓存拒绝 |
| 端到端 Proxy 与 Packet 独立 | `TestPublishedGrantWithIndependentProxyAndPacketBindings` | TLS/WireGuard 实际业务通道；重新启动及相同 Grant 多入口 |
| 旧包授权停止使用 | `TestUnpublishedPacketAccessCannotBypassAddressAuthority` | 不通过兼容编码绕过新授权 |
| 地址撤销影响范围 | `TestPublishedAddressRevocationStopsPacketsButNotIndependentProxy` | 包接入停止，同 Grant 的既有/新 Proxy 流仍可用 |
| 无多数派下写入/新连接边界 | `TestPublishedGrantNewLocalBindingWithoutQuorum` | 拒绝新地址分配；有效缓存内创建新 Packet Binding 和 TCP 业务；最终授权到期停止；专项连续两次通过 |
| 真实中继中断/恢复与撤销 | `resource_path_fault_test.go` | 当前 HTTPS 业务路径与强制 TURN 不降级；不代替真实 TURN 中断/换网 |
| UI | `tests/browser/workspace-qa.mjs` | 地址分配、多 CIDR、Grant 源引用、控制台/节点面板及手机布局；模拟 API |

此前状态等待失败的测试使用固定 8 秒上限，而生产路径有两端独立 5 秒轮询和 3 秒重试。该场景改为 15 秒有界等待并在失败时打印双方状态，业务和租期断言保留；同时改用新版 Packet 接入验证，无多数派写入仍必须失败。旧全量运行还记录过两项旧测试契约失败，已改为符合新边界的断言；不能将旧失败日志删去冒充从未失败。

最终 `make check` 及设备验收结果以工作区私有 `address-v2/` 记录为准；发布前必须完成，尚未取得结果时不能标记部署完成。

## 未完成的长期能力

完整 AA01–AA13 不是本轮全部通过的声明。尚需自动 IPAM、前缀父子委派、地址释放/复用隔离、IPv6 数据执行、原生 WireGuard Packet、宿主多路由域隔离、Site-to-Site、TAP/Frame 策略，以及真实跨 NAT 换网/长时负载。网络管理继续保持受管资源边界，不自动改动用户防火墙或云安全组。
