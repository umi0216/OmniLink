# 出口基础模型与执行职责验收

对应[统一出口方案](../architecture/egress-access-separation.md)，复用[控制面验收](control-runtime.md)。本轮聚焦 E1、E2 的基础契约和持续策略，以及连接计划的最小接入；不是 E1–E5 全部完成。

## 实现边界

| 位置 | 本轮落地 |
| --- | --- |
| `model/resources.go` | 通用 ServiceDefinition、AccessGrant、AccessBinding 与网络/修订引用校验；旧端口、两种出口精确归一。二层、子网、反代无需使用出口 spec，具体 spec 后续定义 |
| `connectivity/capabilities.go` | native / adapted / unsupported；按双方 manifest 选择共同能力；禁止丢失请求的 UDP、地址族或偷偷添加适配器；当前仅注册已有驱动 |
| `app/resource_plan.go` | 旧规则的只读资源投影；可选的服务策略快照与执行计划绑定；摘要随已认证信令校验，摘要本身不是签名 |
| `egress/enforcer.go`、`transport/budget` | 公共授权来源、目标/DNS/协议/端口/地址族检查、共享会话预算；不要求独立执行器全部实现为流 |
| `egress/policy.go`、`egress/packet.go` | 保留流执行器和用户态 IP 包执行器；连接前后及实际 I/O/包处理持续检查。资源池在同一提供方服务的会话间共享，流 128、数据报 64、总会话 128；既有外层限制仍生效 |
| `app/egress.go` | 使用本地有效 Grant/租约、当前声明及授权快照的交集；不在逐包处理时访问 Raft。旧未固定授权的已建立会话亦保留起始策略上限 |
| `platform/network` | Owner、计划、应用、状态和恢复接口；拒绝未知种类、缺失归属和重复资源。仅契约校验，不等于完整特权执行器 |
| `connectivity/tunnel_network.go` | 继续使用既有 WireGuard/gVisor，修正隔离用户态网卡关闭生命周期；直接读取同步的包队列，取消等待后销毁并等待协议栈工作线程，避免关闭通道与发送并发 |

`GET /api/peers` 增加 `resource_projection` 和 `projection_only: true`。投影中 `explicit_plan_required` 表示规则要求执行计划校验，不代表连接已经建立；`statuses[].negotiated` 只随已就绪状态报告。单机旧环境没有 network 标识时投影仍可能为空作用域，它不是已发布的权威资源。

现有前端、服务文件及 PeerRule 仍保留旧格式。没有新增代理协议，没有创建 TUN/TAP 或修改路由、防火墙、DNS、NAT。现有 TUN 脚本仍是兼容实现，尚未迁入 Network Manager。原生 Packet/Frame 的测试仅证明模型与规划器不强制转流，不表示实现了原生路由或二层驱动。

## 分阶段启用与兼容

`coordinator.resource_contracts`（独立 Gateway 配置中为顶层 `resource_contracts`）默认 `false`：可运行通用策略与读取资源投影，但新保存的旧规则不写新快照/执行计划。程序仍识别并校验已有计划；关闭开关不会关闭这些会话，也不允许通过编辑规则抹去新字段，撤销/删除仍可用。

**仅在所有权威状态读写副本完成升级，且参与连接的 A、B 均支持新契约后启用。** 开启后缺少任一端能力声明就拒绝新增/启用授权，不自动退回旧语义。所有可受理授权的协调入口必须配置一致。该开关是阶段性部署门槛，不是自动跨版本成员栅栏；不能抵御管理员重新加入旧控制程序。旧程序可能在写回时丢弃新字段，因此本轮不进行混合版本新状态发布，也不提供启用后的旧程序降级。

启用时仅为此后保存的授权固定提供端已认证声明的策略。已有旧授权显示 `legacy-unpinned`；不自动重授或扩权。未升级的旧提供节点仍执行旧校验，本轮不能把它们算作持续策略验收通过。提供端的本地策略可以立即收窄；要扩展既有授权，必须显式保存新授权修订。服务权威发布、跨存储迁移及离线节点恢复的后续实现见 [E4 验收](egress-resources.md)。

## 专项与控制故障用例

| 用例 | 断言 |
| --- | --- |
| `model` 资源测试 | 旧空端口语义精确保留，不增加协议/地址族；网络、修订、主体关联拒绝错配；通用模型允许同节点消费 |
| `TestCapabilitiesDoNotDowngradeOrInventAdapters` | TCP-only 不承接 UDP；未经允许的适配器和版本不匹配拒绝；计划摘要绑定网络 |
| `TestNativePacketAndFrameAreIndependentOfStreams` | 测试能力能够选择原生 Packet/Frame，无需虚构流适配 |
| `TestSharedPolicyEnforcesLiveTCPAndGrantCeiling` | 真实 socket 建立后撤销，后续写入拒绝；本机声明扩权不能越过快照 |
| `TestPolicyRecheckedAfterDialAndResolution` | 拨号期间发生策略变更仍拒绝，DNS 后固定到已验证的数值地址 |
| `TestPacketExitTCPUDPAndPrivateDenied` | 既有 TCP/UDP 包流量正常；私网拒绝；UDP 会话建立后收窄端口不再回传数据 |
| `TestRuntimeResourcePolicyUsesCurrentGrantAndDeclaration` | Grant 删除、修订变化、租约到期、服务关闭都由数据访问钩子拒绝 |
| `TestGrantNegotiatesOffersAndIgnoresClientCeilings` | 实际授权 API 忽略客户端伪造的扩权快照，选取双方真实 manifest；缺失能力不静默回退 |
| `TestResourceContractRolloutGate` | 默认不写新权威字段；启用后旧节点组合拒绝 |
| `TestNegotiatedResourceSurvivesControlFaultUntilLeaseExpiry` | 三投票节点、仅一个业务中继：实际协商与传输后切主；关闭其他两个投票节点失去多数派，权威写拒绝，既有及新业务连接在租约内可用，到期关闭 |
| `TestAuthorityLossPreservesBusinessUntilLeaseExpiry` | 复跑既有 HTTPS/ICE 直连矩阵、登记链路断开、缓存到期；初始化明确等待实际 direct 路径 |
| 原有拓扑/成员/协调测试 | 单机、三/五投票、单/双故障组合、非投票节点、动态成员、跨协调服务互访及反代继续回归 |
| `TestTunnelCloseUnblocksReadAndDial` / WireGuard 传输测试 | 关闭解除阻塞读/拨号，拒绝关闭后的新端点，重复关闭安全；持续大流量后收尾无竞态 |

测试采用本机临时 socket、真实 Raft、TLS、WireGuard/ICE 与用户态协议栈。控制测试将中继和停止的投票节点分离，避免把数据中继消失误认为“单纯丢失共识”。策略撤销不能追回已发出的字节；实际读写/包边界检查加空闲会话周期检查，仍存在已在途数据的有限竞争窗口。

完整命令为 `make check`，包含 Go vet/竞态测试、Python 部署保护及脚本测试、JS 语法；现有面板模拟 API 回归为 `tests/browser/workspace-qa.mjs`。原始日志保留在忽略目录 `.local/control-refactor/`。具体执行结果由本轮交付报告给出。

## 继续推进的阶段

本节记录首阶段结束时的边界；接入拆分与同一服务多入口的后续进展见[第二阶段验收](egress-access.md)。

1. E2 剩余部分及 E3：提取使用端接入生命周期，让同一个已声明出口真实服务于 Proxy/TUN；现有兼容编码仍保留旧限制，当前并未实现这一目标。
2. E4：服务权威发布，Grant 与本地 Binding 分离，状态格式栅栏、迁移/回退与恢复；继续复用现有权威存储和租约。
3. E5：统一 A 声明与 B 接入界面、设备部署及异网现场矩阵。

因此 U01/U03/U04/U05/U06/U10 只覆盖上述基础子集，U02/U08/U09/U11/U12/U14 未完成，U07/U13 以既有回归范围为准。此次没有进行远程升级或异网新功能验证，不将本机矩阵当作现场验收。
