# 控制与数据运行时重构验收

本记录承接[首批基础改造](control-foundation.md)，对应[统一方案](../architecture/control-data-separation.md)。测试名称是可运行的检查，T01–T26 是完整验收契约，二者不是一一等价的完成标记。

## 已执行的源码测试

| 测试 | 证明的行为 |
| --- | --- |
| `control.TestTransactionContract` 及错误/恢复测试 | 同一事务边界用于本机与复制后端；权威失败不降级写入，持久化失败保留已应用视图 |
| `TestInternalChannelScopesAndReplay` / `TestInternalChannelPinnedRequest` | 内部请求绑定网络、双方身份、方法、URI、正文、时间和 nonce；固定证书，拒绝篡改和重放 |
| `authorization.TestBoundedLeaseAndRevision` | 缓存有界、过期拒绝、版本不回退 |
| `discovery.TestPresenceReplayAndForwardingDoNotExtendTTL` | 旧启动代号/序号拒绝；重发旧在线观察不延长 TTL |
| `node.TestRolesIndependentOfAddressesAndConsensus` | 角色无需公网属性或 Leader 身份；不把 Bridge 占位当成实现 |
| `TestControllerTopologiesWithoutConsoleRole` | 1/3/5 voter 可启动，无控制台 URL 的 Controller 可选主；多数派丢失拒绝写入 |
| `TestEverySupportedVotingFailureCombination` | 三 voter 的每个单点故障，包含仅出站成员；五 voter 的全部十种双故障组合仍可提交 |
| `TestNonvoterDoesNotCountTowardsQuorum` | nonvoter 复制数据但不计票，不获得领导资格 |
| `TestCommittedMembershipSurvivesSnapshotRestart` | 已提交成员配置及索引从快照/重启恢复 |
| `TestOutboundOnlyMemberIgnoresIDOrdering` | 仅出站成员不因 ID 排序被禁止主动建联 |
| `TestMemberChangesRequireCatchupAndConfigurationIndex` | 落后副本不能提升；过时索引拒绝；支持提升/降级/移除；撤销后的传输身份不再可信 |
| `TestDynamicMemberAdmissionPromotionAndRetryAfterTransfer` | 新身份通过实际准入和 nonvoter 加入，追赶后提升；换 Leader 后重试原请求幂等；移除更新各副本传输信任 |
| `TestExecutionNotReplicatedOrQuorumGated` | 证书的本机安装状态不伪造到另一节点；运行事件不推进权威修订；执行接口不能改权威配置 |
| `TestEntryPolicyExcludesUnrelatedAuthority` | Gateway 投影不包含无关节点、入网码、DNS/证书资料和成员操作 |
| `TestActiveCrossCoordinatorPeerAndAuthority` | 两个客户端各连一个不同协调入口，能建立真实加密 TCP 通道；从远程协调入口提交授权，撤销后连接关闭 |
| `TestProxyUsesRemoteCoordinatorSession` | 入口没有本机节点会话时，能经另一协调节点的实际会话反代 HTTP 服务 |
| `TestAuthorityLossPreservesBusinessUntilLeaseExpiry` | HTTPS 和 WireGuard/ICE 业务在控制权转移后保持；仅停止其他 Raft 内核使剩余节点失去多数派，既有和新业务仍可用，权威写及远程管理拒绝；缓存到期关闭业务。直连子例还断开登记通道，确认健康 WireGuard 路径未替换 |

测试中的节点使用本机临时 TLS 端口、独立身份和真实 Raft/连接协议。它们能验证逻辑拓扑与生命周期，不能代替不同运营商、真实 NAT 或大规模负载实验。

`make check` 继续包含所有 Go 竞态测试、vet、Python 工程/部署保护测试和 JavaScript 语法检查。前端用现有 `tests/browser/workspace-qa.mjs` 做本地模拟 API 回归；它不代替后端和现场验证。

## 现场交付记录

实际清单、升级前配置、源码摘要、二进制校验、逐台更新结果和现场验收放在开发机忽略目录 `.local/control-refactor/`。真实地址、凭据及现场备份不写入本文件，也不进入源码包。

升级采用“全体先安装兼容程序、再逐台启用 schema v2”。保留身份、现有服务配置和 Raft 日志；不修改用户防火墙，不更新受保护旧环境。具体部署成功与否以该次交付报告为准，不能由本文存在推断已经更新设备。

## 未宣称完成的细分验收

- T11 的每个成员操作内部阶段都进行进程崩溃注入，以及跨磁盘损坏、快照丢失后的恢复，并未穷举。已验证实际成员变更、配置快照恢复和换 Leader 后的幂等重试。
- T22 的整机出口重新捕获底层 Raft 路由，以及不同运营商同时切换的组合，不由本机测试覆盖。
- T23 的跨存储格式灾难回滚不提供自动工具；启用新状态后使用同格式前向修复，不能恢复旧成员清单当作回滚。
- T24/T25 的一键部署向导、一键设备替换和自动转移全部资源归属未实现。API 支持逐步加入/移除/端点更新；证书私钥仍按显式所属节点保存。
- 本轮不是 TURN 长时间负载、所有 NAT 类型或所有路由策略的穷举证明。协议探针和真实业务验收分别记录。

这些细项继续保留在统一矩阵中，不能因为核心重构及一次设备升级成功就删掉。新增协议、完整 Mesh、Bridge 和 TCP 会话迁移不混入本轮。
