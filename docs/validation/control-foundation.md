# 控制存储与可变拓扑基础

这是统一重构的首批基础实现记录，不代表 P0–P6 或 T01–T26 全部完成。设计和完整验收要求只维护在[统一方案](../architecture/control-data-separation.md)。本批改动在工作区，尚未作为完整新架构部署到设备。

## 源码变化

- `internal/control.Store` 被 `app.StateStore` 实际使用，单机和 Raft 复用事务回调、状态克隆及持久应用；缓存读取与强一致读取显式分开。无多数派不退回本地写入，失败事务不发布未提交状态。为兼容旧日志和快照，当前仍提交整个业务 JSON，尚未改成类型化幂等命令。
- Raft 初始配置接受可变数量的成员，至少需要一个 voter；`peers[].suffrage` 缺省或 `voter` 表示投票成员，`nonvoter` 表示接收日志但不投票的副本。修改已运行集群的启动配置不构成成员变更；动态管理尚未交付。
- 共识核心不再根据 `ControlURL` 推导领导权资格。可选 `leader_preference` 明确指定偏好成员；空数组表示无偏好。schema v1 应用兼容层在字段省略时仍选择有控制入口的成员，以免现有客户端切到空地址。偏好不是额外选举协议，不保证非偏好成员永不短暂当选。
- 可选 `coordinators` 列表与投票清单分开保存；省略保留旧发现方式。这只是目录配置边界，尚未实现非 Raft Coordinator 的配置订阅与在线 Active-Active。现有客户端仍需要 Leader 的控制入口。
- 基础 WSS 拨号按配置端点尝试，不能由 ID 排序禁止某一端拨号；双方同时拨号时选择同一物理连接，单向可达时保留已经建立的通道。
- 集群状态读取 Raft 最新成员配置，另外通过 FSM 的 `ConfigurationStore` 回调跟踪 `applied_configuration_index`，快照重启时读取 Raft 实际恢复的快照元数据。当前依赖的 `GetConfiguration().Index()` 返回 0，不能拿它证明操作完成；`configuration_committed` 仅表示当前成员内容与已应用配置一致，不代替成员变更操作的提交回执。非投票成员不计入 `connected_voters`；面板区分 Leader、投票成员与非投票成员，不再用“无控制 URL”推断“见证”角色。

## 本地行为测试

| 测试 | 证明的范围 | 对应完整验收的剩余部分 |
| --- | --- | --- |
| `control/TestTransactionContract` | 单机与复制适配的事务隔离、并发无丢失、权限回调拒绝及持久内容一致 | T02 的请求幂等、资源分配和结果未知处理未实现 |
| `control/TestAuthorityFailureDoesNotDowngradeOrMutate` | 失去权威时不执行写回调、不降级强一致读取；缓存读取可继续 | T07 还需覆盖全部业务和成员 API |
| `control/TestRestoreAndPersistenceFailureKeepAppliedState` | 损坏快照与存储失败不替换已应用内存状态 | 完整快照迁移及灾难恢复未验收 |
| `cluster/TestControllerTopologiesWithoutConsoleRole` | 1/3/5 voter 实际选举和复制，使用新事务存储；3/5 voter 依次失去当前 Leader 后在容错范围内恢复，失去多数派拒绝写入 | T03–T05 尚未覆盖所有角色组合、每个故障组合及真实设备 |
| `cluster/TestNonvoterDoesNotCountTowardsQuorum` | 3 voter 加 1 nonvoter 可复制，非投票副本不可接任 Leader，也不能补足多数派 | 非 Raft Gateway/Relay 扩容属于另一项功能，尚未接入 |
| `cluster/TestOutboundOnlyMemberIgnoresIDOrdering` | 最大 ID 成员即使宣告的入站端点不可达，也可主动出站建联；失去另一个成员后仍可提交 | T22 的真实 NAT、地址切换及整机出口路由验证待做 |
| `cluster/TestTransferToControllerWithoutConsole` | 可以将领导权转给没有控制台 URL 的 voter | T14 的业务不断流仍未实现 |
| `cluster/TestCommittedMembershipSurvivesSnapshotRestart` | 快照重启后业务内容及已应用成员配置索引可恢复，保持旧快照编码 | 成员变更操作的幂等恢复和混合版本迁移仍待实现 |
| `app/TestLegacyClusterPreferenceIsAnApplicationPolicy` | 旧配置兼容偏好与显式空偏好分别生效 | 完整 schema/角色迁移未完成 |
| `app/TestAuthorityStorePreservesLegacyStateAndRejectsCorruption` | 旧业务 JSON 可读取、规范化和重启恢复，损坏文件不被静默重置 | 全量 `DiskState` 分拆尚未实施 |

测试使用临时目录、本机 TLS 测试服务器和真正的 Raft/WSS 传输。它们不是公网/内网设备验收，也没有模拟或证明现有业务会话持续。

执行现有完整回归：

```sh
make check
PLAYWRIGHT_BROWSERS_PATH="$PWD/.local/browsers" node tests/browser/workspace-qa.mjs
make build
```

浏览器测试使用模拟控制 API，仅验证 UI；不替代后端鉴权和故障测试。后续仍按统一方案完成权威状态拆分、独立角色、安全成员管理、授权缓存和多协调运行时，再执行真实故障验收。
