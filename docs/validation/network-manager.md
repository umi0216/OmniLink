# Network Manager 验收

沿用控制故障 T22 和出口 U08/U09，不新建授权或控制状态实现。网络事务是本机状态；权威服务与授权仍受原有故障矩阵约束。

## 旧候选记录（已由新版替代）

用户决定直接采用源集合架构，旧映射候选已移出实现；当前状态见[新版地址验收](address-authorization.md)。下列失败保留为历史证据，不代表新模型仍采用映射。

- `7ccdbd5` 的完整检查曾通过；后续未发布地址兼容候选的全量 `make check` 在 `TestPublishedGrantNewLocalBindingWithoutQuorum` 等待节点状态处失败，尚未定位/解决，不能标记全量回归通过。
- 真实节点受管 TUN 业务测试遇到新源地址被旧执行器拒绝，目标请求超时；清理一度因 TUN 被工作进程占用而保留恢复记录，随后自动清理完成。不能用隔离 echo 测试替代该业务用例。
- 候选映射的专项测试及隔离内核验证已取得局部证据，但未完成多网卡真实并发、完整业务重验及地址授权。候选暂停发布，按[地址授权方案](../architecture/address-authorization.md)先调整边界。
- 下表区分基础实现证据与候选证据；测试源码存在不等于所有后续 AA 验收已完成。设备和具体运行日志保留在私有目录。

| 项目 | 证据 | 边界 |
| --- | --- | --- |
| 计划不可篡改、重放、过期和旧修订 | `TestNetworkTransactionsPreviewConfirmAndOwnership`、`TestNetworkTransactionsStalePlansAndDetachedViews` | 本机事务签名；重启后需重新预览 |
| 先落盘后修改、失败逆序清理 | `TestNetworkTransactionsFailureAndCrashRecovery`、`TestNetworkTransactionsLedgerFailureAndExclusiveWriter` | 内存驱动精确检查账本顺序；磁盘失败不允许继续修改 |
| 超时及外部资源保护 | `TestNetworkTransactionsTimeoutAndExternalChanges` | 归属或配置变化时保留记录与依赖资源 |
| 已确认配置重启 | `TestNetworkTransactionsConfirmedRestartNeverReplaysOSWrites` | 缺失报告异常，不盲目重放 |
| Linux 创建、路由/PBR 与清理 | `TestLinuxNetworkNamespaceLifecycle` | 真内核、独立 user/network namespace；包括 TUN、TAP、外部规则冲突 |
| 拒绝扩大系统权限 | `TestLinuxPlanRejectsUnsafeScope` | 不接管物理接口、主表、旧 ol-exit；拒绝默认接管、无 blackhole 的路由、无服务 UID 绕行、命令字段与防火墙写入 |
| HTTP 管理边界 | `TestNetworkManagementRequiresAdminAndCSRF`、`TestNetworkManagementDisabledByDefault` | 管理员会话、CSRF、本机固定 Unix socket；未配置时拒绝写入 |
| 绑定归属与版本 | `TestManagedTUNRequiresExactAuthorizedPacketBinding` | 旧修订、外部节点、非 Packet 接入、失效授权不附着；实际数据继续通过原 Grant 执行器 |
| 单源映射候选（未发布） | `TestTUNSessionAddressMappingPreservesChecksumsAndIsolation`、`TestMappedTUNTCPUDPUsesExistingExitPolicy`、`TestNetworkPlanUsesCurrentPacketAuthorization` | 局部映射/策略测试；不等于多网卡并发或地址所有权验收，映射职责待移出通用 TUN 层 |
| UI | `tests/browser/network-manager-qa.mjs`、`workspace-qa.mjs` | 创建/预览/应用/显式确认/撤回、修改后计划失效、错误转义、手机布局 |
| 实验服务器内核 | 私有 `network-manager-kernel-acceptance.json` | 独立 network namespace 中，真实助手超时回滚、被杀重启恢复、普通服务 UID 的 TUN UDP 往返与清理 |

完整 `make check` 包括既有单机/真实 Raft、资源迁移、控制面故障、代理与包出口回归。UI 检查和 namespace 验证不替代完整 Mesh、默认路由、DNS/IPv6、域名/应用分流或跨 NAT 验收；后续仍需独立验证。实验服务器测试在隔离网络空间内完成，没有改动已有主机路由或用户防火墙。

本阶段使用系统已有 `ip` 和 TUN 设备；特权助手仅接受声明的服务 UID 和 root 的 Unix peer。数据进程以普通服务账号运行，不能因 UI 登录获得通用 root 命令执行接口。真实设备、版本、SSH 与发布记录留在 `.local/`。

## 源地址与本机账号 PBR

- `TestTrafficSelectorsNamespace` 在实验服务器的独立 network namespace 中验证真实双栈 UDP 发包进入 TUN、内核按源地址/UID 选路、其他 UID 及服务 UID 绕行，以及外部改动 UID 后拒绝误删并支持恢复重试。本地无特权 user namespace 不能映射多个 UID，该测试在此环境明确跳过，不以跳过作为通过证据。
- `TestTrafficSelectorsRejectUnsafeIntent` 拒绝跨地址族、默认来源和服务 UID；`TestNetworkPlanUsesSourceAuthorityNotInterfaceAddress` 进一步检查来源范围不得扩大 Grant。
- 浏览器验证 UID 条件生成、双栈条件边界、编辑后预览失效及手机布局。

该范围提供目标 CIDR、来源 CIDR 与 Linux 账号选择，不声称已完成默认接管、域名识别或跨平台进程识别。

## 默认出口候选

新增 `CaptureSpec` 表达本机默认流量接管；不新建出口服务或 Grant。`TestDefaultCaptureValidation` 拒绝缺少助手授权、缺少地址族、转发流量扩大、服务账号捕获及未声明例外。

`TestDefaultCaptureNamespace` 已在实验服务器的独立 network namespace 中通过真实双栈 UDP 验证：公网策略、管理例外、服务 UID、撤权、默认 PBR 丢失阻断、精确撤回，以及保留磁盘日志/丢失内核资源后的关闭状态恢复。测试没有改动服务器主机默认路由。`TestCaptureProtectsInboundManagement` 检查 socket 元数据、已有及新出现的入站来源、出站连接区分；`TestDefaultCaptureUsesCurrentExitAuthority` 检查沿用当前 Grant 与目标/端口约束。

本节是候选实现证据。主机实际重启、完整业务接入、受管 DNS、同版本控制面故障矩阵和部署验收仍需完成，不能用隔离测试替代。

本机流量选择遵循 Linux 的 [`iif lo` 规则语义](https://man7.org/linux/man-pages/man8/ip-rule.8.html)。所有系统写入仍由 Network Manager 执行，普通节点进程没有任意命令或 nft 表编辑接口。


## 默认出口实机记录

版本 `f7170122bfca8ad6` 在独立测试账号下完成真实跨设备出口请求：无应用代理配置，HTTP 正文与提供方源地址一致；重启网络助手后恢复业务；撤销 Grant 后新请求失败且保护规则保留。测试事务、账号、服务和助手临时配置已恢复。此次实机上游业务覆盖 IPv4，IPv6 覆盖内核安装与隔离测试，不把它写成公网 IPv6 业务验收。
