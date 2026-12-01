# 本机网络与日志专项验收

## 自动化覆盖

| 测试 | 验收目标 |
| --- | --- |
| `TestHostValidationAndIsolation` | 接口/子网、规则、NAT 范围和 DHCP 约束；拒绝把 LAN 当成业务授权 |
| `TestHostNamespaceOwnershipAndRollback` | 私有 namespace 内 VLAN 创建、确认、父设备替换、外部地址保留、超时撤回、创建中断恢复、其他 nft 表不变 |
| `TestHostVLANFilterAndNATTraffic` | 实际 VLAN 报文的允许/拒绝；Masquerade、SNAT、DNAT 地址/端口转换；精确连接映射清理 |
| `TestHostDHCPSystemdNamespace` | 隔离 systemd DHCP DORA、静态租约、网关/DNS、租约持久化、助手重开账本、撤回清理 |
| `TestHostDHCPNamespaceDiscovery` | 受限助手权限下核对 systemd 默认网络 namespace，避免助手重启使 DHCP 重启路径失效 |
| `TestHostManagementBoundaryAndLogAuthentication` | 日志登录保护、翻译接口 CSRF、拒绝命令和混合资源越界 |
| `internal/observability` | 日志脱敏、分页、轮转、重开、并发、写盘失败、HTTP 记录 |
| `host-capabilities-qa.mjs` | 真实 DOM 中的预览失效、迟到响应、应用/确认/撤回、NAT/DHCP 提交、规则导入导出、日志分页导出、键盘与手机视图 |

默认内核测试在 `unshare -Urn` 中执行；不具备 user namespace 时明确跳过，不能将跳过计为内核通过。DHCP systemd 测试需显式设置 `OMNILINK_DHCP_SYSTEMD_QA=1` 并用 root 在 `unshare -n` 中运行；检测到主机真实网络 namespace 会拒绝执行。

## 发布验收

保留三节点账号、身份、授权资源、服务、Binding、代理、Mesh、二层配置和面板 TLS 的前后基线；主程序和网络助手使用同版二进制，逐节点更新并检查其余投票节点可用。部署只开启助手能力，不在真实接口创建 LAN 或 DHCP。网络行为验收在隔离 namespace 内执行；受保护旧环境不更新。

这批功能不依赖新的 Raft 状态或协议迁移；控制面故障不使主机本地事务或日志失效。现有控制面故障矩阵仍由全量 Go 回归覆盖。本机新增资源仍遵守确认期限、所有权保护及已确认资源核对规则，不承诺宿主重启后自动重建 LAN。
