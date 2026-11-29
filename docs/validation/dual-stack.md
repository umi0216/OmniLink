# 双栈执行专项验收

本阶段是 Mesh 路线的 IPv6 数据执行依赖，不是原生路由、内部 DNS 或完整 Mesh 已交付的声明。

| 验收 | 证据 | 必须满足 |
| --- | --- | --- |
| 双栈协商 | `TestDualStackCapabilityCannotDowngradeToIPv4` | v3 与 v2 不混用，不裁剪地址族 |
| 旧权限保留 | `TestExplicitServiceFamiliesDoNotExpandOldDeclarations` | 旧 TCP/UDP 出口仍是 IPv4；新增地址族需新服务修订及授权 |
| 版本门槛 | `TestDualStackSchemaRequiresUpgradedReaders` | 真实 Raft 中旧读取节点阻止格式 3 激活 |
| 来源、回复隔离、撤销 | `TestIPv6GuardChecksMultipleSourcesAndIsolatesReplies` | 多源同端口不串流，未请求回复和非法源拒绝 |
| 报文边界 | `TestIPv6ParserRejectsUnsupportedSemantics` | 截断、无 UDP 校验和、扩展头、分片、超 MTU、mapped 地址拒绝 |
| IPv6 TCP/UDP | `TestIPv6PacketExitTCPUDPAndPrivateDenied` | 真用户态 IP 栈，合法回程，私网目标拒绝，实时目标策略 |
| 完整认证会话 | `TestPublishedIPv6GrantWithIndependentProxyAndPacketBindings` | TLS/WireGuard 业务，独立 Proxy 与 Packet、重启、单接入删除及 Grant 撤销 |
| 网卡与授权 | `TestIPv6NetworkBindingChecksAddressFamilyMTUAndRevocation` | 不从网卡生成权限，越权地址和不支持 MTU 拒绝 |
| IPv6 内核路由 | `TestLinuxNetworkNamespaceLifecycle` | 双栈资源确认、外部修改拒绝清理、撤回无残留 |
| 前端 | 浏览器 workspace/network 回归 | 双栈出口声明与双族绕行计划、移动端布局 |

设备验收使用受保护清单以外的实验目标；先在独立 Linux network namespace 验证真实 TUN、双族回程、确认超时和助手崩溃恢复。不得修改物理网络、用户防火墙或云安全组来掩盖环境缺少 IPv6 上行。

部署前运行 `make check`，随后同步相同版本的二进制与脱敏源码，最后激活资源格式。设备版本、成功/失败日志、清理结果及真实公网 IPv6 上行可用性记在忽略的私有验收目录，不把模拟目标响应说成公网 IPv6 验证。

后续仍需原生 Packet ACL/租期失效关闭、虚拟地址/IPAM、完整 Mesh/子网回程、DNS、IPv6 ICMP/PMTU/扩展头策略，以及真实跨 NAT 换网和长期负载。
