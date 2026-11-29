# 原生业务会话与 Mesh 验收

原生网络服务复用 ServiceDefinition / AccessGrant / AccessBinding，权威资源格式为 5。虚拟地址不映射为传输内部地址；每个定向 Grant 保有独立包策略与回复跟踪，多对端共用本机 TUN。详见[操作与边界](../guides/native-mesh.md)。

## 自动化测试

| 项目 | 验证方式 |
| --- | --- |
| 可信目标/源 | 提供方所有权、伪造目标集合、源/目标撤销与到期、路由域一致性、会话摘要绑定 |
| 协商 | 显式 native-ip-over-stream-v1；缺少适配许可或旧资源读取版本时拒绝 |
| 自动组网 | 只消费有效 Grant；幂等本机 Binding；本机地址选择不能被更宽 Grant 扩大 |
| 组网授权 | 管理员及 CSRF 校验、双向边、原子拒绝重复节点、请求重试不重复建边 |
| 原生数据面 | 路径/会话变化不改变内核策略、真实撤销仍撤回策略；多对端分发、原包保持、独立会话关闭、合法回复/伪造来源/无请求回复/撤销/校验和 |
| 内核 | 独立 network namespace；聚合方向 ACL、IPv4/IPv6 UDP 与 ICMP Echo、首选源地址、无服务 UID 绕行、物理路由冲突、撤回 |
| 旧 nftables | ICMP code 0 的精确等价表示；不忽略未知表达式或外部规则 |
| 控制故障 | 真实三投票 Raft 的 Leader 切换、失去多数派拒绝写入；原生包策略及新流在缓存内继续；到期拒绝原生包及内核续租 |
| DNS | A/AAAA、拒绝外部域、未知名称、畸形请求；业务端每次查询复核授权 |
| 面板 | 配置与预览失效、运行中预览不撤网卡、双栈地址归属、显式组网授权、自动接入管理边界、窄屏与既有导航回归 |

完整检查使用 `make check`，包括 race、vet、控制面故障矩阵、Python 工程测试和 JavaScript 语法检查。可单独运行 `go test -race ./internal/app -run TestNativeMesh`、`go test -race ./internal/mesh ./internal/transport/packet`、`go test ./internal/platform/network -run TestNativeMeshKernelNamespace -v` 与 `node tests/browser/mesh-qa.mjs`。内核测试明确报告 namespace/nft 不可用时的跳过，不把跳过计为内核成功。

## 真实设备验证

使用两台公网设备和一台无公网 IP 设备，保持同一套二进制及源码副本。既有受保护公网环境没有更新。实验网为显式授权的双栈虚拟地址，未更改主路由、用户防火墙、安全组或系统 DNS。

- 三节点生成六条定向 Grant，每节点共享一个 TUN、四个原生会话。
- 六个方向均验证 IPv4/IPv6 的 TCP、UDP 和 Ping。目标程序使用普通服务账号运行，直接使用宿主 socket，验证其观察到的源地址等于使用方虚拟地址。
- 真实路径包含 ICE 直连和 TURN 中继；内层为端到端 WireGuard。路径能力与原生 Packet 执行器独立。
- 各节点内部 DNS 同时验证 UDP/TCP 查询与 A/AAAA 结果。
- Leader 切换、定向撤销/重新授权、路径重新协商的现场结果保存在忽略目录中的验收记录；未通过的项目不得标记完成。

可复用 `tests/integration/native_mesh_probe.py` 在明确指定的虚拟 IP 上短时监听与测试。该程序不配置任何网卡、路由或防火墙。完成后停止探针服务；Mesh 本身不依赖探针。

## 产品能力边界

这是有授权的三层全互联，并不表示已交付所有网络协议或完整路由器功能。当前支持 TCP/UDP/ICMP Echo、MTU 1280；分片、IPv4 选项、IPv6 扩展头、其他 ICMP/PMTU 消息拒绝。承载为明确的 Packet-over-stream 适配，不是 Linux WireGuard 内核快路径。

单个本机 Mesh 路由域、多对端、不可重叠的已授权前缀已接入。多 VRF/重叠地址域、全局 NAT/PBR、二层广播/TAP、IPsec、QUIC、SSH/Shadowsocks 适配及已有会话无损路径迁移仍为独立阶段。子网转发需要显式启用和外部回程/物理接口许可；不能以节点 VIP 互访替代真实 Site-to-Site 长期验收。

授权集合或地址配置变化可能重建共享接口；路径选择、DNS 修改和 Leader 变化不因此重建接口。内核许可最长 15 秒，实际到期扣除执行预算。故障期间业务继续受原缓存截止时间约束。
