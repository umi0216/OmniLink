# 二层资源与 Frame 执行边界

二层域不是物理 LAN 扫描结果，也不默认桥接物理接口。VNI 仅用于分段；身份认证仍由权威资源、会话授权和加密承载完成。

## 已实现基础

- Schema 6 增加 BridgeDomain、MACAllocation，复用权威存储、幂等收据、成员升级门槛及撤销流程。MAC 绑定可信 IP 授权，不能延长其有效期或扩大其地址范围。域、VNI、MAC 和 IP 的占用记录撤销后保留，不凭时间自动复用。
- Frame.Endpoint 独立于 Packet.Endpoint。二层执行器保留 Ethernet 头，不把二层业务强制转换成用户态 TCP/UDP 连接。
- VXLAN 头在独立 ALPN 的双向公钥固定 QUIC 会话内传输；未知 VNI、保留位及 VLAN 标签拒绝。与原生 Packet QUIC 共用有界分片和生命周期实现，既有 Packet 线协议不变。
- Guard 每帧检查有效授权、源/目标 MAC、绑定 IP、业务协议与端口，跟踪返回流；ARP、ND 单独验证并限速，拒绝 RA、未知 EtherType 和源地址伪造。
- Switch 只使用授权产生的 MAC 路由，不做不可信源学习。来自远端的帧只交给本地接口，不再泛洪到远端，避免覆盖网络环路。每端口和本地队列有上限，广播有全局与会话限速。

## 接入顺序

1. 用通用 ServiceDefinition、AccessGrant、AccessBinding 声明二层服务、访问许可及本地接入；把编译后的 MAC/IP 权限纳入执行摘要、预算和缓存期限。
2. Network Manager 管理 TAP 的 MAC、地址、路由、租期与撤回；普通业务进程仅打开已托管接口。首版不自动附加物理网卡。
3. 会话接入 Switch，逐帧校验与撤权；面板提供预览、显式应用和诊断。
4. 隔离内核验收双栈 ARP/ND 与业务、多 TAP、撤销和清理，再部署到支持的设备做跨网络与控制面故障矩阵。

基础测试通过不等于二层业务已经接入。完成上述步骤后，才对外公布可用的 Frame 能力。

## 业务接入与当前边界

通用资源现已接入业务会话：Frame 服务声明、schema 3 授权、独立 Binding 和执行摘要复用现有注册发现与控制面缓存。批量互访仍通过 `mesh-grants` 创建定向授权，拒绝混合 Packet/Frame 或不同二层域。启用 `bridge` 角色与网络助手后，系统管理提供域/MAC 管理、接入预览、显式应用及授权入口。普通节点也有本机二层接入界面。

每节点最多配置 8 个独立域，每域一个 TAP/MAC，可配置多个获准 IPv4/IPv6 地址；一个 MAC 的会话权限可以包含多个 IP/CIDR。此限制属于当前本地接入器，不改变授权模型支持多个 MAC 的能力。用户态交换器不处理 VLAN、DHCP 或任意 EtherType，不自动桥接物理接口，不开放裸 VXLAN 端口。

Network Manager 持有 TAP、MAC、地址、独立路由表及 netdev ingress/egress 租约门。租约门限制远端源 MAC、本地源 MAC 与存活时间；完整 IP、端口、ARP/ND 和返回流策略由 Frame 执行器逐帧检查。不能把这个门描述成完整的内核二层 ACL。部分 nftables 版本省略 JSON 中的设备属性，管理器额外读取内核 netlink 的精确设备绑定；缺失或不一致时拒绝接管。

已经通过本地真实信令与加密业务收发、双栈源地址保持、撤销不破坏共享接口、实际 Raft Leader/多数派故障及缓存到期检查。隔离 Linux 环境通过 TAP 双栈收发、MAC 门、撤销、租期、恢复和清理测试。跨设备 ARP/ND、多 TAP 和持续运行验收仍需部署后完成，以上不代替现场结论。
