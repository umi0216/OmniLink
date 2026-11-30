# 子网管理专项验收

当前实现复用原生网络 Service／Grant／Binding、地址归属与 Network Manager 事务，不新建子网授权数据库。

## 已有本地验证

- `TestSiteForwardingNamespace` 在独立 user/network namespace 中使用真实 TUN、veth、nftables 和路由。覆盖双栈合法来源、多个获准源地址、伪造来源、双向 ICMP 包、撤销，以及禁止额外 LAN→WAN 转发。
- 预览不修改系统；客户端不能填写恢复原值；预览后外部修改会使应用失败；回滚恢复本次修改的字段、保留用户 nftables 表及 RA 更改；替换的物理接口不会收到旧恢复值。
- `TestMeshSiteScopeUsesOwnershipAndCurrentGrants` 覆盖地址归属、虚拟地址与子网分离、关闭转发时拒绝接入、按当前 Grant 取交集及无授权不安装物理转发资源。
- 浏览器验证子网和接口选择、预览失效、提交与回显；接口列表排除回环和自有 overlay。

Linux IPv6 真实转发测试发现，接口 `forwarding` 不能代替 `force_forwarding` 或已存在的全局转发条件。实现据此进行能力检查，并不修改全局设置。内核行为依据 [Linux IPv6 转发实现](https://github.com/torvalds/linux/blob/master/net/ipv6/ip6_output.c)及 [sysctl 文档](https://www.kernel.org/doc/html/latest/networking/ip-sysctl.html)。

## 证据范围

本地内核测试与跨设备业务分别记录。旧版基础记录不代替后面的新版本故障复验；本次未做站点 NAT 的 24 小时耐久测试。

### 事务退出及目标重写

新增恢复步骤会先验证并关闭本事务的通行租约，再删除转发、路由等依赖；通行门被外部修改时保留资源和恢复日志，不继续拆除。测试包含失败、重启和重试顺序。新的 Mesh 守卫同时在 DNAT 后校验实际目标，防止其他 NAT 规则将已授权目标改写成越权地址；旧日志按显式 `post_dnat` 格式位识别，升级不假定旧表已经含新规则。隔离网络命名空间验收覆盖真实 DNAT 改写与拒绝。

### 显式 NAT

- `TestSiteNATNamespace` 使用真实 Linux TUN、veth、nftables 和 conntrack，检查 IPv4/IPv6 ICMP、UDP 往返及 TCP SYN/SYN-ACK 的地址恢复；这里的 TCP 检查不代替跨设备完整业务流测试。
- 同一测试检查非法源地址拒绝、授权撤销阻止既有 NAT 流、外部修改导致恢复停止、重新打开持久化日志后重试，以及撤回后自有映射清理。
- `TestExactOwnedConntrackNamespace` 检查内核拒绝过期连接 ID、所有权与范围复查、其他程序的连接/标记保留、幂等清理，以及接收缓冲区复用不改变已保存的删除标识。清理不使用全局 flush 或内核可能忽略的批量过滤删除。
- `TestMeshSiteNATIsExplicitAndGrantScoped` 检查默认不转换、双栈授权交集、不转换使用方源网段及撤权后的资源消失；浏览器检查显式选择、回显和预览失效。

清理在关闭通行门、删除转换规则后重复读取连接表；不能在限时内排空则保留恢复日志。新事务使用新的连接标记，不接纳旧转换连接。该机制不声称能够控制宿主其他特权程序刻意排队并重新注入的报文。

## 当前跨设备记录

候选 `6b78af2916a7cecc` 已在三个实验节点部署，源码包与二进制版本匹配。受保护的旧环境未更新。

- 提供方连接隔离的双栈 LAN，另外两个节点通过实际 Mesh 会话访问 LAN 的 TCP/UDP 服务；接收端验证保留使用方源地址。
- LAN 主机主动访问另一节点的 TCP/UDP 服务，接收端验证原始 LAN 地址。
- 删除测试 LAN 的回程路由后连接失败；显式选择双栈 masquerade 后恢复，LAN 看到提供方地址。
- 最后撤回测试授权、地址分配、物理接口和 namespace，恢复原 Mesh 配置与助手能力，重新确认原有会话恢复。测试网段保留为已撤销资源，不作为可复用的空闲分配。

测试使用实验节点上的隔离 LAN，证明真实跨设备流量与回程处理，不冒充用户日常局域网环境验收。设备、原始日志和恢复记录在私有操作目录。

## 新版本故障复验

运行版本 `4efc0b3e9b2f837b` 使用新的隔离双栈 LAN 复验，避免复用已撤销地址：

- 另外两个节点的 TCP/UDP 请求到达 LAN，并核对原始来源；LAN 发起的双栈 TCP/UDP 请求同样通过。
- 删除测试回程路由后请求失败；明确开启双栈 NAT 后恢复，接收端核对提供方 LAN 地址。
- 同一条 NAT TCP 连接在真实 Raft Leader 转移期间完成 45 次往返。
- 网络助手重启后，双栈 NAT 业务恢复。
- 撤销一个使用方的 Grant 后，其 IPv4/IPv6 NAT 访问均失败；独立获授权的另一节点仍可访问 LAN。
- 测试授权和地址已撤回，原 Mesh 配置与助手能力恢复，隔离 LAN、veth 和 namespace 已删除，三节点各四条 Mesh 会话恢复。

撤权复验曾遇到控制写入响应中断，返回“提交结果未知”。随后通过权威请求查询确认该请求已提交，核对现有授权状态，再恢复同一隔离 LAN 的验收；没有重新初始化集群或复用已撤销地址。这是现场异常与恢复记录，不能记作所有管理请求一次成功。
