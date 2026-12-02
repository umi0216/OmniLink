# 原生 Mesh 错误反馈

本增量属于 network-foundation-v2 的报文完整性工作，不代表动态 MTU、IPv6 扩展头及中间路由器反馈已完成。

## 接入与协商

系统管理 → Mesh → 配置 → 路由与连接，启用“接收目标错误反馈”。默认关闭，旧配置和旧 Binding 的摘要保持不变。自动 Binding 将要求 `access.packet_features: ["endpoint-icmp-feedback-v1"]`；手动 Binding 可通过同一字段表达要求。备用承载沿用相同要求。

执行器的 `features` 是可提供的扩展，执行计划只包含明确请求且两端均支持的扩展。任一端缺少支持时不建立该 Binding，不悄悄退回 Echo 模式。未请求扩展时继续生成原来的计划。带扩展的能力摘要、Binding 修订和业务信令保持绑定；删除已请求特性会被执行计划校验拒绝。

基本 Packet 能力仍是原生 TCP / UDP / ICMP Echo；协商此扩展后，计划将 `icmp-echo-only` 限制替换为 `icmp-errors-endpoint-origin-only`。本功能不改变源地址集合、目标范围和端口授权。

## 接收规则

- 仅接收原请求方向的反向错误；引用的报文必须是本会话最近真正送入转发流程的 TCP 或 UDP 报文。排队检查不会创建引用记录。
- 外层源地址必须等于引用报文的目标地址，外层目标必须等于引用报文的源地址。中间路由器不能借错误报文获得额外源地址权限。
- 同时验证外层校验和、引用 IP 头、长度、协议、端口以及最近发送记录。引用可以截断到 IP 头加八个传输层字节，但不能伪装为一个完整数据包。
- 引用指纹包含不可变 IP 字段和传输层前八字节，包括 TCP 序号或 UDP 长度及校验和。TTL / Hop Limit、IP 校验和等转发可变字段不参与指纹。每个会话最多保存 1024 个指纹，最长 30 秒；容量不足只使旧反馈不再被接收，不停止普通业务发送。
- 接收时重新检查原目标的协议、端口、地址与当前授权，并要求仍有有效返回流记录。错误反馈不能延长连接或授权寿命，不能在不同会话间复用。
- 支持 IPv4 Destination Unreachable、Time Exceeded、Parameter Problem，以及 IPv6 Destination Unreachable、Packet Too Big、Time Exceeded、Parameter Problem 的已识别代码。重定向、分片和 IPv4 选项仍拒绝；IPv6 扩展头仅在额外协商 [IPv6 扩展选项](ipv6-options.md) 后按其边界处理。

Network Manager 为受管 Mesh 接口编译 `related` 返回规则，并限制原连接的源、目标、协议、目标端口、外层地址与接口租约。该规则不是全局 `ct state related accept`。提供方可预备授权范围内的反馈规则，实际会话仍必须通过能力协商和逐包校验；它不会代替消费者创建 Binding。PublicOnly / 用户态终止流量不复用这一规则。

## 验收与边界

专项覆盖双栈错误、伪造引用与来源、未发送/跨会话引用、历史记录上限、过期与撤权、能力缺失、Binding 修订、浏览器配置保存、真实 WireGuard / QUIC 业务、隔离命名空间中的内核 UDP 错误返回及租约失效。控制面切主和失去多数派复用原授权缓存边界。

路径 MTU 由操作系统依据收到的合法反馈处理；本增量没有实现动态探测算法，不能声称解决所有 MTU 黑洞。内层 MTU 仍是 1280。中间路由器来源授权、Echo 请求的错误引用和动态承载 MTU 属于后续工作。跨设备部署验收另行记录。

协议依据：[ICMPv6 RFC 4443](https://www.rfc-editor.org/rfc/rfc4443.html)、[ICMP 攻击与引用校验 RFC 5927](https://www.rfc-editor.org/rfc/rfc5927.html)。内核策略依据 [nftables conntrack expressions](https://netfilter.org/projects/nftables/manpage.html)。
