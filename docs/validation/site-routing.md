# 子网管理专项验收

当前实现复用原生网络 Service／Grant／Binding、地址归属与 Network Manager 事务，不新建子网授权数据库。

## 已有本地验证

- `TestSiteForwardingNamespace` 在独立 user/network namespace 中使用真实 TUN、veth、nftables 和路由。覆盖双栈合法来源、多个获准源地址、伪造来源、双向 ICMP 包、撤销，以及禁止额外 LAN→WAN 转发。
- 预览不修改系统；客户端不能填写恢复原值；预览后外部修改会使应用失败；回滚恢复本次修改的字段、保留用户 nftables 表及 RA 更改；替换的物理接口不会收到旧恢复值。
- `TestMeshSiteScopeUsesOwnershipAndCurrentGrants` 覆盖地址归属、虚拟地址与子网分离、关闭转发时拒绝接入、按当前 Grant 取交集及无授权不安装物理转发资源。
- 浏览器验证子网和接口选择、预览失效、提交与回显；接口列表排除回环和自有 overlay。

Linux IPv6 真实转发测试发现，接口 `forwarding` 不能代替 `force_forwarding` 或已存在的全局转发条件。实现据此进行能力检查，并不修改全局设置。内核行为依据 [Linux IPv6 转发实现](https://github.com/torvalds/linux/blob/master/net/ipv6/ip6_output.c)及 [sysctl 文档](https://www.kernel.org/doc/html/latest/networking/ip-sysctl.html)。

## 尚需完成

本文件不是整阶段完成声明。显式 NAT、跨设备站点业务、长时负载、实际外部 LAN 回程以及本版本控制面故障矩阵须继续验收。旧版本的三节点 Mesh 结果不能作为本阶段部署证明。

### 事务退出及目标重写

新增恢复步骤会先验证并关闭本事务的通行租约，再删除转发、路由等依赖；通行门被外部修改时保留资源和恢复日志，不继续拆除。测试包含失败、重启和重试顺序。新的 Mesh 守卫同时在 DNAT 后校验实际目标，防止其他 NAT 规则将已授权目标改写成越权地址；旧日志按显式 `post_dnat` 格式位识别，升级不假定旧表已经含新规则。隔离网络命名空间验收覆盖真实 DNAT 改写与拒绝。
