# OmniLink 文档

- [首次安装与账号设置](guides/initial-setup.md)：Shell 初始化、节点命名、面板改密与升级兼容。

## 开发与架构

- [工程结构、模块依赖与代码审查](architecture/engineering.md)：修改代码前先看这里。
- [统一连接平台](architecture/connectivity-platform.md)：长期目标与分阶段验收，不能视为全部已经实现。
- [统一节点设计](architecture/unified-nodes.md)：节点能力、出口与控制面演进。
- [地址授权与 Packet 会话](architecture/address-authorization.md)：源 IP/CIDR、地址所有权、回程、旧协议适配边界及故障验收；新版源集合与原生 Mesh 已接入。
- [网络管理、Mesh 与协议扩展账本](architecture/network-mesh-roadmap.md)：统一实施顺序和各阶段真实状态。
- [统一出口与流量接入解耦](architecture/egress-access-separation.md)：首版源码差距、统一服务/授权/接入模型、协议能力适配、兼容迁移及分阶段验收；基础契约、独立资源与迁移 API 已实现，界面已切换到独立资源流程。
- [控制面与数据面统一重构方案](architecture/control-data-separation.md)：九条原则、角色与拓扑解耦、源码差距、实施顺序及故障测试；统一维护 schema v2 的实施进度及验收边界。
- [脚本目录](../scripts/README.md)、[部署资源](../deploy/README.md)、[测试说明](../tests/README.md)。

## 部署与使用

- [当前能力与下一阶段](guides/capabilities.md)：可用范围、缺口和交付顺序。

- [服务发布与本机接入](guides/resource-services.md)：A 发布授权、B 选择接入、状态与旧规则迁移。

- [性能看板与系统管理](guides/performance-system.md)：指标定义、网络状态和配置边界。
- [自动地址池](guides/address-pools.md)：可视化池管理、双栈原子分配与撤销保留。
- [地址授权与包接入](guides/address-authorization.md)：新版源范围分配、Grant 与 TUN 使用顺序。
- [受管网络](guides/network-manager.md)：助手、事务、回滚及当前业务接入限制。

- [控制台分区与节点服务](guides/workspace.md)：功能分区、服务声明与接入。

- [OmniLink 网络功能](guides/omnilink-network.md)：整机出口、节点反代、控制面高可用及当前边界。
- [面板入网](guides/node-enrollment.md)：入网码与节点注册。
- [应用出口](guides/application-exit.md)、[节点间互访](guides/peer-services.md)。
- [远程 Shell 与文件](guides/remote-operations.md)。
- [连接内核接入](guides/connectivity-kernel.md)：主程序 WireGuard / ICE / TURN / HTTPS 路径。
- [当前实验环境部署](guides/current-experiment-deployment.md)：私有清单与保护策略。
- [手工分开部署](guides/manual-deployment.md)：历史静态 WireGuard Gateway / Agent 模式。

- [Mesh 丢包与恢复边界](guides/mesh-connectivity-troubleshooting.md)：现场复现、故障注入、已知限制和取证步骤。

## 技术验证

- [提供方策略与 IPAM 验收](validation/provider-routing-ipam.md)：原生内核方向策略、回程、自动分配和故障边界。
- [新版地址授权验收](validation/address-authorization.md)：多源、防伪造、撤销及无多数派边界。
- [Network Manager 验收](validation/network-manager.md)：隔离测试、业务失败及尚未通过的发布门槛。

- [稳定性与连接诊断](validation/stability.md)：状态含义、重启/持续流量及待验故障场景。

- [服务界面切换验收](validation/egress-interface.md)：共用界面、授权选项、只读预览与部署验收边界。

- [独立资源与迁移验收](validation/egress-resources.md)：E4 的发布、Grant/Binding 持久化、迁移恢复、版本门槛及多数派故障。

- [出口接入解耦验收](validation/egress-access.md)：同一服务多入口、只读规划、实际数据与故障验证；E3 兼容阶段记录，后续见独立资源验收。
- [出口基础模型与执行职责验收](validation/egress-foundation.md)：本轮实现、启用条件、专项和故障测试边界。

- [控制存储与可变拓扑基础](validation/control-foundation.md)：首批实现与本地测试边界。
- [独立 ICE / TURN 验证记录](validation/ice-turn-validation.md)：历史探针结果，区别于主程序业务验收。
- 真实设备清单、凭据和现场验收结果放在工作区忽略目录 `.local/`，不随文档发布。

- [控制面 v2 配置与升级](guides/control-plane-v2.md)：独立角色、动态成员 API、缓存及迁移。
- [控制运行时重构验收](validation/control-runtime.md)：已执行测试与未覆盖的故障细项。

- [双栈包接入](guides/dual-stack.md)
- [双栈专项验收](validation/dual-stack.md)

- [原生 Mesh 操作](guides/native-mesh.md)：虚拟地址、组网授权、共享 TUN 与内部 DNS。
- [原生 Mesh 验收](validation/native-mesh.md)：真实六方向双栈互访、包安全与控制故障。

## 本轮网络扩展

- [统一 DNS 自动化验收](validation/dns-automation.md)：驱动契约、精确 TXT、共用续期与凭据隔离。
- [子网与站点验收](validation/site-routing.md)、[出口分流验收](validation/traffic-selection.md)、[拓扑验收](validation/topology.md)。
- [原生 WireGuard](guides/native-wireguard.md)、[QUIC](guides/quic-transport.md)、[IPsec](guides/ipsec-transport.md)。
- [SSH](guides/ssh-transport.md)、[Shadowsocks](guides/shadowsocks-transport.md)。
- [二层网络](guides/frame-networks.md)：TAP、可信 MAC/IP 与 VXLAN / QUIC。

- [面板证书、共享与选择](guides/panel-certificates.md)：独立私钥签发、证书包授权、续期及回退。
- [证书管理架构](architecture/certificate-management.md)：身份隔离、权威资源和本机执行器边界。

- [面板证书与共享验收](validation/panel-certificates.md)：三节点热更新、撤权、身份隔离与双栈业务回归。

## 网络基础设施第二阶段

- [七项交付与边界](architecture/network-foundation-v2.md)
- [隔离网络使用](guides/isolated-networks.md)
- [自动化、真实内核与跨设备验收](validation/network-foundation-v2.md)
