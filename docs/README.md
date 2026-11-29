# OmniLink 文档

## 开发与架构

- [工程结构、模块依赖与代码审查](architecture/engineering.md)：修改代码前先看这里。
- [统一连接平台](architecture/connectivity-platform.md)：长期目标与分阶段验收，不能视为全部已经实现。
- [统一节点设计](architecture/unified-nodes.md)：节点能力、出口与控制面演进。
- [控制面与数据面统一重构方案](architecture/control-data-separation.md)：九条原则、角色与拓扑解耦、源码差距、实施顺序及故障测试；统一维护 schema v2 的实施进度及验收边界。
- [脚本目录](../scripts/README.md)、[部署资源](../deploy/README.md)、[测试说明](../tests/README.md)。

## 部署与使用

- [性能看板与系统管理](guides/performance-system.md)：指标定义、网络状态和配置边界。

- [控制台分区与节点服务](guides/workspace.md)：功能分区、服务声明与接入。

- [OmniLink 网络功能](guides/omnilink-network.md)：整机出口、节点反代、控制面高可用及当前边界。
- [面板入网](guides/node-enrollment.md)：入网码与节点注册。
- [应用出口](guides/application-exit.md)、[节点间互访](guides/peer-services.md)。
- [远程 Shell 与文件](guides/remote-operations.md)。
- [连接内核接入](guides/connectivity-kernel.md)：主程序 WireGuard / ICE / TURN / HTTPS 路径。
- [当前实验环境部署](guides/current-experiment-deployment.md)：私有清单与保护策略。
- [手工分开部署](guides/manual-deployment.md)：历史静态 WireGuard Gateway / Agent 模式。

## 技术验证

- [控制存储与可变拓扑基础](validation/control-foundation.md)：首批实现与本地测试边界。
- [独立 ICE / TURN 验证记录](validation/ice-turn-validation.md)：历史探针结果，区别于主程序业务验收。
- 真实设备清单、凭据和现场验收结果放在工作区忽略目录 `.local/`，不随文档发布。

- [控制面 v2 配置与升级](guides/control-plane-v2.md)：独立角色、动态成员 API、缓存及迁移。
- [控制运行时重构验收](validation/control-runtime.md)：已执行测试与未覆盖的故障细项。
