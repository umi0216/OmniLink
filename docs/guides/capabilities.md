# 当前能力与下一阶段

本清单描述已接入主程序的能力。实验探针、预留接口、测试驱动不算正式功能；现场通过范围见验收记录。公网/内网是网络环境，角色与 Raft 投票身份独立。

| 能力 | 当前交付 | 仍未覆盖 |
| --- | --- | --- |
| 节点接入 | 一次性入网码、持久身份、主动建联、独立节点面板 | 一键安装和设备替换向导 |
| 业务连接 | WireGuard、ICE/STUN、TURN UDP/TCP/TLS、HTTPS 兜底 | 存量会话无损迁移、所有 NAT/弱网场景 |
| 服务与出口 | A 发布端口/网络出口，独立 Grant，B 多个本机 Binding；能力规划与持续策略校验 | SOCKS5 UDP、通用 UDP 端口发布、自动备用出口 |
| 反向代理 | 域名/IP 入口、路径前缀、多后端健康检查与权重、节点托管 | 公网 IP/DNS 自动漂移、全部入口配置统一模型 |
| 证书 | HTTP-01、手动 DNS-01、统一 DNS API 验证及自动续期 | 跨节点私钥分发、任意证书选择；手动 TXT 不自动续期 |
| 控制面 | 单机/可选 Raft、角色独立、Active-Active、动态成员 API、有界授权缓存 | 成员替换向导、灾难恢复自动化、全部崩溃点穷举 |
| 远程服务 | 普通服务账号 PTY、独立目录上传/下载/跨节点复制 | 终端恢复、断点续传、多用户权限体系 |
| 可观测性 | 本机一小时内存性能曲线、审计搜索、连接状态 | 持久指标、集中运行/访问日志、告警 |
| 系统网络 | 只读快照；独立助手管理 TUN/TAP、指定 IPv4/IPv6 路由/PBR、预览/确认/回滚与持久账本 | 默认路由、系统 DNS/NAT、通用防火墙；已实现自有 TUN 的双向逐包守卫与限时许可 |
| 三层 Mesh | 自动双栈 IPAM、原生包会话、节点互访、内部 DNS、可信源 IP/CIDR 与回程策略 | 完整站点运维、重叠网段隔离、多路由域；系统 DNS 需显式接入 |
| 其他协议与二层 | 有类型承载和适配边界 | SSH 隧道、Shadowsocks、QUIC、IPsec、TAP/VXLAN/MAC 学习 |

原生 Mesh 支持 IPv4/IPv6 TCP、UDP 和 ICMP echo，保留源地址，显式采用 Packet-over-stream 承载；不等同于内核 WireGuard 原生路由。Linux 用户态包出口支持 IPv4/IPv6 TCP/UDP；IPv6 接入需显式授权和 v3 协商，MTU 1280，不支持 ICMP、IPv6 扩展头或分片。TUN 经受管网络显式应用，包入口就绪不代表宿主路由已应用。控制面高可用不复制公网 IP、证书私钥、文件内容或 Shell/TCP 会话。

## 近期交付依据

新版地址授权、独立 Grant/Binding、逐包源集合和双栈执行器复用同一套控制面。IPv6 TCP/UDP、认证 TLS/WireGuard 会话、多源回复隔离及撤销由自动化用例验证；真实 Linux 隔离网络验证双栈 TUN、路由、普通服务账号、崩溃恢复和清理。见[双栈验收](../validation/dual-stack.md)。

三节点 Mesh 已验证六个方向的虚拟 IPv4/IPv6 TCP、UDP、Ping、原始源地址、DNS、撤销恢复、Leader 切换和 HTTPS/TURN UDP/TCP/TLS 路径，见[原生 Mesh 验收](../validation/native-mesh.md)。当前实验设备没有 IPv6 上行；隔离内核和认证会话通过不等于公网 IPv6 已验收。实际部署版本、全量检查、跨服务器业务及清理证据保存在私有发布记录中，不把可用 IPv4 路径推断为全网双栈可达。

## 后续顺序

稳定性与统一 DNS 自动化 → 子网/站点及 Network Manager → 出口分流 → 拓扑诊断 → 协议和二层。统一按[执行清单](../architecture/network-completion.md)及[实施账本](../architecture/network-mesh-roadmap.md)推进；各阶段以专项故障测试与现场结果记账。

系统配置见[受管网络](network-manager.md)、[原生 Mesh](native-mesh.md)。服务操作见[服务发布与接入](resource-services.md)、[控制面 v2](control-plane-v2.md)、[性能与系统状态](performance-system.md)。
