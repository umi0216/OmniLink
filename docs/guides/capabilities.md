# 当前能力与下一阶段

本清单描述已接入主程序的能力。实验探针、预留接口、测试驱动不算正式功能；现场通过范围见验收记录。公网/内网是网络环境，角色与 Raft 投票身份独立。

| 能力 | 当前交付 | 仍未覆盖 |
| --- | --- | --- |
| 节点接入 | 一次性入网码、持久身份、主动建联、独立节点面板 | 一键安装和设备替换向导 |
| 业务连接 | WireGuard、ICE/STUN、TURN UDP/TCP/TLS、HTTPS 兜底 | 存量会话无损迁移、所有 NAT/弱网场景 |
| 服务与出口 | A 发布 TCP/UDP 端口及网络出口，独立 Grant，B 多个本机 Binding、SOCKS5 UDP；能力规划与持续策略校验 | 原生不可靠 Datagram 承载、任意出口自动替换 |
| 反向代理 | 域名/IP 入口、路径前缀、多后端健康检查与权重、节点托管 | 公网 IP/DNS 自动漂移、全部入口配置统一模型 |
| 证书 | HTTP-01、手动 DNS-01、统一 DNS API 验证及自动续期；授权证书分发、用途选择与面板证书 | 手动 TXT 自动续期、无限制私钥共享 |
| 控制面 | 单机/可选 Raft、角色独立、Active-Active、动态成员 API、有界授权缓存 | 成员替换向导、灾难恢复自动化、全部崩溃点穷举 |
| 远程服务 | 普通服务账号 PTY、独立目录上传/下载/跨节点复制 | 终端恢复、断点续传、多用户权限体系 |
| 可观测性 | 本机一小时内存性能曲线、审计搜索、授权拓扑、实际路径与独立流量计数 | 持久指标、集中运行/访问日志、告警 |
| 系统网络 | 独立助手管理 TUN/TAP、双栈路由/PBR、默认出口、UID/域名选择、受管 DNS、显式站点 NAT；预览、确认、回滚和限时守卫 | 任意外部规则任意改写、跨平台进程名分流、隐式接管物理网络 |
| 三层 Mesh | 自动双栈 IPAM、原生包会话、节点互访、内部 DNS、可信源 IP/CIDR 与回程策略；独立 namespace 重叠地址隔离 | 隔离域隐式访问宿主、跨域转发；多域共享宿主时仍检查冲突 |
| 路由与路径 | 授权前缀、显式多跳路径、撤回、优先级、质量/成本滞回、两条预热备用 | 任意前缀泛洪、带宽聚合、存量 TCP 无损迁移 |
| 地址生命周期 | 租约续期、双栈 CIDR 分配、可信清理屏障回收与新代次 | 离线强制回收、自动压缩历史；回收证明目前要求暂停参与节点的本网络受管事务 |
| 报文与调度 | 端点 ICMP 错误关联、有界 IPv6 不可变扩展选项、WireGuard 认证 MTU 探测与分片、独立公平队列/限速及可选查找缓存 | 任意 IPv6 扩展/分片、全部中间路由器错误、内核卸载、所有协议的动态 MTU 恢复 |
| 协议 | 原生 WireGuard/QUIC/IPsec；SSH、Shadowsocks 流执行器；显式包适配 | 所有协议无条件适配所有入口、SSH/SS UDP；IPsec 需要 Linux XFRM |
| 二层网络 | 独立 Frame、受管 TAP、VXLAN / QUIC、可信 MAC/IP、ARP/ND、广播限速与隔离 | 裸 VXLAN/VTEP 互通、VLAN、任意 EtherType、物理桥接、无授权 MAC 学习 |

原生 Mesh 支持 IPv4/IPv6 TCP、UDP 和 ICMP echo；经能力协商可增加受控 ICMP 错误及有界不可变 IPv6 扩展选项，保留源地址，可选显式 Packet-over-stream 适配或独立原生 WireGuard、QUIC、IPsec 执行器。Linux 用户态包出口支持 IPv4/IPv6 TCP/UDP；IPv6 接入需显式授权和 v3 协商，MTU 1280，不支持 ICMP、IPv6 扩展头或分片。TUN 经受管网络显式应用，包入口就绪不代表宿主路由已应用。控制面高可用不复制公网 IP、文件内容或 Shell/TCP 会话。证书私钥分发走独立的授权加密交付，不作为 Raft 状态复制。

## 近期交付依据

新版地址授权、独立 Grant/Binding、逐包源集合和双栈执行器复用同一套控制面。IPv6 TCP/UDP、认证 TLS/WireGuard 会话、多源回复隔离及撤销由自动化用例验证；真实 Linux 隔离网络验证双栈 TUN、路由、普通服务账号、崩溃恢复和清理。见[双栈验收](../validation/dual-stack.md)。

三节点 Mesh 已验证六个方向的虚拟 IPv4/IPv6 TCP、UDP、Ping、原始源地址、DNS、撤销恢复、Leader 切换和 HTTPS/TURN UDP/TCP/TLS 路径，见[原生 Mesh 验收](../validation/native-mesh.md)。当前实验设备没有 IPv6 上行；隔离内核和认证会话通过不等于公网 IPv6 已验收。实际部署版本、全量检查、跨服务器业务及清理证据保存在私有发布记录中，不把可用 IPv4 路径推断为全网双栈可达。

## 实施与验收

本轮覆盖统一 DNS 自动化、子网/站点、出口分流、拓扑诊断、协议和二层。统一按[执行清单](../architecture/network-completion.md)及[实施账本](../architecture/network-mesh-roadmap.md)推进；各阶段以专项故障测试与现场结果记账。

系统配置见[受管网络](network-manager.md)、[原生 Mesh](native-mesh.md)、[二层网络](frame-networks.md)。服务操作见[服务发布与接入](resource-services.md)、[控制面 v2](control-plane-v2.md)、[性能与系统状态](performance-system.md)。

七项基础设施扩展的接入边界、验收阶段及专项记录见[网络基础设施第二阶段](../architecture/network-foundation-v2.md)。隔离管理器、授权多跳和地址回收需按各自指南显式启用，旧配置不自动扩大能力。
