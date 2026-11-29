# 统一网络连接平台：总体设计与交付标准

本文件是项目后续研发基线。目标是在物理网络或中继路径可达且访问经过授权的前提下，让用户声明连接目标，由连接内核建立、维护并选择安全路径。以 Linux、Go 和现有单程序多角色为起点，逐步扩展到设备、网络、服务、公网入口及浏览器。

节点方向见[统一节点、服务入口与代理出口](unified-nodes.md)：公网/内网是网络属性，节点能力按需组合。控制面约束与实现进度以[控制与数据分离总方案](control-data-separation.md)为准；出口专项以[统一出口与流量接入解耦](egress-access-separation.md)为准，将服务、流量接入、通信协议和连接路径分开，不再把 Proxy/TUN 定义成两种出口服务。下文分层路线保留为能力全景，不等于全部已经实现。已上线的授权 TCP 服务互访见[互访教程](../guides/peer-services.md)，不等同于完整 Mesh。

## 架构边界

- 控制平面：设备身份、注册、服务目录、授权、配置、协商、吊销及审计。
- 连接内核：有类型的数据承载、路径状态、健康检查、选择、重试、统计与生命周期。
- 协议适配器：WireGuard、ICE/STUN/TURN、HTTPS，以及后续 QUIC、SSH、SOCKS5、Shadowsocks。
- 数据平面：反代、端口映射、路由、虚拟网卡及二层交换。
- 平台适配：socket、TUN/TAP、路由、网卡；权限与操作系统差异在此隔离。
- 管理界面：公网管理、节点面板、CLI，后续 SDK。界面只展示真实能力和实际使用路径。

Identity、Node、Network、Service、Endpoint、Path 是资源对象；Node ID 不依赖 MAC 或当前 IP。协议密钥与节点身份绑定，但不同协议不直接复用私钥。服务最终使用稳定 Service ID 访问，目标解析为节点与授权服务。

## 有类型的承载与组合

| 数据形态 | 使用方式 | 边界 |
| --- | --- | --- |
| Frame | TAP、以太网、VLAN、VXLAN | 独立广播域，需 MAC 学习、隔离、环路及风暴控制 |
| Packet | TUN、IPv4/IPv6、WireGuard | IP 路由及 AllowedIPs，不等于物理局域网桥接 |
| Datagram | UDP、ICE、TURN、QUIC Datagram | 保留报文边界，明确 MTU、丢包及顺序语义 |
| Stream | TCP、TLS、WSS、SSH、QUIC Stream | 可靠字节流，不能冒充无损报文通道 |

应用协议通过这些承载访问：HTTP 原生反代；数据库、SSH、RDP 等可通过通用 TCP 或 IP 网络透传。复杂多端口协议及广播发现需要专用适配或虚拟网络。

MAC 只在相应链路/广播域寻址。WireGuard 原生承载是 UDP；本项目通过数据报适配器把其密文接入 ICE 选择的路径。TURN TCP/TLS 指端点到中继的承载，不能据此声称整个路径没有 UDP。QUIC 本身使用 UDP。TLS 恢复、路径重连、业务会话续传是不同能力。

## 首个业务集成切片

现有节点注册与 HTTPS 反向复用通道继续承担可靠接入。新增经身份认证、证书固定的协商通道，交换临时 WireGuard 公钥与 ICE 凭据/候选；TURN 仅签发短期凭据，不下发共享密钥。

业务栈：HTTP/WebSocket → 复用流 → 用户态 TCP/IP → WireGuard → ICE 数据报适配 → 直连或 TURN。保留独立 HTTPS 业务通道，新的连接可在加速路径故障后回退。用户态网络栈首先只承载节点间业务通道，不修改宿主路由、不自动建立站点互联。

一期必须满足：

1. 同一已注册节点、同一业务配置能走 HTTPS、WireGuard + ICE 直连、WireGuard + TURN UDP/TCP/TLS。
2. 路径通过真实 HTTP 上传/下载、WebSocket、流式响应验收，核对实际选中候选与数据计数。
3. 自动模式保留 HTTPS 兜底；强制验证模式失败时不能偷偷用 HTTPS 让测试假通过。
4. 吊销、重新注册、断开、重启均关闭旧连接及候选资源；协商有认证、大小/时间/并发限制。
5. 一期只承诺新连接重新选路。故障时已有 TCP/HTTP/WebSocket 可能中断；不自动重放写请求，不宣称无损迁移。
6. 公网入口到节点直连仍经过公网入口；节点互连 Mesh 是后续独立验收项目。

## 分阶段路线

| 阶段 | 可交付能力 | 验收门槛 |
| --- | --- | --- |
| 0 | 身份/资源模型、承载类型、路径生命周期 | 主程序使用抽象；兼容已有配置与注册 |
| 1 | 现有 HTTP(S)/WebSocket 业务接入 WG、ICE、TURN、HTTPS 选路 | 真实业务矩阵、强制路径、故障回退、重启恢复 |
| 2 | 通用 TCP/UDP 服务、服务目录、DNS；TUN 与双栈虚拟地址 | 数据库/SSH、UDP 回显、隔离授权、MTU、地址重叠 |
| 3 | 节点间 Mesh、子网路由、站点互联、出口节点 | 两个 NAT 网络真实互联、断网换网、路由隔离、权限撤销 |
| 4 | SOCKS5、SSH、Shadowsocks、QUIC、HTTP CONNECT | 每种协议的真实客户端互操作，能力协商与自动化回归 |
| 5 | 多 Gateway/Relay、配置与身份同步、故障转移 | 单入口/中继失效，控制平面失联，配置冲突与恢复 |
| 6 | TAP、Ethernet、VXLAN、VLAN、MAC 学习 | 独立广播域、ARP/DHCP、环路/广播限流，不默认桥接物理 LAN |
| 7 | 浏览器 WebRTC、Windows/macOS、移动平台 | 每个平台实际安装、网络切换、权限与后台限制 |
| 8 | 插件规范、多租户、策略调度、SDK、可观测性 | 租户隔离、兼容性、资源上限、升级回滚与负载测试 |

IPsec、GENEVE、GRE、BGP/OSPF、MPTCP、DHT、工业协议等作为后续可选适配；优先集成成熟实现，不重写操作系统协议栈或密码算法。PCP/UPnP/NAT-PMP 需显式启用，不能擅自修改网关映射。

## 验收与发布记录

能力区分为设计、独立验证、主系统集成、设备验收四个状态。研发清单不能以目录存在或探针成功计数。每次记录版本、设备角色、拓扑、实际路径、业务负载、结果及限制。

测试覆盖同 LAN、不同 NAT、热点、IPv4/IPv6、强制中继、UDP 受限、低 MTU、重启与中继失败。未实际执行的环境单列，不由强制中继推断 UDP 已被封禁。控制平面双活需要共享一致性与身份/策略同步，增加两台入口不自动等于高可用。

源码与脱敏文档在工作区维护，真实设备、密钥、测试日志和部署回滚副本放在忽略目录。新版本仅部署当前授权目标，既有受保护环境维持不更新。用户管理的防火墙与安全组维持原约定。

参考实现：[WireGuard Go](https://git.zx2c4.com/wireguard-go/)、[Pion ICE](https://github.com/pion/ice)、[Linux TUN/TAP](https://docs.kernel.org/networking/tuntap.html)。
