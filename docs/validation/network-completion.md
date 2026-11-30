# 网络能力联合验收

本轮按[实施清单](../architecture/network-completion.md)推进，沿用控制/数据分离、通用资源、地址所有权和独立执行器。报告区分真实设备业务、隔离内核测试与本地集成测试。

| 范围 | 已有证据 | 专项记录 |
| --- | --- | --- |
| DNS 自动化 | 90 个 API 驱动与通用 HTTPS 契约；共享任务、凭据和续期；32 项 Python 回归 | [DNS](dns-automation.md) |
| 子网与站点 | 双栈原地址互访、缺失回程失败、显式 NAT 恢复；内核源校验及精确连接清理 | [站点互联](site-routing.md) |
| 出口与分流 | 默认/CIDR/UID/DNS 目标选择，已有连接保持源路径，TTL、助手重启、撤权和清理 | [流量选择](traffic-selection.md) |
| 拓扑与诊断 | 按本机授权展示声明与实际链路；无扫描、无观测不猜测、撤权撤回 | [拓扑](topology.md) |
| WireGuard | 三设备双栈真实业务、完整 MTU、Leader 切换、撤权、TURN 中断恢复 | [WireGuard](native-wireguard.md) |
| SSH / Shadowsocks | 独立 Stream、显式 TCP 包适配与实际出口；缺少的协议能力明确拒绝 | [SSH](ssh-transport.md)、[Shadowsocks](shadowsocks-transport.md) |
| QUIC / IPsec | 独立 Packet、HTTPS 与 TURN 各路径业务；IPsec 在具备 XFRM 的设备运行 | [QUIC](quic-transport.md)、[IPsec](ipsec-transport.md) |
| Frame | 三设备双域双栈 TCP/UDP 与完整 MTU 通过；故障及持续运行验收进行中 | [二层网络](frame-networks.md) |

## 故障验收边界

- 控制：真实三成员 Raft 集成覆盖 Leader 变化、失去多数派、缓存期限与撤权；现场的连续业务连接随 Leader 转移另记在专项报告。
- 数据：实际删除隔离底层接口地址，验证 ICE 直连失效后恢复 HTTPS；不冒充物理 Wi-Fi 切换，不承诺已建立 TCP 跨路径无损迁移。
- 系统：网络助手的实际内核事务覆盖冲突、过期、重启、回程、源地址伪造和只清理自有资源。现场辅助服务使用独立测试地址与普通服务账号。
- DNS：未持有各家真实账户，未申请用户公共 CA 证书；驱动加载和契约测试不等于所有供应商真实签发。未知 API 必须满足驱动或 HTTPS 契约，不能靠统一抽象凭空推断鉴权方式。
- 平台：当前系统网络管理以 Linux 为执行目标。WSL2 测试内核缺少 XFRM 时，IPsec 明确不可用；不会静默换协议。

现场原始日志、设备清单、配置备份和发布摘要仅保存于开发机忽略目录。最终发布记录须包含配套源码与二进制摘要、逐台结果及故障后的清理确认。
