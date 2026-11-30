# IPsec 原生包承载

`omnilink-native-ipsec-v1` 为 Linux 节点提供独立 Packet 执行器。服务、Grant、地址所有权、访问策略及 Mesh 路由沿用统一模型；不会把原始 IP 包转换成用户态 TCP/UDP 代理连接。

## 边界

- strongSwan IKEv2 协商 AES-256-GCM，Linux XFRM 执行 ESP。身份及临时凭据绑定已认证信令中的双方密钥和精确执行计划，不持久化 PSK。
- 每个会话位于独立网络和挂载命名空间，具有私有 TUN、XFRM、路由及配置。宿主不启动全局 IPsec 守护进程，不占用宿主 UDP 500/4500，不改宿主默认路由。
- IKE/ESP 的 UDP 数据报通过统一 ICE、TURN 或 HTTPS 路径传送。本版本仅用于 OmniLink 双端会话，不提供第三方 VPN 网关接入。
- IPv4/IPv6、多源 IP/CIDR、MTU 1280；原始源与目标地址保持不变。内核路由经过两跳，TTL/Hop Limit 相应减少 2。
- 当前业务范围为 TCP、UDP、ICMP Echo；不接纳 IP 分片、IPv4 选项或 IPv6 扩展头。协议号 253 保留给认证后的满 MTU 路径探测。
- 双端实际数据访问仍经过 NativeGuard；工作进程额外校验不可变源/目标范围。租期最多 15 秒，续期不能超过当前 Grant、地址授权、会话分配及权威缓存的有效期。
- 每节点最多 8 个 IPsec 会话。进程关闭、权限撤销或租期失效会清理所属命名空间和密钥。执行器故障与网络路径故障分别处理。

## 可选执行器安装

主程序保持普通服务账号运行，原 Network Manager 的权限保持不变。新增的 `omnilink-ipsec-manager` 只负责私有 IPsec 工作进程，root Unix socket 仅由 Network Manager 访问。

1. 安装与发行版匹配的 strongSwan `charon`、`swanctl` 及标准插件，以及 `iproute2`。Debian/Ubuntu 可使用以下命令；先检查已有 VPN 服务，不替换其配置：

   ```sh
   sudo apt-get install --no-install-recommends strongswan-charon strongswan-swanctl libstrongswan-standard-plugins iproute2
   ```

2. 将与节点同版本的二进制安装到 `/usr/local/lib/omnilink/omnilink`，安装 `deploy/systemd/omnilink-ipsec-manager.service` 和 `deploy/examples/ipsec-manager.json`，后者存放于 `/etc/omnilink/ipsec-manager.json`，root 所有、权限 `0600`。
3. 在现有 `/etc/omnilink/network-manager.json` 增加 `"ipsec_socket": "/run/omnilink-ipsec/control.sock"`。保留其他配置。该路径由管理员配置，面板请求不能指定任意 root socket。
4. 执行 `systemctl daemon-reload`、`systemctl enable --now omnilink-ipsec-manager`，然后重启 `omnilink-network-manager`。这会重建本机受管网络，应安排维护窗口。
5. 节点检测执行器可用后声明 IPsec 能力。在 Mesh 的“包承载”选择“原生 IPsec”，预览后应用。对端也必须具备该能力；缺少时不自动替换协议或扩大授权。

停用时先将相应 Mesh 接入切换到其他双方支持的承载，再移除 `ipsec_socket` 并停止 IPsec manager。不要直接删除仍被业务使用的工作进程。

## 运行诊断

`systemctl status omnilink-ipsec-manager` 检查本机执行器；面板会话状态展示实际 IPsec/IKEv2 与连接路径。依赖缺失、命名空间不可用、会话容量耗尽和租期失效均会拒绝接入。错误和状态接口不返回密钥或完整工作配置。

参考：[strongSwan XFRM 路由](https://docs.strongswan.org/docs/latest/features/routeBasedVpn.html)、[NAT-T 与自定义端口](https://docs.strongswan.org/docs/latest/features/natTraversal.html)。
