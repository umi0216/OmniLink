# 隔离网络

同一节点可以配置宿主 Mesh 和最多 15 个隔离网络。每个隔离网络使用 Linux network namespace，具有自己的虚拟接口、路由、DNS 和连接跟踪。不同隔离网络可以使用相同地址和端口；它们仍使用正常的服务声明、Grant、源地址授权及逐包访问校验。

隔离网络内的服务需运行在对应 namespace 中。宿主上的既有服务继续由宿主 Mesh 接入；新增隔离网络不会迁移物理接口，也不会自动获得访问宿主服务或其他隔离网络的权限。

## 启用

先安装同版 OmniLink 和[网络助手](network-manager.md)。需要 Linux 的 network namespace、持久 TUN、nftables，以及 `ip`、`nsenter`、`setpriv`。这些工具通常由 iproute2、nftables 和 util-linux 提供。

1. 将 `deploy/examples/domain-manager.json` 安装为 root 持有的 `/etc/omnilink/domain-manager.json`。
2. 将 `deploy/systemd/omnilink-domain-manager.service` 安装至 systemd 单元目录；按现有部署核对主程序路径。
3. 执行 `systemctl daemon-reload`、`systemctl enable --now omnilink-domain-manager`。
4. 在已有网络助手配置中加入 `"domain_socket": "/run/omnilink-domains/control.sock"`，重启网络助手。普通节点程序继续使用原 `network_socket`，不增加 root 或 namespace 权限。

隔离管理进程只有本机 root Unix 入口；现有网络助手核验服务账号，再转发固定的类型化操作。不要增加 `PrivateMounts`、`PrivateTmp`、`ProtectSystem` 等会建立临时 mount namespace 的选项：持久 namespace pin 必须与 PID 1 共享挂载环境，程序会检查这一点。每域 worker 在进入正确 namespace 后、启动 Go 运行时前收窄权限。

隔离管理进程的 `CAP_SYS_PTRACE` 用于读取 `/proc/1/ns/mnt` 并验证持久挂载环境；Linux 会对该链接执行 ptrace 访问检查，收窄后的 root 权限集仍可能被拒绝。该能力仅在本机 root 管理服务中，不赋予主程序或每域 worker；worker 的能力上限仍只有 `NET_ADMIN`、`NET_RAW`。平台若阻止读取 PID 1 信息，应保留拒绝启动行为，不能跳过环境验证。

## 面板

进入 **系统管理 → Mesh 组网**：

1. 在地址管理中为本节点分配需要的路由域和地址。
2. 点击 **＋ 隔离网络**，选择尚未使用的路由域。新配置默认停用。
3. 切换到该网络，点击 **配置**，选择本机地址、承载与路径，预览后启用。
4. 声明服务并建立同域的节点授权。没有授权的节点不会因为同处一个组网而获得访问权限。
5. 删除前先停用，等待事务撤回；无法核实资源归属时保留现场并报告错误。

宿主 Mesh 与隔离网络不能同时使用相同的权威路由域。接口名称、路由表编号和 DNS 监听端口则可以在不同 namespace 中重复。路由域和本机归属固定；更换身份或网络需要新增配置。退网会保留旧归属供清理，不将旧地址和资源转移到新身份。

## 域内应用

面板网络状态 API 返回 namespace 引用，其中 `scope` 和 `generation` 标识具体实例。root 运维人员可从隔离管理账本 `/var/lib/omnilink-domains/pins/registry.json` 核对对应 scope 摘要及代次；该摘要目录下的 `net` 是持久 pin。

通过系统自己的 namespace 接口启动应用，例如：

```bash
# 将 <scope-key> 替换为账本中的对应键；先核对网络、节点和代次。
sudo nsenter --net=/var/lib/omnilink-domains/pins/<scope-key>/net -- ip address
```

长期服务可使用 systemd 的 `NetworkNamespacePath=` 指向这个 pin，同时保留应用原有的普通账号、文件权限及服务管理方式。应在隔离网络已经建立后再启动应用。网络被删除重建后，旧进程仍可能持有旧 namespace；需明确重启到核对过的新实例，不能按相同 IP 推断它已经迁移。

Mesh DNS 在本域回环地址提供 `.mesh.` 解析，既不改宿主解析器，也不解析公网域名。将域内应用的解析配置显式指向该监听；网络 namespace 本身不会替应用更换 `/etc/resolv.conf`。DNS 名称只来自有效消费授权，期限不超过网络租约。

## 验证边界

已通过开发机隔离环境的双域、双栈真实 TCP/UDP over WireGuard、同五元组 UDP 回程、独立 DNS 答案、逐域撤权、worker 强制终止恢复、删除与代次替换测试。当前三节点跨设备业务、逐域撤回、切主与管理器重启也已通过；详见[统一验收记录](../validation/network-foundation-v2.md)。

当前隔离域的系统事务限定为 Mesh TUN、内核守卫、私有路由和规则。物理子网接入、跨域转发、TAP 与 NAT 不因启用隔离而自动开放；它们需使用明确的独立接入与授权模型。
