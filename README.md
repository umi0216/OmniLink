# OmniLink：自托管网络接入控制台

最终产品名称为 **OmniLink**。schema v2 的独立角色、多协调入口及动态成员管理见 [控制面 v2](docs/guides/control-plane-v2.md)。统一节点反代、Linux 整机出口与三投票节点控制面的配置和当前边界见 [OmniLink 网络功能](docs/guides/omnilink-network.md)。历史命令及服务路径保持兼容，构建同时生成 `bin/omnilink`。

源码在本工作区维护，本地编译后通过 SSH 同步源码与二进制。统一节点可按能力组合控制面、接入、反代和出口；历史 Gateway / Agent / Client 角色继续兼容。初始安装不发布任何业务服务。

控制台按八个功能区组织，使用方式及能力边界见 [控制台分区](docs/guides/workspace.md)。

当前功能、限制及后续顺序以[能力清单](docs/guides/capabilities.md)为准；节点服务操作使用[统一服务教程](docs/guides/resource-services.md)，控制配置使用[schema v2 指南](docs/guides/control-plane-v2.md)。下文静态 Gateway/Agent 安装命令保留兼容用途。

丢包、重连及恢复时间的已知边界见 [Mesh 连通性排查](docs/guides/mesh-connectivity-troubleshooting.md)。首次升级后偶发丢包仍保留为未定位事件，不能据此认定运营商原因。

## 首次初始化

新 Linux 节点支持 Shell 交互安装：`sudo bash scripts/install.sh ./bin/omnilink`。设置用户名、密码和节点名称后才启动面板；内部 Raft ID 自动生成并保持稳定。登录后可在「账号与节点」修改账号和显示名称，成员 ID 只读。详细步骤、权限及升级边界见 [首次安装与账号设置](docs/guides/initial-setup.md)。复杂拓扑继续使用既有部署脚本。

## 开发与目录

日常开发从 `make check`、`make build` 开始，`make package` 生成不含私有配置的源码包。需要 Go（版本要求见 `go.mod`）、Python 3.12+；JavaScript 语法检查使用 Node.js。构建脚本优先使用 PATH 中的 Go，也支持 `GO_BIN` 和本地 `.local/toolchain/go/bin/go`。

| 目录 | 用途 |
| --- | --- |
| `cmd/omnilink` | 正式命令入口；`cmd/stun-turn` 为兼容入口 |
| `internal/app` | 节点生命周期、授权、控制 API 与模块组装 |
| `internal/connectivity`、`cluster`、`ingress`、`egress`、`operations` | 连接内核、共识、反代、出口、远程操作 |
| `internal/platform`、`transport`、`security`、`storage`、`httpx`、`model` | 平台适配、传输及基础能力 |
| `internal/webui` | 控制台、节点面板、共享资源和第三方终端库 |
| `scripts`、`deploy` | 构建和部署工具；服务模板、证书辅助程序、脱敏示例 |
| `tests`、`experiments` | 跨模块测试与浏览器验收；独立技术实验 |
| `docs` | 使用教程、架构和验证记录 |
| `.local`、`bin` | 忽略的私有资料/缓存、构建产物 |

模块边界、审查结论和开发约定见 [工程结构与代码审查](docs/architecture/engineering.md)。完整教程入口见 [文档目录](docs/README.md)。旧脚本路径仍可使用，新实现统一放入对应子目录。

**更换服务器或自行分开安装：**见 [公网端与内网客户端分别部署](docs/guides/manual-deployment.md)。包含独立安装、密钥配对、检查链路、换网络与迁移步骤，不依赖原服务器地址。

**统一连接平台：**研发基线见 [总体设计与分阶段验收](docs/architecture/connectivity-platform.md)。主程序新增 WireGuard + ICE/TURN 业务路径和 HTTPS 回退，启用方法与验收边界见 [连接内核接入](docs/guides/connectivity-kernel.md)。此前独立探针结果仍保留在 [历史技术验证](docs/validation/ice-turn-validation.md)，与主程序业务验收分开记录。

**统一节点与应用出口：**新增 `-role node` 配置入口，可组合本机节点与协调能力，支持发布统一网络出口，由使用方选择 HTTP / SOCKS5 等接入。见 [组网与应用出口教程](docs/guides/application-exit.md)。Linux 双栈 TCP/UDP 出口、任意节点反代与可选 Raft 控制面已接入，见 [当前配置与边界](docs/guides/omnilink-network.md)；后续扩展按 [统一节点方案](docs/architecture/unified-nodes.md) 进行；以下旧角色仍兼容。

**当前版本部署：**默认更新当前独立公网实验环境，原公网环境保留原样。入口、私有配置和更新命令见 [当前实验版本部署](docs/guides/current-experiment-deployment.md)。

**添加内网节点：**见 [面板入网教程](docs/guides/node-enrollment.md)。公网生成一次性入网码，内网 HTTPS 面板填写地址注册，节点连接后可直接用于反向代理。

## 已实现

- 中文响应式控制台：登录、节点状态、反向代理、负载均衡、证书任务、操作记录。
- 公网生成十分钟有效的单设备入网码；内网简易 Web 面板支持登录、注册、连接状态、重连和清除本机接入信息。设备身份持久化，公网可撤销节点。
- 新入网节点主动建立 HTTPS 多路复用反向通道，可转发真实 HTTP/HTTPS 后端、WebSocket 与流式响应，无需手工配置 WireGuard。
- 启用连接内核后，新入网节点可使用用户态 WireGuard + ICE 直连或 TURN UDP/TCP/TLS 承载真实反代业务；自动模式保留 HTTPS 兜底，面板可选择强制路径并查看实际候选与加密链路流量。
- 兼容原有静态 WireGuard Agent：25 秒 keepalive，只添加节点之间的 `/32` 路由。
- 节点注册、10 秒心跳、30 秒租约、自动重连；Agent 可配置多个 Gateway 并独立注册。
- 按域名或独立 IP HTTPS 端口配置反向代理，每个后端单独选择接入节点和内网地址；支持 WebSocket 和流式响应。
- 加权轮询、按权重的最少活动请求分配、主动健康检查、异常/离线后端剔除。最少连接统计的是 Gateway 正在转发的请求或升级连接，不是底层 TCP 连接池数量。
- Let's Encrypt HTTP-01、手动 DNS-01 TXT、统一 DNS-01 API 自动验证；DNS-01 支持单域名或通配符证书，签发后自动安装 Nginx TLS 配置。HTTP 和 DNS API 模式支持 Certbot 定时续期。
- 节点服务可选择 [SSH](docs/guides/ssh-transport.md) 或 [Shadowsocks](docs/guides/shadowsocks-transport.md) 流承载，复用授权、目标策略和本地接入；支持范围与现场验收分别记录。
- 双栈原生 Mesh、子网与显式站点 NAT，默认/CIDR/UID/域名分流，授权拓扑与链路计数；系统资源统一由 Network Manager 预览、应用与回滚。
- 原生 WireGuard、QUIC、IPsec 包承载，以及独立 [TAP / VXLAN 二层网络](docs/guides/frame-networks.md)；能力不匹配时明确拒绝，不静默转换。
- 配置原子持久化；PBKDF2 密码哈希、Secure/HttpOnly 会话、CSRF 校验、登录限流。密钥与凭据不进入源码包。

## 部署角色与地址约定

本文使用「公网服务器」「内网服务器」「公网端隧道地址」「内网端隧道地址」作为占位说明。执行命令前替换为自己的地址和 SSH 用户；隧道地址使用互不冲突的私有 IPv4，不能用公网 IP 或业务 IP 代替。

| 角色 | SSH 占位 | WireGuard 地址占位 | systemd 服务 |
| --- | --- | --- | --- |
| 公网端 Gateway | `公网用户@公网服务器` | `公网端隧道地址/32` | `stun-turn-gateway` |
| 内网端 Agent | `内网用户@内网服务器` | `内网端隧道地址/32` | `stun-turn-agent` |

控制台：`https://公网IP:8443`。用户名 `admin`。自动部署生成的初始密码见开发机 `.local/console-login.txt`；独立安装生成的登录信息见公网服务器 `/root/stun-turn-console-login.txt`，文件权限均为 `0600`。首次使用公网 IP 的自签名证书。可通过 SSH 核对证书 SHA-256 指纹：

```sh
ssh 公网用户@公网服务器 'sudo openssl x509 -in /etc/stun-turn/console.crt -noout -fingerprint -sha256'
```

上表为原有静态 Agent 部署方式；新入网方式使用 `client` 角色，提供内网 HTTPS 面板。两种内网角色均无需安装 Nginx。

## 防火墙与云安全组

安装程序不修改用户的 UFW、iptables、nftables、云安全组和内网出口规则。用户在系统管理中明确配置网络能力后，Network Manager 仅维护归属于该事务的接口、路由和 nftables 资源。

| 公网端口 | 用途 | 开放时机 |
| --- | --- | --- |
| UDP 51820 | WireGuard | 建联必须 |
| TCP 8443 | HTTPS 管理控制台 | 管理访问时，建议限制来源 |
| TCP 80 | HTTP 代理与 ACME HTTP-01 | 发布 HTTP 服务或申请/续期证书时 |
| TCP 443 | 业务域名 / 默认 IP HTTPS | 发布 HTTPS 服务时 |
| TCP 9443–9452 | IP HTTPS 入口池 | 仅按实际选择放行对应端口，例如 9443 |

SSH 22 保留。内网节点需能主动访问公网 UDP 51820；不需要把内网 80/443 映射到公网。控制协议只绑定 WireGuard 地址 `:9080`，Agent 只绑定自身 WireGuard 地址 `:9081`。公网应用 `8080/8081/9090` 仅监听回环地址，由 Nginx 代理，均无需公网开放。

上述静态 WireGuard Agent 没有 TCP 回退。新入网客户端有 HTTPS 通道；启用连接内核后还支持 WireGuard over ICE/TURN。对应端口与证书信任见连接内核教程，不能把静态 Agent 的配置与新客户端混用。

## 使用方式

1. 登录控制台，在「接入节点」确认 Agent 在线。
2. 在「反向代理」新建规则，填写域名，选择节点，填写该节点能访问的地址，例如 `http://内网业务IP:业务端口/`；业务与 Agent 在同一机器时，也可使用该机器的回环 IP。
3. 可增加多个后端，分别选择节点、目标地址和权重，选择加权轮询或最少连接。
4. 配置健康检查路径，确保返回 HTTP 200–399。规则启用后只向租约有效、健康检查未过期的后端分配新请求。默认约每 5 秒检查，失败检测期间可能有请求返回 502；不会自动重放写请求。
5. 在「域名与证书」选择验证方式：HTTP-01 要求 A 记录指向当前入口、没有 AAAA 记录且公网 TCP 80 的验证路径可达；DNS-01 不要求 A 记录指向本机，也不需要 HTTP 入站。DNS-01 支持通配符（例如 `*.example.com`，该证书不包含根域名本身）。
6. 证书签发并安装后，可以在代理规则中开启 HTTP 到 HTTPS 跳转。

后端目前要求使用内网/回环 **IP 地址**，不接受主机名或公网地址；HTTPS 后端必须具有可验证的证书。健康检查默认 `/`，如应用首页需登录，请选择不需要登录的健康检查路径。多个域名共用一条规则时，保留 Host 的健康检查以第一个域名为准。

证书失败不会删除已有证书。面板显示最近一次申请的状态与签发时有效期；HTTP 与 DNS API 模式的自动续期由 Certbot 管理，手动 TXT 模式需在到期前回到面板重新发起验证，续期后的实时到期时间可在服务器执行 `sudo certbot certificates` 查看。删除代理只停止业务路由，不删除证书。

## IP 备用入口

在「反向代理 → 编辑规则 → IP 备用入口」选择 9443–9452 中的一个端口。每个端口只分配给一条规则；关闭或删除规则会停止该端口的业务转发。还可勾选「启用 IP 标准 HTTPS 443 入口」，同一公网 IP 仅一条规则使用标准 443。域名可以同时保留，也可以留空仅使用 IP 入口。IP 入口共用该规则的后端、健康检查和负载均衡，域名的 HTTPS 跳转不影响 IP 入口。

IP 入口形式为 `https://公网IP/`（标准 443）或 `https://公网IP:所选入口端口/`，转发到所选内网节点能访问的 `http://内网业务IP:业务端口/`。访问时直接输入公网 IP，不依赖域名解析；需自行放行所选端口。其他端口只在分配并放行后使用。

标准 443 可兼容只允许常用 HTTPS 端口的网络，以及固定连接 443 的 Vite 热更新客户端。

IP 入口使用控制台的 IP 自签名证书，首次访问可能显示证书信任提示，可按本文 SSH 指纹核对命令确认。所有传输仍使用 HTTPS。IP 入口单独转发到本机回环监听的 `8081` 端口，与域名入口隔离；外部传入的端口标识不能通过域名入口选择其他服务。

对于 Vite 开发服务，保持「保留原始 Host」关闭、健康检查 `/`。IP 入口提供备用访问路径，实际可达性仍取决于使用网络、所选端口和云平台接入策略。

`tests/browser/verify-ip-entry.mjs` 是环境相关的浏览器验收脚本，会修改其指定的代理规则。使用前应按自己的测试环境调整规则选择、目标地址和断言，不能作为通用的只读检查命令直接运行。

## DNS-01 验证

### 手动 TXT

在申请证书窗口选择「DNS-01 · 手动添加 TXT」。面板生成记录后，在 DNS 服务商添加显示的完整名称和 TXT 值（根区域的主机记录通常为 `_acme-challenge`）。点击「检查 TXT 并继续」，组件会查询系统 DNS 和权威 DNS，匹配当前记录值后才通知 CA 验证。可关闭窗口后从列表「查看 TXT / 继续」恢复操作，或取消任务。每次记录最多等待 30 分钟，重新申请会产生新记录值；签发后可删除本次记录。

手动 TXT **不能自动续期**，需要在到期前重新申请；Certbot 后台续期遇到手动证书会立即提示人工验证，不会启动长时间等待。

### DNS API 自动验证与续期

在「域名与证书 → 配置 API」选择本机安装的驱动、填写区域及凭据，再选择「DNS-01 · API 自动续期」。所有自动驱动共用验证、精确 TXT 清理与 Certbot 定时续期流程，面板不绑定服务商。驱动集合由 DNS-Lexicon 提供；其他 API 可通过版本化 HTTPS 驱动接口接入。未知 API 仍需兼容驱动，不能只填写一个 URL 就推断其鉴权和增删记录格式。

凭据只存在当前节点的 root 私有目录，不进入集群快照、源码或响应。驱动以独立普通账号执行；验证任务落盘后才改 DNS，凭据轮换不改变未完成任务的清理归属。手动 TXT 仍需人工续期。安装、驱动契约及故障恢复见 [DNS 自动化](docs/guides/dns-automation.md)。

## 本地开发与部署

需要 Go 1.26+、Python 3、SSH。主程序使用 coder/websocket、yamux、Pion ICE、WireGuard Go 及其用户态网络栈，依赖版本与校验和在 `go.mod`、`go.sum` 中锁定。若本机没有 Go，构建脚本也会使用 `.local/toolchain/go/bin/go`。

以下命令在项目根目录执行。当前默认部署读取 `.local/current-inventory.json`，独立实验模式只更新当前公网目标。自行部署完整 Gateway / Agent 时，先复制 [inventory.example.json](deploy/examples/inventory.example.json) 到 `.local/inventory.json`，将全部地址和用户占位符改为自己的配置，并准备好两端 SSH 与 sudo 权限。独立安装请使用前面的部署教程。

```sh
# 构建
bash scripts/build.sh

# 更新当前默认公网实验环境，包括主程序和已配置的 ICE 实验模块
python3 scripts/deployment/deploy.py

# 测试，包括真实回环 HTTP 链路与竞态检查
go test -race ./...

# 证书辅助程序的参数验证与 Nginx 回退测试
python3 -m unittest discover -s tests/python -p 'test_*.py' -v

# 首次安装服务器依赖并部署；不修改防火墙
python3 scripts/deployment/deploy.py --inventory .local/inventory.json --bootstrap

# 日常更新：本地构建，向两台机器同步源码、二进制和配置，重启对应程序
python3 scripts/deployment/deploy.py --inventory .local/inventory.json
```

浏览器验收脚本为 `tests/browser/browser-qa.mjs`，需在本地 `.local/qa` 安装 Playwright，并将 Chromium 安装至 `.local/browsers` 后运行 `PLAYWRIGHT_BROWSERS_PATH="$PWD/.local/browsers" node tests/browser/browser-qa.mjs`。该脚本要求初始规则为空，只创建停用规则验证增删改，随后清理，不发布业务。截图保存在 `.local/screenshots/`。

通过 `--inventory` 指定自己的服务器清单；不指定时脚本读取 `.local/current-inventory.json`，请先确认其内容再使用。保护名单会阻止对已保留环境的更新。完整部署模式下新增 Agent 时，在自己的清单增加一个唯一 `node_id` 和未使用的 WireGuard IP 后重新部署。部署脚本会生成独立凭据、在各服务器本地生成 WireGuard 私钥并配置节点。已有管理规则和证书保留。

部署同步的源码位于两台服务器 `/opt/stun-turn/src`；运行二进制为 `/opt/stun-turn/bin/stun-turn`，使用源码内容摘要作为版本号。修改只在本地工作区进行，服务器源码副本不作为开发入口。部署会短暂重启程序，已有长连接可能中断。

本地 `.local/deploy-secrets.json` 保存部署凭据及控制台初始密码，须妥善备份。不要删除后直接重新部署，否则会重新生成接入凭据。WireGuard 私钥只存在各自服务器 `/etc/wireguard/st0.key`。源码包明确排除 `.local`、`.git`、二进制及其他工作区内容。

## 运维

```sh
# 公网节点日志、状态
ssh 公网用户@公网服务器 'sudo systemctl status stun-turn-gateway --no-pager; sudo journalctl -u stun-turn-gateway -n 50 --no-pager'

# 内网节点日志、状态
ssh 内网用户@内网服务器 'sudo systemctl status stun-turn-agent --no-pager; sudo journalctl -u stun-turn-agent -n 50 --no-pager'

# 隧道握手，不输出私钥
ssh 公网用户@公网服务器 'sudo wg show st0 latest-handshakes; sudo wg show st0 transfer'

# 续期计划与证书
ssh 公网用户@公网服务器 'sudo systemctl list-timers certbot.timer --no-pager; sudo certbot certificates'

# 对照本地与远端构建版本
bin/stun-turn -version
ssh 公网用户@公网服务器 '/opt/stun-turn/bin/stun-turn -version'
```

持久数据为 `/var/lib/stun-turn/state.json`；服务器配置在 `/etc/stun-turn/`；业务证书由 `/etc/letsencrypt/` 管理。备份这些数据时应保持私密。证书申请使用 root 所有的窄权限辅助程序 `/usr/local/libexec/stun-turn-cert`，Gateway 进程本身以 `stunturn` 用户运行；辅助程序校验参数后才执行 Certbot，并在 `nginx -t` 失败时回退配置。

## 当前边界

历史 Gateway / Agent 模式管理一台公网 Gateway 和一个或多个内网 Agent，多 Gateway 注册本身不复制状态。统一节点模式已接入单机/可选 Raft、角色与投票集合解耦、Active-Active 协调及安全成员管理；公网业务入口 IP / DNS 漂移、已有业务会话无损接管仍不包含在内；证书支持按节点和用途显式授权分发，不随 Raft 自动复制。

新入网节点的反代业务可选 HTTPS、WireGuard + ICE 直连、WireGuard + TURN UDP/TCP/TLS；旧静态 WireGuard Agent 保持原模式。反向代理流量经选定入口接入；Mesh 可在节点间直连。已支持固定 TCP 互访、Linux 受管 TUN 接入的 IPv4/IPv6 TCP/UDP 出口，以及角色与投票数量解耦的控制状态复制。已接入带授权的双栈原生 Mesh、内部 DNS 和多对端共享 TUN。已新增 [SSH 流承载](docs/guides/ssh-transport.md)，支持固定 TCP、代理及显式 TCP 包适配，现场状态另见专项记录。Shadowsocks 流承载与 QUIC 原生包已接入，详见各自验收记录。通用 UDP 服务发布、TAP 二层互联及已有业务会话无损迁移尚未实现，按总体设计逐阶段交付。

参考：[WireGuard](https://www.wireguard.com/quickstart/)、[Go ReverseProxy](https://pkg.go.dev/net/http/httputil)、[Certbot Webroot](https://eff-certbot.readthedocs.io/en/stable/using.html#webroot)。

## 远程操作

公网面板新增「远程操作」：选择节点即可打开普通服务账号的交互式 Shell，并在独立收发目录上传、下载文件，或将文件复制到另一节点。复用现有 WireGuard / ICE / TURN / HTTPS 通道；节点需显式启用。安装、权限及限制见 [远程操作教程](docs/guides/remote-operations.md)。节点间复制由网关流式转发，被动互访可使用已授权的 Mesh 虚拟地址。

## 节点间 TCP 服务互访

A 发布 TCP 服务并授权给 B，B 在「使用服务」创建本机回环入口。支持节点间 WireGuard / ICE 直连、TURN 中继和 WireGuard 加密的 HTTPS 兜底，可查看实际业务路径并撤销授权。使用步骤与当前边界见 [节点间服务互访教程](docs/guides/peer-services.md)。

系统管理支持独立的[本机防火墙](docs/guides/server-firewall.md)：节点入站、出站、转发规则与试运行回退；不会自动改动其他程序的规则。

系统管理支持受管 VLAN/地址、区域规则、IPv4 NAT、DHCPv4 与过滤规则导入导出，见[本机网络与日志](docs/guides/host-network.md)。独立助手的 TUN/TAP、指定 IPv4/IPv6 路由/PBR 与确认回滚，见[受管网络](docs/guides/network-manager.md)。默认路由及后续协议扩展进度见[实施账本](docs/architecture/network-mesh-roadmap.md)。

IPv6 包接入须显式授权并协商 v3，当前为 MTU 1280 的 TCP/UDP 用户态执行器，详见[双栈配置](docs/guides/dual-stack.md)；原生网络服务采用独立执行器，见[原生 Mesh](docs/guides/native-mesh.md)。

受管 TUN 可选择[内核守卫](docs/guides/kernel-guard.md)：源地址、目标 CIDR、协议及端口 ACL，授权失效时由内核停止放行。需显式启用，不接管已有防火墙；原生 Mesh 的双向策略与限时许可复用该助手。

地址管理支持[可视化地址池和双栈自动分配](docs/guides/address-pools.md)，分配与服务授权、网卡配置独立。提供方原生内核路由已绑定正式业务会话；配置与验收见[原生 Mesh](docs/guides/native-mesh.md)及[专项记录](docs/validation/native-mesh.md)。

QUIC 原生包承载见 [使用说明](docs/guides/quic-transport.md) 与 [验收记录](docs/validation/quic-transport.md)。

可选的 Linux [IPsec 原生包执行器](docs/guides/ipsec-transport.md) 使用隔离的 IKEv2/XFRM 工作进程，安装与验收边界单独说明。

### 面板域名与证书共享

「系统管理 → 面板访问」可为面板选择域名证书，预览应用后限时确认，失败自动回退。节点身份证书独立保留。证书资源支持导入、复用本机签发结果、明确授权的证书包共享，以及使用方独立私钥的 CSR 签发与续期；反代和面板统一选择资源。操作步骤和部署边界见[面板证书指南](docs/guides/panel-certificates.md)。
