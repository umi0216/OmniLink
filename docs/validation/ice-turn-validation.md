# ICE / STUN / TURN 独立探针历史验证

本文记录独立 WebRTC 探针的历史结果。主程序后续集成使用 WireGuard over ICE，实际业务验收与配置见 [连接内核](../guides/connectivity-kernel.md)，不能用本文的探针结果代替主程序验收。

验证日期：2026-11-28。地址、公钥以外的接入凭据及设备清单放在开发机忽略目录 `.local/ice-lab/`；本文只使用公网端、内网端等角色说明。

## 验证结论

在一台公网服务器和一台经 NAT 出网的内网设备之间，已验证 ICE 直连、TURN UDP、TURN TCP、TURN TLS，以及测试对端退出后的重建连接。这些是当时的独立实验；同期静态 Gateway / Agent 使用 WireGuard。

以下各项进行了两轮验证，每次完整校验 32 条、每条 16 KiB 的随机二进制回传；回传内容含序号，逐字节比较。延迟是这组设备上的往返中位数，不是普遍性能承诺。

| 场景 | 两轮结果 | 往返中位数 | 路径证据 |
| --- | --- | --- | --- |
| ICE 直连 | 通过 | 约 13–15 ms | 选中候选对两端均非 relay |
| 自动选择 | 通过 | 约 12 ms | 收集 host / srflx / relay，实际选中直连 |
| 强制 TURN UDP | 通过 | 约 15 ms | 两端均为 relay，`relay_protocol=udp` |
| 强制 TURN TCP | 通过 | 约 16 ms | 两端均为 relay，`relay_protocol=tcp` |
| 强制 TURN TLS | 通过 | 约 16–17 ms | 两端均为 relay，`relay_protocol=tls` |
| 对端退出后重建 TLS 连接 | 通过 | 重建并完成本轮回传约 6.4 秒 | 控制器确认故障后建立新的 relay 连接 |

另验证了不带凭据的 TURN Allocate 请求：返回 `401` 鉴权挑战，没有分配匿名中继。TURN TLS 使用经过校验的实验自签名证书，通过进程级 CA 配置建立信任；没有跳过证书校验。

TURN TLS 持续回传检查也通过：约 65 秒内完成 64 条、合计 1 MiB 的内容校验，没有回传超时或数据不一致；该轮往返中位数约 25 ms，95 分位约 41 ms。这是短时连通性检查，不是长期可用性或带宽压测。

### 第二阶段：本设备换网，原内网设备不变

随后让运行控制器的本设备切换到另一个网络，原内网设备保持原网络。STUN 检查确认两端公网 IPv4 不同；原内网设备通过仅供管理的反向 SSH 通道保持可操作。数据负载由本设备与原内网设备上的探针收发，公网主机不再充当数据端点。

| 场景 | 换网后的结果 | 往返中位数 |
| --- | --- | --- |
| 仅 ICE 直连 | 建立数据通道超时 | 不适用 |
| 自动选择 | 通过，实际选中 host → relay 中继路径 | 约 66 ms |
| 强制 TURN UDP | 通过，两端 relay | 约 89 ms |
| 强制 TURN TCP | 通过，两端 relay | 约 70 ms |
| 强制 TURN TLS | 通过，两端 relay | 约 67 ms |

每个成功场景均校验了 32 条、合计 512 KiB 的随机数据。仅直连模式又独立复核一次，仍建立数据通道超时；不能仅凭超时断言某一端一定采用对称 NAT。自动模式的成功证明了这组网络中有中继候选可被选择，不代表已验证运行中的直连故障无缝切换到中继。

自动模式的持续收发检查也通过：约 69 秒内完成 64 条、合计 1 MiB 的内容校验，没有超时或内容不一致，实际持续使用 host → relay 路径；往返中位数约 76 ms，95 分位约 151 ms。这说明这组网络中中继兜底能够工作，短时测试不能替代长期稳定性验证。

这里的“对端退出”由测试控制器主动关闭公网探针的信令输入，令该真实探针进程退出，然后重新启动两个探针并使用 TURN TLS。它验证的是实验控制器的重连流程，没有验证生产网关自动切换，也不保持原连接或重放业务请求。

## 实验如何工作

```text
开发机控制器 ── SSH：配置、SDP 信令、状态 ── 公网探针 / 内网探针

数据路径一：内网探针 ═══ ICE 直接 UDP + DTLS/SCTP ═══ 公网探针

数据路径二：内网探针 ── TURN UDP / TCP / TLS ── 公网 TURN
                                                       │
                           公网探针 ── TURN UDP / TCP / TLS ──┘
```

- 探针使用 Pion WebRTC，负载通过可靠、有序的 DataChannel 收发，数据通道经过 DTLS 加密。
- ICE 收集 host、STUN 得到的 srflx，以及 TURN relay 候选并执行连通性检查。探针输出实际选中的候选类型和客户端到 TURN 的协议；不会仅凭建立了 PeerConnection 就判定成功。
- SSH 只承担实验的认证信令和控制，不承载被校验的回传负载。没有新增匿名信令 HTTP 服务。
- TURN TCP/TLS 指**客户端到 TURN 服务器**的传输方式，中继侧仍使用 UDP。它与 ICE-TCP 直接候选、通用 TCP 端口映射是不同能力。
- 强制 relay 测试排除了直接候选，证明经 TCP/TLS 承载数据可用；本次没有修改防火墙来实际阻断整个内网 UDP 出口。

依据：[ICE RFC 8445](https://www.rfc-editor.org/rfc/rfc8445.html)、[TURN RFC 8656](https://www.rfc-editor.org/rfc/rfc8656.html)、[Pion WebRTC](https://github.com/pion/webrtc)、[coturn](https://github.com/coturn/coturn)。

## 文件与部署隔离

实验源码在 [experiments/iceprobe](../../experiments/iceprobe)，有独立 `go.mod` 和 `go.sum`。主程序现引入 Pion ICE 与 WireGuard Go，独立探针仍使用 WebRTC DataChannel，两者的构建和验证保持独立。

| 文件或位置 | 用途 |
| --- | --- |
| `main.go` | 两端通用探针，JSON 标准输入/输出协议 |
| `provision.py` | 上传源码和二进制，配置独立 TURN 实例 |
| `run.py` | 通过 SSH 配对、测量、验证选中路径和故障重连 |
| `check_auth.py` | 检查公网 TURN 拒绝无凭据分配 |
| `prepare_roaming.py` | 换网前建立并检查仅用于管理的反向 SSH 通道 |
| `check_network.py` | 比较本设备与内网端的 STUN 公网出口，仅输出是否不同 |
| `inventory.example.json` | 通用设备清单模板，全部地址需自行替换 |
| `.local/ice-lab/` | 开发机私有设备清单、TURN 共享密钥、实验公共证书、构建缓存、验证报告 |
| `/opt/stun-turn-ice-lab/` | 两端探针二进制、公共证书及源码副本 |
| `/etc/stun-turn-ice-lab/` | 公网端独立 TURN 配置和 TLS 私钥 |
| `stun-turn-ice-lab.service` | 公网端实验 TURN 服务 |

两端探针仅测试时通过 SSH 启动，不作为常驻内网业务 Agent。TURN 使用 REST 风格 HMAC 临时凭据，测试控制器签发的用户名约十分钟后过期；服务端长期共享密钥仅供可信控制器保管，不交给访问客户端。

TURN 配置限制会话数、带宽、分配时长和中继端口范围，并拒绝转发到回环、私网和其他特殊 IPv4 地址；仅用于公网对等端中继。日志中出现私网候选被拒绝，可能来自 ICE 对不可用候选的检查，不应为此取消这些访问限制。

公网原有 Nginx、Gateway 和 WireGuard 服务没有因实验而重启，原业务转发规则保持原状；云安全组与防火墙仍由管理员自行配置。

## 自行复现

适用本次验证的 Linux amd64 设备。开发机需要 Go 1.24+、Python 3、SSH；两端需要可执行静态 Linux 程序，公网机器需要先安装 coturn。部署用户需要非交互 sudo 或 root 权限。首次安装 coturn 后，若发行版自动启动了默认实例，先停止该默认实例，再部署本实验实例；不要占用已有的正式 TURN 服务。

在项目根目录执行：

```bash
mkdir -p .local/ice-lab
chmod 700 .local/ice-lab
cp experiments/iceprobe/inventory.example.json .local/ice-lab/inventory.json
chmod 600 .local/ice-lab/inventory.json
# 编辑清单：公网 SSH、公网对外 IP、公网网卡 IP/名称、内网 SSH、内网网卡名称。
```

公网端 `gateway_public_ip` 是外部看到的地址；`gateway_bind_ip` 是该云主机实际网卡上的地址。云平台做一对一公网映射时，两者可能不同。隧道接口和 Docker 网桥不作为本实验的出网接口。

先在各自的网络规则中配置：

| 公网端口 | 用途 |
| --- | --- |
| UDP / TCP 3478 | STUN / TURN |
| TCP 5349 | TURN TLS |
| UDP 49160–49179 | 公网探针直接候选端口 |
| UDP 49180–49200 | TURN 中继分配池 |

内网需允许相应出站及返回流量；管理员自己设置规则。配置这些端口不会把它们加入现有业务的 IP 入口池。

编译实验模块，以下使用已有的本地 Go 工具链；若 Go 已在 PATH 中，也可替换为 `go`：

```bash
cd experiments/iceprobe
GOMODCACHE="$PWD/../../.local/ice-lab/go-mod-cache" \
GOCACHE="$PWD/../../.local/ice-lab/go-cache" \
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
../../.local/toolchain/go/bin/go build -trimpath -o ../../.local/ice-lab/iceprobe .
cd ../..
python3 experiments/iceprobe/provision.py --inventory .local/ice-lab/inventory.json
```

`provision.py` 只安装实验文件和实验服务，不安装系统依赖、不配置网络规则。它会重启实验 TURN 服务，正在跑测试时不要执行。实验 TLS 证书初次部署时生成，有效期 30 天；公网地址或证书改变后需要重新核对并分发公共证书。共享密钥及配置不要提交 Git。

执行完整复测和鉴权检查：

```bash
python3 experiments/iceprobe/run.py --inventory .local/ice-lab/inventory.json \
  --scenarios direct auto relay-udp relay-tcp relay-tls reconnect-tls \
  --repeat 2 --output .local/ice-lab/verified-results.json
python3 experiments/iceprobe/check_auth.py --inventory .local/ice-lab/inventory.json
```

约一分钟持续回传检查：

```bash
python3 experiments/iceprobe/run.py --inventory .local/ice-lab/inventory.json \
  --scenarios relay-tls --messages 64 --interval-ms 1000 \
  --output .local/ice-lab/soak-results.json
```

报告不会保存 SDP、IP 地址或凭据，仅保留角色、候选类型、协议和测量结果。报告仍按私有文件保存。输出中的 `protocol=udp` 是 ICE 中继候选的网络类型；判断客户端到 TURN 是否用了 TCP/TLS，应看 `relay_protocol`。

停用实验时，在公网机器执行：

```bash
sudo systemctl disable --now stun-turn-ice-lab
```

需要恢复时执行 `sudo systemctl enable --now stun-turn-ice-lab`。这不影响原有 Gateway / Nginx / WireGuard。测试控制器退出后，两端探针应随 SSH 输入结束而退出，可用 `pgrep -af /opt/stun-turn-ice-lab/iceprobe` 检查。

## 本设备换 Wi-Fi，内网设备保持原网络

这个拓扑由本设备直接运行客户端探针，原内网设备运行另一个探针，公网服务器只提供 SSH 信令转接和 STUN/TURN。换网前先准备管理通道，避免原内网 SSH 地址不可达后无法继续操作：

```bash
python3 experiments/iceprobe/prepare_roaming.py --inventory .local/ice-lab/inventory.json
```

脚本让内网设备主动连接公网 SSH，在公网机器回环地址监听 `22222`，转发到原内网 SSH。它不开放额外公网端口，不修改全局 SSH 配置或防火墙；使用专用密钥、严格主机密钥校验以及受限的转发授权。专用公钥的登录授权在两天后过期，私钥保留在内网端。

确认输出 `reverse-control-ready` 后，再让本设备切换到另一条宽带或手机流量热点，内网设备保持原网络且不要关机。同一路由器的不同 Wi-Fi 不一定是不同公网出口。

```bash
python3 experiments/iceprobe/check_network.py --inventory .local/ice-lab/roaming-inventory.json
python3 experiments/iceprobe/run.py --inventory .local/ice-lab/roaming-inventory.json \
  --topology client-agent --scenarios direct auto relay-udp relay-tcp relay-tls \
  --output .local/ice-lab/roaming-results.json
```

出口检查输出 `different_public_ipv4=true`，可确认两端的 STUN 公网 IPv4 不同；输出 `false` 仅表示观察到相同公网 IPv4，不能据此区分同一路由器与运营商共享出口。出口检查失败时，先区分 STUN UDP 不通与 SSH 管理连接不通，再检查 TCP/TLS 中继。

`check_network.py` 将具体映射地址保存在私有文件 `.local/ice-lab/roaming-network.json`，不打印地址；它和不含候选 IP 的数据测量报告分开保存。`client-agent` 拓扑不会将内网对端伪装成公网主机，也不使用公网探针专属的候选端口范围。

该管理通道由内网 `stun-turn-ice-control.service` 维持并在断线后重试。实验结束后可在内网设备自己的控制台执行 `sudo systemctl disable --now stun-turn-ice-control`，并从公网用户的 `authorized_keys` 中只删除本次专用公钥对应的行；该行的唯一标记保存在 `.local/ice-lab/roaming-control-state.json`。停用后，经此通道的 SSH 会中断。不要删除其他已有授权。

OpenSSH 限制选项依据：[authorized_keys 格式](https://man.openbsd.org/sshd.8#AUTHORIZED_KEYS_FILE_FORMAT)。

## 接入正式系统前需要完成的工作

**真正的访问端到内网 P2P，需要访问端参与。** 普通浏览器直接访问公网域名，流量仍经过公网入口。可以提供本地接入客户端，或者为支持的网页实现 WebRTC DataChannel 接入；现有网站不会自动获得 P2P 能力。

第一阶段的公网探针拥有公网入口，内网探针位于 NAT 后；第二阶段已使用换网后的本设备与原内网设备，覆盖了一组不同公网出口的双 NAT 场景。还需要覆盖更多 NAT 类型、运营商和移动网络组合，才能评估实际打洞成功率。同一局域网里的两台设备不能替代跨网验证。

正式系统建议按以下顺序演进：

1. 在现有节点身份认证基础上增加信令和服务授权，避免节点可任意连接未授权设备；临时 TURN 凭据由已认证的控制面签发。
2. 增加连接管理层：采集 ICE 选中路径、延迟、连续失败、重连次数；按连接情况启用直连或中继，并避免频繁切换。保留现有 WireGuard 路径，逐步增加经过验证的 TCP/TLS 中继路径。
3. 将隧道流量或业务代理接到该连接层，处理背压、流控、连接数限制和资源回收。优先验证 HTTP 与 WebSocket；通用 TCP/UDP 映射另行实现。
4. 实现故障检测、ICE restart、NAT 变化后的重建连接。连接重建不等于业务无缝恢复：写请求不能盲目自动重试，长连接需要上层重连或会话恢复协议。
5. 部署多个独立公网信令 / TURN 节点，处理授权、配置、证书同步和入口故障转移。只有一台公网机器时，TURN 与信令仍有共同故障点。
6. 测试实际阻断 UDP、阻断特定端口、改变内网出口、停止 TURN 和更换公网节点的场景；再评估是否需要专用 IP 或域名来提供标准 HTTPS 端口上的 TURN TLS，避免与现有 Nginx 监听冲突。

ICE 和 TURN 提供多种可连接路径，但不能保证任意网络下可用。本次结果是上述实现路线的技术依据，不代表已完成生产流量切换、多公网高可用或业务无缝迁移。
