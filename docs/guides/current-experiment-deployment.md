# 当前实验版本的部署方式

后续新版本的默认目标是当前公网实验服务器；原公网环境保留原样，可以继续使用已经部署的实验程序，但不上传新版本、不改配置、不重启其服务。真实服务器地址只保存在开发机私有配置中。

## 默认更新入口

在项目根目录执行：

```bash
# 更新当前实验目标的控制台、主程序、ICE 探针和实验 TURN 配置。
python3 scripts/deployment/deploy.py
```

默认读取 `.local/current-inventory.json`。当前独立实验模式只更新其中的公网目标，不连接或更新其他内网设备。设置了 `ice_inventory` 时，会一并构建独立实验二进制，并以 `--gateway-only` 上传探针及配置 TURN。

首次安装系统依赖时可使用 `--bootstrap`。安装和更新不修改用户的防火墙或云安全组；安装前应确认当前目标和端口情况。

| 私有文件 | 作用 |
| --- | --- |
| `.local/current-inventory.json` | 当前默认公网目标和部署模式 |
| `.local/deployment-policy.json` | 原环境保护名单 |
| `.local/current-lab/deploy-secrets.json` | 当前控制台凭据，与原环境分开 |
| `.local/current-lab/console-login.txt` | 当前控制台的登录信息 |
| `.local/current-lab/console.crt` | 从已认证 SSH 通道取得的控制台公共证书 |
| `.local/current-lab/ice/inventory.json` | 当前实验公网设备配置 |
| `.local/current-lab/ice/` | 当前实验的 TURN 共享密钥、公共证书、二进制和报告 |
| `.local/preserved-deployment/` | 原部署清单的私有备份 |

不要将这些私有文件提交 Git 或打进源码包。仓库的 `deploy/examples/inventory.json` 和 `deploy/examples/inventory.example.json` 都是通用模板，不能直接作为真实目标使用。

部署脚本在开始远端更新前检查保护名单，并解析 SSH 别名，避免通过不同用户名或别名误更新原服务器。只有用户之后明确重新授权，才调整保护策略；不要把删除保护文件作为绕过方式。

## 实验服务和入口

当前公网服务器已有其他服务使用标准 HTTPS 端口，本项目保留已有服务，单独使用：

| 入口 / 服务 | 用途 |
| --- | --- |
| `https://公网IP:8443` | 实验控制台 |
| TCP `9443–9452` | 按规则分配的实验 IP 业务入口 |
| UDP / TCP `3478` | STUN / TURN |
| TCP `5349` | TURN TLS |
| UDP `49160–49179` | 公网探针候选端口 |
| UDP `49180–49200` | TURN 中继分配池 |
| `stun-turn-gateway.service` | 当前主程序，非 root 用户运行 |
| `stun-turn-ice-lab.service` | 当前独立实验 TURN 服务 |

初始部署没有内网节点和业务规则。控制台可以独立启动，不会复制原环境的业务或凭据。新增节点现在使用公网「接入节点 → 生成入网码」，然后在内网面板注册加入；见 [面板入网教程](node-enrollment.md)。传统 WireGuard 控制接口仍只监听本机回环；新节点通过公网 HTTPS 入口认证后建立反向连接。

本实验配置不接管标准 HTTP/HTTPS 端口，也不配置 WireGuard。使用标准端口的域名访问、HTTP-01 验证和证书安装，需要之后单独协调入口；现有证书辅助程序生成的域名 TLS 配置使用标准 HTTPS 端口，在其被其他服务占用时不能直接启用。IP 默认标准 HTTPS 入口也应保持关闭。

控制台使用带当前公网 IP SAN 的自签名证书；初次信任前可以通过 SSH 核对指纹。入网码携带该入口的公共证书指纹，内网注册和后续连接会进行固定指纹、有效期及名称校验。新入网节点可通过 HTTPS 反向通道转发实际业务；新版本可通过 [连接内核部署](connectivity-kernel.md) 启用 WireGuard + ICE/TURN 业务路径。

## 新服务器上的验证

本设备运行本地探针，当前公网目标运行另一个探针；不需要更新原公网服务器或原内网设备：

```bash
python3 experiments/iceprobe/run.py \
  --inventory .local/current-lab/ice/inventory.json \
  --topology client-gateway \
  --scenarios direct auto relay-udp relay-tcp relay-tls \
  --output .local/current-lab/ice/acceptance-results.json
```

这验证本设备到当前公网目标的连接，不代替双方均在 NAT 后的测试。跨内网测试的操作方法及现有结果见 [ICE / TURN 验证](../validation/ice-turn-validation.md)。重新配置其设备时同样要遵守当前保护策略。

当前目标已通过以下验收：控制台 HTTPS 证书校验、登录、匿名状态访问拒绝、空节点与空代理页面渲染；本设备到当前公网端的 ICE 直连、自动选择、TURN UDP/TCP/TLS 五项数据回传；匿名 TURN 分配被拒绝。五项传输测试各校验 512 KiB 数据。主程序的 Go 竞态测试和部署保护、证书组件的 Python 检查也已通过。

服务器文件位置：

- `/opt/stun-turn/bin/stun-turn`：主程序。
- `/opt/stun-turn/src/`：工作区源码副本。
- `/opt/stun-turn/release.json`：主程序版本和两个二进制的 SHA-256。
- `/opt/stun-turn-ice-lab/iceprobe`：实验探针。
- `/opt/stun-turn-ice-lab/src/`：实验源码副本。

日常更新保留服务器现有状态和网关配置，并使用原子替换二进制后重启对应服务；更新会中断该实验环境的已有连接。
