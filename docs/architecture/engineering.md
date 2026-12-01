# 工程结构与代码审查

本轮为工作区架构审查和模块重构，不涉及服务器部署。目标是给持续增加的协议、出口和节点能力建立边界，同时保持已有 CLI、配置字段、状态文件及业务协议兼容。这不是覆盖全部协议和攻击面的安全审计。

## 审查结论与处理

| 问题 | 影响 | 本轮处理 |
| --- | --- | --- |
| 重构前的 `internal/access` 集中控制 API、Raft、出口协议、节点反代、远程操作及页面 | 功能间依赖隐式扩大，独立测试和复用困难 | 抽出独立组件，`internal/app` 只承接应用状态、授权、生命周期和组装；使用窄接口/回调接入组件 |
| 直连面板的登录限速直接采用请求的 `X-Real-IP` | 远端客户端可更换伪造地址绕过每 IP 限速 | 仅回环传输来源可提供该头；直接访问以连接来源限速，并补回归测试。回环代理须覆盖该头，不能透传客户端原值 |
| 原子写入、双向流转发、固定证书客户端等基础逻辑重复或混在业务文件 | 修复容易漏掉路径，跨模块复用依赖整个应用 | 提取 `storage`、`transport`、`security`、`httpx` |
| 版本计算和源码打包各自维护文件范围 | 新目录或测试容易漏入源码包，版本难以复现 | 由 `scripts/lib/workspace.py` 统一文件清单；源码包确定性生成，拒绝符号链接，排除私有目录和缓存；DNS 热修复核心摘要补入 `go.sum` |
| 部署直接覆盖解压源码 | 目录迁移后远端仍残留已删除的旧包 | 改为暂存解压成功后替换受管源码目录，保留上一份 `src.previous`；配置、状态和二进制在其外部 |
| 脚本、服务模板、示例、验收脚本混放 | 难以区分开发命令、部署动作与实验 | 按用途分类，旧脚本只保留兼容转发；浏览器写操作验收要求明确测试配置 |
| README 混写旧角色与统一节点的高可用边界 | 使用者可能把控制面切换理解为公网 IP 或业务会话自动接管 | 分开说明旧模式与统一节点，并集中维护当前功能边界 |

## 目录职责

```text
cmd/
  omnilink/             正式入口
  stun-turn/            兼容入口，两者调用同一 CLI
internal/
  cli/                  参数解析、启动角色
  app/                  应用组装、配置/状态、身份授权、控制 API、节点生命周期
  connectivity/         WireGuard 与 ICE/TURN 连接内核
  control/              单机与复制存储共用的事务、持久应用及一致性读取边界
  authorization/        有界授权期限、策略版本与撤销
  discovery/            在线观察的启动代号、序号、TTL 和来源目录
  node/                 与地址、共识状态无关的角色契约
  cluster/              Raft 共识、投票节点传输、快照
  ingress/              节点反代规则、监听器、健康检查与负载均衡
  access/               HTTP/SOCKS5 本地接入、回环监听、包接入调度
  egress/               提供方出口执行、持续目标策略、共享资源限制
  operations/           节点 Shell、文件收发、操作执行
  telemetry/            有界性能采样与接口速率
  platform/system/      本机接口、路由、防火墙只读检查
  platform/tun/         Linux TUN 适配与其他平台占位
  platform/network/     系统网络资源归属、计划和恢复契约
  transport/            packet 帧、stream 复制/策略守卫、ipstack、budget、mux 配置
  model/                跨组件服务模型与域名规则
  security/             身份辅助、随机令牌、固定证书校验、单调有界期限
  storage/              原子 JSON 持久化
  httpx/                HTTP 编解码与连接配置
  observability/        有界本地日志、HTTP 访问记录和运行消息
  webui/static/
    console/            控制台页面和业务脚本
    node/               节点面板
    shared/             公用样式、图标、服务及反代 UI
    vendor/             第三方终端库及许可证
scripts/
  build/                版本与源码包
  deployment/           部署、更新和目标保护
  runtime/              整机出口路由监督工具
  lib/                  工具公共代码
deploy/
  systemd/              服务单元模板
  nginx/                前置代理模板
  certificates/         窄权限证书辅助程序
  examples/             脱敏清单与配置示例
tests/
  python/               部署保护、证书钩子、工程约束回归
  browser/              显式指定测试环境的浏览器验收
docs/
  guides/               操作教程
  architecture/         设计与工程规范
  validation/           验证记录
experiments/            独立探针；不得由正式组件反向依赖
.local/                 私有清单、凭据、缓存、报告，不发布
bin/                    构建产物，不提交
```

Go 测试放在被测包旁边，保留白盒测试能力；跨语言、工程与浏览器验收放 `tests/`。不为目录整齐而将所有 Go 测试搬走。

## 依赖方向

```mermaid
flowchart TD
    CMD[cmd] --> CLI[cli]
    CLI --> APP[app：授权、状态与生命周期]
    CLI --> TUN[platform/tun]
    APP --> CLUSTER[cluster]
    APP --> CONTROL[control：统一事务边界]
    APP --> CONN[connectivity]
    APP --> INGRESS[ingress]
    APP --> EGRESS[egress]
    APP --> ACCESS[access]
    APP --> OPS[operations]
    APP --> UI[webui]
    APP --> BASE[model / security / storage / httpx / transport / observability]
    CLUSTER --> BASE
    CONTROL --> BASE
    INGRESS --> BASE
    EGRESS --> BASE
    ACCESS --> BASE
    OPS --> BASE
    TUN --> BASE
```

- 组件不得导入 `app`、`cli` 或其他业务组件；共享类型进入 `model`，共享机制进入对应基础包。
- `app` 是组装层，不是通用工具箱。新协议解析、独立运行时或平台适配不继续堆到这里。
- `cluster.State` 隔离业务序列化；`ingress.Config.Resolve` 由应用负责解析已授权目标；出口组件接收已授权服务模型。组件不能自行越过应用授权去发现任意节点。
- `control.Backend` 隔离权威提交机制；`app` 将 Raft 节点绑定到同一事务存储。`control` 不导入 `cluster`，绑定只允许一次，不能通过运行时改绑把失去多数派变成单机可写。Raft 持久编码保留业务 JSON 兼容性；v2 内部权威提交使用有版本、请求 ID、预期修订的 CAS 命令，证书执行状态与运行日志已拆出。
- Shell 和文件在 `operations` 执行，节点身份、授权、审计仍由 `app` 网关处理。目录隔离不会改变已有服务账号权限。
- Web 资源独立嵌入二进制；保留旧资源 URL 别名，避免路径搬迁使旧页面立即失效。

## 开发流程

从项目根目录执行：

```sh
make check                       # gofmt、vet、Go race、Python 回归、JS 语法
make build                       # 默认 Linux amd64，同时生成两个兼容文件名
GOARCH=arm64 make build           # 覆盖 bin 中产物，跨平台编译
make version                     # 统一源码摘要
make package                     # bin/omnilink-source-<摘要>.tar.gz
```

Go 版本遵循 `go.mod`，Python 使用 3.12 或更新版本。`GO_BIN` 可指定工具链；未指定时使用 PATH 或 `.local/toolchain/go/bin/go`。构建缓存写入 `.local/`。Node.js 缺失时脚本会明确提示跳过 JS 检查；完整验收环境应安装 Node.js。源码包不含二进制、私有配置或本地工具链，需另行准备符合要求的工具链与依赖缓存。

同一源码包解压后应得到相同版本摘要。源码、文档、测试和构建规则均计入版本；变更后的摘要与旧算法不同属于预期。DNS 热修复另用核心程序摘要保护正在运行的证书任务，不等同于完整源码版本。

部署继续使用现有策略检查。真实设备清单、运行日志和凭据只放 `.local/`；本轮不移动这些私有路径。新脚本实现放子目录，根部旧 Python / MJS 入口仅作兼容，不在两处修改同一逻辑。

## 后续仍需处理的边界

- 出口重构以[统一出口与流量接入解耦](egress-access-separation.md)为专项方案。`model/resources.go` 提供通用契约和旧格式归一；`connectivity/capabilities.go` 规划能力；`egress/enforcer.go` 与 `transport/budget` 统一实际访问策略与预算，流和包执行器保持独立；`platform/network` 已实现本机受管事务；地址归属和源集合按[地址方案](address-authorization.md)管理，`transport/packet` 提供独立端点及回复校验。`internal/access` 已承接本地代理解析与入口调度，`transport/ipstack` 复用 IPv4 栈。独立持久化、迁移 API 与共用 UI 已接入；平台管理和未覆盖的现场验收继续推进。
- 控制面与数据面分离、节点角色和部署拓扑解耦统一按[重构方案及故障验收矩阵](control-data-separation.md)实施；该文统一目标与实施进度；实际覆盖另见运行时验收记录。
- `app` 仍管理注册、互访协商、反向通道、会话与状态事务，不能仅靠搬文件彻底解耦。下一轮可先稳定节点目录和授权仓储接口，再提取控制 API 与会话运行时。
- 历史 Gateway 反代与统一节点反代仍有各自生命周期和配置；本轮未合并它们，以免改变旧配置行为。
- 前端按页面职责分类，仍是原生 JavaScript；未在本轮引入框架、打包链或改写页面交互。
- 当前 TUN 出口及高可用限制仍以 [网络功能说明](../guides/omnilink-network.md) 为准；目录重构本身不增加协议能力；后续已接入双栈与原生 Mesh，当前边界见对应指南，仍不承诺会话无损迁移。

结构重构以本地编译、竞态回归、资源路径测试与源码包复现验证为门槛；真实网络切换和远程浏览器验收属于后续明确部署时的验证，不能用本地通过替代现场结果。

`internal/ipam` 是独立的权威地址选址组件，仅依赖基础资源模型；不访问应用状态、Raft 或宿主网络。选址与持久化事务由 `internal/app` 组装，依赖方向由工程检查约束。

IPsec 的平台执行器与连接内核通过窄 Packet 接口注入，由 `app` 组装；`connectivity` 不导入平台组件。`security.BoundedLease` 仅处理本机单调期限，授权组件和平台监督器复用它，但源范围、Grant 和授权期限仍由权威视图决定。
