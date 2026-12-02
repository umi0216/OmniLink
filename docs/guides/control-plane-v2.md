# 控制面 v2：角色、成员与升级

`-role node` 的 `schema_version: 2` 启用本轮控制面与数据面分离。schema v1 仍按旧入口规则运行。没有公网地址不会自动变成投票节点；有公网地址也不会自动取得协调或控制权限。

## 配置边界

| 字段 | 含义 |
| --- | --- |
| `roles` | 本机启用的能力：`controller`、`coordinator`、`gateway`、`relay`、`router`、`agent`、`bridge`；`bridge` 的受管 TAP/VXLAN 接入边界见 [二层架构](../architecture/frame-network.md) |
| `cluster` | 可选的 Raft 副本配置；不存在时不参加投票或日志复制 |
| `plane.mode` | `local` 单机权威、`raft` 共识权威、`remote` 非 Raft 节点订阅策略 |
| `plane.peers` | 独立的身份信任与角色目录；包括内部 HTTPS 地址、公钥、证书指纹及可选发现地址 |
| `plane.cache_seconds` | 已确认策略的缓存期，默认 120 秒，允许 15–600 秒；建议一个网络统一配置 |
| `local.coordinator_connections` | Agent 维持的在线入口数量，默认 2，允许 1–64；只有一个入口时使用一个 |

同一进程可组合角色。纯 Controller 不启动 Agent 的入网、业务和本机反代任务，但仍使用 `local_config` 中的持久身份、TLS 和本地管理监听配置。Gateway 决定是否启动入口监听；Router 对应已有 IPv4 整机出口能力，不表示通用二层交换或完整双栈 Mesh 已实现。Relay 对应应用内中继；外部 coturn 的安装、配额和证书继续独立管理。

角色目录是授权，`roles` 是本机运行意图，两者不能互相替代。仅 Gateway/Relay 的远程策略不包含入网码、DNS 元数据、证书执行记录或成员操作记录；节点凭据只投影其转发规则需要的身份。这些入口仍属于可信基础设施，应按其实际转发权限管理。

## 三类示例

下列片段合并到已有统一节点配置，保留现有 `local_config` 等路径。地址、公钥和指纹均使用自己的值；示例不包含实际设备信息。

单机可使用：

```json
{
  "schema_version": 2,
  "roles": ["controller", "coordinator", "gateway", "relay", "agent", "router"],
  "local_config": "/etc/omnilink/local.json",
  "coordinator_config": "/etc/omnilink/coordinator.json",
  "plane": {"mode": "local", "cache_seconds": 120}
}
```

已有 Raft 节点保留原 `cluster.id`、`network`、`directory` 和持久日志，将 `schema_version` 改为 2，显式设置 `cluster.leader_preference: []`。`plane.mode/id/network` 使用集群的同一身份。首次初始化才使用 `cluster.peers` 和 `bootstrap`；初始化后修改这个列表不能代替成员变更。

只承担 Agent 的设备不需要 `cluster`、`plane` 或 `coordinator_config`。普通服务节点的角色可为 `["agent", "gateway", "router"]`，其中 Gateway 用于已有本机反代能力；仅业务接入可为 `["agent"]`。节点继续用入网码加入。

非 Raft 协调节点使用 `plane.mode: "remote"`，配置持久身份和可信 Controller。Controller 的角色目录必须预先授权该身份；添加它不会改变 voter 数量。Gateway/Relay 可按同一机制单独授权，既不是 voter，也不是 Raft nonvoter。

一条角色目录记录的结构为：

```json
{
  "id": "entry-a",
  "public_key": "设备的 Ed25519 公钥（base64url，无填充）",
  "url": "https://entry-a.example.net:18443",
  "pin": "内部端点证书的 SHA-256 十六进制指纹",
  "roles": ["coordinator", "gateway", "relay"],
  "discover_url": "https://entry-a.example.net:8443",
  "discover_pin": "协调入口证书的 SHA-256 十六进制指纹"
}
```

`url` 是内部节点通信地址，`discover_url` 是提供给 Agent 的协调入口。仅出站 Controller 可省略入站 URL，通过其主动建立的认证基础通道处理内部请求。没有可达直连或独立基础转发路径时，配置角色不能消除物理不可达。

## 成员管理 API

接口位于现有 HTTPS 控制台，使用原管理员会话；修改请求必须带 CSRF Token。首次设备入网码不能操作 Raft 成员。

| 接口 | 用途 |
| --- | --- |
| `GET /api/cluster` | 实际成员、voter 数、多数派阈值、已应用配置索引及授权缓存状态 |
| `GET /api/cluster/members` | 最近的成员操作及结果 |
| `POST /api/cluster/members` | 提交或重试一个成员操作 |
| `GET /api/cluster/roles` | 角色与端点目录 |
| `PUT /api/cluster/roles` | 授权或更新非 Controller 的入口角色；不增加 Raft 成员 |
| `GET /api/authority/requests/{id}` | 查询不确定权威提交的回执；最近 256 条之外返回未知，不能解释为未提交 |

成员操作请求：

```json
{
  "request_id": "客户端生成并保留的48位十六进制随机ID",
  "action": "add_nonvoter",
  "member": "controller-d",
  "configuration_index": 123
}
```

支持 `admit`、`endpoint`、`add_nonvoter`、`promote`、`demote`、`remove`。`admit` 和 `endpoint` 另带 `peer`，结构同 `cluster.peers` 的单条记录；`roles` 指定内部授权。相同请求 ID 必须使用相同内容。返回结果不确定时，先查操作记录，再重试原请求；不能换 ID 盲目重发。

新安装节点在 Shell 初始化时自动生成并保存内部 `raft_member_id`，用户只填写可重复的显示名称。启用 Raft 时，未填写的 `cluster.id` 会使用该值；两者都填写时必须一致。已有部署继续沿用 `cluster.id`，不自动改名。内部 ID 的生成不替代下面的成员准入和共识变更。

新增 Controller 的步骤：

1. 在新设备生成独立身份，准备相同网络 ID、现有种子信任、TLS 和空 Raft 目录，`bootstrap: false`。不要复制其他节点私钥。
2. 在现有 Controller 提交 `admit`，包含新身份、公钥和端点。该步骤建立复制通信信任，不授予投票权。
3. 用当前 `applied_configuration_index` 提交 `add_nonvoter`。
4. 再读取配置索引，提交 `promote`。系统检查目标实际完成的状态机索引，并要求至少一秒稳定追赶；TCP 连通本身不算追赶完成。
5. 查询操作状态为 `complete`，并核对实际 voter 列表。

替换时按上述流程加入新身份，再逐个移除旧身份。四 voter 的临时状态需要三票；每步重新检查可用多数派。移除当前 Leader 前先调用现有 `/api/cluster/transfer`。无多数派不能靠删除失联成员恢复可写。

移除成员会撤销复制传输资格，不自动撤销该设备独立的在线角色。更换地址使用 `endpoint` 并保留身份；更换设备用新 ID 和新密钥。成员操作按已提交配置索引串行推进，未完成操作需先重试核对。当前管理入口是 API，完整成员向导尚未加入面板。

## 存量升级

1. 核对开发机部署策略和当前清单，备份每台设备的配置、二进制、源码副本、身份和状态资料，确认没有正在执行的证书申请。
2. 保持 schema v1，逐台安装同一新版二进制和源码，逐台确认服务及多数派恢复。所有 Controller 都具备新内部协议后才启用 v2。
3. 为历史证书明确选择原私钥所在节点，在所有副本的 `plane.legacy_certificate_owner` 写入该节点 ID。它仅用于一次性迁移空归属，不依赖后续成员排序或 Leader。在首台设备启用 v2 前，为每台设备保存本机执行记录：从其当前状态提取 `certificates` 和 `events`，写入同路径加 `.execution.json` 的文件；历史证书的空 `owner_id` 填上述节点 ID，保留原文件并确保服务账号可读写。不要覆盖已经存在的执行文件。这样其他副本提前接收到去除执行字段的权威状态时，也不会丢失原持有者的安装记录。
4. 逐台启用 schema v2、角色和无入口偏好的选举配置。保留 Raft 目录，不重新 bootstrap，不覆盖成员数据库。默认缓存期保持一致。
5. 核对两端在线登记、实际业务请求、权威写入、配置版本、证书归属，以及独立基础通道。

证书执行进度和运行事件保存于原状态路径附加 `.execution.json` 的文件；策略、身份、配置审计与成员操作仍由权威状态管理。证书元数据存在，不代表其他节点已有证书文件。DNS 密钥和证书私钥不会因升级自动复制。

启用新状态字段或执行成员变更后，不直接恢复旧二进制、旧成员清单或旧状态 JSON。采用同格式前向修复；灾难恢复应隔离旧集群并使用一致备份，不能把备份启动成第二个可写权威。

## 故障边界

控制权切换不会主动关闭健康的 WireGuard/ICE 或 HTTPS 数据通道。缓存有效时可继续在线登记、发现、既有业务及已授权新连接；新身份、策略修改、成员操作和远程管理要求可确认的权威状态。已知撤销及缓存到期会关闭相应会话。

默认 120 秒是离线授权窗口，不是无限期离线通行证。缓存不跨进程重启续期，在线心跳也不能替失联 Controller 无限续签。TURN 新凭据的到期时间受当前签发授权限制；TURN allocation 与业务会话的撤销是不同层次，不能把凭据到期当作已强制删除中继 allocation。[coturn 凭据说明](https://github.com/coturn/coturn/wiki/turnserver)

Gateway、Relay 或业务设备本身故障仍会破坏它承载的 TCP、SSH、Shell 或 TURN 会话。系统可为新连接选择其他路径，不提供这些现有会话的无损迁移，也不自动漂移公网 IP、DNS 或复制私钥。
