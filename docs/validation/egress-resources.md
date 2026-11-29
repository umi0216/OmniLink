# 权威资源与本机接入：E4

承接[接入解耦](egress-access.md)与[统一架构](../architecture/egress-access-separation.md)。本阶段实现独立持久资源和迁移 API；后续界面已接入，见 [E5 记录](egress-interface.md)，真实宿主 TUN 验证仍独立列为未覆盖。

## 已实现的边界

| 对象 | 写入位置 | 谁决定 | 故障时的行为 |
| --- | --- | --- | --- |
| ServiceDefinition | 单机权威存储 / Raft | A 经认证发布其本机已保存的声明 | 发布新版本、撤销版本需要权威写入 |
| AccessGrant | 同一权威存储 | 管理员授权 A 的特定服务版本给 B | 新增、撤销需要权威写入；旧授权按缓存期限执行 |
| AccessBinding | B 的 `<state_path>.bindings.json` | B 的本机管理员 | 授权缓存有效时可新增、恢复接入；停止和删除不依赖多数派 |
| Binding 在线报告、服务发现、执行状态 | 已有在线目录 | 已认证节点报告，协调节点验证 | 不逐次写 Raft；重启后由 B 的持久配置重新报告 |

资源以 network、ID、revision 精确关联。发布版本和 Grant 策略不可原地改写；撤销不可反向恢复。扩权需要新服务版本或新 Grant，不能改接入方式绕过既有上限。Grant 可限定 TCP/UDP、地址族、域名目标语义和资源配额；目标白名单与端口策略继续绑定其引用的服务版本。

同一个 Grant 可以有多个 Binding。每个 Binding 保留独立监听、路径选择和执行生命周期；A 的服务配额与 Grant 配额在不同 Binding/执行器之间共享。当前配额统计实际目标 TCP 流和 UDP association，不把一个承载很多目标的包通道误算成一个目标会话。Stream 与包执行器仍独立存在，没有新增网络协议，也没有强制未来 Packet/Frame 转为目标流。

A 在实际解析、拨号和持续读写时执行当前声明、授权服务版本及协商范围的交集。收到授权撤销后关闭所有相关接入；B 停止一个 Binding 只影响该接入。控制面无法确认更新时，最多执行到既有缓存期限，不由在线心跳续期。

## 启用与版本保护

1. 升级全部 Controller（含非投票副本）、Coordinator、Gateway、Relay，以及参加新服务的 A/B。集群可以单机或多节点，检查不依赖固定节点数量或网络位置。
2. 在负责资源 API 的配置中启用 `resource_contracts`。该开关本身不会迁移旧授权。
3. 管理员调用 `POST /api/resources/activate`，提交 `{"network":"既有网络标识"}`。schema v2 必须使用其既有 network；传统无控制面单机首次选择后固定。旧 schema v1 Raft 集群须先按控制面升级指南迁移。
4. 权威提交点检查实际 Raft 成员与已授权网络角色的版本；不支持或不可达则拒绝。检查与成员变更互斥；成员操作忙时返回冲突，可重试。纯 Controller 无需运行 Gateway 也可完成该检查。
5. 格式切换前写入权限受限的 `<authority_state_path>.pre-resources.json`。Raft 模式的该文件是恢复参考，不能代替一致的日志/快照备份或成员恢复流程。

激活后，原 `peer_rules` 数组变为 schema 2 包装对象，包含旧规则和正式资源。旧程序解析该字段时明确失败，避免把新授权静默丢掉后写回。后续加入或提升 Raft 成员也检查资源版本。不得把旧二进制重新放回已激活集群，也不支持通过关闭开关、覆盖旧状态文件进行降级。

激活不自动合并旧服务 ID，不自动给 B 授权，不改变网卡或路由。新旧存储可同时存在，未迁移规则继续走兼容路径。新资源要求 `resource-store-v1` 和匹配的执行能力，旧 A/B 不被强行接入新模型。

## API 流程

所有 `/api/` 写操作沿用已有本机管理员登录及 CSRF 校验。节点间发布/迁移确认使用原有节点令牌、身份与固定 TLS 端点；管理员不需要复制节点令牌。

| 位置 | 接口 | 用途 |
| --- | --- | --- |
| A 节点面板 API | `POST /api/services/{id}/publish` | 提交 `request_id`，读取 A 实际保存的声明并发布，返回 Service Ref |
| 集群管理员 | `GET /api/resources` | 查看正式服务、Grant、迁移记录 |
| 集群管理员 | `POST /api/resources/grants` | `request_id`、`service` Ref、`consumer`；可带 `scope` 和 `limits` |
| 集群管理员 | `DELETE /api/resources/grants/{id}` | 永久撤销该 Grant |
| 集群管理员 | `POST /api/resources/services/revoke` | 请求体为 Service Ref，撤销这个服务版本 |
| B 节点面板 API | `GET /api/bindings` | 本机配置、相关授权视图及有效期 |
| B 节点面板 API | `POST /api/bindings` | `request_id` 与 `binding`；身份和 Binding Ref 由本机生成 |
| B 节点面板 API | `PUT /api/bindings/{id}` | `request_id`、`expected_revision` 与新 `binding` |
| B 节点面板 API | `DELETE /api/bindings/{id}` | `request_id`、`expected_revision`；不删除 Grant |

`request_id` 为 48 位十六进制随机值；同一操作重试复用原值和完整请求体，不能拿同一个 ID 提交不同内容。PUT/DELETE 使用最新 Binding revision，防止两个页面覆盖彼此的修改。

B 新建接入的 `binding` 示例（Ref 必须取 API 返回值，不手填占位内容）：

```json
{
  "name": "工作出口",
  "grant": {"network": "网络标识", "id": "授权ID", "revision": "授权修订"},
  "access": {
    "mode": "proxy",
    "protocol": "http",
    "listen": "127.0.0.1:18080",
    "networks": ["tcp"],
    "families": ["ipv4"]
  },
  "profile": "omnilink-wireguard-v1",
  "path_policy": "auto",
  "enabled": true
}
```

包入口使用 E3 已有的 `packet-listener` 及显式适配器；固定 TCP 服务使用 `mode: port`、`protocol: tcp`，不填写出口协议/地址族字段。端口仍仅允许本机回环和 1024–65535。`network_plan` 尚未接入，不能通过这个 API 自动启用 TUN 或接管路由。

统一节点控制台可操作其自身运行时：`/api/local/bindings[/{id}]`、`POST /api/local/publish-service/{id}`、`POST /api/local/import-binding`。这些接口不会远程修改另一节点的本地配置。

当前容量上限：256 个发布版本、256 个 Grant、256 条迁移记录、512 条权威操作回执；每个 B 最多 16 个 Binding、256 条本地回执。回执不自动淘汰，以免旧请求重放复活已删除配置；达到上限时拒绝新增/启用，本地停止和删除仍可进行。未实现长期回执归档和资源历史回收。

## 旧规则迁移

```text
A 发布已保存的服务
        ↓
管理员准备迁移：保存 Grant + 迁移记录；旧规则继续生效
        ↓
B 显式导入：Binding 原子落盘
        ↓
B 在线注册后重试确认；A 声明再次核对
        ↓
权威事务：移除旧规则 + 标记完成
        ↓
根据 B 报告生成运行规则，建立新通道
```

- 准备：管理员 `POST /api/resources/migrations`，携带 `request_id`、旧 `rule`、旧 `revision`、已发布 `service` Ref。校验旧授权快照（如果存在）及 A 当前声明。过期目录不是发布依据。
- 导入：B `POST /api/bindings/import`，携带 `migration_id`。磁盘保存成功才允许自动发送确认。B 离线时维持 prepared，不切换旧规则。
- 确认：使用 B 的认证身份，必须匹配原 Binding 全部内容。A 离线、策略改变、旧规则修订改变或授权撤销都会阻止切换。
- 恢复：B 重启读取本机文件，获得新鲜授权视图后继续确认；控制面成功但响应丢失时，同一确认可重复提交，不生成第二个 Grant。
- 取消：管理员 `POST /api/resources/migrations/{id}/cancel`。仅未完成迁移可取消，同时撤销预备 Grant；保留旧规则。已完成迁移不能用取消操作恢复旧状态。

此版本的切换条件是 **B 持久化确认与策略复核**，并非提前完成新通道的业务探测。同一监听端口无法由新旧工作器同时占用；切换会重建工作器，已有业务连接可能中断。没有宣称无损迁移，需在可接受重连的窗口执行。后续界面应区分“已保存”“迁移完成”“通道就绪”和“业务验证”。

旧 `/api/peers` 返回的正式资源投影保留真实 Ref，只用于兼容观察。正式 Binding 不保存回旧规则数组，不能通过旧编辑/删除 API 改写；应使用 B 的本机 Binding API 或权威 Grant 撤销接口。

## 专项与故障验收

| 测试 | 证明范围 |
| --- | --- |
| `TestResourcePersistenceFenceAndImmutableAuthority` | 新旧格式边界、持久重启、禁止降级/改写/反向撤销、FSM 重放不覆盖更新的已提交磁盘状态 |
| `TestResourceActivationRejectsMixedAuthorityReaders` | 真实三节点 Raft 与认证控制连接，旧资源版本投票节点阻止激活；旧版本由协议响应模拟 |
| `TestResourceActivationSerializesWithMemberChanges` | 成员操作忙时激活失败且不死锁；成功激活前保存旧格式副本 |
| `TestResourceBindingPersistenceAndLocalStop` | 持久保存、幂等请求、修订冲突、损坏文件拒绝、授权到期拒绝新增但可本地停止 |
| `TestResourceBindingsShareGrantBudgetAndValidateScope` | 同一 Grant 多 Binding 共享配额；越权协议、残缺契约拒绝；实际 socket 撤销关闭 |
| `TestResourceMigrationDurableImportAndLostAcknowledgement` | 离线 B、持久导入、伪造确认拒绝、提供端策略漂移拒绝、重启与丢回复重试、单写源切换 |
| `TestPublishedGrantWithIndependentProxyAndPacketBindings` | A 单服务、单 Grant，B 独立 Proxy/包 Binding；B 重启恢复、真实 WireGuard over HTTPS、TCP/UDP 数据、删除单入口与撤销授权 |
| `TestPublishedGrantNewLocalBindingWithoutQuorum` | 转移 Leader 不关业务；失去多数派拒绝权威写；缓存内新增 B 本地 Binding 并传输；到期主动关闭 |

控制故障验收复用原 T 矩阵，不另建一套 Raft 或在线协调。完整 U02 的真实出口 IP、宿主 TUN/路由、异网和路径故障实验仍属于 E5；本地数据测试注入最终目标回显，不依赖外部网站，不可等同于这些现场验收。

执行 `make check`；原始日志在忽略目录 `.local/control-refactor/persist-*.log`。构建产物和源码包按统一内容版本生成。服务器更新仍遵守部署清单与保护策略。
