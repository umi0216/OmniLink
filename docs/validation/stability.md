# 稳定性与连接诊断

本阶段沿用控制故障 T01–T26、出口 U01–U14 矩阵，不另建控制面。状态诊断与业务策略独立；读取诊断不刷新授权、不拨用户目标、不写系统网络。

## 接入诊断

`GET /api/bindings`（控制台为 `/api/local/bindings`）新增 `diagnostics` 和 `authorization_valid`。诊断按本机停止、身份、授权缓存、Grant/发布版本、能力匹配、运行分配、通道观察的顺序判断。

- 未收到运行分配：显示「等待分配」，不猜测提供方已离线。
- 缓存过期或授权撤销：不能沿用旧的「通道就绪」。本机停止仍可执行。
- 本机修改 Binding 修订：不显示旧修订的就绪或错误；运行规则也须匹配 Grant、消费者身份。
- 就绪观察超过 15 秒未更新或时间明显超前：显示「状态待更新」，不据此断言通道已经死亡。
- 通道就绪只证明本机入口/加密通道已建立；目标可达、TUN、路由、DNS 分别验证。
- 展开诊断显示提示、最近错误和观察时间，自动刷新保留展开状态；错误按文本转义。

`TestBindingDiagnosticsNeverMistakeCachedReadinessForCurrentAccess` 覆盖撤销、过期、身份变更、能力不匹配、旧修订和陈旧观察；`TestBindingReadFiltersReplacedRevisionAndRemainsAuthenticated` 验证认证 API 不泄漏旧修订状态。浏览器回归检查状态展示、展开保留及错误转义。

## 逐项验收与证据

| 场景 | 方法与判据 | 当前证据边界 |
| --- | --- | --- |
| 授权缓存/多数派/Leader | 现有真实 Raft 与业务流集成测试；权威写失败、缓存内业务继续、到期关闭 | 已纳入 `make check`，不等于所有现场断网组合 |
| 独立接入与撤销 | 一服务一 Grant，多 Binding；停止单入口不影响其他，撤销拒绝新流量 | 已完成真实 Proxy/包入口出网验证 |
| 持续流量 | 专用授权和鉴权回显目标，校验每次载荷及提供方源 IP，记录样本数/时长/错误 | 以私有现场报告为准；短周期不能标成 24 小时浸泡 |
| 节点重启 | 保留身份、Grant 和 Binding；重启后恢复新连接，观察修订/路径 | 现场单独记录；不要求进程重启保持原 TCP |
| 换网/NAT | 两个实际不同网络，更换一端网络，核对候选与实际业务 | 等设备网络条件，不能用公网到公网代替 |
| 中继故障/UDP 受限 | 测试专用隔离链路，强制路径不得偷换，自动模式按约定恢复 | 不修改用户防火墙；没有执行的项继续待验 |
| 长时与负载 | 24 小时、TURN 凭据续租、内存/句柄/连接回收、容量和低带宽 | 待专门窗口与负载方案 |

真实清单、临时配置、鉴权凭据、发布摘要和原始日志只放 `.local/`。现场流程先检查部署保护策略、无端口冲突，结束撤销专用 Grant、删除 Binding/临时服务，保留正常业务配置；失败也执行清理。已激活资源格式后不能直接换回旧格式二进制或覆盖旧 Raft 快照。

### 中继故障回归

`TestPublishedBindingsRecoverAfterHTTPSRelayFailure` 在真实节点注册、资源授权、WireGuard 加密和 HTTPS 中继上，给同一个 Grant 建立 Proxy 与包入口。只切断测试中继，连续三次验证原会话关闭、故障期间入口拒绝连接、恢复后路径重建及实际载荷通过；Binding 与权威资源未改写。中继中断期间撤销 Grant，恢复后两个入口均不能重新访问目标。包入口载荷为 TCP，不替代 UDP 或宿主 TUN 验收。

`TestPublishedBindingsForcedTURNNeverFallbackWithoutRelay` 验证 TURN UDP/TCP/TLS 缺少可用中继时保持失败，不能改走 HTTPS。它不是三种 TURN 服务的运行中断或凭据续租测试。两项纳入竞态测试；本机故障夹具不修改设备网络。

上述诊断是早期独立阶段。后续 Network Manager、路由/PBR、受管 DNS 与站点 NAT 的实际实现及验收分别见相应专项记录。

### 底层地址丢失

`TestPublishedAutoRecoversFromUnderlayAddressLoss` 在实验节点的独立 root network namespace 中使用真实 ICE UDP、WireGuard、HTTPS 中继和服务授权。先确认两个入口均走 ICE 直连，再删除测试接口的唯一 IPv4 地址，确认两者自动恢复到 HTTPS 并通过实际流量回显；恢复底层地址后业务继续，权威资源未变化。测试约 59 秒完成，无宿主防火墙修改。此项不是手机 WiFi 切换，也不承诺既有 TCP 无损迁移。
