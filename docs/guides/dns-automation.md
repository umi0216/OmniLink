# DNS API 与自动续期

所有自动 DNS 驱动共用一种证书验证方式 `dns_api`，不按供应商划分服务、凭据 API 或续期任务。HTTP-01 和人工 TXT 继续独立提供；人工 TXT 不会自动续期。

## 安装和配置

在负责证书的节点安装 Python 3.12+、`python3-venv`、Certbot、Nginx 和 `dig`，再从已解包源码运行：

```sh
sudo bash deploy/certificates/install-runtime.sh
sudo /usr/local/libexec/stun-turn-cert dns-drivers
```

安装脚本只安装证书驱动和恢复定时器，不修改防火墙或代理规则。依赖由 `requirements.lock` 固定版本与 SHA-256；环境按锁摘要分目录安装，成功后才切换链接。DNS-Lexicon 提供服务商 API 实现，OmniLink 动态读取其配置字段；缺少依赖的驱动显示不可用。新增服务商支持来自驱动集合更新，不需要修改业务模型或表单。

在「域名与证书 → 配置 API」选择驱动、填写 DNS 区域和所需凭据。验证成功后保存，再申请「DNS-01 · API 自动续期」。API 权限需要查询区域与 TXT、添加和精确删除验证记录；权限限制在实际管理区域。某些驱动需要额外配置文件，这些文件应只供 `omnilink-dns` 账号读取，不可使用 root 私有路径。

自动驱动全部走 Certbot 保存的 `auth api` / `cleanup api` hooks；后续 `certbot renew` 无需交互。部署节点还需启用 `certbot.timer` 和 Nginx 证书续期部署钩子。查看定时任务：

```sh
systemctl status certbot.timer omnilink-dns-recovery.timer
sudo certbot certificates
```

面板显示最近申请记录；实际续期到期时间以已安装证书为准。首次申请或修改驱动后，应使用自己的域名执行一次受控签发和续期演练，自动化用例不能证明个人 API 凭据具有正确权限。

## 通用 HTTPS 驱动 v1

未包含在驱动集合中的 DNS API，可实现 HTTPS 桥接。它是有明确契约的接口，不能直接填写一个不兼容的厂商 REST URL。OmniLink 不执行用户提供的命令、脚本或模块路径。

请求是 HTTPS POST，使用有效 TLS 证书和 `Authorization: Bearer …`。拒绝重定向，不继承系统代理。请求体：

```json
{
  "version": 1,
  "operation": "present",
  "zone": "example.com",
  "name": "_acme-challenge.app.example.com",
  "type": "TXT",
  "value": "ACME_TOKEN",
  "ttl": 60,
  "idempotency_key": "STABLE_TASK_DIGEST",
  "receipt": ""
}
```

| 操作 | 要求 | 成功响应 |
| --- | --- | --- |
| `check` | 校验区域/凭据，返回实际能力；不得写记录 | `{"version":1,"ok":true,"capabilities":["check","present","cleanup","idempotent","exact_txt"]}` |
| `present` | 同一幂等键重复调用不重复创建；保留其他 TXT | `{"version":1,"ok":true,"receipt":"OPAQUE_RECORD_RECEIPT"}` |
| `cleanup` | 仅清除当前幂等键、名称和值对应记录；已删除也成功 | `{"version":1,"ok":true}` |

`cleanup` 可能在 `present` 响应丢失后携带空 receipt，桥接需用幂等键恢复归属。不得删除整个 TXT 记录集合。错误返回非 2xx 或 `ok:false`；响应不应包含 API 密钥。OmniLink 限制响应大小和执行时间，拒绝缺少必需能力的驱动。

## 凭据、恢复与边界

- 凭据 root 所有、0600，仅留当前节点；不进入 Raft、源码包、参数、审计消息或 API 响应。驱动通过标准输入收到单次配置，以独立 `omnilink-dns` 普通账号执行。
- 调 API 前持久化任务意图；任务保留当时的凭据和精确名称/值，配置轮换不会把清理误送给新账户。完成清理后删除该任务记录。
- 传播失败立即尝试清理；失败保留记录。恢复定时器只处理超过一小时的任务，并重试失败清理。它不重新初始化证书或删除现有证书。
- 同一令牌串行处理，不同令牌可以共存。服务商必须提供独立 TXT 值增删语义；驱动库和 HTTPS 桥接同样需要通过这项验收。
- 支持已安装的驱动和符合接口契约的 API，不声称所有未知供应商都能零配置调用。驱动出现在目录也不代表已经用你的真实账户完成签发。
- 旧版本厂商专用配置需在升级前通过新驱动重新验证；保留原凭据/续期配置备份，不删除有效证书。旧环境的程序与凭据不随实验版本更新。

参考：[DNS-Lexicon 接口](https://dns-lexicon.github.io/dns-lexicon/technical_workbook.html)、[Certbot 验证 hooks 与续期](https://eff-certbot.readthedocs.io/en/stable/using.html#pre-and-post-validation-hooks)。
