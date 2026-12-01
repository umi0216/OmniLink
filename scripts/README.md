# 脚本入口

从项目根目录运行。日常使用 `make build`、`make test`、`make check`、`make package`；源码清单和版本规则统一在 `lib/workspace.py`。

| 目录 / 入口 | 用途 |
| --- | --- |
| `build.sh`、`test.sh`、`check.sh` | 构建、本地回归、完整静态和竞态检查 |
| `build/source_version.py`、`build/package_source.py` | 版本摘要、源码归档 |
| `install.sh` | 新 Linux 节点的交互安装；已有部署拒绝覆盖 |
| `deployment/deploy.py` | 根据显式/默认私有清单部署 |
| `deployment/deploy_client.py` | 独立节点安装 |
| `deployment/deploy_connectivity.py` | 连接内核部署 |
| `deployment/deploy_operations.py` | 更新远程操作相关配置 |
| `deployment/enable_node_coordinator.py` | 组合节点与协调能力 |
| `deployment/deploy_dns_hotfix.py` | 核心版本一致时更新证书辅助程序 |
| `deployment/policy.py` | 目标保护检查，不是安装程序 |
| `runtime/whole_exit.py` | 显式启停 TUN 和策略路由；见网络功能教程 |
| `lib/` | 脚本公用实现 |

根部历史 `deploy.py`、`source-version.py`、`whole-exit.py` 等 Python 路径保留为兼容转发。历史浏览器验收入口转发到 `tests/browser/`，测试实现放在 `tests/python/`。不要在兼容入口复制业务实现。

部署不是本地检查的一部分。开始前读取 `.local/deployment-policy.json` 与 `.local/current-inventory.json`；受保护设备不得更新，脚本不代替用户配置防火墙。具体流程见 [部署教程](../docs/guides/current-experiment-deployment.md)。

源码同步使用 `lib/source_install.py`：先在目标旁暂存解压，再替换受管 `src`，上一份保留为 `src.previous`。这避免目录重构后旧包残留；第二次成功更新会替换更旧的备份。这里只同步源码，不改变配置或运行状态目录，仍需按既有脚本流程更新二进制和服务。
