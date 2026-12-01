# 测试与验收

`make check` 运行格式检查、`go vet`、全部 Go 竞态测试、Python 回归，并在 Node.js 可用时检查 JavaScript 语法。Go 测试与实现同包，覆盖连接、授权、Raft 选举/失去多数派、反代、出口、Shell 和文件等行为。`python/` 覆盖证书辅助程序、部署保护、源码打包和工程约束。

角色与拓扑解耦的测试规划集中维护在[统一重构方案的故障验收矩阵](../docs/architecture/control-data-separation.md#故障验收测试矩阵)，编号 T01–T26。完整矩阵中的细分条件不全由 `make check` 覆盖；当前参数化拓扑、动态成员、跨协调业务和授权故障测试详见[运行时验收](../docs/validation/control-runtime.md)。

`browser/` 是依赖真实部署的人工验收工具，不由 `make check` 自动执行。Playwright 安装在忽略目录 `.local/qa/`；用 `QA_INVENTORY` 和 `QA_CREDENTIALS` 指定工作区相对路径或文件 URL，凭据不得复制到测试代码。默认读取 `.local/current-inventory.json` 和 `.local/deploy-secrets.json`，使用前核对它们是否对应当前测试环境。

- `browser-qa.mjs`：控制台验收，会创建和删除测试规则。
- `verify-dns-readonly.mjs`：DNS 面板只读验收。
- `verify-ip-entry.mjs`：Vite 页面与 IP 入口专项验收，要求显式提供 `QA_RULE_NAME`、`QA_BACKEND_URL`、`QA_ALLOW_RULE_UPDATE=1`，会临时更改指定测试规则，并在结束时尝试恢复。进程被强制终止时，根据 `.local/ip-entry-rule-before.json` 手工恢复。

浏览器截图和实际设备验收报告写入 `.local/`。独立 ICE/TURN 探针在 `experiments/`，探针通过不能视为正式业务路径已经通过验证。

`workspace-qa.mjs` 是独立的本地 UI 回归：临时启动静态服务器，使用模拟 API 验证导航、节点过滤、本机声明/接入、反代、日志与手机布局，不访问实际设备。安装本地 Playwright 和 Chromium 后执行：

```sh
PLAYWRIGHT_BROWSERS_PATH="$PWD/.local/browsers" node tests/browser/workspace-qa.mjs
```

它不能替代后端鉴权测试或真实业务链路验收。

`node tests/browser/system-navigation-qa.mjs` 验证系统分类互斥显示、只读路由表折叠、刷新保留分类，以及键盘和手机导航；子控制器使用无副作用的本地夹具。`node tests/browser/network-manager-qa.mjs` 同时覆盖分类筛选后的原始事务标识，以及 DNS 接管记录的撤回入口。

首次初始化与账号相关的 Go 测试覆盖新配置启动、端口冲突、拒绝覆盖、账号持久化、会话撤销竞态、改名保留身份，以及失去多数派时的本机账号/权威改名边界。

`browser/account-qa.mjs` 只用于一次性测试节点，会改名并修改测试账号。显式设置 `OMNILINK_QA_DISPOSABLE=yes`、`OMNILINK_QA_URL`、`OMNILINK_QA_USER`、`OMNILINK_QA_PASSWORD` 后运行；不要指向现有业务节点。覆盖错误密码、表单刷新保留、移动布局、其他浏览器会话撤销与重新登录。
