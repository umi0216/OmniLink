# 远程操作：Shell 与文件互传

在公网控制台打开「远程操作」，选择已加入集群的节点。第一版提供：

- 交互式 Shell：真实 PTY，支持方向键、Ctrl+C、窗口调整。
- 本地电脑与节点之间上传、下载文件。
- 选择目标节点，将文件流式复制到另一节点的收发目录。
- 新建目录、浏览文件，查看传输结果与上传/复制文件的 SHA-256。

## 权限与安装

使用节点服务的普通 `stunturn` 账号。程序拒绝在 root 身份下启用远程操作，不执行 sudo，也不继承服务进程的环境变量。Shell 从收发目录启动，但它具有普通服务账号的系统权限，**不是目录沙箱**；例如它仍能读取该账号本来就有权限读取的文件。

文件 API 则限制在独立收发目录内，阻止绝对路径、目录穿越与逃逸目录的符号链接。上传采用临时文件、同步写入和原子提交；目标同名时拒绝覆盖。不要将收发目录设为配置、密钥或服务状态目录。

已有内网节点在 `/etc/stun-turn-client/client.json` 中增加：

```json
"operations": {
  "enabled": true,
  "directory": "/var/lib/stun-turn-client/files"
}
```

创建目录并使用更新后的二进制重启服务：

```bash
sudo install -d -o stunturn -g stunturn -m 700 /var/lib/stun-turn-client/files
sudo systemctl restart stun-turn-client
```

新安装可使用：

```bash
python3 scripts/deployment/deploy_client.py --inventory .local/client-inventory.json --enable-operations
```

不传该选项、不配置 `operations.enabled` 时默认关闭。旧 Agent 也支持相同配置；须使用普通服务账号，并将目录加入其 systemd 的 `ReadWritePaths`。不要为使用 Shell 放宽整个服务的文件系统权限。

更新已有独立实验公网和一个内网节点：

```bash
python3 scripts/deployment/deploy_operations.py \
  --inventory .local/current-inventory.json \
  --client-inventory .local/client-inventory.json
```

更新脚本检查受保护设备、账号与服务，上传工作区源码及编译产物，保留节点身份与连接策略，只为该内网节点开启远程操作。公网 Nginx 需包含新版配置中的 `/api/operations/` location，支持 WebSocket 和 512 MiB 上传；无须额外业务端口。

## 使用方式

1. 选择节点，确认显示「节点远程操作已就绪」、服务 UID 与收发目录。
2. 点击「连接终端」。关闭页面、切换功能区或点击「断开」都会结束连接。退出控制台后，服务端在约 5 秒内回收活动终端和文件任务。
3. 上传文件后点击「下载」。相对目录 `.` 表示收发目录根目录。
4. 点击文件旁「复制到节点」，选择目标节点与目标相对路径。目标节点必须启用远程操作，目标目录须已存在。可点击「取消传输」停止上传或复制。

每节点最多 2 个 Shell 和 4 个并行文件任务；单个终端最长 1 小时，单文件最多 512 MiB，单次传输最长 30 分钟，目录最多展示 1000 项。后台刷新不会重建终端。路径切换或网络中断可能断开当前会话，需要重新连接或重传；不支持断点续传或终端会话恢复。主动启动的脱离终端后台任务遵循系统 Shell 行为，不属于持久任务管理功能。

## 与底层网络的关系

Shell 和文件请求复用节点身份认证及当前 `nodeTransport`。自动策略可选择 WireGuard / ICE 直连或 TURN 中继，并保留 HTTPS 兜底；强制策略不会偷偷切换到 HTTPS。**已建立会话不进行无缝迁移**。

浏览器到公网使用 HTTPS/WSS；公网到节点使用所选现有通道。节点间文件复制由网关流式转发，不在网关保存文件，也不代表节点间直连 Mesh 已实现。被动 Mesh、虚拟网段互访仍是后续功能。

控制台登录、同源检查和 CSRF 共同保护操作。WebSocket 第一帧携带 CSRF 凭据，验证成功后才创建节点终端，凭据不进入 URL。审计仅记录终端开关、文件路径和操作结果，不记录键入命令或终端输出。管理员拥有节点服务账号级别的操作权限，第一版没有多用户角色或命令审批。

前端终端依赖随程序打包，版本与许可证见 `internal/webui/static/vendor/README.txt`。
