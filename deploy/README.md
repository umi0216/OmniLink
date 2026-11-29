# 部署资源

- `systemd/`：历史服务名保持不变的服务模板。
- `nginx/`：完整部署与独立实验入口模板。
- `certificates/`：Certbot 调用和 DNS 验证辅助代码；由部署工具安装到受控路径。
- `examples/`：脱敏 JSON 清单和权限策略。`inventory.json` 为兼容模板，不是真实部署清单。

真实清单和凭据放在忽略目录 `.local/`。服务模板中的实际安装路径保持兼容，移动源码目录不意味着修改服务器路径。安装步骤见 [文档目录](../docs/README.md)；自动化实现在 `scripts/deployment/`。
