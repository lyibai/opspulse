# deploy/

| 内容 | 说明 |
|---|---|
| `get.sh` | 一键在线部署 / 升级入口：下载 GitHub 上对应产品线分支（标准版 `main`、千台版 `scale-1000`、五千台版 `scale-5000`）并调用 `install.sh`；在仓库克隆目录内且未指定 `--package` / `--url` / `--ref` / `--line` 时直接使用当前克隆；`--upgrade` 时按已安装目录自动沿用原产品线；支持 `--upgrade`、`--dry-run`、`--instance`、`--package`（离线发布包）、`--url`、`--sha256`、`--ref`、`--keep`、`--help` |
| `package.sh` | 一键生成离线发布包 `dist/opspulse-<产品线>-<版本>.tar.gz`、同名 `.sha256` 与 `get.sh`；`tests/` 等由 `.gitattributes` 排除，包内包含 `deploy/verify.sh` |
| `install.sh` | 安装 / 升级 / 签证书 / 卸载，自动适配系统、宝塔面板与系统 Nginx；升级时拒绝换成更旧的版本或更低的产品线（确需如此加 `--force`），覆盖前备份旧代码；由 `get.sh` 调用，也可在解压后的代码目录直接运行 |
| `verify.sh` | **部署后自检（只读）**：检查 `opspulse[-实例]-webapp / -collector` 服务、`/healthz`、`/api/version`（与代码版本一致）、HTTPS 站点（`--domain`）、SQLite `integrity_check` / 行数或外部数据库连接、最近 15 分钟日志；全部通过退出码 0，有失败项退出码 1 |
| `monitor-otlp-grpc.service` / `requirements-otlp.txt` | 可选 OTLP gRPC 上报服务与依赖，按 [部署文档](../docs/zh/installation.md) 安装 |

## 常用命令

```bash
# 在线一键安装 / 升级（标准版默认下载 main；独立实例加 --instance demo）
curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/main/deploy/get.sh | sudo bash -s -- \
     --domain monitor.example.com --email admin@example.com
curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/main/deploy/get.sh | sudo bash -s -- --upgrade
curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/main/deploy/get.sh | sudo bash -s -- --upgrade --instance demo

# 在仓库克隆目录内（直接使用当前克隆，不走下载）
sudo bash deploy/get.sh --domain monitor.example.com --email admin@example.com
sudo bash deploy/get.sh --upgrade --instance demo
bash deploy/get.sh --help                         # 本入口脚本参数：--line / --ref / --package / --url / --sha256 / --keep

# 生成并验证离线包（发布方在仓库内执行）
bash deploy/package.sh --out dist
# 服务器端用离线包升级（先 dry-run 再正式执行）
sudo bash get.sh --package opspulse-standard-2.51.1.tar.gz --upgrade --dry-run
sudo bash get.sh --package opspulse-standard-2.51.1.tar.gz --upgrade

# 部署后自检（仓库或发布包目录中执行；只读）
sudo bash deploy/verify.sh --domain monitor.example.com
sudo bash deploy/verify.sh --instance demo --dir /opt/opspulse-demo --domain demo.example.com
sudo bash deploy/verify.sh --help                 # 全部参数：--dir/--etc/--port/--skip-*
```

升级前请先备份数据库和 `vault.key`，并保留 `get.sh` 结束时打印的回退命令；完整步骤、备份与回退见 [升级、备份与恢复](../docs/zh/upgrade.md) 和 [安装部署](../docs/zh/installation.md)。
部署脚本测试见 `tests/deploy_test.py`（语法、帮助、离线包、参数、本地克隆模式、`verify.sh`、升级沿用产品线与防误降级）。
