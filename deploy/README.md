# deploy/

| 内容 | 说明 |
|---|---|
| `get.sh` | 一键在线部署 / 升级入口：下载 GitHub 上对应产品线分支（标准版 `main`、千台版 `scale-1000`、五千台版 `scale-5000`）并调用 `install.sh`；支持 `--upgrade`、`--dry-run`、`--instance`、`--package`（离线发布包）、`--url`、`--sha256`、`--ref`、`--keep` |
| `package.sh` | 一键生成离线发布包 `dist/opspulse-<产品线>-<版本>.tar.gz`、同名 `.sha256` 与 `get.sh`；`tests/` 等由 `.gitattributes` 排除 |
| `install.sh` | 安装 / 升级 / 签证书 / 卸载，自动适配系统、宝塔面板与系统 Nginx；由 `get.sh` 调用，也可在解压后的代码目录直接运行 |
| `monitor-otlp-grpc.service` / `requirements-otlp.txt` | 可选 OTLP gRPC 上报服务与依赖，按 [部署文档](../docs/zh/installation.md) 安装 |
| `standby/` | 已停用，仅作参考，不要用于当前生产环境 |

## 常用命令

```bash
# 在线一键安装 / 升级（标准版默认下载 main；独立实例加 --instance demo）
curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/main/deploy/get.sh | sudo bash -s -- \
     --domain monitor.example.com --email admin@example.com
curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/main/deploy/get.sh | sudo bash -s -- --upgrade
curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/main/deploy/get.sh | sudo bash -s -- --upgrade --instance demo

# 生成并验证离线包（发布方在仓库内执行）
bash deploy/package.sh --out dist
# 服务器端用离线包升级（先 dry-run 再正式执行）
sudo bash get.sh --package opspulse-standard-2.47.1.tar.gz --upgrade --dry-run
sudo bash get.sh --package opspulse-standard-2.47.1.tar.gz --upgrade
```

升级前请先备份数据库和 `vault.key`，并保留 `get.sh` 结束时打印的回退命令；完整步骤、备份与回退见 [升级、备份与恢复](../docs/zh/upgrade.md) 和 [安装部署](../docs/zh/installation.md)。
