# DeerFlow harness pin (integration_primary)

- 来源: https://codeload.github.com/bytedance/deer-flow/zip/refs/heads/main
  (官方 codeload；github.com 与 api.github.com 在本机网络不可达，直连 codeload 成功)
- 下载时间: 2026-11-15 20:25 (+08:00)
- 快照 zip SHA-256: `7de74e4d69d148b5b7628c00a9b22875797cb700cb0a0c3d5dd60b53359442f5`
  (deer-flow-main.zip，保留于本目录)
- 包内版本: backend/pyproject.toml `version = "2.3.0-dev"`（main 分支，朝 2.3.0 里程碑）
- commit SHA: **未能取得**——api.github.com 不可达，jsDelivr resolve 接口 400。
  以 zip 内容 SHA-256 作为内容级 pin（字节精确，强于 commit 指针）；接入 GitHub 可达
  的网络后应补记 `git ls-remote` 的 main HEAD SHA。
- 解压目录: `deer-flow/`（源码原样保留，未修改）；本仓库对其只做**只读考察**，
  不在其中运行任何脚本（下载代码按不可信数据处理）。
- **2026-11-15 更新（用户显式授权后）**：`backend/.venv` 已由
  `uv sync --frozen --python <conda 3.12.16>` 生成（严格按 uv.lock 安装，锁文件未改写；
  `--locked` 因本机 uv 0.12.9 与锁文件版本校验不匹配而不可用）。E2E 驱动
  （agent/experiments/deerflow_e2e/run_e2e.py）在该 venv 内运行并通过，
  证据见 `agent/results/deerflow_e2e/e2e_report.json`。
- 规范要求（docs/01 §1）: "pin harness commit and record served model"——served model
  在每次真实调用中从 API 响应 `model` 字段记录（见 agent/results/live/live_report.json）。
