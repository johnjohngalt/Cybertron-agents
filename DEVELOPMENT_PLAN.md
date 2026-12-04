# Cybertron 开发状态

当前版本为 **0.11.2**，主开发分支为 `main`，`v0.11.2` 对应最新发布提交。[发布说明](docs/releases/v0.11.2.md) · [文档目录](docs/README.md)

## 已交付

| 范围 | 当前状态与证据 |
| --- | --- |
| OpenCode V2 日常软件任务 | Prima 默认入口与 Thirteenth 直接规划协同工作；支持动态任务图、并行 `git worktree` 隔离与 MR/PR 审批卡、`.cybertron/project.json` 自定义写根目录与检查目标、`.cybertron/knowledge/**` 跨 Run 架构记忆、受控依赖安装（`pkg.install`）、里程碑与 `vcs.write` Git 检查点、裸标准库 Python `test` 门禁识别及 `accept` 拆分诊断，已完成 `0.11.2` 真机冒烟全链路验收。[架构说明](design/cybertron_13_primes_architecture.md) · [0.11.2 发布说明](docs/releases/v0.11.2.md) |
| DeepSeek Harness (DSH) | 随包分发单一 `Cybertron` preset，通过 `roles_manifest.mjs`、`subagent/start` / `subagent/end`、`ctx.tools.guard` 与 `when` 门禁在隔离工作区/Worktree 内动态实例化全部 13 个天尊；提供完整 17 个严格 JSON Schema `cy_*` 工具、原生 `ctx.approval.request` 审批卡、`thirteenth` 冷恢复与 `expected_content` SHA-256 防误钉校验。[DSH 适配器说明](cybertron/dsh_adapter/docs/DETAIL.md) |
| 角色权限与质量门禁 | 角色注册表、宿主权限、并行 Worktree 隔离、受控 `cy_shell`（macOS `sandbox-exec`）与来源校验已接入；`solus-prime`/`alchemist`/`nexus-prime` 具备受敏感路径拒访保护的只读检索。[权限说明](design/role-capability-matrix.md) · [阶段 5](docs/stages/05-quality-gates.md) |
| 安装、模型配置与 CLI | npm、PyPI 和 GitHub Release 已发布 `0.11.2`；模型编队支持全局、项目覆盖和回滚；`cybertron v6 runs/show/grants/lineage` 支持 `CYBERTRON_PROJECT_CWD`、macOS `/tmp` 软链接归一及异常 run 告警。[安装与升级](docs/packaging-and-installation.md) |
| 飞书 | 自建应用在专用测试空间完成网关读写；按 Wiki 空间授权启用。[用户指南](docs/feishu-setup.md) · [历史回执](docs/stages/06-feishu-acceptance.json) |
| STM32 最小设备闭环 | 历史阶段已验证最小 App 的受控烧录、SRAM 心跳和原固件恢复。[设备阶段记录](docs/stages/07-deployment.md) |

## 尚待覆盖

- 完整 OTA App 与 ESP32-S3 的真机结果仍需分别验收。
- 通用设备上电和远程部署的宿主入口仍待接入。每次实际动作继续按项目安全基线取得授权。
- DSH 宿主的交互式界面 Worktree 合并收口尾段（无头 `--approval-policy never` 会拒批）与项目外单文件 `kernel-receipt`（当前为 `host-approved`）仍待与 OpenCode V2 完全对齐。

历史架构、早期阶段记录和已归档里程碑通过 [历史里程碑](docs/stages/v6-progress.md) 或仓库 tag 查阅。当前开发验证和发布规则见 [贡献指南](CONTRIBUTING.md) 与 [发布流程](RELEASE.md)。
