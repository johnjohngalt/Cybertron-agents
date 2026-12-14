# Cybertron 开发状态

当前版本为 **0.12.0**，主开发分支为 `main`，`v0.12.0` 对应本轮发布准备提交。[发布说明](docs/releases/v0.12.0.md) · [文档目录](docs/README.md)

## 已交付

| 范围 | 当前状态与证据 |
| --- | --- |
| OpenCode V2 日常软件任务 | Prima 默认入口与 Thirteenth 直接规划协同工作；支持动态任务图、三级治理模式（`governance_mode`）、`cy_cancel` 与运行时熔断、并行 `git worktree` 隔离与 MR/PR 审批卡、`.cybertron/project.json` 自定义写根目录与检查目标、`.cybertron/knowledge/**` 跨 Run 架构记忆、受控依赖安装（`pkg.install`）、里程碑与 `vcs.write` Git 检查点，以及 `grant.denied` 拒绝锁死机制。[架构说明](design/cybertron_13_primes_architecture.md) · [0.12.0 发布说明](docs/releases/v0.12.0.md) |
| DeepSeek Harness (DSH) | 随包分发单一 `Cybertron` preset，通过 `roles_manifest.mjs`、`subagent/start` / `subagent/end`、`ctx.tools.guard` 与 `when` 门禁在隔离工作区/Worktree 内动态实例化全部 13 个天尊；提供完整严格 JSON Schema `cy_*` 工具（含 `cy_cancel`、`cy_state(wait=true)`）、原生 `ctx.approval.request` 审批卡、多槽位并行授权、Reviewer/Acceptance 内核上下文注入及运行时熔断保护。[DSH 适配器说明](cybertron/dsh_adapter/docs/DETAIL.md) |
| 角色权限与质量门禁 | 角色注册表、宿主权限、并行 Worktree 隔离、受控 `cy_shell`（macOS `sandbox-exec` + `shlex` 命令门禁）与来源校验已接入；`solus-prime`/`alchemist`/`nexus-prime` 具备受敏感路径与符号链接拒访保护的只读检索。[权限说明](design/role-capability-matrix.md) · [阶段 5](docs/stages/05-quality-gates.md) |
| 安装、模型配置与 CLI | 准备 `0.12.0` 双通道（npm、PyPI 与 GitHub Release）及 Clean Payload 校验；模型编队支持全局、项目覆盖和回滚；`install.sh` / `cybertron` 完整打包并定位 `dsh-adapter`，`cybertron v6 show` 展示 `governance_mode` 与快速短/全 UUID 解析。[安装与升级](docs/packaging-and-installation.md) |
| 飞书 | 自建应用在专用测试空间完成网关读写；按 Wiki 空间授权启用。[用户指南](docs/feishu-setup.md) · [历史回执](docs/stages/06-feishu-acceptance.json) |
| STM32 最小设备闭环 | 历史阶段已验证最小 App 的受控烧录、SRAM 心跳和原固件恢复。[设备阶段记录](docs/stages/07-deployment.md) |

## 尚待覆盖

- 完整 OTA App 与 ESP32-S3 的真机结果仍需分别验收。
- 通用设备上电和远程部署的宿主入口仍待接入。每次实际动作继续按项目安全基线取得授权。
- DSH 宿主的交互式界面 Worktree 合并收口尾段（无头 `--approval-policy never` 会拒批）与项目外单文件 `kernel-receipt`（当前为 `host-approved`）仍待与 OpenCode V2 完全对齐。

历史架构、早期阶段记录和已归档里程碑通过 [历史里程碑](docs/stages/v6-progress.md) 或仓库 tag 查阅。当前开发验证和发布规则见 [贡献指南](CONTRIBUTING.md) 与 [发布流程](RELEASE.md)。
