# Cybertron 文档

| 我想做什么 | 从这里开始 |
| --- | --- |
| 安装、升级或排查配置加载 | [安装与升级](packaging-and-installation.md) |
| 接入 DeepSeek Harness (DSH) 并了解 17 个 `cy_*` 工具 | [DSH 适配器说明](../cybertron/dsh_adapter/docs/DETAIL.md) |
| 用自然语言验证安装与双宿主链路是否生效 | [双宿主与 OpenCode 验收](testing/opencode-acceptance.md) |
| 配置飞书知识库 | [飞书接入](feishu-setup.md) |
| 理解双宿主架构、Worktree、门禁与角色权限 | [当前架构](../design/cybertron_13_primes_architecture.md) · [十三角色职责](../design/role-capability-matrix.md) |
| 查看当前开发状态和范围限制 | [开发状态](../DEVELOPMENT_PLAN.md) · [Harness Loop 基线说明](plans/cybertron-lightweight-harness-loop.md) |
| 提交代码或维护发布 | [贡献指南](../CONTRIBUTING.md) · [发布流程](../RELEASE.md) |

## 发布与历史

- **0.11.2（最新）**：[发布说明](releases/v0.11.2.md) — 修复 `expected_content` SHA-256 误钉、裸 Python `test` 门禁、`accept` 拆分诊断与 `cybertron v6` 目录解析
- **0.11.1**：[发布说明](releases/v0.11.1.md) — 并行 Worktree 写权限、授权扣费、`cy_plan` Schema 与 DSH 生命周期修复
- **0.11.0**：[发布说明](releases/v0.11.0.md) — 大型项目 7 项核心能力与 DSH 单 Preset 真 13 天尊调度
- **0.10.0**：[发布说明](releases/v0.10.0.md) · [结构化发布回执](testing/cybertron-0.10.0-release-validation.json)
- **0.9.0**：[发布说明](releases/v0.9.0.md) · [结构化验收回执](testing/harness-loop-release-validation.json)
- 全部历史版本变更见 [releases/](releases/)，早期阶段档案与迁移文档可从 [历史里程碑](stages/v6-progress.md) 或 `v0.11.2` / `v0.9.0` 标签追溯。
