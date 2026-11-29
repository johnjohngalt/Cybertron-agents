# 历史里程碑与验收

这些记录对应各阶段实际执行的版本与环境。当前双宿主能力与发布变更见 [0.11.2 发布说明](../releases/v0.11.2.md)、[0.10.0 发布说明](../releases/v0.10.0.md) 和 [双宿主验收用例](../testing/opencode-acceptance.md)。[0.9.0 实现记录](../plans/cybertron-lightweight-harness-loop.md) 和 [0.9.0 发布回执](../testing/harness-loop-release-validation.json) 保留早期基线事实。

## v6 动态任务图

各里程碑的已归档结构化摘要与原始日志保留在 `v0.11.2` / `v0.9.0` 标签中：

| 里程碑 | 历史验收范围 | 归档摘要 |
| --- | --- | --- |
| M0a | 计划图基础和自动门禁 | [摘要 (v0.11.2)](https://github.com/zhiwenC125/Cybertron-agents/blob/v0.11.2/docs/stages/v6-m0a.json) |
| M0b | 真实子进程派发与越界回滚 | [摘要 (v0.11.2)](https://github.com/zhiwenC125/Cybertron-agents/blob/v0.11.2/docs/stages/v6-m0b.json) |
| M0c | OpenCode 子代理卡片、工具回执和写入范围 | [摘要 (v0.11.2)](https://github.com/zhiwenC125/Cybertron-agents/blob/v0.11.2/docs/stages/v6-m0c.json) |
| M1 | 能力目录、权限一致性与多种任务图形状 | [摘要 (v0.11.2)](https://github.com/zhiwenC125/Cybertron-agents/blob/v0.11.2/docs/stages/v6-m1.json) |
| M2 | 真实 CMake 与 clang-tidy 回执、变更风险门禁 | [摘要 (v0.11.2)](https://github.com/zhiwenC125/Cybertron-agents/blob/v0.11.2/docs/stages/v6-m2.json) |
| M3 | 并发隔离、局部重试与 L2 拒绝后的子图返工 | [摘要 (v0.11.2)](https://github.com/zhiwenC125/Cybertron-agents/blob/v0.11.2/docs/stages/v6-m3.json) |
| M4 | Renode 配置、设备审批和 STM32 最小烧录及回滚 | [摘要 (v0.11.2)](https://github.com/zhiwenC125/Cybertron-agents/blob/v0.11.2/docs/stages/v6-m4.json) |
| M5 | OpenCode 模板复用和 DSH 适配器加载 | [摘要 (v0.11.2)](https://github.com/zhiwenC125/Cybertron-agents/blob/v0.11.2/docs/stages/v6-m5.json) |

[早期迁移 0.7 → 0.8 (v0.11.2)](https://github.com/zhiwenC125/Cybertron-agents/blob/v0.11.2/docs/migrations/0.7-to-0.8.md) · [历史脚本 (v0.9.0)](https://github.com/zhiwenC125/Cybertron-agents/tree/v0.9.0/scripts) · [完整阶段记录 (v0.9.0)](https://github.com/zhiwenC125/Cybertron-agents/blob/v0.9.0/docs/stages/v6-progress.md)

## 早期基线与域专项记录

- 当前仍引用的域专项文档：[质量门禁](05-quality-gates.md) · [飞书](06-feishu.md) · [设备与固件](07-deployment.md)
- 已归档基线与发布检查记录：[基础](https://github.com/zhiwenC125/Cybertron-agents/blob/v0.11.2/docs/stages/01-foundation.md) · [本地执行](https://github.com/zhiwenC125/Cybertron-agents/blob/v0.11.2/docs/stages/02-local-execution.md) · [OpenCode 配置](https://github.com/zhiwenC125/Cybertron-agents/blob/v0.11.2/docs/stages/03-opencode-config.md) · [宿主执行器](https://github.com/zhiwenC125/Cybertron-agents/blob/v0.11.2/docs/stages/04-opencode-executor.md) · [模型配置方案](https://github.com/zhiwenC125/Cybertron-agents/blob/v0.11.2/docs/plans/model-configuration-product-spec.md)
- [首个持久化与双宿主规划 (v0.9.0)](https://github.com/zhiwenC125/Cybertron-agents/blob/v0.9.0/docs/handoffs/2026-11-14-runtime-architecture.md) · [历史 OpenCode 0.8.0 试用 (v0.9.0)](https://github.com/zhiwenC125/Cybertron-agents/blob/v0.9.0/docs/opencode-trial.md) · [当前双宿主验收](../testing/opencode-acceptance.md)
