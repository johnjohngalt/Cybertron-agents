# Cybertron 架构

本文对应 **`0.11.2`** 的双宿主实现（主集成路径 **OpenCode V2** + **DeepSeek Harness (DSH)** 适配）。当前以意图契约与动态任务图驱动软件任务，并行写入自动使用 Git Worktree 隔离，按任务风险选用固定/自定义验证或受控 `cy_shell`，并保留物理交付的独立审批边界。[角色与权限](role-capability-matrix.md) · [Harness Loop 基线](../docs/plans/cybertron-lightweight-harness-loop.md)

## 宿主、计划与执行

1. **宿主能力抽象**：OpenCode V2 与 DSH 各自承载对话、模型调用、子会话、工具门禁和原生审批卡；所有 `cy_*` 工具最终通过统一的 Python 内核桥接（[host_v6.py](../cybertron/host_v6.py)）落入同一套事件账本和校验规则。
2. **双入口编排**：Prima 是默认编排入口，负责接续 run、派发就绪节点与回传证据；新需求或局部修订交给 Thirteenth。在 OpenCode 中也可用 Shift+Tab 直接选择 Thirteenth 预审方案后再回到 Prima；在 DSH 中通过单一 `Cybertron` 预设、工具准入 `when` 与子代理生命周期钩子在根会话隔离出 `prima` 与 `thirteenth`。
3. **意图与建图校验**：Thirteenth 提交的目标、验收条件（`done`）、节点、依赖和写入范围在内核建图及修订阶段执行确定性校验——涵盖角色/能力上限、写范围与 `.cybertron/project.json` 目录配置、`accept` 节点绑定约束、以及普通代码/测试节点禁止滥用 `expected_content` SHA-256 锁定。
4. **并行 Worktree 与权限护栏**：独立可并行的项目内写节点在独立 `git worktree` 中执行并生成局部提交，完成后经由 `cy_worktree_merge` 弹出宿主原生审批（合入 `main` 或保留分支）。OpenCode 通过 `session.update` 权限规则与 `execute.before` 强制约束；DSH 通过 `roles_manifest.mjs`、`subagent/start`、`ctx.tools.guard` 与 `ctx.sandboxPolicy` 动态注入提示词和工具隔离。
5. **证据驱动结算与跨 Run 复用**：简单单文件可凭回读与摘要结算；代码与多模块变更按配置和工具链识别（含纯标准库 Python `unittest`）执行隔离测试与固定门禁，经审查、验收后触发 `run.completed` 并蒸馏模板。项目级 `.cybertron/knowledge/index.md` 与 `cy_milestone` 用于沉淀大型项目的模块地图与已批准的 `vcs.checkpoint`。

## 实现入口

| 部分 | 源文件 |
| --- | --- |
| 角色职责、能力矩阵与导出 | [registry.py](../cybertron/registry.py) · [authority.py](../cybertron/authority.py) · [exporters.py](../cybertron/exporters.py) |
| 意图契约、计划图与调度 | [intent.py](../cybertron/intent.py) · [graph.py](../cybertron/graph.py) · [scheduler_v6.py](../cybertron/scheduler_v6.py) · [worktree.py](../cybertron/worktree.py) |
| 内核桥接、门禁与受控终端 | [host_v6.py](../cybertron/host_v6.py) · [profiles.py](../cybertron/profiles.py) · [project_config.py](../cybertron/project_config.py) · [fenced_shell.py](../cybertron/fenced_shell.py) · [scope_guard.py](../cybertron/scope_guard.py) |
| 跨 Run 记忆、里程碑与 CLI | [knowledge.py](../cybertron/knowledge.py) · [milestones.py](../cybertron/milestones.py) · [v6_cli.py](../cybertron/v6_cli.py) · [model_config.py](../cybertron/model_config.py) |
| 双宿主适配层 | [OpenCode V2 插件](../cybertron/v6_plugin/cybertron.js) · [DSH 适配器](../cybertron/dsh_adapter/index.js) · [DSH 说明](../cybertron/dsh_adapter/docs/DETAIL.md) |
| 飞书与硬件控制 | [feishu.py](../cybertron/feishu.py) · [isolated_runner.py](../cybertron/isolated_runner.py) · [device_broker.py](../cybertron/device_broker.py) |

运行记录按项目保存在 `.cybertron/`（事件账本、版本化计划、工作树与 `plan.md` 投影），可通过 `cybertron v6 runs/show/grants/lineage` 离线审计。

## 验收边界

- **工作区与高危授权**：OpenCode V2 与 DSH 分别由原生权限/审批卡处理项目外写入、`pkg.install`、`vcs.write`、`vcs.push` 与危险删除；真机上电、物理烧录和远程部署遵循专项审批。[安全基线](../AGENTS.md)
- **软件测试与构建隔离**：主机 `unittest`、自定义检查目标及白名单 `cy_shell` 在临时副本中由 macOS `sandbox-exec` 隔离执行；真实上板结果以设备回执为准（STM32 有历史最小闭环验收，通用上电与远程部署宿主入口仍待接入）。[设备阶段记录](../docs/stages/07-deployment.md)
- **DSH 宿主对齐现状**：DSH 已支持单 `Cybertron` 预设动态实例化 13 天尊、全量 17 个 `cy_*` 工具、并行 Worktree 与审批卡；与 OpenCode V2 相比，DSH 项目外单文件写的 `evidence_level` 仍保持 `host-approved`（而非 `kernel-receipt`），且无头模式 `--approval-policy never` 下 `ctx.approval.request` 会返回拒绝并触发 `worktree.branch_preserved`。

早期架构原文可查阅 [v0.9.0 历史树](https://github.com/zhiwenC125/Cybertron-agents/blob/v0.9.0/design/cybertron_13_primes_architecture.md)。当前测试方式与双宿主验收用例见 [双宿主验收用例](../docs/testing/opencode-acceptance.md)。
