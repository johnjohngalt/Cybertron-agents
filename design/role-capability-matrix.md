# 十三角色职责与权限

职责和宿主权限由 [角色注册表](../cybertron/registry.py) 定义，动作上限与审批规则由 [权限矩阵](../cybertron/authority.py) 约束。OpenCode 侧由 [导出器](../cybertron/exporters.py) 生成角色 Markdown 与 `opencode.jsonc`；DeepSeek Harness (DSH) 侧由 `roles_manifest.mjs` 与运行时 `subagent/start` / `ctx.tools.guard` 实施同等约束。[当前架构](cybertron_13_primes_architecture.md)

| 角色 ID | 职责与范围 |
| --- | --- |
| `prima` | 默认编排入口。负责接续 run、派发、结算、管理 `cy_worktree_merge` / `cy_milestone` 与发起 `cy_escalate` / `cy_ask`；不直接修改项目文件或规划。 |
| `thirteenth` | 理解意图、读取 `.cybertron/knowledge/index.md`、澄清关键歧义、定义 `intent` 验收条件并提交/修订计划（常规代码与测试节点禁设 `expected_content`）。 |
| `onyx-prime` | 只读侦察仓库结构、模块关系和入口调用链。 |
| `vector-prime` | Git 历史、差异、基线与分支；提交、打标（`vcs.checkpoint`）或推送需经 `vcs.write` / `vcs.push` Grant 与宿主审批。 |
| `quintus-prime` | 复现与诊断故障、验证假设、定位根因、提出修复建议，并提供接口、HAL 和脚手架设计支持；常规业务源码由 Solus 修改。 |
| `solus-prime` | 常规源码实现、修复、重构、解耦、优化和移植；写操作严格受 `write_scope`（可绑定 `.cybertron/project.json` 自定义目录与 Worktree）约束，开放只读 `glob`/`grep`（受敏感路径拒绝列表保护）。 |
| `amalgamous` | 定义临时专才的任务、工具和约束，受已注册的权限上限约束。 |
| `alpha-trion` | 工程文档与知识整理，阶段结束后更新 `.cybertron/knowledge/index.md`；通过受空间约束的网关同步飞书 Wiki。 |
| `micronus-prime` | L1 质量检查。静态审查用受控读工具，并可执行绑定节点的固定或自定义隔离检查。 |
| `liege-maximo` | L2 深度审查。核对逻辑、接口、架构、并发与权限边界；不通过时通过 `cy_review_reject` 阻断并触发返工。 |
| `alchemist` | 测试策略、编写、运行和场景执行（开放只读 `glob`/`grep` 与受控测试命令），保存真实测试工具回执。 |
| `nexus-prime` | 构建准备、打包、受控依赖安装（`pkg.install` 需人工审批）、部署和结果处理；物理操作与远程部署须专项审批。 |
| `megatronus` | 独立只读验收负责人：核对下游交付物与上游真实运行回执（`receipt`）是否满足 `intent.done`。 |

角色能力仍须绑定到实际节点和工作树。宿主根据真实工具、目标路径和授权决定能否执行，工具回执、产物哈希与节点范围检查共同作为结算依据。详细的适用条件见 [安全基线](../AGENTS.md)。

更早期版本权限审查记录见 [v0.9.0 历史树](https://github.com/zhiwenC125/Cybertron-agents/blob/v0.9.0/design/role-capability-matrix.md)。
