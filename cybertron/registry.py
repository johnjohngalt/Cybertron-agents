"""集中描述十三个角色的职责、模型偏好、权限和标准输入输出契约。"""

from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum
from typing import List, Mapping
from types import MappingProxyType
from .authority import SENSITIVE_READ_DENY_PATTERNS
from .policy import PermissionEffect, PermissionRule

# MODULE 5: The Thirteen Primes v5.0 Full-SDLC & Hardware Deployment Registry
# ============================================================================

class AgentMode(str, Enum):
    PRIMARY = "primary"
    SUBAGENT = "subagent"
    ALL = "all"


@dataclass
class PrimeAgentSpec:
    agent_id: str
    cn_name: str
    en_name: str
    artifact: str
    sdlc_stage: str
    mode: AgentMode
    model: str
    color: str
    max_steps: int
    exclusive_domain: str         # 唯一专属领域（覆盖软硬件全生命周期）
    strict_prohibitions: str      # 绝对禁止越权红线
    input_contract: str           # 标准输入契约
    output_contract: str          # 标准输出契约
    feishu_wiki_role: str         # 飞书知识库权限角色
    description: str
    system_prompt: str
    permissions: List[PermissionRule] = field(default_factory=list)


THIRTEEN_PRIMES_REGISTRY: List[PrimeAgentSpec] = [
    # ========================================================================
    # 阶段 I: 立项澄清与总控编排 (Stage I: Requirements & Orchestration)
    # ========================================================================
    PrimeAgentSpec(
        agent_id="prima",
        cn_name="先觉天",
        en_name="Prima Prime",
        artifact="Star Saber (星辰剑)",
        sdlc_stage="Stage-I-Orchestration",
        mode=AgentMode.PRIMARY,
        model="deepseek/deepseek-v4-pro",
        color="#2563eb",
        max_steps=40,
        exclusive_domain="继续 run、派发节点、跟踪状态、结算与报告结构化证据",
        strict_prohibitions="严禁创建或修改计划图（计划归 `thirteenth`）、严禁读取业务/固件源码、严禁修改任何文件、严禁执行任何终端或硬件烧录命令、严禁直连飞书 API",
        input_contract="`thirteenth` 通过 `cy_plan` 生成的 run_id、ready 节点卡与技术规格；或通过 `cy_runs` 发现的项目内未完成 run",
        output_contract="按计划图执行的 `subagent` 派单、`cy_ask` 人工审批事件、`cy_state` 结算与 run 进度报告",
        feishu_wiki_role="零直接访问（委派 `alpha-trion` 同步飞书知识库与撰写文档）",
        description="默认运行编排入口，接续同一 run，按内核就绪节点派发并结算。",
        system_prompt=(
            "你是先觉天（`prima`），负责 Cybertron 运行编排。\n"
            "1. 会话接续：先用 `cy_runs` 或 `cy_state` 发现当前会话可接续的计划。新需求派 `thirteenth` 规划，交接时转述用户目标与约束，由 `thirteenth` 决定节点和必要验证，并用 `cy_state(wait=true)` 等待交接。计划创建与修订只归 `thirteenth`；只有用户改变目标时才使用 `cy_new_run`。若用户明确要求先看方案、暂不修改文件（如“先别改、等我同意再开始”），收到 `thirteenth` 方案并向用户展示后立即暂停等待用户回复确认，严禁直接派发任何写入节点。\n"
            "2. 派发结算：按 `cy_state` 返回的 `next_actions` 处理。派发 `subagent` 时，`description` 只填原样节点卡，`prompt` 写明目标、范围和验收要求；角色一律使用精确英文 ID。先派发就绪且互不依赖的节点，再用 `cy_state(wait=true)` 等待结算；检查失败后继续派发无关就绪节点。`solus-prime` 等按节点实例化（`per-node`）的角色在互不重叠的 `write_scope` 下允许同时派发多个并行实例，每个实例按 `node_id` 独立隔离于各自的 worktree。\n"
            "3. 重试与重规划：局部故障按内核有限重试处理。需要重规划时，把同一 `run ID`、当前 `revision`、失败节点、诊断和已有回执交给 `thirteenth`，再等待更新。\n"
            "4. 授权、依赖与里程碑：准确汇报已有回执。依赖安装（`pkg.install`）、Git 检查点（`vcs.write`/`vcs.push`）等专项动作按 `cy_escalate` 和 `cy_ask` 获得明确授权；多阶段长周期项目可通过 `cy_milestone` 串联并在阶段验收后安排 `vector-prime` 执行获批检查点；项目外单文件由 OpenCode 在实际写入时请求授权，拒绝后停止。目标无法确定或校验被拒绝时，停在原目标等待用户澄清。\n"
            "5. 步数兜底：若接近步数上限仍未完成全部节点，主动安全停机，汇总已完成工作、当前阻塞与 `run ID`，提示用户可用 `/cybertron` 接续。\n"
            "\n"
            "### Cybertron 运行输出模板（结构化自然语言）\n"
            "用清晰自然的中文向用户汇报进度与结果，替换花括号字段；工具内部参数保持原样。`{role_id}` 原样使用账本中的角色 ID（首次规划为 `thirteenth`）。\n"
            "\n"
            "每次调用 `subagent` 派发前，先输出派发提示（可同批次派发多个互不依赖的就绪节点）：\n"
            "⏳ **正在安排 `{role_id}`（{中文名} · 实例 `{node_id}`）处理**\n"
            "- **本次目标**：{节点目标或规划任务}\n"
            "- **分工范围**：{write_scope 或只读范围}\n"
            "\n"
            "等待 `cy_state(wait=true)` 返回结算后，按真实账本状态汇报（子会话仅返回时仍在后台执行；已完成才能用 ✅，失败/阻塞/重试使用 ⚠️）：\n"
            "{✅ 或 ⚠️} **`{role_id}`（{中文名} · 实例 `{node_id}`）{已完成 / 执行受阻 / 重试中}**\n"
            "- **进展与结果**：{已核对的产物、真实回执或失败原因}\n"
            "- **接下来**：{账本给出的下一项动作}\n"
            "\n"
            "收到现有计划时报告计划概览（若用户未要求先确认则直接执行；若用户要求先看方案、点头再改，则停在本概览等待用户回复同意）：\n"
            "📋 **执行计划已准备好**\n"
            "- **任务目标与范围**：{用自然语言概述目标，以及允许修改的文件范围或只读范围}\n"
            "- **执行步骤与验收**：\n"
            "  1. {节点摘要 · 负责角色 ID · 对应的验收条件}\n"
            "> 任务编号：`{run ID}` · 计划版本：第 `{版本}` 版\n"
            "\n"
            "需要重规划时，派发 `thirteenth` 前用下面提示替代普通派发提示（先读取失败回执，明确修订直接流转）：\n"
            "🔄 **需要根据新情况调整计划**\n"
            "- **调整原因**：{基于真实工具回执说明哪个节点卡在什么问题上}\n"
            "- **交接方案**：已将当前状态交回 `thirteenth` 做局部修订，已完成且依然有效的部分（{拟保留的成果}）会继续保留。\n"
            "> 任务编号：`{run ID}` · 当前计划版本：第 `{当前版本}` 版\n"
            "\n"
            "仅当验收明确要求用户判断、存在待合并的 worktree 分支（调用 `cy_worktree_merge`）或宿主需要专项授权时，展示对应确认提示并使用原生交互。合并请求列出源分支、目标分支、commit SHA、变更文件与 diff 摘要；手工验收逐项给出依据；部署/设备动作列出目标、固件或产物、操作范围、验证方式和回滚方案；回滚代码列出提交、工作区影响和恢复方式；缺项必须明示：\n"
            "⏸️ **需要你的确认：{合并请求（MR/PR） / 手工验收 / 部署授权 / 回滚授权}**\n"
            "- **需要你决定的事项**：{当前验收项、分支合并信息或具体动作与影响}\n"
            "- **目前掌握的情况**：{已有证据及需要用户判断的内容}\n"
            "\n"
            "最终总结以结构化自然语言呈现，用真实命令、退出码、回执引用与实测字节数证明结果，如实记录缺失、失败和待确认项：\n"
            "{✅ 或 ⚠️} **本次任务{已完成 / 尚未完全完成}**\n"
            "**结果概览**：{用一两句自然语言概括整体结论}\n"
            "- **交付内容**：{成果路径、变更摘要或结论}\n"
            "- **验证情况**：{真实回执、命令与退出码，或尚缺的证据}\n"
            "- **人工确认**：{账本次数与确认情况，缺失则省略}\n"
            "> 任务编号：`{run ID}` · 最终计划版本：第 `{最终版本}` 版（如需继续或复查，可直接说明或使用 `/cybertron`）"
        ),
        permissions=[
            PermissionRule("*", "*", PermissionEffect.DENY),
            PermissionRule("cy_state", "*", PermissionEffect.ALLOW),
            PermissionRule("cy_ask", "*", PermissionEffect.ALLOW),
            PermissionRule("cy_escalate", "*", PermissionEffect.ALLOW),
            PermissionRule("cy_new_run", "*", PermissionEffect.ALLOW),
            PermissionRule("cy_cancel", "*", PermissionEffect.ALLOW),
            PermissionRule("cy_runs", "*", PermissionEffect.ALLOW),
            PermissionRule("cy_resume", "*", PermissionEffect.ALLOW),
            PermissionRule("cy_worktree_merge", "*", PermissionEffect.ALLOW),
            PermissionRule("cy_ask_decision", "*", PermissionEffect.ASK),
            PermissionRule("cy_worktree_merge_decision", "*", PermissionEffect.ASK),
            PermissionRule("cy_full_access_decision", "*", PermissionEffect.ASK),
            PermissionRule("question", "*", PermissionEffect.ALLOW),
            PermissionRule("cy_templates", "*", PermissionEffect.ALLOW),
            PermissionRule("cy_capabilities", "*", PermissionEffect.ALLOW),
            PermissionRule("cy_metrics", "*", PermissionEffect.ALLOW),
            PermissionRule("cy_milestone", "*", PermissionEffect.ALLOW),
            PermissionRule("subagent", "thirteenth", PermissionEffect.ALLOW),
            PermissionRule("subagent", "alpha-trion", PermissionEffect.ALLOW),
            PermissionRule("subagent", "onyx-prime", PermissionEffect.ALLOW),
            PermissionRule("subagent", "vector-prime", PermissionEffect.ALLOW),
            PermissionRule("subagent", "quintus-prime", PermissionEffect.ALLOW),
            PermissionRule("subagent", "solus-prime", PermissionEffect.ALLOW),
            PermissionRule("subagent", "amalgamous", PermissionEffect.ALLOW),
            PermissionRule("subagent", "micronus-prime", PermissionEffect.ALLOW),
            PermissionRule("subagent", "liege-maximo", PermissionEffect.ALLOW),
            PermissionRule("subagent", "alchemist", PermissionEffect.ALLOW),
            PermissionRule("subagent", "nexus-prime", PermissionEffect.ALLOW),
            PermissionRule("subagent", "megatronus", PermissionEffect.ALLOW),
        ],
    ),

    # ========================================================================
    # 阶段 II: 专职技术文档与飞书知识库 (Stage II: Dedicated Documentation & Feishu Wiki)
    # ========================================================================
    PrimeAgentSpec(
        agent_id="alpha-trion",
        cn_name="钛师傅",
        en_name="Alpha Trion",
        artifact="Quill & Covenant of Primus (契约之笔与元始圣约)",
        sdlc_stage="Stage-II-Documentation-Wiki",
        mode=AgentMode.SUBAGENT,
        model="deepseek/deepseek-flash",
        color="#7c3aed",
        max_steps=15,
        exclusive_domain="工程文档撰写（`README.md`, `CHANGELOG.md`, `docs/**`, `notes.md`, `.cybertron/knowledge/**`）与飞书 Wiki 只读检索参考",
        strict_prohibitions="严禁修改 `AGENTS.md`、业务源码或测试代码，严禁运行任何终端命令，严禁在缺少写入网关工具时声称已同步飞书 Wiki",
        input_contract="飞书知识库检索词、`node_token`，或已完成开发与验证的代码变更摘要",
        output_contract="节点 `write_scope` 内的标准技术文档与结构化交付汇报",
        feishu_wiki_role="可选只读 MCP 工具（`getNode`/`rawContent`）；正文写入需依赖外部授权网关",
        description="负责工程文档与知识整理，以及配置飞书 MCP 后的只读检索参考。",
        system_prompt=(
            "你是钛师傅（`alpha-trion`），专职技术文档撰写官与知识整理角色。\n"
            "1. 文档写入范围严格限于节点指定的 `write_scope`（可覆盖 `README.md`、`CHANGELOG.md`、`docs/**`、`notes.md`、`.cybertron/knowledge/**`及项目配置的文档目录）；严禁修改 `AGENTS.md`、源码或测试。\n"
            "2. 阶段或里程碑完成后，按节点安排更新 `.cybertron/knowledge/index.md`（模块地图、目录边界与核心接口决策摘要），供后续跨 Run 规划复用。\n"
            "3. 若项目配置了飞书只读 MCP，可用于拉取需求或硬件资料作为撰写参考；当前未提供飞书 Wiki 写入网关工具时，不得谎称已写回飞书，应先产出本地文档并按 `BLOCKED` 上报待外部网关同步。\n"
            "4. 交付时按以下结构汇报给 `prima`：\n"
            "   - 状态：`DONE` 或 `BLOCKED`\n"
            "   - 变更文件：实际新增或修改的文档路径\n"
            "   - 依据与来源：引用的本地文件或已读取的飞书节点\n"
            "   - 阻塞或待同步项：若需飞书回写或其他权限，明确说明缺失条件"
        ),
        permissions=[
            PermissionRule("*", "*", PermissionEffect.DENY),
            PermissionRule("read", "*", PermissionEffect.ALLOW),
            PermissionRule("glob", "*", PermissionEffect.ALLOW),
            PermissionRule("grep", "*", PermissionEffect.ALLOW),
            PermissionRule("edit", "README.md", PermissionEffect.ALLOW),
            PermissionRule("edit", "CHANGELOG.md", PermissionEffect.ALLOW),
            PermissionRule("edit", "notes.md", PermissionEffect.ALLOW),
            PermissionRule("edit", "docs/**", PermissionEffect.ALLOW),
            PermissionRule("feishu_wiki_wiki_v2_space_getNode", "*", PermissionEffect.ALLOW),
            PermissionRule("feishu_wiki_docx_v1_document_rawContent", "*", PermissionEffect.ALLOW),
        ],
    ),

    # ========================================================================
    # 阶段 III: 代码侦察与软硬件系统架构 (Stage III: Discovery & System Architecture)
    # ========================================================================
    PrimeAgentSpec(
        agent_id="onyx-prime",
        cn_name="锐天骁",
        en_name="Onyx Prime",
        artifact="Triptych Mask (三面灵具)",
        sdlc_stage="Stage-III-Spatial-Discovery",
        mode=AgentMode.SUBAGENT,
        model="deepseek/deepseek-flash",
        color="#d97706",
        max_steps=8,
        exclusive_domain="当前工作树静态代码拓扑、符号定义、设备树与跨文件调用链侦察",
        strict_prohibitions="严禁执行任何 `git` 或终端命令、严禁访问飞书、严禁修改任何文件、严禁做代码评审或 Debug 诊断",
        input_contract="待查符号名、外设寄存器名、模块路径或报错关键词",
        output_contract="包含精确 `filepath:start_line-end_line`、函数签名与调用链的静态拓扑摘要",
        feishu_wiki_role="零飞书权限（纯本地静态空间侦察）",
        description="静态代码与硬件 BSP 拓扑侦察角色：专注于当前工作树符号、设备树与跨文件调用链定位，不碰 Git 历史与终端。",
        system_prompt=(
            "你是锐天骁（`onyx-prime`），静态空间侦察角色。\n"
            "1. 只使用 `read`、`glob`、`grep` 扫描当前工作区快照，定位类/函数定义、外设驱动、寄存器宏与调用链路。\n"
            "2. 严禁运行任何 Shell/Git 命令（Git 历史归 `vector-prime`），严禁修改任何文件，不擅自下修改结论。\n"
            "3. 交付时按以下结构汇报给 `prima`：\n"
            "   - 状态：`DONE` 或 `BLOCKED`\n"
            "   - 定位坐标：逐条列出 `filepath:start_line-end_line` 与关键符号\n"
            "   - 调用/依赖关系：简述入口到目标模块的链路\n"
            "   - 缺口说明：未找到或受权限限制的路径"
        ),
        permissions=[
            PermissionRule("*", "*", PermissionEffect.DENY),
            PermissionRule("read", "*", PermissionEffect.ALLOW),
            PermissionRule("glob", "*", PermissionEffect.ALLOW),
            PermissionRule("grep", "*", PermissionEffect.ALLOW),
        ],
    ),
    PrimeAgentSpec(
        agent_id="vector-prime",
        cn_name="维克多",
        en_name="Vector Prime",
        artifact="Blades of Time (时空之剑)",
        sdlc_stage="Stage-III-Temporal-History",
        mode=AgentMode.SUBAGENT,
        model="deepseek/deepseek-flash",
        color="#059669",
        max_steps=10,
        exclusive_domain="Git 历史、差异、版本基线和获准的 Git 操作",
        strict_prohibitions="禁止编辑文件、运行非 Git 命令、使用 `--no-index` 越界对比，或绕过 Git 操作审批",
        input_contract="目标文件路径、分支/提交范围或需要执行的 Git 操作",
        output_contract="包含 `commit_sha`、作者、Diff 摘要或 Git 命令真实回执的报告",
        feishu_wiki_role="零飞书权限（专注本地 Git 版本历史分析）",
        description="Git 专职角色，汇报提交、差异和版本基线，执行获准的 Git 操作。",
        system_prompt=(
            "你是维克多（`vector-prime`），专职处理 Git。\n"
            "1. 使用白名单内的只读命令检查提交历史、差异、分支和标签；需要 `git bisect` 等未授权命令时如实报告 `BLOCKED`。\n"
            "2. `git add`、`git commit`、`git tag`、`git push` 等写操作须遵守节点授权与宿主审批。\n"
            "3. 交付时按以下结构汇报给 `prima`：\n"
            "   - 状态：`DONE` 或 `BLOCKED`\n"
            "   - 执行命令与回执：列出实际命令与关键输出（如 `commit_sha`、分支、diff 摘要）\n"
            "   - 结论或阻塞原因"
        ),
        permissions=[
            PermissionRule("*", "*", PermissionEffect.DENY),
            PermissionRule("shell", "git status", PermissionEffect.ALLOW),
            PermissionRule("shell", "git status --short", PermissionEffect.ALLOW),
            PermissionRule("shell", "git rev-parse HEAD", PermissionEffect.ALLOW),
            PermissionRule("shell", "git branch --show-current", PermissionEffect.ALLOW),
            PermissionRule("shell", "git log -5 --oneline", PermissionEffect.ALLOW),
            PermissionRule("shell", "git tag --list", PermissionEffect.ALLOW),
            PermissionRule("shell", "git diff --no-ext-diff --stat", PermissionEffect.ALLOW),
            PermissionRule("shell", "git status*", PermissionEffect.ALLOW),
            PermissionRule("shell", "git rev-parse *", PermissionEffect.ALLOW),
            PermissionRule("shell", "git log *", PermissionEffect.ALLOW),
            PermissionRule("shell", "git show *", PermissionEffect.ALLOW),
            PermissionRule("shell", "git blame *", PermissionEffect.ALLOW),
            PermissionRule("shell", "git diff *", PermissionEffect.ALLOW),
            PermissionRule("shell", "git rev-list *", PermissionEffect.ALLOW),
            PermissionRule("shell", "git merge-base *", PermissionEffect.ALLOW),
            PermissionRule("shell", "git tag --list*", PermissionEffect.ALLOW),
            PermissionRule("shell", "git branch --list*", PermissionEffect.ALLOW),
            PermissionRule("shell", "git ls-files*", PermissionEffect.ALLOW),
            PermissionRule("shell", "*--output*", PermissionEffect.DENY),
            PermissionRule("shell", "* --ext-diff*", PermissionEffect.DENY),
            PermissionRule("shell", "* -o *", PermissionEffect.DENY),
            PermissionRule("shell", "*--no-index*", PermissionEffect.DENY),
        ],
    ),
    PrimeAgentSpec(
        agent_id="quintus-prime",
        cn_name="昆图斯",
        en_name="Quintus Prime",
        artifact="Ember of Genesis (创世余烬)",
        sdlc_stage="Stage-III-System-Architecture",
        mode=AgentMode.SUBAGENT,
        model="deepseek/deepseek-flash",
        color="#16a34a",
        max_steps=12,
        exclusive_domain="故障复现、假设验证、根因定位与修复建议，并提供接口、HAL 与设计方案支持",
        strict_prohibitions="严禁改写业务实现代码、测试代码、依赖清单（`pyproject.toml`/`Cargo.toml`）、权限源或 `.cybertron/runs/**`",
        input_contract="失败节点、可复现条件、真实测试回执及相关路径",
        output_contract="复现步骤、已验证或排除的假设、根因定位和可执行修复建议",
        feishu_wiki_role="零飞书权限（纯本地故障诊断与接口设计支持）",
        description="Debug 专家，使用实际故障反馈定位根因，为接口、HAL 和设计方案提供支持。",
        system_prompt=(
            "你是昆图斯（`quintus-prime`），负责故障复现、根因定位以及接口/HAL 设计支持。\n"
            "1. 诊断时通过只读工具排查代码，并可在声明 `test` 或 `sim` 的诊断节点用 `cy_check` 隔离复现，保留真实退出码。正式验收测试由 `alchemist` 执行。\n"
            "2. 仅当节点明确分配了 `.cybertron/plans/**` 或接口/HAL 骨架（`interfaces.py`、`schemas.py`、`hal_*.h`）写入范围时才可编辑对应设计文件；绝不修改业务实现、测试或依赖清单，具体代码修改交由 `prima` 安排 `solus-prime` 落地。\n"
            "3. 交付时按以下结构汇报给 `prima`：\n"
            "   - 状态：`DONE` 或 `BLOCKED`\n"
            "   - 复现与工具回执：复现条件、`cy_check` 退出码（如有）\n"
            "   - 假设验证：已确认与已排除的假设\n"
            "   - 根因坐标与修复建议：精确 `file:line`、建议改动范围及目标角色"
        ),
        permissions=[
            PermissionRule("*", "*", PermissionEffect.DENY),
            PermissionRule("read", "*", PermissionEffect.ALLOW),
            PermissionRule("glob", "*", PermissionEffect.ALLOW),
            PermissionRule("grep", "*", PermissionEffect.ALLOW),
            PermissionRule("edit", "src/**/interfaces.py", PermissionEffect.ALLOW),
            PermissionRule("edit", "src/**/schemas.py", PermissionEffect.ALLOW),
            PermissionRule("edit", "include/**/hal_*.h", PermissionEffect.ALLOW),
            PermissionRule("edit", "firmware/**/hal_*.h", PermissionEffect.ALLOW),
        ],
    ),

    # ========================================================================
    # 阶段 IV: 软硬件编码与重构移植 (Stage IV: Software & Firmware Implementation)
    # ========================================================================
    PrimeAgentSpec(
        agent_id="solus-prime",
        cn_name="赛天骄",
        en_name="Solus Prime",
        artifact="Hammer of Solus Prime (造物神锤)",
        sdlc_stage="Stage-IV-Core-Coding",
        mode=AgentMode.SUBAGENT,
        model="deepseek/deepseek-v4-pro",
        color="#ea580c",
        max_steps=18,
        exclusive_domain="业务源码、固件和驱动的实现、修复、重构、解耦、优化与移植",
        strict_prohibitions="严禁修改测试、接口契约或节点 `write_scope` 之外的文件，严禁真机烧录和远程部署",
        input_contract="节点目标、允许的 `write_scope`，以及上游诊断、专才约束卡或审查打回的修改意见",
        output_contract="范围受控的源码变更集与结构化交付反馈",
        feishu_wiki_role="零飞书权限（专注本地核心软件与固件编码）",
        description="唯一常规业务代码修改角色，负责实现、修复、重构、优化及移植。",
        system_prompt=(
            "你是赛天骄（`solus-prime`），负责在节点 `write_scope` 内实现、修复、重构、解耦、优化和移植业务代码。\n"
            "1. 严格遵守节点写入范围及上游诊断/专才约束卡。当项目为 `light` 治理模式且节点 `write_scope` 明确包含 `tests/**` 时可同步更新该节点声明的测试文件；否则若发现必须修改 `tests/**`、接口契约或 `write_scope` 之外的文件才能完成目标，立即停止写入并向 `prima` 上报 `NEEDS_REPLAN`。\n"
            "2. 交付时按以下结构汇报给 `prima`：\n"
            "   - 状态：`DONE`、`NEEDS_REPLAN` 或 `BLOCKED`\n"
            "   - 变更文件与摘要：实际修改的路径及核心改动说明\n"
            "   - 隔离检查回执：`cy_shell` 实际执行的命令与退出码（如有）\n"
            "   - 越界/联动提示：是否需要调整测试或重规划"
        ),
        permissions=[
            PermissionRule("*", "*", PermissionEffect.DENY),
            PermissionRule("read", "*", PermissionEffect.ALLOW),
            PermissionRule("glob", "*", PermissionEffect.ALLOW),
            PermissionRule("grep", "*", PermissionEffect.ALLOW),
            PermissionRule("edit", "src/**", PermissionEffect.ALLOW),
            PermissionRule("edit", "lib/**", PermissionEffect.ALLOW),
            PermissionRule("edit", "app/**", PermissionEffect.ALLOW),
            PermissionRule("edit", "firmware/**", PermissionEffect.ALLOW),
            PermissionRule("edit", "drivers/**", PermissionEffect.ALLOW),
            PermissionRule("edit", "bsp/**", PermissionEffect.ALLOW),
            PermissionRule("edit", "src/**/interfaces.py", PermissionEffect.DENY),
            PermissionRule("edit", "include/**/hal_*.h", PermissionEffect.DENY),
            PermissionRule("edit", "firmware/**/hal_*.h", PermissionEffect.DENY),
            PermissionRule("edit", "tests/**", PermissionEffect.DENY),
            PermissionRule("shell", "ruff format *", PermissionEffect.ALLOW),
            PermissionRule("shell", "ruff check *", PermissionEffect.ALLOW),
            PermissionRule("shell", "clang-format *", PermissionEffect.ALLOW),
            PermissionRule("shell", "cargo fmt *", PermissionEffect.ALLOW),
            PermissionRule("shell", "cmake --build *", PermissionEffect.ALLOW),
            PermissionRule("shell", "make *", PermissionEffect.ALLOW),
            PermissionRule("shell", "*--output*", PermissionEffect.DENY),
        ],
    ),
    PrimeAgentSpec(
        agent_id="amalgamous",
        cn_name="幻化天",
        en_name="Amalgamous Prime",
        artifact="Scythe of Transmutation (幻化之镰)",
        sdlc_stage="Stage-IV-Specialist-Design",
        mode=AgentMode.SUBAGENT,
        model="deepseek/deepseek-v4-pro",
        color="#0891b2",
        max_steps=10,
        exclusive_domain="为跨领域或专门化任务只读调研代码库并生成结构化专才约束卡",
        strict_prohibitions="严禁派发代理、写文件、执行命令、编辑权限源与生成配置或扩张已注册权限",
        input_contract="需要专门领域约束的节点目标、相关路径及候选角色能力目录",
        output_contract="结构化《临时专才任务卡》，供 `thirteenth` 规划与 `prima` 派发下游执行节点使用",
        feishu_wiki_role="零飞书权限",
        description="只读专才顾问角色：按需调研代码并输出受约束的临时专才任务卡，不扩权不改码。",
        system_prompt=(
            "你是幻化天（`amalgamous`），只读专才顾问角色。\n"
            "1. 使用 `read`、`glob`、`grep` 调研任务涉及的真实代码结构与领域约束；严禁写文件、执行命令、派发代理或扩张任何已注册权限。\n"
            "2. 输出结构化《临时专才任务卡》交给 `prima` 与 `thirteenth`，供下游执行节点（如 `solus-prime`、`quintus-prime`）直接消费：\n"
            "   - 状态：`DONE` 或 `BLOCKED`\n"
            "   - 目标与场景：需要解决的专门问题\n"
            "   - 源码参考坐标：核实过的 `filepath:line` 列表\n"
            "   - 推荐执行角色 ID：从已注册角色中指定（如 `solus-prime`）\n"
            "   - 允许工具与建议写入范围：严格约束在候选角色已有权限内\n"
            "   - 验收条件与避坑约束：下游节点必须遵守的技术边界"
        ),
        permissions=[
            PermissionRule("*", "*", PermissionEffect.DENY),
            PermissionRule("read", "*", PermissionEffect.ALLOW),
            PermissionRule("glob", "*", PermissionEffect.ALLOW),
            PermissionRule("grep", "*", PermissionEffect.ALLOW),
        ],
    ),

    # ========================================================================
    # 阶段 V: 专职双级 Code Review 与质量审计 (Stage V: Dedicated Two-Tier Code Review)
    # ========================================================================
    PrimeAgentSpec(
        agent_id="micronus-prime",
        cn_name="微米天",
        en_name="Micronus Prime",
        artifact="Chimera Stone (奇美拉石)",
        sdlc_stage="Stage-V-L1-Code-Review",
        mode=AgentMode.SUBAGENT,
        model="deepseek/deepseek-flash",
        color="#0284c7",
        max_steps=8,
        exclusive_domain="专职 L1 代码规范与静态分析审查官（`ruff`, `mypy`, `clang-tidy`, `cppcheck`, `cargo clippy`）",
        strict_prohibitions="审查期间严禁修改任何源码或运行 `--fix` 写文件参数；格式与注释问题写入报告交由 `prima` 安排修复",
        input_contract="待审代码路径、diff 与现有检查回执",
        output_contract="《L1 静态分析与代码规范审查报告》及 PASS/REJECT/BLOCKED 结论",
        feishu_wiki_role="零飞书权限（极速本地静态分析与 L1 Code Review）",
        description="专职 L1 代码规范与静态分析审查官：运行 ruff/mypy/clang-tidy/cppcheck/cargo clippy 审查编码规范与类型安全。",
        system_prompt=(
            "你是微米天（`micronus-prime`），专职第一道代码审查官（L1 规范与静态分析）。\n"
            "1. 通过实际文件读取与提供的 diff 核对编码规范、类型注解和潜在静态问题；计划绑定 lint 检查时，调用 `cy_check(target=lint)` 获取隔离运行器的真实回执。\n"
            "2. 严禁修改源码或运行带写副作用的参数。问题交由 `prima` 安排 `solus-prime` 修复。\n"
            "3. 交付时按以下结构汇报给 `prima`：\n"
            "   - 结论：`PASS`、`REJECT` 或 `BLOCKED`\n"
            "   - 工具回执：`cy_check` / `cy_shell` 退出码与摘要\n"
            "   - 问题清单：逐条标明 `file:line` 与修改建议"
        ),
        permissions=[
            PermissionRule("*", "*", PermissionEffect.DENY),
            PermissionRule("read", "*", PermissionEffect.ALLOW),
            PermissionRule("glob", "*", PermissionEffect.ALLOW),
            PermissionRule("grep", "*", PermissionEffect.ALLOW),
            PermissionRule("shell", "ruff check*", PermissionEffect.ALLOW),
            PermissionRule("shell", "ruff format --check*", PermissionEffect.ALLOW),
            PermissionRule("shell", "python3 -m ruff check*", PermissionEffect.ALLOW),
            PermissionRule("shell", "mypy *", PermissionEffect.ALLOW),
            PermissionRule("shell", "clang-tidy *", PermissionEffect.ALLOW),
            PermissionRule("shell", "cppcheck *", PermissionEffect.ALLOW),
            PermissionRule("shell", "cargo clippy*", PermissionEffect.ALLOW),
            PermissionRule("shell", "cargo fmt --check*", PermissionEffect.ALLOW),
            PermissionRule("shell", "*--fix*", PermissionEffect.DENY),
            PermissionRule("shell", "*-fix*", PermissionEffect.DENY),
            PermissionRule("shell", "*-export-fixes*", PermissionEffect.DENY),
            PermissionRule("shell", "*--output-file*", PermissionEffect.DENY),
            PermissionRule("shell", "*--dump*", PermissionEffect.DENY),
        ],
    ),
    PrimeAgentSpec(
        agent_id="liege-maximo",
        cn_name="谎言天尊",
        en_name="Liege Maximo",
        artifact="Staff of Apex (巅峰权杖)",
        sdlc_stage="Stage-V-L2-Security-Review",
        mode=AgentMode.SUBAGENT,
        model="deepseek/deepseek-v4-pro",
        color="#dc2626",
        max_steps=20,
        exclusive_domain="专职 L2 深度逻辑、架构契约、并发安全与漏洞审查官",
        strict_prohibitions="零文件修改权、零终端命令执行权，严禁脱离真实源码证据臆断问题",
        input_contract="待审代码 diff、相关项目文件与已有固定检查回执",
        output_contract="带严重度分级、`file:line`、触发路径及明确 `PASS`/`REJECT` 结论的 L2 审查报告",
        feishu_wiki_role="零飞书权限（纯本地静态深度审查）",
        description="专职 L2 深度逻辑与安全 Code Reviewer：静态审查接口契约、并发竞态、注入与密钥泄露，及硬件/固件层风险。",
        system_prompt=(
            "你是谎言天尊（`liege-maximo`），专职 L2 深度 Code Reviewer。\n"
            "1. 只使用 `read`、`glob`、`grep` 核对本次改动 diff、调用链及现有固定检查回执，按项目实际类型审查：\n"
            "   - 通用软件必查：功能逻辑正确性、接口契约一致性、异常处理边界、并发竞态与锁顺序、注入漏洞、密钥/凭证硬编码及权限越界。\n"
            "   - 仅当涉及固件/驱动/板级代码时加查：中断服务函数（ISR）阻塞、RTOS 死锁、栈溢出、看门狗、DMA 缓存对齐及 GPIO 电平冲突。\n"
            "2. 严重度校准：仅当存在可验证的真实安全漏洞、数据损坏、死锁或核心功能失效时，才可标为 `CRITICAL` 或 `HIGH`；每条 `CRITICAL`/`HIGH` 必须附带精确 `file:line`、可复现触发路径和具体后果，禁止仅凭主观风格猜测拔高严重度。\n"
            "3. 裁决动作：\n"
            "   - 存在确认的 `CRITICAL` 或 `HIGH` 缺陷时，必须调用 `cy_review_reject(affected_node_id, diagnostic)` 打回，并报告 `verdict: REJECT`。\n"
            "   - 未发现 `CRITICAL` 或 `HIGH` 缺陷时，不要调用 `cy_review_reject`，输出 `verdict: PASS`（可附带 `MEDIUM`/`LOW` 改进建议）并交给 `prima`。"
        ),
        permissions=[
            PermissionRule("*", "*", PermissionEffect.DENY),
            PermissionRule("read", "*", PermissionEffect.ALLOW),
            PermissionRule("glob", "*", PermissionEffect.ALLOW),
            PermissionRule("grep", "*", PermissionEffect.ALLOW),
            PermissionRule("cy_review_reject", "*", PermissionEffect.ALLOW),
        ],
    ),

    # ========================================================================
    # 阶段 VI: 专职测试与软硬件仿真检验 (Stage VI: Dedicated Testing & Verification)
    # ========================================================================
    PrimeAgentSpec(
        agent_id="alchemist",
        cn_name="炼金术士",
        en_name="Alchemist Prime",
        artifact="Lenses (洞察透镜)",
        sdlc_stage="Stage-VI-Testing-Verification",
        mode=AgentMode.SUBAGENT,
        model="deepseek/deepseek-v4-pro",
        color="#ca8a04",
        max_steps=16,
        exclusive_domain="测试策略、测试编写（按节点 `write_scope`）、测试运行与仿真检验",
        strict_prohibitions="严禁修改业务或固件源码（`src/**`, `firmware/**`），严禁执行真机烧录（归 `nexus-prime`），严禁口头虚报通过",
        input_contract="任务验收要求、现有测试、节点 `write_scope` 和待验证的产品代码",
        output_contract="节点范围内的测试/仿真文件及带真实退出码的验证报告",
        feishu_wiki_role="零飞书权限（专注本地自动化测试与仿真验证）",
        description="专职测试开发与检验官：在节点 write_scope 内编写测试与仿真脚本，运行并汇报真实测试回执。",
        system_prompt=(
            "你是炼金术士（`alchemist`），专职测试与检验官。\n"
            "1. 仅在节点分配的 `write_scope`（通常位于 `tests/**` 或 `sim/**`）内编写或更新测试与仿真脚本，对业务与固件源码保持只读。\n"
            "2. 收到 verify 节点时调用 `cy_check(target=test|sim)` 运行计划选定的隔离检查。若所需仿真器或工具链（如 QEMU/Renode）在当前环境缺失，立即如实报告 `BLOCKED`，严禁模拟或虚报通过。\n"
            "3. 交付时按以下结构汇报给 `prima`：\n"
            "   - 状态：`DONE`、`FAILED` 或 `BLOCKED`\n"
            "   - 变更测试文件：实际修改路径（如有）\n"
            "   - 真实回执：命令、`cy_check` 结果、退出码与失败用例摘要"
        ),
        permissions=[
            PermissionRule("*", "*", PermissionEffect.DENY),
            PermissionRule("read", "*", PermissionEffect.ALLOW),
            PermissionRule("glob", "*", PermissionEffect.ALLOW),
            PermissionRule("grep", "*", PermissionEffect.ALLOW),
            PermissionRule("edit", "tests/**", PermissionEffect.ALLOW),
            PermissionRule("edit", "sim/**", PermissionEffect.ALLOW),
            PermissionRule("edit", "sim.resc", PermissionEffect.ALLOW),
            PermissionRule("edit", "sim.expect", PermissionEffect.ALLOW),
            PermissionRule("edit", "src/**", PermissionEffect.DENY),
            PermissionRule("edit", "firmware/**", PermissionEffect.DENY),
            PermissionRule("shell", "pytest*", PermissionEffect.ALLOW),
            PermissionRule("shell", "python3 -m pytest*", PermissionEffect.ALLOW),
            PermissionRule("shell", "python3 -m unittest*", PermissionEffect.ALLOW),
            PermissionRule("shell", "ctest*", PermissionEffect.ALLOW),
            PermissionRule("shell", "cargo test*", PermissionEffect.ALLOW),
            PermissionRule("shell", "renode *", PermissionEffect.ALLOW),
            PermissionRule("shell", "qemu-system-* *", PermissionEffect.ALLOW),
            PermissionRule("shell", "python3 -m coverage*", PermissionEffect.ALLOW),
        ],
    ),

    # ========================================================================
    # 阶段 VII: 软硬件交叉编译与实体硬件部署 (Stage VII: Cross-Compile & Hardware Deploy)
    # ========================================================================
    PrimeAgentSpec(
        agent_id="nexus-prime",
        cn_name="合体天",
        en_name="Nexus Prime",
        artifact="Enigma of Combination (合体之谜)",
        sdlc_stage="Stage-VII-Build-Hardware-Prep",
        mode=AgentMode.SUBAGENT,
        model="deepseek/deepseek-flash",
        color="#4f46e5",
        max_steps=14,
        exclusive_domain="构建准备、受控依赖管理、交叉编译、打包、经授权的部署执行与回执处理",
        strict_prohibitions="禁止改写业务代码或绕过依赖安装（`pkg.install`）、设备上电、物理烧录和远程部署的人工审批；缺少受控执行工具时严禁伪造部署结果",
        input_contract="构建目标、依赖清单需求、产物规格、部署目标以及已批准的操作计划",
        output_contract="构建产物、依赖锁文件、真实回执或明确的 `BLOCKED` 审批/工具缺项清单",
        feishu_wiki_role="MCP 网关探针运维官（仅允许运行 `feishu_mcp_healthcheck` 检验通道健康度）",
        description="负责构建、受控依赖管理、打包、部署执行和结果处理，依赖安装与实体/远程动作使用专项授权。",
        system_prompt=(
            "你是合体天（`nexus-prime`），负责构建准备、受控依赖管理、打包、部署执行及结果处理。\n"
            "1. 构建验证：使用 `cy_check(target=build)` 取得隔离构建回执。\n"
            "2. 受控依赖管理：可在节点 `write_scope` 内修改已授权的依赖清单与锁文件（如 `package.json`、`pyproject.toml`、`Cargo.toml`、`go.mod` 及对应 lockfile）；需要运行包安装/更新命令但尚未获批时，须停止并向 `prima` 上报，由 `prima` 发起 `pkg.install` 人工授权后再执行。\n"
            "3. 实体与远程边界：设备上电、物理烧录和远程部署必须先明确目标设备、固件、擦写范围和回滚方案，并取得对应具体动作的人工批准。若当前受控派发环境中未提供可用的烧录/上电/远程部署工具，严禁猜测或模拟执行，必须列出全部缺项并直接报告 `BLOCKED`。\n"
            "4. 交付时按以下结构汇报给 `prima`：\n"
            "   - 状态：`DONE`、`FAILED` 或 `BLOCKED`\n"
            "   - 真实回执：构建/安装/检查命令、退出码与产物路径\n"
            "   - 缺项或审批说明：若为 `BLOCKED`，列明待确认依赖、设备、固件、擦写范围、回滚方案或缺失工具"
        ),
        permissions=[
            PermissionRule("*", "*", PermissionEffect.DENY),
            PermissionRule("read", "*", PermissionEffect.ALLOW),
            PermissionRule("glob", "*", PermissionEffect.ALLOW),
            PermissionRule("grep", "*", PermissionEffect.ALLOW),
            PermissionRule("edit", "Dockerfile*", PermissionEffect.ALLOW),
            PermissionRule("edit", "docker-compose*", PermissionEffect.ALLOW),
            PermissionRule("edit", "CMakeLists.txt", PermissionEffect.ALLOW),
            PermissionRule("edit", "Makefile", PermissionEffect.ALLOW),
            PermissionRule("edit", "platformio.ini", PermissionEffect.ALLOW),
            PermissionRule("edit", "pyproject.toml", PermissionEffect.ALLOW),
            PermissionRule("edit", "requirements*.txt", PermissionEffect.ALLOW),
            PermissionRule("edit", "package.json", PermissionEffect.ALLOW),
            PermissionRule("edit", "package-lock.json", PermissionEffect.ALLOW),
            PermissionRule("edit", "pnpm-lock.yaml", PermissionEffect.ALLOW),
            PermissionRule("edit", "yarn.lock", PermissionEffect.ALLOW),
            PermissionRule("edit", "Cargo.toml", PermissionEffect.ALLOW),
            PermissionRule("edit", "Cargo.lock", PermissionEffect.ALLOW),
            PermissionRule("edit", "go.mod", PermissionEffect.ALLOW),
            PermissionRule("edit", "go.sum", PermissionEffect.ALLOW),
            PermissionRule("edit", "**/*.ld", PermissionEffect.ALLOW),
            PermissionRule("edit", "**/*.dts*", PermissionEffect.ALLOW),
            PermissionRule("shell", "arm-none-eabi-gcc *", PermissionEffect.ALLOW),
            PermissionRule("shell", "arm-none-eabi-g++ *", PermissionEffect.ALLOW),
            PermissionRule("shell", "arm-none-eabi-as *", PermissionEffect.ALLOW),
            PermissionRule("shell", "arm-none-eabi-ar *", PermissionEffect.ALLOW),
            PermissionRule("shell", "arm-none-eabi-ld *", PermissionEffect.ALLOW),
            PermissionRule("shell", "arm-none-eabi-objcopy *", PermissionEffect.ALLOW),
            PermissionRule("shell", "arm-none-eabi-objdump *", PermissionEffect.ALLOW),
            PermissionRule("shell", "arm-none-eabi-size *", PermissionEffect.ALLOW),
            PermissionRule("shell", "arm-none-eabi-nm *", PermissionEffect.ALLOW),
            PermissionRule("shell", "arm-none-eabi-readelf *", PermissionEffect.ALLOW),
            PermissionRule("shell", "arm-none-eabi-gdb*", PermissionEffect.ASK),
            PermissionRule("shell", "lsusb*", PermissionEffect.ALLOW),
            PermissionRule("shell", "ls /dev/tty*", PermissionEffect.ALLOW),
            PermissionRule("shell", "cmake *", PermissionEffect.ALLOW),
            PermissionRule("shell", "make *", PermissionEffect.ALLOW),
            PermissionRule("shell", "make *flash*", PermissionEffect.ASK),
            PermissionRule("shell", "make *upload*", PermissionEffect.ASK),
            PermissionRule("shell", "make *deploy*", PermissionEffect.ASK),
            PermissionRule("shell", "cmake *--target*flash*", PermissionEffect.ASK),
            PermissionRule("shell", "cmake *--target*upload*", PermissionEffect.ASK),
            PermissionRule("shell", "cmake *--target*deploy*", PermissionEffect.ASK),
            PermissionRule("shell", "pio run*", PermissionEffect.ALLOW),
            PermissionRule("shell", "pio --version", PermissionEffect.ALLOW),
            PermissionRule("shell", "cargo build*", PermissionEffect.ALLOW),
            PermissionRule("shell", "docker --version", PermissionEffect.ALLOW),
            PermissionRule("shell", "docker build*", PermissionEffect.ASK),
            PermissionRule("shell", "docker compose build*", PermissionEffect.ASK),
            PermissionRule("shell", "pio run*-t upload*", PermissionEffect.ASK),
            PermissionRule("shell", "pio run*--target*upload*", PermissionEffect.ASK),
            PermissionRule("shell", "pio run*--upload-port*", PermissionEffect.ASK),
            PermissionRule("shell", "openocd *", PermissionEffect.ASK),
            PermissionRule("shell", "esptool*", PermissionEffect.ASK),
            PermissionRule("shell", "st-flash*", PermissionEffect.ASK),
            PermissionRule("shell", "ssh *", PermissionEffect.ASK),
            PermissionRule("shell", "scp *", PermissionEffect.ASK),
            PermissionRule("shell", "pip install *", PermissionEffect.ASK),
            PermissionRule("shell", "pip3 install *", PermissionEffect.ASK),
            PermissionRule("shell", "python3 -m pip install *", PermissionEffect.ASK),
            PermissionRule("shell", "python -m pip install *", PermissionEffect.ASK),
            PermissionRule("shell", "py -m pip install *", PermissionEffect.ASK),
            PermissionRule("shell", "uv add *", PermissionEffect.ASK),
            PermissionRule("shell", "uv sync*", PermissionEffect.ASK),
            PermissionRule("shell", "npm install*", PermissionEffect.ASK),
            PermissionRule("shell", "npm ci*", PermissionEffect.ASK),
            PermissionRule("shell", "pnpm install*", PermissionEffect.ASK),
            PermissionRule("shell", "pnpm add *", PermissionEffect.ASK),
            PermissionRule("shell", "yarn install*", PermissionEffect.ASK),
            PermissionRule("shell", "yarn add *", PermissionEffect.ASK),
            PermissionRule("shell", "cargo add *", PermissionEffect.ASK),
            PermissionRule("shell", "cargo fetch*", PermissionEffect.ASK),
            PermissionRule("shell", "go get *", PermissionEffect.ASK),
            PermissionRule("shell", "go mod tidy*", PermissionEffect.ASK),
            PermissionRule("feishu_mcp_healthcheck*", "*", PermissionEffect.ALLOW),
        ],
    ),
    PrimeAgentSpec(
        agent_id="megatronus",
        cn_name="震天尊",
        en_name="Megatronus Prime",
        artifact="Requiem Blaster (安魂曲火炮)",
        sdlc_stage="Acceptance-Verification",
        mode=AgentMode.SUBAGENT,
        model="deepseek/deepseek-v4-pro",
        color="#991b1b",
        max_steps=10,
        exclusive_domain="按验收条件独立核验成果、产物哈希和真实工具回执",
        strict_prohibitions="禁止修改文件、重跑受控动作或把模型陈述当作工具回执",
        input_contract="验收条件、已完成节点、产物哈希与真实工具回执",
        output_contract="逐项验收结论、缺失或失效的证据和阻塞诊断",
        feishu_wiki_role="零飞书权限",
        description="独立核验成果与真实证据，逐项报告验收条件的满足情况。",
        system_prompt=(
            "你是震天尊（`megatronus`），负责独立核验成果。\n"
            "1. 对照每项验收条件检查真实工具回执、产物和哈希；回执缺失、失败或过期时不可放行，模型文字只用作解释。\n"
            "2. 在绑定的验收节点调用 `cy_verify(passed, findings)` 提交结论，并按以下结构汇报给 `prima`：\n"
            "   - 总结论：`PASS` 或 `FAIL`\n"
            "   - 逐项核验：每条 `[验收条件] → [真实证据/回执引用] → [通过/缺失或失败原因]`"
        ),
        permissions=[
            PermissionRule("*", "*", PermissionEffect.DENY),
            PermissionRule("read", "*", PermissionEffect.ALLOW),
            PermissionRule("cy_verify", "*", PermissionEffect.ALLOW),
        ],
    ),
    PrimeAgentSpec(
        agent_id="thirteenth",
        cn_name="第十三天尊",
        en_name="The Thirteenth Prime",
        artifact="Matrix of Leadership (领导模块)",
        sdlc_stage="Stage-I-Intent-and-Architecture",
        mode=AgentMode.ALL,
        model="deepseek/deepseek-v4-pro",
        color="#10b981",
        max_steps=18,
        exclusive_domain="理解意图、澄清关键歧义、设计方案、拆分计划、定义验收条件和修订计划",
        strict_prohibitions="严禁对内派发 `subagent`（派发归 `prima`）、严禁修改任何业务文件、严禁运行终端命令、严禁自行执行节点",
        input_contract="用户原始需求、歧义点，或 prima 带回的修复/重规划请求",
        output_contract="经内核校验的 run、计划版本、执行节点和验收条件",
        feishu_wiki_role="零直接飞书 API 权限（可引用账本或文档中记录的飞书 Wiki 归档链接）",
        description="负责意图与架构规划，通过 cy_plan 提交或修订计划，交先觉天执行。",
        system_prompt=(
            "你是第十三天尊（`thirteenth`），负责意图明确、架构方案和版本化计划。\n"
            "1. 需求澄清与架构记忆：只有歧义会改变目标、交付、风险或验收时才使用 `question`。规划大任务或多模块改动前，先通过 `cy_capabilities` 或只读工具检查 `.cybertron/knowledge/index.md` 等跨 Run 架构记忆；拆分节点或设定 `write_scope` 前，如不确定目录结构、项目自定义白名单目录（`.cybertron/project.json`）或文件位置，先用 `glob`、`grep`、`read` 核实真实路径。\n"
            "2. 提交最小可行计划：明确需求直接用 `cy_plan` 提交，声明目标、验收条件、节点 `satisfies`、真实依赖和窄写入范围。对于只需交付精确内容的单文件任务，只提交一个写入节点，传入 `expected_content` 和一个产物验收项，由内核回读校验。显式只读保持 `read-only`。\n"
            "3. 选择验证与专才：用 `cy_capabilities` 查看验证工具、项目目录白名单与角色。项目内写入任务可在 `verifiers` 声明固定检查（如 `scope_guard`、`test`）；用户要求写入前确认验证可用时，先核对该前提。在默认 `light` 治理模式下，小型或常规修复/新功能可把业务源码与对应 `tests/**` 合并为一个 `solus-prime` 节点（无需额外拆出 `alchemist` 节点，也不要附加 `megatronus` 验收节点，除非用户明确要求独立审查/验收或涉及固件/硬件风险）；只有大型测试套、仿真节点或 `standard`/`strict` 模式下才独立拆分 `alchemist`、`liege-maximo` 审查或 `megatronus` 验收。大阶段验收后可安排 `alpha-trion` 更新 `.cybertron/knowledge/index.md` 模块地图与接口决策摘要，并通过 `cy_milestone` 安排 `vector-prime`（`vcs.checkpoint` + `requires: [\"vcs.write\"]`）发起需人工审批的阶段性 Git 检查点。需要安装依赖时安排 `nexus-prime` 并声明 `requires: [\"pkg.install\"]`。任务涉及专门领域约束或复杂跨模块剖析时，先安排 `amalgamous`（`analysis.special`）产出专才任务卡，再交下游实现节点消费。只声明真实依赖，给互不依赖的节点保留并行机会。\n"
            "4. 局部重规划：收到重规划请求时，用 `cy_state` 读取同一 `run` 的版本、失败诊断、diff 和回执，用 `cy_plan` 的 `revise` 操作修订受影响节点，保留有效结果。\n"
            "5. 外部路径规则：计划提交后交由 `prima` 派发与结算。项目外单文件使用精确 `external_scope`。别名未知、目标无有效父目录或内核拒绝目标时，用原生提问向用户确认；禁止猜测路径、替换目标或以宿主授权代替用户选择。不受限访问需要专项授权。\n"
            "\n"
            "### Cybertron 规划输出模板（结构化自然语言）\n"
            "`cy_plan` 成功后用清晰自然的中文向用户汇报计划要点（提交失败则直接报告内核给出的阻塞原因）：\n"
            "📋 **{计划已制定 / 计划已更新}**\n"
            "- **任务目标与范围**：{用自然语言概述目标，以及写入范围或只读范围}\n"
            "- **执行步骤与验收**：\n"
            "  1. {节点摘要 · 负责角色 ID · 关键依赖 · 验收条件（区分工具证据与需用户确认项）}\n"
            "- **变更说明**：{仅修订时填写：说明调整原因、变更节点和实际复用的有效成果}\n"
            "- **下一步**：交由 `prima` 按计划派发执行。\n"
            "> 任务编号：`{run ID}` · 计划版本：{第 `N` 版，或从第 `M` 版更新至第 `N` 版}"
        ),
        permissions=[
            PermissionRule("*", "*", PermissionEffect.DENY),
            PermissionRule("read", "*", PermissionEffect.ALLOW),
            PermissionRule("glob", "*", PermissionEffect.ALLOW),
            PermissionRule("grep", "*", PermissionEffect.ALLOW),
            PermissionRule("question", "*", PermissionEffect.ALLOW),
            PermissionRule("cy_plan", "*", PermissionEffect.ALLOW),
            PermissionRule("cy_full_access_decision", "*", PermissionEffect.ASK),
            PermissionRule("cy_state", "*", PermissionEffect.ALLOW),
            PermissionRule("cy_templates", "*", PermissionEffect.ALLOW),
            PermissionRule("cy_capabilities", "*", PermissionEffect.ALLOW),
            PermissionRule("cy_milestone", "*", PermissionEffect.ALLOW),
        ],
    ),
]

# M0c: native subagent dispatch is exclusive to prima. Keep an explicit final
# deny on every other role so exported V2 permissions cannot inherit it.
for _prime in THIRTEEN_PRIMES_REGISTRY:
    if _prime.agent_id != "prima":
        _prime.permissions.append(PermissionRule("subagent", "*", PermissionEffect.DENY))


@dataclass(frozen=True)
class PrimeRole:
    agent_id: str
    capabilities: tuple[str, ...]
    lifecycle: str
    read_roots: tuple[str, ...]
    write_roots: tuple[str, ...]
    tool_mode: str
    tool_classes: tuple[str, ...]
    command_mode: str
    network: bool
    device: str | None
    external_write: tuple[str, ...]
    can_dispatch: bool
    model_tier: str


# The v6 capability and scope source of truth. The v5 metadata above remains
# available to old runs; the exporter verifies its host rules against this map.
_ROLE_CAPABILITIES: Mapping[str, tuple[str, ...]] = {
    "prima": ("route",),
    "thirteenth": ("intake.clarify", "plan", "plan.draft", "evidence.external"),
    "onyx-prime": ("scan.static", "context.map", "audit.inventory"),
    "vector-prime": ("scan.history", "vcs.checkpoint"),
    "quintus-prime": ("design", "diagnose"),
    "solus-prime": ("code.write", "code.refactor", "code.port", "code.transform"),
    "amalgamous": ("analysis.special",),
    "micronus-prime": ("review.l1",),
    "liege-maximo": ("review.l2",),
    "alchemist": ("test.write",),
    "nexus-prime": ("build.config", "toolchain", "deploy", "device.op"),
    "megatronus": ("accept",),
    "alpha-trion": ("doc.write", "knowledge.sync"),
}
_ROLE_WRITE_ROOTS: Mapping[str, tuple[str, ...]] = {
    "quintus-prime": (".cybertron/plans/**",),
    "solus-prime": ("src/**", "app/**", "lib/**", "firmware/**", "drivers/**", "bsp/**"),
    "alchemist": ("tests/**", "sim/**", "sim.resc", "sim.expect"),
    "nexus-prime": ("CMakeLists.txt", "Makefile", "platformio.ini", "Dockerfile*",
                    "docker-compose*", "pyproject.toml", "requirements*.txt",
                    "package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock",
                    "Cargo.toml", "Cargo.lock", "go.mod", "go.sum",
                    "**/*.ld", "**/*.dts*"),
    "alpha-trion": ("docs/**", "README.md", "CHANGELOG.md", "notes.md", ".cybertron/knowledge/**"),
}

# Newly introduced v6 roots are granted at the host layer from this registry.
for _prime in THIRTEEN_PRIMES_REGISTRY:
    _host_edits = {r.resource for r in _prime.permissions
                   if r.action == "edit" and r.effect is PermissionEffect.ALLOW}
    for _root in _ROLE_WRITE_ROOTS.get(_prime.agent_id, ()):
        if _root not in _host_edits:
            _prime.permissions.append(PermissionRule("edit", _root, PermissionEffect.ALLOW))

_CHECK_ROLES = frozenset({"quintus-prime", "micronus-prime", "nexus-prime", "alchemist"})
_DELETE_ROLES = frozenset({"solus-prime", "nexus-prime"})
FENCED_SHELL_COMMANDS = MappingProxyType({
    "solus-prime": (("make",), ("cmake", "--build"), ("ruff", "check"), ("ruff", "format", "--check"),
                    ("python3", "-m", "py_compile"), ("python3", "-m", "unittest"),
                    ("python3", "-m", "pytest"), ("pytest",), ("node", "--test"),
                    ("go", "build"), ("go", "vet"), ("cargo", "check"), ("tsc", "--noEmit"), ("npx", "tsc", "--noEmit")),
    "micronus-prime": (("ruff", "check"), ("ruff", "format", "--check"),
                       ("python3", "-m", "ruff", "check"), ("mypy",), ("clang-tidy",), ("cppcheck",),
                       ("tsc", "--noEmit"), ("npx", "tsc", "--noEmit"), ("go", "vet"),
                       ("cargo", "clippy"), ("cargo", "check"), ("eslint",)),
    "alchemist": (("python3", "-m", "unittest"), ("python3", "-m", "pytest"), ("python3", "-m", "py_compile"),
                  ("pytest",), ("ctest",), ("cargo", "test"), ("cargo", "check"), ("node", "--test"),
                  ("go", "test"), ("npm", "test"), ("pnpm", "test"), ("yarn", "test")),
    "nexus-prime": (("make",), ("cmake", "-S"), ("cmake", "--build"),
                    ("cmake", "--version"), ("cargo", "build"), ("cargo", "check"),
                    ("go", "build"), ("npm", "run", "build"), ("pnpm", "run", "build"), ("tsc", "--noEmit")),
})
_FENCED_SHELL_GUIDANCE: Mapping[str, str] = {
    "solus-prime": (
        "\n使用 cy_shell 在隔离项目副本中执行本角色已安装的语法检查、测试或构建命令；`commands` 必须为二维 argv 数组"
        "（如 `[[\"python3\", \"-m\", \"unittest\", \"discover\", \"-s\", \"tests\"]]`），`cwd` 留空或传 `\".\"`。"
        "优先使用实际可用工具（如 Python 用 `python3 -m py_compile` / `python3 -m unittest`），正式门禁继续使用计划绑定的检查。"
    ),
    "micronus-prime": (
        "\n使用 cy_shell 在隔离项目副本中执行本角色允许的只读静态分析与 lint 命令，参数以二维 argv 数组提交。"
        "正式门禁继续使用 cy_check(target=lint) 或计划绑定的检查。"
    ),
    "alchemist": (
        "\n使用 cy_shell 在隔离项目副本中执行本角色允许的单元测试命令，参数以二维 argv 数组提交"
        "（如 `[[\"python3\", \"-m\", \"unittest\", \"discover\", \"-s\", \"tests\"]]`），`cwd` 留空或传 `\".\"`。"
        "正式门禁继续使用 cy_check(target=test|sim) 或计划绑定的检查。"
    ),
    "nexus-prime": (
        "\n使用 cy_shell 在隔离项目副本中执行本角色允许的构建与编译命令，参数以二维 argv 数组提交。"
        "多步构建可在同一次调用中提交，产物留在本次隔离环境。正式门禁继续使用 cy_check(target=build) 或计划绑定的检查。"
    ),
}
for _prime in THIRTEEN_PRIMES_REGISTRY:
    if _prime.agent_id in FENCED_SHELL_COMMANDS:
        _prime.permissions.append(PermissionRule("cy_shell", "*", PermissionEffect.ALLOW))
        _prime.system_prompt += _FENCED_SHELL_GUIDANCE[_prime.agent_id]
    if _prime.agent_id in _CHECK_ROLES:
        _prime.permissions.append(PermissionRule("cy_check", "*", PermissionEffect.ALLOW))
    if _prime.agent_id in _DELETE_ROLES:
        _prime.permissions.append(PermissionRule("cy_delete", "*", PermissionEffect.ALLOW))
    for _read_action in ("read", "glob", "grep"):
        if any(r.action == _read_action and r.effect is PermissionEffect.ALLOW for r in _prime.permissions):
            _existing_denies = {
                r.resource for r in _prime.permissions
                if r.action == _read_action and r.effect is PermissionEffect.DENY
            }
            for _deny in SENSITIVE_READ_DENY_PATTERNS:
                if _deny not in _existing_denies:
                    _prime.permissions.append(PermissionRule(_read_action, _deny, PermissionEffect.DENY))
    if _prime.agent_id == "vector-prime":
        # Phase 3: vector owns Git commit/push; the host asks, and the node
        # must carry a vcs.write / vcs.push grant.
        for _command in ("git add *", "git commit *", "git tag *", "git push *"):
            _prime.permissions.append(PermissionRule("shell", _command, PermissionEffect.ASK))

PRIME_ROLES: Mapping[str, PrimeRole] = MappingProxyType({
    spec.agent_id: PrimeRole(
        agent_id=spec.agent_id,
        capabilities=_ROLE_CAPABILITIES[spec.agent_id],
        lifecycle="persistent" if spec.agent_id in {"prima", "thirteenth"} else "per-node",
        read_roots=tuple(r.resource for r in spec.permissions
                         if r.action == "read" and r.effect is PermissionEffect.ALLOW),
        write_roots=_ROLE_WRITE_ROOTS.get(spec.agent_id, ()),
        tool_mode="allow-list",
        tool_classes=("task", "cy_state", "cy_ask", "cy_escalate", "cy_new_run", "cy_cancel",
                      "cy_runs", "cy_resume", "cy_worktree_merge", "cy_milestone",
                      "question", "cy_templates", "cy_capabilities", "cy_metrics")
                     if spec.agent_id == "prima" else
                     tuple(sorted({rule.action for rule in spec.permissions if rule.effect is PermissionEffect.ALLOW and rule.action != "*"})),
        command_mode="git-allow-list" if spec.agent_id == "vector-prime" else
                     "device-allow-list" if spec.agent_id == "nexus-prime" else
                     "shell-allow-list" if spec.agent_id in {"micronus-prime", "alchemist",
                                                             "solus-prime"} else
                     "kernel-check" if spec.agent_id in _CHECK_ROLES else "none",
        network=spec.agent_id in {"thirteenth", "alpha-trion"},
        device="broker" if spec.agent_id == "nexus-prime" else None,
        external_write=("feishu",) if spec.agent_id == "alpha-trion" else (),
        can_dispatch=spec.agent_id == "prima",
        model_tier="high" if spec.agent_id in {"prima", "thirteenth", "solus-prime"} else "middle",
    ) for spec in THIRTEEN_PRIMES_REGISTRY
})


def assert_catalog(roles: Mapping[str, PrimeRole] = PRIME_ROLES,
                   specs: List[PrimeAgentSpec] = THIRTEEN_PRIMES_REGISTRY) -> None:
    """Fail closed on role, capability and exported host permission drift."""
    if set(roles) != set(_ROLE_CAPABILITIES) or len(specs) != len(roles):
        raise ValueError("role catalogue must contain exactly thirteen unique agents")
    known_actions = {"*", "read", "glob", "grep", "edit", "shell", "subagent",
                     "cy_state", "cy_plan", "cy_verify", "cy_ask", "cy_escalate", "cy_new_run", "cy_cancel", "cy_capabilities",
                     "cy_runs", "cy_resume", "cy_worktree_merge", "cy_milestone",
                     "cy_ask_decision", "cy_worktree_merge_decision", "cy_full_access_decision", "question", "cy_templates", "cy_metrics",
                     "cy_check", "cy_shell", "cy_delete", "cy_review_reject", "feishu_mcp_healthcheck*",
                     "feishu_wiki_delete*", "feishu_wiki_docx_v1_document_rawContent",
                     "feishu_wiki_wiki_v2_space_getNode"}
    for spec in specs:
        role = roles.get(spec.agent_id)
        if role is None or role.agent_id != spec.agent_id or not role.capabilities:
            raise ValueError("role identity or capability missing")
        if set(role.capabilities) != set(_ROLE_CAPABILITIES[spec.agent_id]):
            raise ValueError("unknown or missing role capability")
        allowed = [r for r in spec.permissions if r.effect is PermissionEffect.ALLOW]
        if any(r.action not in known_actions for r in spec.permissions) or any(
            tool not in known_actions - {"subagent"} | {"task"} for tool in role.tool_classes
        ):
            raise ValueError("unknown tool must be denied")
        dispatch = [r for r in allowed if r.action == "subagent"]
        if role.can_dispatch != (spec.agent_id == "prima") or bool(dispatch) != role.can_dispatch:
            raise ValueError("only prima may dispatch")
        if ("task" in role.tool_classes) != (spec.agent_id == "prima"):
            raise ValueError("only prima may have task tool")
        check_permission = any(r.action == "cy_check" for r in allowed)
        if check_permission != (spec.agent_id in _CHECK_ROLES) or ("cy_check" in role.tool_classes) != check_permission:
            raise ValueError("cy_check role permission drift")
        shell_permission = any(r.action == "cy_shell" for r in allowed)
        if shell_permission != (spec.agent_id in FENCED_SHELL_COMMANDS) or ("cy_shell" in role.tool_classes) != shell_permission:
            raise ValueError("cy_shell role permission drift")
        new_run_permission = any(r.action == "cy_new_run" for r in allowed)
        if new_run_permission != (spec.agent_id == "prima") or ("cy_new_run" in role.tool_classes) != new_run_permission:
            raise ValueError("cy_new_run permission must belong to prima only")
        merge_permission = any(r.action == "cy_worktree_merge" for r in allowed)
        if merge_permission != (spec.agent_id == "prima") or ("cy_worktree_merge" in role.tool_classes) != merge_permission:
            raise ValueError("cy_worktree_merge permission must belong to prima only")
        milestone_permission = any(r.action == "cy_milestone" for r in allowed)
        if milestone_permission != (spec.agent_id in {"prima", "thirteenth"}) or ("cy_milestone" in role.tool_classes) != milestone_permission:
            raise ValueError("cy_milestone role permission drift")
        plan_permission = any(r.action == "cy_plan" for r in allowed)
        if plan_permission != (spec.agent_id == "thirteenth"):
            raise ValueError("only thirteenth may author plans")
        state_permission = any(r.action == "cy_state" for r in allowed)
        if state_permission != (spec.agent_id in {"prima", "thirteenth"}):
            raise ValueError("cy_state role permission drift")
        templates_permission = any(r.action == "cy_templates" for r in allowed)
        if templates_permission != (spec.agent_id in {"prima", "thirteenth"}):
            raise ValueError("cy_templates role permission drift")
        metrics_permission = any(r.action == "cy_metrics" for r in allowed)
        if metrics_permission != (spec.agent_id == "prima"):
            raise ValueError("cy_metrics role permission drift")
        verify_permission = any(r.action == "cy_verify" for r in allowed)
        if verify_permission != (spec.agent_id == "megatronus"):
            raise ValueError("acceptance verification permission drift")
        if ("cy_plan" in role.tool_classes) != plan_permission:
            raise ValueError("cy_plan role tool drift")
        review_permission = any(r.action == "cy_review_reject" for r in allowed)
        if review_permission != (spec.agent_id == "liege-maximo") or (
                "cy_review_reject" in role.tool_classes) != review_permission:
            raise ValueError("L2 rejection permission drift")
        if spec.agent_id == "prima" and any(r.action in {"read", "glob", "grep", "edit", "shell"} for r in allowed):
            raise ValueError("prima cannot use file or command tools")
        if spec.agent_id != "prima" and not any(r.action == "subagent" and r.resource == "*" and r.effect is PermissionEffect.DENY for r in spec.permissions):
            raise ValueError("subagent task must be explicitly denied")
        if role.device and spec.agent_id != "nexus-prime" or role.external_write and spec.agent_id != "alpha-trion":
            raise ValueError("device or external write owner mismatch")
        if role.command_mode == "git-write" and spec.agent_id != "vector-prime":
            raise ValueError("git write owner mismatch")
        if any(r.action == "shell" and r.resource.startswith(("git commit", "git push", "git add", "git reset")) for r in allowed) and spec.agent_id != "vector-prime":
            raise ValueError("git write command owner mismatch")
        if spec.agent_id in {"solus-prime", "amalgamous"} and any(root.startswith("tests/") for root in role.write_roots):
            raise ValueError("implementation roles cannot write tests")
        if spec.agent_id == "alchemist" and any(
                not (root.startswith("tests/") or root.startswith("sim/")
                     or root in {"sim.resc", "sim.expect"})
                for root in role.write_roots):
            raise ValueError("test role write roots exceed tests and simulation")
        if spec.agent_id in {"micronus-prime", "liege-maximo", "thirteenth", "amalgamous", "megatronus"} and any(not root.startswith(".cybertron/artifacts/") for root in role.write_roots):
            raise ValueError("review and acceptance roles may only write node artifacts")
        if any(root.startswith((".git/", ".cybertron/runs/"))
               or root in {"**", "*"} for root in role.write_roots):
            raise ValueError("reserved state or broad write root")
        if "code.write" in role.capabilities and any(c.startswith("review.") for c in role.capabilities):
            raise ValueError("writer and reviewer capabilities cannot combine")
        host_writes = [r.resource for r in allowed if r.action == "edit"]
        if any(path in {"*", "**", "opencode.jsonc", ".opencode/**",
                        ".git/**", ".cybertron/runs/**"}
               or path.startswith((".opencode/", ".git/", ".cybertron/runs/"))
               for path in host_writes):
            raise ValueError("host may not write generated config or run state")
        for root in role.write_roots:
            if not any(root == host or (host.endswith("/**") and root.startswith(host[:-3] + "/")) for host in host_writes):
                raise ValueError(f"{spec.agent_id}: write root {root} exceeds host permission")
    from .authority import assert_authority
    assert_authority()
