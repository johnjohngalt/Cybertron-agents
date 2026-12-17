# Cybertron for DeepSeek Harness

This bundle adds a single `Cybertron` agent preset to DeepSeek Harness (DSH)
while dynamically instantiating **all 13 Cybertron Primes** inside isolated
subagent sessions. Installing the bundle does not expose `cy_*` tools or hooks
to other DSH presets or sessions.

## Single-Preset, 13-Real-Agents Architecture

Instead of polluting the DSH preset selector with 13 separate preset rows,
`preset-cybertron` boots `prima` (先觉天) at root and uses DSH's Cordis lifecycle
hooks (`subagent/start`, `subagent/end`, `tools/pre-execute`, `ctx.tools.guard`,
and per-step `when` admission compiled from `cybertron/registry.py` via
`roles_manifest.mjs`) to dynamically instantiate each of the other 12 Primes:

- **`prima` (root session)**: Cannot call `cy_plan` (filtered out via `when`),
  and is blocked by `ctx.tools.guard` from directly reading, editing, or running
  shell commands. It dispatches `thirteenth` to author/revise plans and
  dispatches ready nodes via DSH's async `subagent` tool.
- **`thirteenth` (`subagent(description="[thirteenth] plan")`)**: On
  `subagent/start`, receives `thirteenth`'s full system prompt, planning handoff
  / `.cybertron/knowledge/index.md` context, `cy_plan` / `cy_templates` /
  `cy_capabilities` / `cy_state` / `cy_milestone`, while write/shell/`subagent`
  tools are removed via `child.ctx.tools.restrict`.
- **The 11 specialist Primes (`alpha-trion`, `onyx-prime`, `vector-prime`,
  `quintus-prime`, `solus-prime`, `amalgamous`, `micronus-prime`,
  `liege-maximo`, `alchemist`, `nexus-prime`, `megatronus`)**: On `subagent/start`,
  each spawned child has its `deployment:persona-prefix` shadowed with that
  role's real prompt, global tools restricted (`write`/`edit`/`apply_patch`
  denied unless `canEdit` and the node declares a write scope; raw
  `bash`/`pwsh`/`pty` denied except `vector-prime` or grant-backed
  `nexus-prime`), and `cy_*` tools filtered per role (`cy_check`, `cy_shell`,
  `cy_verify`, `cy_review_reject`, `cy_delete`). Background completions settle
  on `subagent/end` into the Python ledger.

## Tools Provided (18 `cy_*` Tools, Compiled JSON Schemas)

All 18 tools compile their parameter definitions into strict JSON Schema
(`type: "object"`, explicit `properties`, `required`, array `items`, and boolean
`additionalProperties`) so LLM function-calling validators accept every field
(including parameters named `title` such as on `cy_milestone`).

| Tool | Allowed Roles | Purpose |
| --- | --- | --- |
| `cy_plan` | `thirteenth` | Create a validated plan graph, reuse a template, apply one revisioned op, or supersede a run. |
| `cy_state` | `prima`, `thirteenth` | Read run ledger projection: status, ready nodes, `pending_merges`, milestone hints, `next_actions`. |
| `cy_runs` | `prima` | List persisted Cybertron runs in this project. |
| `cy_resume` | `prima` | Adopt an existing persisted Cybertron run in the current session. |
| `cy_new_run` | `prima` | Mark the current non-terminal run to be superseded on the next `cy_plan`. |
| `cy_cancel` | `prima` | Cancel an active, awaiting_approval, or unfinished run so no further nodes can execute. |
| `cy_capabilities` | `prima`, `thirteenth` | Inspect capability-to-role mappings, verification targets, and `.cybertron/project.json` roots. |
| `cy_ask` | `prima` | Trigger DSH's native approval card (`ctx.approval.request`) and approve/deny any pending grant request. |
| `cy_escalate` | `prima` | Request a capability grant (`pkg.install`, `vcs.write`, `vcs.push`, `device`, `deploy`, `dangerous.confirm`, etc.). |
| `cy_check` | `quintus-prime`, `micronus-prime`, `nexus-prime`, `alchemist` | Run built-in (`lint`, `build`, `test`, `sim`) or custom `.cybertron/project.json` check targets in isolation. |
| `cy_shell` | `solus-prime`, `alchemist`, `micronus-prime`, `nexus-prime` | Execute role-allow-listed software commands inside an isolated copy for a bound `workspace-write` node. |
| `cy_verify` | `megatronus` | Record independent acceptance findings against bound evidence. |
| `cy_review_reject` | `liege-maximo` | Record a blocking L2 review rejection against a direct producer node. |
| `cy_delete` | `solus-prime`, `nexus-prime` | Delete one declared `write_scope` path guarded by a `dangerous.confirm` human grant. |
| `cy_templates` | `prima`, `thirteenth` | List learned plan templates distilled from completed runs. |
| `cy_metrics` | `prima` | Read the project metrics panel or one run's detailed metrics. |
| `cy_worktree_merge` | `prima` | Open DSH's native approval card for a completed parallel worktree branch (merge vs keep branch). |
| `cy_milestone` | `prima`, `thirteenth` | Manage multi-run milestones and prepare or record approved `vector-prime` Git checkpoints. |

## Host Alignment & Parity (OpenCode V2 vs DSH)

| Capability | OpenCode V2 (`cybertron.js`) | DeepSeek Harness (`cybertron/dsh_adapter`) |
| --- | --- | --- |
| Preset vs Agent UX | 13 agents registered in `opencode.jsonc` + `.opencode/agents/*.md` | **Single `Cybertron` preset** in UI; dynamically shadows prompts & restricts tools for all 13 Primes on `subagent/start` (with per-node instance tags `· 实例 {node_id}`) |
| `prima` / `thirteenth` split | Separate `prima` and `thirteenth` sessions | Enforced via `when` tool filtering (`cy_plan` hidden from `prima`), `subagent(description="[thirteenth] plan")`, and `childBindings` |
| Child prompt & tool isolation | Static per-agent markdown + `session.update` permission rules | Dynamic `child.ctx.systemPrompt.section` + `child.ctx.tools.restrict` + `ctx.tools.guard` + `roles_manifest.mjs` |
| 3-tier governance & `cy_plan` / `cy_escalate` | `light`/`standard`/`strict` mode (`readGovernanceMode`), minimal `cy_plan` required fields auto-filled in `light`, `defaultGrantMode` (`run` vs `once`) | Full parity: minimal `NODE_SCHEMA.required` (`node_id`, `capability`, `role`, `objective`) with `light` auto-fill, tiered `cy_escalate` default mode (`run` vs `once`), and `readGovernanceMode` / `defaultGrantMode` |
| Runtime Circuit Breaker & JS Fast-Path | `createCircuitBreaker({ maxIdentical: 2, maxConsecutive: 4 })`, `inferGrantKinds` fast-path skipping `gate_tool`, `isDangerousCommand` red line | Full parity in `preExecute` / `onToolResult` / `settleBinding`: circuit breaker stops repeated child failures, `inferGrantKinds` skips `gate_tool` for normal in-project writes, `isDangerousCommand` blocks irreversible commands unless `danger-full-access` confirmed |
| Parallel `git worktree` isolation & `writer_binding` | `worktree_path` rewrite, `writer_binding` 5s polling, `cy_shell` (`host='opencode'`), auto-merge in `light`/`standard` (`cy_worktree_merge` on `strict`/conflict) | Worktree `workingDirectory.set` + `cwd` injection, `ctx.sandboxPolicy.registerWritableRoot`, `guard` containment, `writer_binding` 5s polling retry, `cy_shell` (`host='dsh'`), auto-merge in `light`/`standard` (`cy_worktree_merge` on `strict`/conflict) |
| Native approval cards & `external_scope` | `ctx.permission.assert` (`cy_ask`, `cy_worktree_merge`), `permission.hook('evaluate')` single-file `external_scope` | `ctx.approval.request` (`cy_ask` + `grant_approve`, `cy_worktree_merge`; fails closed if absent); `guard()` admits declared `external_scope` single-file targets for `preExecute` / `gate_tool` authorization |
| Per-role model selection | Each `.md` declares a default model | Subagents inherit the active session model by default unless `modelSelection` is configured on `tool-subagent` |

## Install

Install the bundle directory with the plugin manager or:

```sh
dsh plugin --profile <profile> add "$(cybertron dsh path)"
# or pass the local checkout directory directly during development:
dsh plugin --profile <profile> add /path/to/cybertron/dsh_adapter
```

Then start a new session and select the `Cybertron` preset.

> Note on headless runs: when DSH is started with `--approval-policy never`, `ctx.approval.request()` automatically returns `rejected`, so `cy_worktree_merge` preserves completed feature branches (`worktree.branch_preserved`) until merged manually or run in an interactive DSH UI session.
