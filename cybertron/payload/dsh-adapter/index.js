/**
 * Cybertron tools and 13-Prime Cordis governance hooks for DeepSeek Harness (DSH).
 *
 * Keeps zero DSH internal package imports so standalone bundles load cleanly,
 * compiles every tool parameter DSL into strict JSON Schema before registration,
 * enforces per-role cy_* tool admission via `when`, and dynamically injects the
 * 13 Cybertron Primes' system prompts & tool restrictions on `subagent/start`.
 */
import { createHash } from 'node:crypto'
import {
  callBridge,
  createDshGovernance,
  getService,
  hostIdOf,
  jsonResult,
  readGovernanceMode,
  rolesManifest,
} from './bridge.js'

const contentDigest = value => createHash('sha256').update(String(value), 'utf8').digest('hex')
const hashNodeContent = node => {
  if (!node || typeof node !== 'object' || Array.isArray(node)) return node
  const { expected_content, ...rest } = node
  return expected_content === undefined
    ? node
    : { ...rest, expected_content_sha256: contentDigest(expected_content) }
}

function compilePropertySchema(spec) {
  if (!spec || typeof spec !== 'object' || Array.isArray(spec)) {
    return { type: 'string' }
  }
  const out = {}
  for (const key of ['type', 'description', 'title', 'enum', 'const', 'default', 'examples']) {
    if (Object.hasOwn(spec, key) && spec[key] !== undefined) out[key] = spec[key]
  }
  if (out.type === 'array') {
    out.items = spec.items ? compilePropertySchema(spec.items) : { type: 'string' }
  } else if (out.type === 'object') {
    out.additionalProperties = typeof spec.additionalProperties === 'boolean' ? spec.additionalProperties : true
    if (spec.properties && typeof spec.properties === 'object' && !Array.isArray(spec.properties)) {
      const compiled = compileParameters(spec.properties)
      out.properties = compiled.properties
      const req = Array.isArray(spec.required) && spec.required.length ? [...spec.required] : compiled.required
      if (req?.length) out.required = req
    } else {
      out.properties = {}
    }
  } else if (!out.type) {
    out.type = 'string'
  }
  return out
}

export function compileParameters(paramMap = {}) {
  if (paramMap && typeof paramMap === 'object' && paramMap.type === 'object' && paramMap.properties) {
    const properties = {}
    for (const [key, prop] of Object.entries(paramMap.properties)) {
      properties[key] = compilePropertySchema(prop)
    }
    return {
      type: 'object',
      properties,
      ...(Array.isArray(paramMap.required) && paramMap.required.length ? { required: [...paramMap.required] } : {}),
      additionalProperties: typeof paramMap.additionalProperties === 'boolean' ? paramMap.additionalProperties : false,
    }
  }
  const properties = {}
  const required = []
  for (const [key, prop] of Object.entries(paramMap || {})) {
    if (prop && typeof prop === 'object' && prop.required === true) {
      required.push(key)
    }
    properties[key] = compilePropertySchema(prop)
  }
  return {
    type: 'object',
    properties,
    ...(required.length ? { required } : {}),
    additionalProperties: false,
  }
}

const defineTool = definition => ({
  ...definition,
  parameters: compileParameters(definition.parameters || {}),
})

export const name = 'cybertron-dsh'
export const inject = ['tools', 'workingDirectory']

const jsonOutput = {
  schema: { type: 'string' },
  render: (_args, value) => [{ type: 'text', text: value }],
}

const CHECK_TARGET_RE = /^[a-z][a-z0-9:_-]{0,47}$/

function parseObjectInput(raw, label) {
  if (raw !== undefined && raw !== null && typeof raw === 'object' && !Array.isArray(raw)) {
    return raw
  }
  if (typeof raw === 'string') {
    let parsed
    try { parsed = JSON.parse(raw) } catch { throw new Error(`${label} must be a JSON object`) }
    if (parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed)) return parsed
  }
  throw new Error(`${label} must be a JSON object`)
}

function runIsTerminal(state) {
  return Boolean(state) && (state.status === 'completed' || state.status === 'superseded' || state.status === 'cancelled')
}

const NODE_SCHEMA = {
  type: 'object',
  properties: {
    node_id: { type: 'string', description: 'Unique node identifier.' },
    kind: { type: 'string', enum: ['task', 'review', 'verify'], description: 'Node kind: task, review, or verify.' },
    capability: { type: 'string', description: 'Capability from cy_capabilities, e.g. code.write, test.write, review.l2, accept.' },
    role: { type: 'string', description: 'Assigned Cybertron Prime ID from cy_capabilities.' },
    objective: { type: 'string', description: 'Clear task objective for the assigned role.' },
    depends_on: { type: 'array', items: { type: 'string' }, description: 'Upstream node_ids this node depends on.' },
    read_scope: { type: 'array', items: { type: 'string' }, description: 'Project-relative paths to inspect.' },
    write_scope: { type: 'array', items: { type: 'string' }, description: 'Project-relative write paths; [] for read-only/review/verify.' },
    external_scope: { type: 'array', items: { type: 'string' }, description: 'Literal outside-project path (single file).' },
    acceptance: { type: 'array', items: { type: 'string' }, description: 'Non-empty list of node acceptance criteria.' },
    verifiers: { type: 'array', items: { type: 'string' }, description: 'Must include "scope_guard"; tasks may add fixed check targets (e.g. "test", "lint") or "loop1".' },
    satisfies: { type: 'array', items: { type: 'string' }, description: 'Lowercase intent.done IDs covered by this node.' },
    requires: { type: 'array', items: { type: 'string' }, description: 'Explicit grant kinds, e.g. pkg.install, vcs.write.' },
    check_target: { type: 'string', description: 'Fixed check target for kind=verify (e.g. test, lint, build, sim) or diagnose.' },
    expected_content: { type: 'string', description: 'ONLY for a single-file delivery whose literal byte-for-byte text was explicitly specified by the user (e.g. notes.md with one fixed sentence). OMIT for normal code/test implementation nodes; setting it pins a strict SHA-256 hash and rejects semantically valid implementations that differ by even one byte.' },
  },
  required: ['node_id', 'capability', 'role', 'objective'],
  additionalProperties: false,
}

export function apply(ctx, config = {}) {
  let lastKnownProject = ''
  const projectOf = async exec => {
    const resolved = exec?.agent === undefined
      ? process.cwd()
      : await ctx.workingDirectory.ensure(exec.agent, exec.signal)
    if (resolved) lastKnownProject = resolved
    return resolved
  }

  const gov = createDshGovernance(ctx, projectOf, config)

  const registerRoleTool = definition => {
    const tool = defineTool(definition)
    return ctx.tools.register(tool, {
      when: ({ agent }) => gov.admitsCyTool(agent, tool.name),
    })
  }

  const assertRoleAdmitted = (exec, toolName) => {
    if (!gov.admitsCyTool(exec?.agent, toolName)) {
      const role = gov.roleOfAgent(exec?.agent) || 'unknown'
      if (toolName === 'cy_plan' && role === 'prima') {
        throw new Error('Cybertron: role "prima" cannot invoke cy_plan directly; dispatch thirteenth via subagent(description="[thirteenth] plan", prompt=...)')
      }
      throw new Error(`Cybertron: role "${role}" is not permitted to invoke ${toolName}`)
    }
  }

  const resolveRunId = (args, exec) => {
    const binding = gov.resolveChildBinding(exec)
    const ownerId = binding?.parentSessionId || hostIdOf(exec)
    const runId = args?.run_id || binding?.run_id || gov.getActiveRun(hostIdOf(exec)) || gov.getActiveRun(ownerId)
    if (!runId) throw new Error('No Cybertron run in this session; pass run_id or dispatch thirteenth / call cy_resume first')
    return runId
  }

  // 1. cy_plan
  registerRoleTool({
    name: 'cy_plan',
    description: 'Create or revise a validated Cybertron plan graph (owned by thirteenth). Pass structured fields directly (nodes/node/template/template_id/intent or operation+run_id) or a JSON string in payload.',
    parameters: {
      payload: { type: 'string', description: 'Optional JSON string containing the full plan or revision payload (alternative to passing structured fields directly).' },
      node: NODE_SCHEMA,
      nodes: { type: 'array', items: NODE_SCHEMA, description: 'Ordered list of task/review/verify nodes.' },
      template: {
        type: 'object',
        properties: {
          type: { type: 'string', enum: ['bug_fix', 'read_only_scan'] },
          objective: { type: 'string' },
          write_scope: { type: 'array', items: { type: 'string' } },
        },
        required: ['type', 'objective'],
        additionalProperties: false,
        description: 'Built-in plan template shortcut.',
      },
      template_id: { type: 'string', description: 'Learned template ID from cy_templates.' },
      objective: { type: 'string', description: 'Overall task objective.' },
      write_scope: { type: 'array', items: { type: 'string' }, description: 'Template target write scope.' },
      test_scope: { type: 'array', items: { type: 'string' }, description: 'Template test scope.' },
      skip: { type: 'array', items: { type: 'string' }, description: 'Capabilities to skip with template_id.' },
      request_class: { type: 'string', description: 'Optional registered request class.' },
      intent: {
        type: 'object',
        properties: {
          goal: { type: 'string' },
          source: { type: 'string' },
          done: {
            type: 'array',
            items: {
              type: 'object',
              properties: {
                id: { type: 'string' },
                criterion: { type: 'string' },
                evidence: { type: 'string', enum: ['artifact', 'test', 'review', 'receipt'] },
              },
              required: ['id', 'criterion'],
              additionalProperties: false,
            },
          },
          non_goals: { type: 'array', items: { type: 'string' } },
          forbidden_capabilities: { type: 'array', items: { type: 'string' } },
          forbidden_paths: { type: 'array', items: { type: 'string' } },
          confirmed: { type: 'boolean' },
        },
        required: ['goal', 'done'],
        additionalProperties: false,
        description: 'Intent contract required when nodes declare satisfies.',
      },
      satisfies: { type: 'object', additionalProperties: true, description: 'For templates only, map node IDs to arrays of criterion IDs.' },
      parent_run_id: { type: 'string' },
      supersedes_run_id: { type: 'string' },
      seed_from_run_id: { type: 'string' },
      change_reason: { type: 'string' },
      access_mode: { type: 'string', enum: ['read-only', 'workspace-write', 'danger-full-access'] },
      require_approval: { type: 'boolean', description: 'Set true to require explicit human plan approval before any node can dispatch.' },
      slug: { type: 'string' },
      session_title: { type: 'string' },
      gates: { type: 'array', items: { type: 'string' } },
      run_id: { type: 'string', description: 'Existing run_id when submitting an operation.' },
      operation: {
        type: 'object',
        properties: {
          op: { type: 'string', enum: ['revise', 'add_node', 'add_edge', 'reassign_role', 'split_node', 'retry_node', 'insert_gate', 'request_human'] },
          op_id: { type: 'string' },
          plan_revision: { type: 'integer' },
          reason: { type: 'string' },
          node: NODE_SCHEMA,
          nodes: { type: 'array', items: NODE_SCHEMA },
          remove_nodes: { type: 'array', items: { type: 'string' } },
          retry_nodes: { type: 'array', items: { type: 'string' } },
          gates: { type: 'array', items: { type: 'string' } },
          node_id: { type: 'string' },
          depends_on: { type: 'string' },
          role: { type: 'string' },
          feedback: { type: 'string' },
          gate: { type: 'string' },
          question: { type: 'string' },
        },
        required: ['op', 'op_id', 'plan_revision'],
        additionalProperties: false,
        description: 'Graph revision operation for an existing run.',
      },
    },
    output: jsonOutput,
    async execute(args = {}, exec) {
      assertRoleAdmitted(exec, 'cy_plan')
      const payload = args?.payload !== undefined
        ? parseObjectInput(args.payload, 'payload')
        : (args && typeof args === 'object' && !Array.isArray(args) ? args : {})
      const project = await projectOf(exec)
      const hostId = hostIdOf(exec)
      const binding = gov.resolveChildBinding(exec)
      const ownerId = binding?.parentSessionId || hostId
      let result
      if (payload.operation) {
        const runId = payload.run_id || binding?.run_id || gov.getActiveRun(ownerId)
        if (typeof runId !== 'string' || !runId) throw new Error('operation requires run_id')
        const operation = Array.isArray(payload.operation.nodes)
          ? { ...payload.operation, nodes: payload.operation.nodes.map(hashNodeContent) }
          : (payload.operation.node
            ? { ...payload.operation, node: hashNodeContent(payload.operation.node) }
            : payload.operation)
        result = await callBridge('plan_op', project, {
          run_id: runId,
          operation,
          planner_session_id: hostId,
        }, exec?.signal, config)
      } else {
        const supersede = gov.getPendingSupersede(ownerId) || binding?.supersede
        const supersedesRunId = payload.supersedes_run_id || supersede?.run_id
        const changeReason = payload.change_reason || supersede?.change_reason || ''
        if (supersede && !supersedesRunId) {
          throw new Error('Pending cy_new_run requires supersedes_run_id')
        }
        const nodesList = Array.isArray(payload.nodes) ? payload.nodes : (payload.node ? [payload.node] : [])
        const hasExplicitVerify = nodesList.some(item => item?.kind === 'verify')
        const effectiveAccessMode = payload.access_mode || 'workspace-write'
        if (effectiveAccessMode === 'danger-full-access') {
          const decision = await gov.requestApproval(
            exec,
            'cy_full_access_decision',
            'Approve unrestricted project and external writes (danger-full-access)',
          )
          if (decision !== 'allowed-once') {
            throw new Error(`Cybertron: danger-full-access plan requires human approval (received ${decision})`)
          }
        }
        result = await callBridge('plan', project, {
          node: payload.node && hashNodeContent(payload.node),
          nodes: Array.isArray(payload.nodes) ? payload.nodes.map(hashNodeContent) : payload.nodes,
          template: payload.template,
          template_id: payload.template_id,
          objective: payload.objective,
          write_scope: payload.write_scope,
          test_scope: payload.test_scope,
          skip: payload.skip,
          request_class: payload.request_class,
          intent: payload.intent,
          satisfies: payload.satisfies,
          parent_run_id: payload.parent_run_id,
          supersedes_run_id: supersedesRunId,
          seed_from_run_id: payload.seed_from_run_id,
          change_reason: changeReason,
          access_mode: payload.access_mode,
          require_approval: Boolean(payload.require_approval),
          slug: payload.slug,
          session_title: payload.session_title,
          gates: payload.gates,
          planned_verification: payload.planned_verification ?? (hasExplicitVerify || effectiveAccessMode !== 'workspace-write'),
          adaptive_verification: payload.adaptive_verification ?? (!hasExplicitVerify && effectiveAccessMode === 'workspace-write'),
          host_session_id: ownerId,
          host: 'dsh',
        }, exec?.signal, config)
        if (effectiveAccessMode === 'danger-full-access' && result?.run_id) {
          await callBridge('ask', project, {
            run_id: result.run_id,
            question: 'Approve unrestricted project and external writes',
            approved: true,
            source: 'dsh.approval',
          }, exec?.signal, config)
        }
        gov.clearPendingSupersede(ownerId)
      }
      if (result?.run_id) {
        gov.setActiveRun(hostId, result.run_id)
        if (ownerId !== hostId) gov.setActiveRun(ownerId, result.run_id)
      }
      return jsonResult(result)
    },
  })

  // 2. cy_state
  registerRoleTool({
    name: 'cy_state',
    description: 'Read one Cybertron run ledger projection, including node status, ready nodes, pending_merges, milestone checkpoints, gates, and next_actions.',
    parameters: {
      run_id: { type: 'string', description: 'Cybertron run id. Optional when a run is already active in this session.' },
      wait: { type: 'boolean', description: 'Run pending fixed verification checks (alias for verify_pending).' },
      verify_pending: { type: 'boolean', description: 'Run pending fixed verification checks.' },
      retry_checks: { type: 'boolean', description: 'Retry failed fixed verification checks.' },
    },
    output: jsonOutput,
    async execute(args = {}, exec) {
      assertRoleAdmitted(exec, 'cy_state')
      const runId = resolveRunId(args, exec)
      const project = await projectOf(exec)
      const state = await callBridge('state', project, {
        run_id: runId,
        verify_pending: Boolean(args.verify_pending || args.wait),
        retry_checks: Boolean(args.retry_checks),
      }, exec?.signal, config)
      const hostId = hostIdOf(exec)
      if (!gov.getActiveRun(hostId) || !args.run_id) {
        gov.setActiveRun(hostId, state?.run_id || runId)
      }
      return jsonResult(state)
    },
  })

  // 3. cy_runs
  registerRoleTool({
    name: 'cy_runs',
    description: 'List persisted Cybertron runs in this project, including status and next_actions.',
    parameters: {},
    output: jsonOutput,
    async execute(_args, exec) {
      assertRoleAdmitted(exec, 'cy_runs')
      return jsonResult(await callBridge('runs', await projectOf(exec), {}, exec?.signal, config))
    },
  })

  // 4. cy_resume
  registerRoleTool({
    name: 'cy_resume',
    description: 'Adopt an existing persisted Cybertron run in the current session.',
    parameters: {
      run_id: { type: 'string', required: true, description: 'Persisted Cybertron run id.' },
    },
    output: jsonOutput,
    async execute(args, exec) {
      assertRoleAdmitted(exec, 'cy_resume')
      if (typeof args.run_id !== 'string' || !args.run_id.trim()) {
        throw new Error('run_id must be a non-empty string')
      }
      const project = await projectOf(exec)
      const hostId = hostIdOf(exec)
      const currentId = gov.getActiveRun(hostId)
      if (currentId && currentId !== args.run_id) {
        const current = await callBridge('state', project, { run_id: currentId }, exec?.signal, config)
        if (!runIsTerminal(current)) {
          throw new Error('Current run is unfinished; use cy_new_run before switching runs')
        }
      }
      const state = await callBridge('state', project, { run_id: args.run_id }, exec?.signal, config)
      if (state.status === 'superseded') {
        throw new Error('This run was superseded; resume its replacement instead')
      }
      gov.setActiveRun(hostId, state.run_id)
      return jsonResult(state)
    },
  })

  // 5. cy_new_run
  registerRoleTool({
    name: 'cy_new_run',
    description: 'Prepare to supersede the current unfinished run when the user changes requirements.',
    parameters: {
      run_id: { type: 'string', description: 'Optional Cybertron run id to supersede.' },
      change_reason: { type: 'string', required: true, description: 'Reason the current run is being replaced.' },
    },
    output: jsonOutput,
    async execute(args, exec) {
      assertRoleAdmitted(exec, 'cy_new_run')
      if (typeof args.change_reason !== 'string' || !args.change_reason.trim()) {
        throw new Error('change_reason is required')
      }
      const runId = resolveRunId(args, exec)
      const project = await projectOf(exec)
      const state = await callBridge('state', project, { run_id: runId }, exec?.signal, config)
      if (state.status === 'running' || (state.active_dispatches || []).length) {
        throw new Error('Cannot replace a run during an active dispatch')
      }
      gov.setPendingSupersede(hostIdOf(exec), {
        run_id: runId,
        change_reason: args.change_reason.trim(),
      })
      return jsonResult({ old_run_id: runId, status: 'ready_for_replacement_plan' })
    },
  })

  // 5b. cy_cancel
  registerRoleTool({
    name: 'cy_cancel',
    description: 'Cancel an active, awaiting_approval, or unfinished Cybertron run so no further nodes or sibling dispatches can execute.',
    parameters: {
      run_id: { type: 'string', description: 'Optional Cybertron run id to cancel.' },
      reason: { type: 'string', description: 'Optional cancellation reason.' },
    },
    output: jsonOutput,
    async execute(args = {}, exec) {
      assertRoleAdmitted(exec, 'cy_cancel')
      const runId = resolveRunId(args, exec)
      const project = await projectOf(exec)
      return jsonResult(await callBridge('cancel_run', project, {
        run_id: runId,
        reason: args.reason || 'cancelled by user',
      }, exec?.signal, config))
    },
  })

  // 6. cy_capabilities
  registerRoleTool({
    name: 'cy_capabilities',
    description: 'List registered capability -> role mappings, available check targets, and effective write_roots.',
    parameters: {},
    output: jsonOutput,
    async execute(_args, exec) {
      assertRoleAdmitted(exec, 'cy_capabilities')
      return jsonResult(await callBridge('planning_tools', await projectOf(exec), {}, exec?.signal, config))
    },
  })

  // 7. cy_ask
  registerRoleTool({
    name: 'cy_ask',
    description: 'Request formal human confirmation via DSH native approval card (when available) and approve any pending cy_escalate grant request.',
    parameters: {
      run_id: { type: 'string', description: 'Cybertron run id.' },
      question: { type: 'string', required: true, description: 'Question or approval decision for the human.' },
    },
    output: jsonOutput,
    async execute(args, exec) {
      assertRoleAdmitted(exec, 'cy_ask')
      if (typeof args.question !== 'string' || !args.question.trim()) {
        throw new Error('question is required')
      }
      const runId = resolveRunId(args, exec)
      const project = await projectOf(exec)
      const hostId = hostIdOf(exec)
      const current = await callBridge('state', project, { run_id: runId }, exec?.signal, config)
      if (current.status === 'running') {
        throw new Error('cannot request human input during an active dispatch')
      }
      const decision = await gov.requestApproval(exec, 'cy_ask', args.question.trim())
      const pendingRequestId = gov.getPendingGrant(hostId, runId)

      if (decision === 'rejected' || decision === 'cancelled') {
        if (pendingRequestId) {
          await callBridge('grant_deny', project, {
            run_id: runId,
            request_id: pendingRequestId,
            reason: `Human ${decision} request via DSH approval card`,
          }, exec?.signal, config)
          gov.clearPendingGrant(hostId, runId)
        } else if (current.awaiting_approval) {
          await callBridge('cancel_run', project, {
            run_id: runId,
            reason: `Human ${decision} plan approval via DSH approval card`,
          }, exec?.signal, config).catch(() => {})
        }
        throw new Error(`Cybertron: human ${decision} approval for "${args.question.trim()}"`)
      }

      if (decision === 'allowed-once') {
        const result = await callBridge('ask', project, {
          run_id: runId,
          question: args.question.trim(),
          approved: true,
          source: 'dsh.approval',
        }, exec?.signal, config)
        if (pendingRequestId) {
          const grant = await callBridge('grant_approve', project, {
            run_id: runId,
            request_id: pendingRequestId,
            approver: 'human',
            via: 'dsh.approval',
          }, exec?.signal, config)
          gov.clearPendingGrant(hostId, runId)
          return jsonResult({ ...result, approval: decision, grant })
        }
        return jsonResult({ ...result, approval: decision })
      }

      if (pendingRequestId) {
        gov.clearPendingGrant(hostId, runId)
      }
      const result = await callBridge('ask', project, {
        run_id: runId,
        question: args.question.trim(),
        approved: false,
      }, exec?.signal, config)
      return jsonResult({ ...result, approval: 'unavailable' })
    },
  })

  // 8. cy_escalate
  registerRoleTool({
    name: 'cy_escalate',
    description: 'Request a capability grant for one node (e.g. pkg.install, vcs.write, vcs.push, device, deploy, external.write, dangerous.confirm). Follow with cy_ask for human approval.',
    parameters: {
      run_id: { type: 'string', description: 'Cybertron run id.' },
      node_id: { type: 'string', required: true, description: 'Node that needs the grant, or * for dangerous.confirm.' },
      kind: { type: 'string', required: true, description: 'Grant kind.' },
      scope: { type: 'object', additionalProperties: true, description: 'Grant scope.' },
      constraints: { type: 'object', additionalProperties: true, description: 'Grant constraints.' },
      reason: { type: 'string', description: 'Human-readable justification.' },
      ttl_seconds: { type: 'integer', description: 'Optional grant TTL in seconds (>= 60).' },
      mode: { type: 'string', enum: ['once', 'run', 'standing'], description: 'Grant duration mode.' },
    },
    output: jsonOutput,
    async execute(args, exec) {
      assertRoleAdmitted(exec, 'cy_escalate')
      const runId = resolveRunId(args, exec)
      const project = await projectOf(exec)
      const result = await callBridge('grant_request', project, {
        run_id: runId,
        node_id: args.node_id,
        kind: args.kind,
        scope: args.scope || {},
        constraints: args.constraints || {},
        reason: args.reason || '',
        ttl_seconds: args.ttl_seconds,
        mode: args.mode || undefined,
      }, exec?.signal, config)
      if (result?.request_id) {
        gov.setPendingGrant(hostIdOf(exec), result.run_id || runId, result.request_id)
      }
      return jsonResult(result)
    },
  })

  // 9. cy_check
  registerRoleTool({
    name: 'cy_check',
    description: 'Run a fixed lint/build/test/sim or project-configured named check target (e.g. test:api, typecheck) in an isolated copy.',
    parameters: {
      run_id: { type: 'string', description: 'Cybertron run id.' },
      target: { type: 'string', required: true, description: 'Check target name, e.g. lint, build, test, sim, test:api, typecheck.' },
      node_id: { type: 'string', description: 'Node that this check belongs to.' },
    },
    output: jsonOutput,
    async execute(args, exec) {
      assertRoleAdmitted(exec, 'cy_check')
      if (!CHECK_TARGET_RE.test(String(args.target || ''))) {
        throw new Error(`Invalid check target: ${args.target}`)
      }
      const binding = gov.resolveChildBinding(exec)
      if (binding) {
        await gov.ensureChildBound(binding, exec?.signal)
        if ((args.run_id && args.run_id !== binding.run_id) ||
            (args.node_id && args.node_id !== binding.node_id)) {
          throw new Error('cy_check arguments do not match bound child node')
        }
        const res = await callBridge('check', binding.project, {
          run_id: binding.run_id,
          target: args.target,
          call_id: binding.call_id,
          node_id: binding.node_id,
          child_session_id: binding.child_session_id,
        }, exec?.signal, config)
        return jsonResult({
          target: res.target, status: res.status, receipts: res.receipts,
          diagnostic: res.diagnostic, reused: res.reused, check_id: res.check_id,
        })
      }
      const role = gov.roleOfAgent(exec?.agent)
      if (role && !['quintus-prime', 'micronus-prime', 'nexus-prime', 'alchemist'].includes(role)) {
        throw new Error(`Cybertron: role "${role}" is not permitted to invoke cy_check`)
      }
      const runId = resolveRunId(args, exec)
      if (!args.node_id) throw new Error('cy_check requires node_id when not running inside a bound child session')
      const res = await callBridge('check', await projectOf(exec), {
        run_id: runId,
        target: args.target,
        node_id: args.node_id,
      }, exec?.signal, config)
      return jsonResult({
        target: res.target, status: res.status, receipts: res.receipts,
        diagnostic: res.diagnostic, reused: res.reused, check_id: res.check_id,
      })
    },
  })

  // 10. cy_shell
  registerRoleTool({
    name: 'cy_shell',
    description: 'Run role-approved software commands in a disposable project copy for a bound workspace-write child session.',
    parameters: {
      commands: {
        type: 'array',
        required: true,
        items: { type: 'array', items: { type: 'string' } },
        description: 'List of argv arrays (1..4 commands), e.g. [["python3", "-m", "unittest", "discover", "-s", "tests"]].',
      },
      cwd: { type: 'string', description: 'Project-relative working directory. Defaults to ".".' },
      run_id: { type: 'string', description: 'Optional explicit run id.' },
      call_id: { type: 'string', description: 'Optional explicit call id.' },
      child_session_id: { type: 'string', description: 'Optional explicit child session id.' },
      role: { type: 'string', description: 'Optional explicit role id.' },
    },
    output: jsonOutput,
    async execute(args, exec) {
      assertRoleAdmitted(exec, 'cy_shell')
      const binding = gov.resolveChildBinding(exec)
      if (binding) await gov.ensureChildBound(binding, exec?.signal)
      const runId = binding?.run_id || resolveRunId(args, exec)
      const callId = binding?.call_id || args.call_id
      const childSessionId = binding?.child_session_id || args.child_session_id || hostIdOf(exec)
      const role = binding?.role || args.role || gov.roleOfAgent(exec?.agent)
      if (!callId || !role) {
        throw new Error('cy_shell requires an active bound child dispatch')
      }
      return jsonResult(await callBridge('fenced_shell', binding?.project || await projectOf(exec), {
        run_id: runId,
        call_id: callId,
        child_session_id: childSessionId,
        role,
        commands: args.commands,
        cwd: args.cwd || '.',
      }, exec?.signal, config))
    },
  })

  // 11. cy_verify
  registerRoleTool({
    name: 'cy_verify',
    description: 'Record independent acceptance findings (megatronus) against bound evidence.',
    parameters: {
      passed: { type: 'boolean', required: true, description: 'Whether acceptance passed.' },
      findings: { type: 'string', required: true, description: 'Structured acceptance findings.' },
      run_id: { type: 'string', description: 'Optional explicit run id.' },
      call_id: { type: 'string', description: 'Optional explicit call id.' },
      child_session_id: { type: 'string', description: 'Optional explicit child session id.' },
    },
    output: jsonOutput,
    async execute(args, exec) {
      assertRoleAdmitted(exec, 'cy_verify')
      const binding = gov.resolveChildBinding(exec)
      if (binding) await gov.ensureChildBound(binding, exec?.signal)
      const runId = binding?.run_id || resolveRunId(args, exec)
      const callId = binding?.call_id || args.call_id
      const childSessionId = binding?.child_session_id || args.child_session_id || hostIdOf(exec)
      if (!callId) throw new Error('cy_verify requires a bound child dispatch or explicit call_id')
      return jsonResult(await callBridge('verify_acceptance', binding?.project || await projectOf(exec), {
        run_id: runId,
        call_id: callId,
        child_session_id: childSessionId,
        passed: Boolean(args.passed),
        findings: args.findings,
      }, exec?.signal, config))
    },
  })

  // 12. cy_review_reject
  registerRoleTool({
    name: 'cy_review_reject',
    description: 'Record a blocking L2 review rejection against a direct producer node (liege-maximo).',
    parameters: {
      affected_node_id: { type: 'string', required: true, description: 'Producer node id to reject.' },
      diagnostic: { type: 'string', required: true, description: 'Blocking diagnostic.' },
      run_id: { type: 'string', description: 'Optional explicit run id.' },
      call_id: { type: 'string', description: 'Optional explicit call id.' },
      token: { type: 'string', description: 'Optional dispatch token.' },
      child_session_id: { type: 'string', description: 'Optional explicit child session id.' },
    },
    output: jsonOutput,
    async execute(args, exec) {
      assertRoleAdmitted(exec, 'cy_review_reject')
      const binding = gov.resolveChildBinding(exec)
      if (binding) await gov.ensureChildBound(binding, exec?.signal)
      const runId = binding?.run_id || resolveRunId(args, exec)
      const callId = binding?.call_id || args.call_id
      const token = binding?.token || args.token
      const childSessionId = binding?.child_session_id || args.child_session_id || hostIdOf(exec)
      if (!callId || !token) throw new Error('cy_review_reject requires a bound L2 review child dispatch')
      return jsonResult(await callBridge('review_reject', binding?.project || await projectOf(exec), {
        run_id: runId,
        call_id: callId,
        token,
        child_session_id: childSessionId,
        affected_node_id: args.affected_node_id,
        diagnostic: args.diagnostic,
      }, exec?.signal, config))
    },
  })

  // 13. cy_delete
  registerRoleTool({
    name: 'cy_delete',
    description: 'Delete one path declared in a node write_scope; enforces dangerous.confirm human grant.',
    parameters: {
      path: { type: 'string', required: true, description: 'Path to delete.' },
      run_id: { type: 'string', description: 'Optional explicit run id.' },
      node_id: { type: 'string', description: 'Optional explicit node id.' },
    },
    output: jsonOutput,
    async execute(args, exec) {
      assertRoleAdmitted(exec, 'cy_delete')
      const binding = gov.resolveChildBinding(exec)
      const runId = binding?.run_id || resolveRunId(args, exec)
      const nodeId = binding?.node_id || args.node_id
      if (!nodeId) throw new Error('cy_delete requires a bound child dispatch or explicit node_id')
      const result = await callBridge('delete_path', binding?.project || await projectOf(exec), {
        run_id: runId,
        node_id: nodeId,
        path: args.path,
        call_id: binding?.call_id,
      }, exec?.signal, config)
      if (result.status === 'needs_grant') {
        throw new Error(`Cybertron: dangerous.confirm grant required for node ${nodeId}. You cannot call cy_escalate or cy_ask; stop immediately and return this blocker to prima without retrying.`)
      }
      return jsonResult(result)
    },
  })

  // 14. cy_templates
  registerRoleTool({
    name: 'cy_templates',
    description: 'List learned plan templates distilled from completed runs.',
    parameters: {},
    output: jsonOutput,
    async execute(_args, exec) {
      assertRoleAdmitted(exec, 'cy_templates')
      return jsonResult(await callBridge('templates', await projectOf(exec), {}, exec?.signal, config))
    },
  })

  // 15. cy_metrics
  registerRoleTool({
    name: 'cy_metrics',
    description: 'Read the Cybertron metrics panel, or one run projection when run_id is given.',
    parameters: { run_id: { type: 'string', description: 'Optional Cybertron run id.' } },
    output: jsonOutput,
    async execute(args = {}, exec) {
      assertRoleAdmitted(exec, 'cy_metrics')
      return jsonResult(await callBridge('metrics', await projectOf(exec),
        { run_id: args.run_id }, exec?.signal, config))
    },
  })

  // 16. cy_worktree_merge
  registerRoleTool({
    name: 'cy_worktree_merge',
    description: 'Open an MR/PR approval card for a completed parallel worktree branch. Approved merges and cleans up the worktree; rejected preserves the branch for manual merge.',
    parameters: {
      run_id: { type: 'string', description: 'Cybertron run id.' },
      node_id: { type: 'string', required: true, description: 'Worktree node id with pending merge request.' },
    },
    output: jsonOutput,
    async execute(args, exec) {
      assertRoleAdmitted(exec, 'cy_worktree_merge')
      const runId = resolveRunId(args, exec)
      const project = await projectOf(exec)
      const state = await callBridge('state', project, { run_id: runId }, exec?.signal, config)
      const mr = (state.pending_merges || []).find(item => item.node_id === args.node_id)
      if (!mr) throw new Error(`No pending merge request for node ${args.node_id}`)
      const summary = [
        `Merge request for node ${mr.node_id}`,
        `Branch: ${mr.branch} -> ${mr.base_branch || 'current'}`,
        `Commit: ${mr.commit_sha || 'unknown'}`,
        `Changed paths: ${(mr.changed_paths || []).join(', ') || '(none)'}`,
      ].join('\n')
      const approval = await gov.requestApproval(exec, 'cy_worktree_merge', summary)
      if (approval === 'unavailable') {
        throw new Error('Cybertron: worktree merge requires DSH user approval service')
      }
      if (approval === 'cancelled') {
        throw new Error('Cybertron: worktree merge approval cancelled by user')
      }
      const decision = approval === 'allowed-once' ? 'merge' : 'keep_branch'
      const result = await callBridge('worktree_merge', project, {
        run_id: runId,
        node_id: mr.node_id,
        decision,
        via: 'dsh.approval',
      }, exec?.signal, config)
      return jsonResult(result)
    },
  })

  // 17. cy_milestone
  registerRoleTool({
    name: 'cy_milestone',
    description: 'Manage multi-run milestones and prepare or record approved vector-prime Git checkpoints.',
    parameters: {
      action: { type: 'string', required: true, enum: ['create', 'list', 'status', 'attach_run', 'prepare_checkpoint', 'record_checkpoint'], description: 'Milestone operation.' },
      milestone_id: { type: 'string', description: 'Milestone identifier (lowercase slug).' },
      title: { type: 'string', description: 'Milestone title.' },
      goal: { type: 'string', description: 'Milestone goal summary.' },
      stages: { type: 'array', items: { type: 'object', additionalProperties: true }, description: 'Ordered stage objects with stage_id, title, depends_on.' },
      stage_id: { type: 'string', description: 'Target stage identifier.' },
      run_id: { type: 'string', description: 'Run identifier to attach to a stage.' },
      status: { type: 'string', enum: ['created', 'skipped', 'rejected'], description: 'Recorded checkpoint status.' },
      commit_sha: { type: 'string', description: 'Checkpoint git commit SHA.' },
      tag: { type: 'string', description: 'Checkpoint git tag.' },
      checkpoint_run_id: { type: 'string', description: 'Run id that executed the checkpoint.' },
    },
    output: jsonOutput,
    async execute(args, exec) {
      assertRoleAdmitted(exec, 'cy_milestone')
      const project = await projectOf(exec)
      return jsonResult(await callBridge('milestone', project, args, exec?.signal, config))
    },
  })

  // Inject authoritative 13-role capability catalog summary into Prima's context.
  getService(ctx, 'systemPrompt')?.context?.({
    name: 'cybertron:roles-directory',
    order: 220,
    interpolate: false,
    text: ({ agent }) => {
      if (gov.roleOfAgent(agent) !== 'prima') return ''
      const mode = readGovernanceMode(lastKnownProject || agent?.workingDirectory || agent?.cwd || process.cwd())
      const roster = rolesManifest.roleIds
        .filter(id => id !== 'prima')
        .map(id => {
          const r = rolesManifest.roles[id]
          return `- \`${r.id}\`（${r.cnName}）: ${r.description}`
        })
        .join('\n')
      return `Cybertron 十三天尊分工目录（当前 governance_mode=${mode}；仅存在一个 Cybertron 预设；调用 subagent 时自动注入对应天尊人设与工具边界）：\n${roster}`
    },
  })

  // Wire Cordis runtime governance & lifecycle hooks opportunistically.
  ctx.tools?.guard?.(exec => gov.guard(exec))
  ctx.on?.('tools/pre-execute', (exec, next) => gov.preExecute(exec, next))
  ctx.on?.('subagent/start', info => gov.onSubagentStart(info))
  ctx.on?.('subagent/end', info => gov.onSubagentEnd(info))
  const eventBus = typeof ctx.on === 'function' ? ctx : (typeof ctx.events?.on === 'function' ? ctx.events : null)
  eventBus?.on?.('tools/result', (exec, result) => gov.onToolResult(exec, result))
}
