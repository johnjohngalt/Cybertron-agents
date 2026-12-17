import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import test from 'node:test'

import {
  GOVERNANCE_MODES,
  IRREVERSIBLE_GRANT_KINDS,
  availableFencedCommands,
  buildRolePersona,
  callBridge,
  createCircuitBreaker,
  defaultGrantMode,
  hostIdOf,
  inferGrantKinds,
  isDangerousCommand,
  isProtectedTarget,
  isSensitivePath,
  jsonResult,
  parseNodeCard,
  pythonPathRoots,
  readGovernanceMode,
  scopeAllowsPath,
} from '../cybertron/dsh_adapter/bridge.js'
import { apply } from '../cybertron/dsh_adapter/index.js'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
process.env.PYTHONPATH = [root, process.env.PYTHONPATH].filter(Boolean).join(':')

const NODE = {
  node_id: 'n1', kind: 'task', capability: 'doc.write', role: 'alpha-trion',
  objective: 'Write notes.md', write_scope: ['notes.md'],
  acceptance: ['notes.md exists'], verifiers: ['scope_guard'],
}

const ALL_TOOLS = [
  'cy_plan', 'cy_state', 'cy_runs', 'cy_resume', 'cy_new_run', 'cy_cancel',
  'cy_capabilities', 'cy_ask', 'cy_escalate', 'cy_check', 'cy_shell',
  'cy_verify', 'cy_review_reject', 'cy_delete', 'cy_templates',
  'cy_metrics', 'cy_worktree_merge', 'cy_milestone',
]

function makeMockCtx(project, opts = {}) {
  const tools = new Map()
  const guards = []
  const preHooks = []
  const resultHooks = []
  const writableRoots = []
  const approvalRequests = []
  const ctx = {
    tools: {
      register: tool => tools.set(tool.name, tool),
      guard: fn => guards.push(fn),
    },
    workingDirectory: { ensure: async () => project },
    on: (name, fn) => {
      if (name === 'tools/pre-execute') preHooks.push(fn)
      if (name === 'tools/result') resultHooks.push(fn)
    },
    events: {
      on: (name, fn) => {
        if (name === 'tools/result') resultHooks.push(fn)
      },
    },
    sandboxPolicy: {
      registerWritableRoot: async (session, dir) => writableRoots.push({ session, dir }),
    },
    ...(opts.approval ? {
      approval: {
        request: async req => {
          approvalRequests.push(req)
          return typeof opts.approval === 'function' ? opts.approval(req) : opts.approval
        },
      },
    } : {}),
  }
  apply(ctx, { python: 'python3', ...(opts.config || {}) })
  return {
    ctx,
    tools,
    guards,
    writableRoots,
    approvalRequests,
    runGuards: exec => {
      for (const fn of guards) {
        const res = fn(exec)
        if (res) return res
      }
      return undefined
    },
    runPreExecute: async exec => {
      let verdict = { kind: 'allow' }
      for (const fn of preHooks) {
        verdict = await fn(exec, async () => ({ kind: 'allow' }))
        if (verdict?.kind && verdict.kind !== 'allow') return verdict
      }
      return verdict
    },
    emitResult: async (exec, result) => {
      for (const fn of resultHooks) {
        await fn(exec, result)
      }
    },
  }
}

test('bridge lists templates and creates a validated run in a temporary project', async () => {
  const project = mkdtempSync(path.join(os.tmpdir(), 'cybertron-dsh-bridge-'))
  try {
    const empty = await callBridge('templates', project, {}, undefined, { python: 'python3' })
    assert.deepEqual(empty.templates, [])
    const plan = await callBridge('plan', project,
      { node: NODE, host_session_id: 'dsh-test', request_class: 'doc-single',
        objective: 'Write notes.md' }, undefined, { python: 'python3' })
    assert.equal(plan.status, 'ready')
    assert.equal(plan.ready_nodes[0], 'n1')
    assert.equal(plan.request_class, 'doc-single')
    const state = await callBridge('state', project, { run_id: plan.run_id },
      undefined, { python: 'python3' })
    assert.equal(state.run_id, plan.run_id)
    assert.deepEqual(state.ready_nodes, ['n1'])
    const metrics = await callBridge('metrics', project, {}, undefined, { python: 'python3' })
    assert.equal(metrics.summary.runs, 1)
  } finally {
    rmSync(project, { recursive: true, force: true })
  }
})

test('bridge rejects an invalid plan instead of guessing', async () => {
  const project = mkdtempSync(path.join(os.tmpdir(), 'cybertron-dsh-bridge-'))
  try {
    await assert.rejects(
      callBridge('plan', project,
        { node: { ...NODE, role: 'prima' }, host_session_id: 'dsh-test' },
        undefined, { python: 'python3' }),
      /error|capability|role/i,
    )
  } finally {
    rmSync(project, { recursive: true, force: true })
  }
})

test('transport and pure governance helpers are deterministic', () => {
  assert.equal(jsonResult({ a: 1 }), '{"a":1}')
  assert.equal(hostIdOf({ agent: { id: 'agent-7' } }), 'agent-7')
  assert.equal(hostIdOf({ agent: { session: { id: 'ses-1' } } }), 'ses-1')
  assert.equal(hostIdOf({}), 'dsh')
  assert.equal(isSensitivePath('.env'), true)
  assert.equal(isSensitivePath('.ssh/id_rsa'), true)
  assert.equal(isSensitivePath('src/app.py'), false)
  assert.equal(isProtectedTarget('.cybertron/project.json'), true)
  assert.equal(isProtectedTarget('cybertron/registry.py'), true)
  assert.equal(isProtectedTarget('/wt/.cybertron/project.json', '/wt'), true)
  assert.equal(isProtectedTarget('/repo/.cybertron/worktrees/r1/n1/src/a.py', '/repo/.cybertron/worktrees/r1/n1'), false)
  assert.equal(parseNodeCard('[n1] doc.write | notes.md').nodeId, 'n1')
  assert.equal(scopeAllowsPath('src/api/main.py', ['src/**']), true)
  assert.equal(scopeAllowsPath('tests/test_api.py', ['src/**']), false)
})

test('registers all 17 cy tools without importing DSH internals', async () => {
  const tools = new Map()
  const ctx = {
    tools: { register: tool => tools.set(tool.name, tool) },
    workingDirectory: { ensure: async () => process.cwd() },
  }
  apply(ctx, { python: process.execPath })
  assert.deepEqual([...tools.keys()], ALL_TOOLS)
  for (const tool of tools.values()) {
    assert.equal(typeof tool.execute, 'function')
    assert.equal(typeof tool.description, 'string')
  }
})

test('resolves the bundled Python runtime without ambient PYTHONPATH', async () => {
  const project = mkdtempSync(path.join(os.tmpdir(), 'cybertron-dsh-runtime-'))
  const previous = process.env.PYTHONPATH
  delete process.env.PYTHONPATH
  try {
    assert.ok(pythonPathRoots(project).some(root => root.endsWith('cybertron') || root.endsWith('cybertron-runtime')))
    const empty = await callBridge('templates', project, {}, undefined, { python: 'python3' })
    assert.deepEqual(empty.templates, [])
  } finally {
    if (previous !== undefined) process.env.PYTHONPATH = previous
    rmSync(project, { recursive: true, force: true })
  }
})

test('dsh tools support cy_runs, cy_resume, cy_new_run, cy_capabilities, and cy_milestone', async () => {
  const project = mkdtempSync(path.join(os.tmpdir(), 'cybertron-dsh-flow-'))
  try {
    const exec = { agent: { id: 'prima-ses' } }
    const host = makeMockCtx(project)

    const caps = JSON.parse(await host.tools.get('cy_capabilities').execute({}, exec))
    assert.ok(caps.roles['code.write'].includes('solus-prime'))

    const ms = JSON.parse(await host.tools.get('cy_milestone').execute({
      action: 'create',
      milestone_id: 'm1',
      title: 'Initial milestone',
      stages: [{ stage_id: 'docs', title: 'Docs' }],
    }, exec))
    assert.equal(ms.milestone_id, 'm1')

    const plan1 = JSON.parse(await host.tools.get('cy_plan').execute({
      payload: JSON.stringify({ node: NODE, objective: 'First run' }),
    }, exec))
    assert.equal(plan1.host, 'dsh')

    const runs = JSON.parse(await host.tools.get('cy_runs').execute({}, exec))
    assert.ok(runs.runs.some(item => item.run_id === plan1.run_id))

    const resumed = JSON.parse(await host.tools.get('cy_resume').execute(
      { run_id: plan1.run_id }, { agent: { id: 'prima-ses-2' } }))
    assert.equal(resumed.run_id, plan1.run_id)

    const prep = JSON.parse(await host.tools.get('cy_new_run').execute(
      { change_reason: 'Expanded requirements' }, exec))
    assert.equal(prep.status, 'ready_for_replacement_plan')

    const plan2 = JSON.parse(await host.tools.get('cy_plan').execute({
      payload: JSON.stringify({ node: NODE, objective: 'Replacement run' }),
    }, exec))
    assert.notEqual(plan2.run_id, plan1.run_id)
    const oldState = JSON.parse(await host.tools.get('cy_state').execute({ run_id: plan1.run_id }, exec))
    assert.equal(oldState.status, 'superseded')
  } finally {
    rmSync(project, { recursive: true, force: true })
  }
})

test('dsh cy_escalate and cy_ask integrate native ctx.approval for grant approval and denial', async () => {
  const project = mkdtempSync(path.join(os.tmpdir(), 'cybertron-dsh-approval-'))
  try {
    let verdict = 'allowed-once'
    const exec = { agent: { id: 'prima-approval' } }
    const host = makeMockCtx(project, { approval: () => verdict })

    const plan = JSON.parse(await host.tools.get('cy_plan').execute({
      payload: JSON.stringify({
        node: {
          node_id: 'deps', kind: 'task', capability: 'build.config', role: 'nexus-prime',
          objective: 'Install zod', write_scope: ['package.json'],
          acceptance: ['zod declared'], verifiers: ['scope_guard'],
        },
        objective: 'Dependency update',
      }),
    }, exec))

    const req1 = JSON.parse(await host.tools.get('cy_escalate').execute({
      node_id: 'deps', kind: 'pkg.install', reason: 'Install zod',
    }, exec))
    assert.ok(req1.request_id)

    const asked = JSON.parse(await host.tools.get('cy_ask').execute({
      question: 'Approve npm install zod?',
    }, exec))
    assert.equal(asked.approval, 'allowed-once')
    assert.equal(asked.grant.issued_via, 'dsh.approval')
    assert.equal(host.approvalRequests.at(-1).toolName, 'cy_ask')

    const gate = await callBridge('gate_tool', project, {
      run_id: plan.run_id, node_id: 'deps', tool: 'shell', input: { command: 'npm install zod' },
    }, undefined, { python: 'python3' })
    assert.equal(gate.action, 'allow')

    verdict = 'rejected'
    const req2 = JSON.parse(await host.tools.get('cy_escalate').execute({
      node_id: 'deps', kind: 'pkg.install', reason: 'Install extra',
    }, exec))
    await assert.rejects(
      host.tools.get('cy_ask').execute({ question: 'Approve extra install?' }, exec),
      /human rejected approval/,
    )
    const grants = await callBridge('grants', project, { run_id: plan.run_id }, undefined, { python: 'python3' })
    const grantList = Array.isArray(grants) ? grants : grants.grants
    assert.equal(grantList.find(g => g.request_id === req2.request_id).status, 'denied')
  } finally {
    rmSync(project, { recursive: true, force: true })
  }
})

test('dsh Cordis guard and subagent hooks enforce scopes, isolate parallel git worktrees, and gate merges via approval card', async () => {
  const project = mkdtempSync(path.join(os.tmpdir(), 'cybertron-dsh-wt-'))
  try {
    const git = (...args) => spawnSync('git', args, { cwd: project, encoding: 'utf8' })
    assert.equal(git('init').status, 0)
    assert.equal(git('config', 'user.name', 'Tester').status, 0)
    assert.equal(git('config', 'user.email', 'tester@example.com').status, 0)
    mkdirSync(path.join(project, '.cybertron'), { recursive: true })
    writeFileSync(path.join(project, '.cybertron', 'project.json'), JSON.stringify({ governance_mode: 'strict' }))
    mkdirSync(path.join(project, 'src'))
    writeFileSync(path.join(project, 'src', 'a.py'), 'A = 1\n')
    writeFileSync(path.join(project, 'src', 'b.py'), 'B = 1\n')
    assert.equal(git('add', '.').status, 0)
    assert.equal(git('commit', '-m', 'init').status, 0)

    let mergeVerdict = 'allowed-once'
    const host = makeMockCtx(project, { approval: () => mergeVerdict })
    const primaExec = { agent: { id: 'prima-main' } }

    // Root prima session: anti-direct-bypass blocks direct write/shell & sensitive reads.
    assert.match(host.runGuards({ toolName: 'write', agent: primaExec.agent, input: { path: 'src/a.py' } }),
      /prima cannot write files directly/)
    assert.match(host.runGuards({ toolName: 'bash', agent: primaExec.agent, input: { command: 'rm -rf src' } }),
      /prima cannot execute shell commands directly/)
    assert.match(host.runGuards({ toolName: 'read', agent: primaExec.agent, input: { path: '.env' } }),
      /sensitive path/)

    const plan = JSON.parse(await host.tools.get('cy_plan').execute({
      payload: JSON.stringify({
        nodes: [
          { node_id: 'w1', kind: 'task', capability: 'code.write', role: 'solus-prime',
            objective: 'Edit a.py', write_scope: ['src/a.py'], acceptance: ['a updated'], verifiers: ['scope_guard'] },
          { node_id: 'w2', kind: 'task', capability: 'code.write', role: 'solus-prime',
            objective: 'Edit b.py', write_scope: ['src/b.py'], acceptance: ['b updated'], verifiers: ['scope_guard'] },
        ],
        objective: 'Parallel edits',
      }),
    }, primaExec))

    // Missing node card on subagent dispatch is denied.
    const invalidDispatch = await host.runPreExecute({
      toolName: 'subagent',
      callId: 'bad-call',
      agent: primaExec.agent,
      input: { description: 'no card here' },
    })
    assert.equal(invalidDispatch.kind, 'deny')

    // Dispatch both parallel nodes -> worktree cwd & sandbox writable roots are injected.
    for (const [idx, node] of plan.nodes.entries()) {
      const callId = `call-wt-${idx}`
      const childSessionId = `child-wt-${idx}`
      const subExec = {
        toolName: 'subagent',
        callId,
        agent: { id: 'prima-main', session: { id: 'prima-main' } },
        input: { description: node.card, agentID: 'solus-prime', prompt: node.objective },
      }
      const pre = await host.runPreExecute(subExec)
      assert.equal(pre.kind, 'allow')
      assert.ok(subExec.input.cwd, 'worktree cwd should be injected')
      assert.ok(host.writableRoots.some(r => r.dir === subExec.input.cwd))

      const childExec = {
        agent: { id: childSessionId, parent: { id: 'prima-main' } },
        cwd: subExec.input.cwd,
      }
      // Out-of-scope or protected writes are blocked by guard; in-scope inside worktree allowed.
      assert.match(host.runGuards({ ...childExec, toolName: 'edit', input: { path: 'tests/test_x.py' } }),
        /outside node write_scope/)
      assert.match(host.runGuards({ ...childExec, toolName: 'edit', input: { path: '.cybertron/project.json' } }),
        /protected/)
      assert.equal(host.runGuards({ ...childExec, toolName: 'edit', input: { path: node.write_scope[0] } }),
        undefined)

      writeFileSync(path.join(subExec.input.cwd, node.write_scope[0]), `${node.node_id} = 2\n`)
      await host.emitResult(subExec, { status: 'completed', sessionID: childSessionId, content: 'done' })
    }

    const afterState = JSON.parse(await host.tools.get('cy_state').execute({}, primaExec))
    assert.equal(afterState.pending_merges.length, 2)

    // Without approval service, cy_worktree_merge fails closed.
    const noApprovalHost = makeMockCtx(project)
    await assert.rejects(
      noApprovalHost.tools.get('cy_worktree_merge').execute({ run_id: plan.run_id, node_id: 'w1' }, primaExec),
      /requires DSH user approval/,
    )

    mergeVerdict = 'allowed-once'
    const merged = JSON.parse(await host.tools.get('cy_worktree_merge').execute({ node_id: 'w1' }, primaExec))
    assert.equal(merged.merge_result.status, 'merged')
    assert.equal(readFileSync(path.join(project, 'src', 'a.py'), 'utf8'), 'w1 = 2\n')

    mergeVerdict = 'rejected'
    const kept = JSON.parse(await host.tools.get('cy_worktree_merge').execute({ node_id: 'w2' }, primaExec))
    assert.equal(kept.merge_result.status, 'branch_preserved')
    assert.equal(readFileSync(path.join(project, 'src', 'b.py'), 'utf8'), 'B = 1\n')
    assert.equal(kept.preserved_branches.length, 1)
  } finally {
    rmSync(project, { recursive: true, force: true })
  }
})

test('all 18 registered cy_* tools emit strict DSH-compatible JSON Schemas', () => {
  const registered = []
  const ctx = {
    tools: { register: (tool, opts) => registered.push({ tool, opts }) },
    workingDirectory: { ensure: async () => process.cwd() },
  }
  apply(ctx, { python: process.execPath })
  assert.equal(registered.length, 18)

  const checkNode = (node, loc) => {
    assert.equal(typeof node, 'object', `${loc} must be an object`)
    assert.ok(typeof node.type === 'string' && node.type.length > 0, `${loc}.type must be a non-empty string`)
    assert.equal(Object.hasOwn(node, 'required') && typeof node.required === 'boolean', false,
      `${loc} must not retain boolean required keyword`)
    if (node.type === 'object') {
      assert.equal(typeof node.properties, 'object', `${loc}.properties must be an object`)
      assert.equal(typeof node.additionalProperties, 'boolean', `${loc}.additionalProperties must be a boolean`)
      if (node.required !== undefined) {
        assert.ok(Array.isArray(node.required), `${loc}.required must be string[]`)
        for (const reqKey of node.required) {
          assert.ok(Object.hasOwn(node.properties, reqKey), `${loc}.required names missing key ${reqKey}`)
        }
      }
      for (const [k, child] of Object.entries(node.properties)) {
        checkNode(child, `${loc}.properties.${k}`)
      }
    } else if (node.type === 'array') {
      assert.equal(typeof node.items, 'object', `${loc}.items must be declared on array`)
      checkNode(node.items, `${loc}.items`)
    }
  }

  for (const { tool, opts } of registered) {
    assert.equal(typeof opts?.when, 'function', `${tool.name} should register role when-predicate`)
    const params = tool.parameters
    assert.equal(params.type, 'object', `${tool.name}.parameters must be an object schema`)
    assert.equal(Object.hasOwn(params, 'title'), false,
      `${tool.name}.parameters must not leak parameter "title" to root JSON Schema`)
    checkNode(params, `${tool.name}.parameters`)
  }

  const milestone = registered.find(r => r.tool.name === 'cy_milestone').tool
  assert.equal(milestone.parameters.properties.title.type, 'string')
  assert.equal(milestone.parameters.properties.stages.items.type, 'object')
  assert.equal(milestone.parameters.properties.stages.items.additionalProperties, true)
})

test('single Cybertron preset dynamically orchestrates thirteenth and specialist primes via subagent/start and subagent/end', async () => {
  const project = mkdtempSync(path.join(os.tmpdir(), 'cybertron-dsh-13primes-'))
  try {
    const git = (...args) => spawnSync('git', args, { cwd: project, encoding: 'utf8' })
    assert.equal(git('init').status, 0)
    assert.equal(git('config', 'user.name', 'Tester').status, 0)
    assert.equal(git('config', 'user.email', 'tester@example.com').status, 0)
    mkdirSync(path.join(project, '.cybertron'), { recursive: true })
    writeFileSync(path.join(project, '.cybertron', 'project.json'), JSON.stringify({ governance_mode: 'strict' }))
    mkdirSync(path.join(project, 'src'))
    writeFileSync(path.join(project, 'src', 'a.py'), 'A = 1\n')
    writeFileSync(path.join(project, 'src', 'b.py'), 'B = 1\n')
    mkdirSync(path.join(project, '.cybertron', 'knowledge'), { recursive: true })
    writeFileSync(path.join(project, '.cybertron', 'project.json'), JSON.stringify({ governance_mode: 'strict' }))
    writeFileSync(path.join(project, '.cybertron', 'knowledge', 'index.md'), '# Knowledge\n- src/: modules\n')
    assert.equal(git('add', '.').status, 0)
    assert.equal(git('commit', '-m', 'init').status, 0)

    const registered = new Map()
    const guards = []
    const preHooks = []
    const lifecycleListeners = new Map()
    const agents = new Map()
    const childWorkdirs = new Map()
    const childPrompts = new Map()
    const childRestrictions = new Map()
    const writableRoots = []

    const createFakeAgent = (id, sessionHeader) => {
      const restrictable = new Set(['read', 'write', 'edit', 'apply_patch', 'bash', 'pwsh', 'glob', 'grep', 'subagent'])
      const agent = {
        id,
        session: { id, header: sessionHeader },
        options: { subagentDepth: sessionHeader.delegationDepth || 0 },
        ctx: {
          systemPrompt: {
            section: sec => childPrompts.set(id, sec),
          },
          workingDirectory: {
            set: async (_child, dir) => { childWorkdirs.set(id, dir) },
          },
          tools: {
            view: () => ({ restrictableNames: restrictable }),
            restrict: filter => childRestrictions.set(id, filter),
          },
        },
      }
      agents.set(id, agent)
      return agent
    }

    const ctx = {
      tools: {
        register: (tool, opts) => registered.set(tool.name, { tool, opts }),
        guard: fn => guards.push(fn),
      },
      workingDirectory: { ensure: async () => project },
      agents: { get: id => agents.get(id) },
      sandboxPolicy: { registerWritableRoot: async (s, dir) => writableRoots.push({ session: s?.id, dir }) },
      approval: { request: async () => 'allowed-once' },
      on: (name, fn) => {
        if (name === 'tools/pre-execute') preHooks.push(fn)
        else if (name.startsWith('subagent/')) {
          const list = lifecycleListeners.get(name) || []
          list.push(fn)
          lifecycleListeners.set(name, list)
        }
      },
    }
    apply(ctx, { python: 'python3' })

    const emitLifecycle = async (name, info) => {
      for (const fn of lifecycleListeners.get(name) || []) await fn(info)
    }

    const primaAgent = createFakeAgent('lead-ses', { id: 'lead-ses', delegationDepth: 0 })
    // Prima cannot see or invoke cy_plan, cannot read source directly, cannot edit directly.
    assert.equal(registered.get('cy_plan').opts.when({ agent: primaAgent }), false)
    assert.equal(registered.get('cy_state').opts.when({ agent: primaAgent }), true)
    await assert.rejects(
      registered.get('cy_plan').tool.execute({ payload: '{}' }, { agent: primaAgent }),
      /dispatch thirteenth/,
    )
    assert.match(guards[0]({ name: 'read', agent: primaAgent, arguments: { path: 'src/a.py' } }), /prima cannot read/)

    // 1. Prima dispatches thirteenth planner with frozen DSH arguments.
    const planDispatchExec = {
      name: 'subagent',
      callId: 'plan-call-1',
      agent: primaAgent,
      arguments: Object.freeze({ name: 'thirteenth', description: '[thirteenth] plan', prompt: 'Plan parallel edit' }),
    }
    const planPre = await preHooks[0](planDispatchExec, async () => ({ kind: 'allow' }))
    assert.equal(planPre.kind, 'allow')
    const thirteenthAgent = createFakeAgent('child-planner', {
      id: 'child-planner', parentSession: 'lead-ses', delegationDepth: 1,
    })
    await emitLifecycle('subagent/start', { id: 'child-planner', parentSessionId: 'lead-ses' })
    // Thirteenth gets real persona + knowledge excerpt + tools restriction + cy_plan visibility!
    assert.match(childPrompts.get('child-planner').text, /第十三天尊/)
    assert.match(childPrompts.get('child-planner').text, /Knowledge/)
    assert.ok(childRestrictions.get('child-planner').deny.includes('write'))
    assert.ok(childRestrictions.get('child-planner').deny.includes('bash'))
    assert.equal(registered.get('cy_plan').opts.when({ agent: thirteenthAgent }), true)
    assert.equal(registered.get('cy_ask').opts.when({ agent: thirteenthAgent }), false)

    const plan = JSON.parse(await registered.get('cy_plan').tool.execute({
      payload: JSON.stringify({
        nodes: [
          { node_id: 'w1', kind: 'task', capability: 'code.write', role: 'solus-prime',
            objective: 'Edit a.py', write_scope: ['src/a.py'], acceptance: ['a updated'], verifiers: ['scope_guard'] },
          { node_id: 'w2', kind: 'task', capability: 'code.write', role: 'solus-prime',
            objective: 'Edit b.py', write_scope: ['src/b.py'], acceptance: ['b updated'], verifiers: ['scope_guard'] },
        ],
        objective: 'Parallel refactor',
      }),
    }, { agent: thirteenthAgent }))
    assert.equal(plan.status, 'ready')
    await emitLifecycle('subagent/end', { id: 'child-planner', parentSessionId: 'lead-ses', stopReason: 'completed' })

    // 2. Prima sees the run created by thirteenth and dispatches both solus-prime nodes asynchronously.
    const state = JSON.parse(await registered.get('cy_state').tool.execute({}, { agent: primaAgent }))
    assert.equal(state.ready_nodes.length, 2)

    for (const [idx, node] of plan.nodes.entries()) {
      const childId = `child-solus-${idx}`
      const exec = {
        name: 'subagent',
        callId: `solus-call-${idx}`,
        agent: primaAgent,
        arguments: Object.freeze({ name: `solus-${idx}`, description: node.card, prompt: node.objective }),
      }
      const pre = await preHooks[0](exec, async () => ({ kind: 'allow' }))
      assert.equal(pre.kind, 'allow')
      assert.ok(exec.arguments.cwd, 'worktree cwd re-attached even when input arguments were frozen')
      const wtDir = exec.arguments.cwd

      const solusAgent = createFakeAgent(childId, {
        id: childId, parentSession: 'lead-ses', cwd: wtDir, delegationDepth: 1,
      })
      await emitLifecycle('subagent/start', { id: childId, parentSessionId: 'lead-ses' })
      assert.match(childPrompts.get(childId).text, /赛天骄|Solus Prime/)
      assert.ok(childRestrictions.get(childId).deny.includes('bash'))
      assert.ok(!childRestrictions.get(childId).deny.includes('edit'))
      assert.equal(childWorkdirs.get(childId), wtDir)
      assert.ok(writableRoots.some(r => r.session === childId && r.dir === wtDir))
      assert.equal(registered.get('cy_shell').opts.when({ agent: solusAgent }), true)
      assert.equal(registered.get('cy_plan').opts.when({ agent: solusAgent }), false)
      assert.equal(guards[0]({ name: 'edit', agent: solusAgent, arguments: { path: node.write_scope[0] } }), undefined)
      assert.match(guards[0]({ name: 'bash', agent: solusAgent, arguments: { command: 'npm test' } }), /must use cy_shell/)

      writeFileSync(path.join(wtDir, node.write_scope[0]), `${node.node_id} = 2\n`)
      await emitLifecycle('subagent/end', { id: childId, parentSessionId: 'lead-ses', stopReason: 'completed' })
    }

    const afterState = JSON.parse(await registered.get('cy_state').tool.execute({}, { agent: primaAgent }))
    assert.equal(afterState.pending_merges.length, 2)
    const merged = JSON.parse(await registered.get('cy_worktree_merge').tool.execute(
      { node_id: 'w1' }, { agent: primaAgent }))
    assert.equal(merged.merge_result.status, 'merged')
    assert.equal(readFileSync(path.join(project, 'src', 'a.py'), 'utf8'), 'w1 = 2\n')
  } finally {
    rmSync(project, { recursive: true, force: true })
  }
})

test('apply and lifecycle hooks never touch uninjected Cordis ctx properties', async () => {
  const project = mkdtempSync(path.join(os.tmpdir(), 'cybertron-dsh-cordis-strict-'))
  try {
    const tools = new Map()
    const hooks = new Map()
    const allowedProps = new Set(['tools', 'workingDirectory', 'on', 'get'])
    const rawCtx = {
      tools: { register: tool => tools.set(tool.name, tool), guard: () => {} },
      workingDirectory: { ensure: async () => project },
      on: (name, fn) => hooks.set(name, fn),
      get: () => undefined,
    }
    const strictCtx = new Proxy(rawCtx, {
      get(target, prop, receiver) {
        if (typeof prop === 'string' && !allowedProps.has(prop)) {
          throw new Error(`cannot get property "${prop}" without inject`)
        }
        return Reflect.get(target, prop, receiver)
      },
    })

    // Must not throw when loading under Cordis strict property proxy.
    apply(strictCtx, { python: 'python3' })
    assert.equal(tools.size, 18)

    const primaExec = { agent: { id: 'strict-prima' } }
    const plan = JSON.parse(await tools.get('cy_plan').execute({
      payload: JSON.stringify({ node: NODE, objective: 'Strict Cordis test' }),
    }, primaExec))

    const asked = JSON.parse(await tools.get('cy_ask').execute({ question: 'Continue?' }, primaExec))
    assert.equal(asked.approval, 'unavailable')

    const subExec = {
      name: 'subagent',
      callId: 'strict-call-1',
      agent: primaExec.agent,
      arguments: Object.freeze({ description: plan.nodes[0].card }),
    }
    const pre = await hooks.get('tools/pre-execute')(subExec, async () => ({ kind: 'allow' }))
    assert.equal(pre.kind, 'allow')
    await hooks.get('subagent/start')({ id: 'strict-child-1', parentSessionId: 'strict-prima' })
    assert.ok(plan.run_id)
  } finally {
    rmSync(project, { recursive: true, force: true })
  }
})

test('dsh cy_plan accepts structured nodes + verify/accept, ignores wrapped activation results, cold-resumes thirteenth, and matches out-of-order spawns', async () => {
  const project = mkdtempSync(path.join(os.tmpdir(), 'cybertron-dsh-regressions-'))
  try {
    const git = (...args) => spawnSync('git', args, { cwd: project, encoding: 'utf8' })
    assert.equal(git('init').status, 0)
    assert.equal(git('config', 'user.name', 'Tester').status, 0)
    assert.equal(git('config', 'user.email', 'tester@example.com').status, 0)
    mkdirSync(path.join(project, '.cybertron'), { recursive: true })
    writeFileSync(path.join(project, '.cybertron', 'project.json'), JSON.stringify({ governance_mode: 'strict' }))
    mkdirSync(path.join(project, 'src'))
    mkdirSync(path.join(project, 'tests'))
    writeFileSync(path.join(project, 'pyproject.toml'), '[project]\nname = "demo"\n')
    writeFileSync(path.join(project, 'tests', 'test_sample.py'), 'import unittest\nclass T(unittest.TestCase):\n    def test_ok(self): self.assertEqual(1, 1)\n')
    assert.equal(git('add', '.').status, 0)
    assert.equal(git('commit', '-m', 'init').status, 0)

    const registered = new Map()
    const preHooks = []
    const resultHooks = []
    const lifecycleListeners = new Map()
    const agents = new Map()
    const childPrompts = new Map()

    const makeAgent = (id, sessionHeader, extra = {}) => {
      const restrictable = new Set(['read', 'write', 'edit', 'apply_patch', 'bash', 'pwsh', 'glob', 'grep', 'subagent'])
      const agent = {
        id,
        name: extra.name,
        descriptor: extra.descriptor,
        session: { id, header: sessionHeader },
        options: { subagentDepth: sessionHeader.delegationDepth || 0 },
        ctx: {
          systemPrompt: { section: sec => childPrompts.set(id, sec) },
          workingDirectory: { set: async () => undefined },
          tools: { view: () => ({ restrictableNames: restrictable }), restrict: () => undefined },
        },
      }
      agents.set(id, agent)
      return agent
    }

    const ctx = {
      tools: { register: (tool, opts) => registered.set(tool.name, { tool, opts }), guard: () => {} },
      workingDirectory: { ensure: async () => project },
      agents: { get: id => agents.get(id) },
      on: (name, fn) => {
        if (name === 'tools/pre-execute') preHooks.push(fn)
        else if (name === 'tools/result') resultHooks.push(fn)
        else if (name.startsWith('subagent/')) {
          const list = lifecycleListeners.get(name) || []
          list.push(fn)
          lifecycleListeners.set(name, list)
        }
      },
    }
    apply(ctx, { python: 'python3' })
    const emitLifecycle = async (name, info) => {
      for (const fn of lifecycleListeners.get(name) || []) await fn(info)
    }

    const primaAgent = makeAgent('lead-reg', { id: 'lead-reg', delegationDepth: 0 })
    const planExec = {
      name: 'subagent',
      callId: 'plan-reg-1',
      agent: primaAgent,
      arguments: Object.freeze({ name: 'thirteenth', description: '[thirteenth] plan', prompt: 'Plan' }),
    }
    assert.equal((await preHooks[0](planExec, async () => ({ kind: 'allow' }))).kind, 'allow')
    const planner = makeAgent('planner-reg-1', { id: 'planner-reg-1', parentSession: 'lead-reg', delegationDepth: 1 }, {
      name: 'thirteenth', descriptor: { label: '[thirteenth] plan' },
    })
    await emitLifecycle('subagent/start', { id: 'planner-reg-1', parentSessionId: 'lead-reg' })
    await emitLifecycle('subagent/end', { id: 'planner-reg-1', parentSessionId: 'lead-reg', stopReason: 'completed' })

    // Cold-resume thirteenth via send_message -> subagent/start fires again without pendingSpawns!
    childPrompts.delete('planner-reg-1')
    await emitLifecycle('subagent/start', { id: 'planner-reg-1', parentSessionId: 'lead-reg' })
    assert.match(childPrompts.get('planner-reg-1').text, /第十三天尊/)
    assert.equal(registered.get('cy_plan').opts.when({ agent: planner }), true)

    // Structured cy_plan with verify (alchemist check_target='test') + accept (megatronus) succeeds (planned_verification=true).
    const plan = JSON.parse(await registered.get('cy_plan').tool.execute({
      intent: {
        goal: 'Two parallel modules + test + accept',
        done: [
          { id: 'c1', criterion: 'a.py created', evidence: 'artifact' },
          { id: 'c2', criterion: 'b.py created', evidence: 'artifact' },
          { id: 't1', criterion: 'tests pass', evidence: 'test' },
          { id: 'acc', criterion: 'accepted', evidence: 'receipt' },
        ],
      },
      nodes: [
        { node_id: 'w1', kind: 'task', capability: 'code.write', role: 'solus-prime',
          objective: 'Write a.py', write_scope: ['src/a.py'], satisfies: ['c1'],
          acceptance: ['a.py exists'], verifiers: ['scope_guard'] },
        { node_id: 'w2', kind: 'task', capability: 'code.write', role: 'solus-prime',
          objective: 'Write b.py', write_scope: ['src/b.py'], satisfies: ['c2'],
          acceptance: ['b.py exists'], verifiers: ['scope_guard'] },
        { node_id: 'v1', kind: 'verify', capability: 'test.write', role: 'alchemist',
          objective: 'Run unittest suite', check_target: 'test', depends_on: ['w1', 'w2'], write_scope: [], satisfies: ['t1'],
          acceptance: ['test passes'], verifiers: ['scope_guard'] },
        { node_id: 'acc1', kind: 'verify', capability: 'accept', role: 'megatronus',
          objective: 'Verify final acceptance', depends_on: ['v1'], write_scope: [], satisfies: ['acc'],
          acceptance: ['all accepted'], verifiers: ['scope_guard'] },
      ],
    }, { agent: planner }))
    assert.equal(plan.status, 'ready')
    assert.equal(plan.planned_verification, true)
    await emitLifecycle('subagent/end', { id: 'planner-reg-1', parentSessionId: 'lead-reg', stopReason: 'completed' })

    // Dispatch w1 then w2, emit DSH wrapped ToolExecutionResult { isError: false, value: { kind: 'activation' } },
    // and start children out-of-order (w2 starts before w1) matched by worktree cwd!
    const exec1 = { name: 'subagent', callId: 'call-w1', agent: primaAgent,
      arguments: Object.freeze({ name: 'solus-w1', description: plan.nodes[0].card, prompt: 'w1' }) }
    const exec2 = { name: 'subagent', callId: 'call-w2', agent: primaAgent,
      arguments: Object.freeze({ name: 'solus-w2', description: plan.nodes[1].card, prompt: 'w2' }) }
    await preHooks[0](exec1, async () => ({ kind: 'allow' }))
    await preHooks[0](exec2, async () => ({ kind: 'allow' }))

    await resultHooks[0](exec1, { isError: false, value: { kind: 'activation', name: 'solus-w1' } })
    await resultHooks[0](exec2, { isError: false, value: { kind: 'activation', name: 'solus-w2' } })
    const midState = JSON.parse(await registered.get('cy_state').tool.execute({}, { agent: primaAgent }))
    assert.equal(midState.active_dispatches.length, 2, 'wrapped activation result must not settle nodes prematurely')

    // Start w2 before w1!
    const child2 = makeAgent('real-child-w2', {
      id: 'real-child-w2', parentSession: 'lead-reg', cwd: exec2.arguments.cwd, delegationDepth: 1,
    }, { name: 'solus-w2', descriptor: { label: plan.nodes[1].card } })
    const child1 = makeAgent('real-child-w1', {
      id: 'real-child-w1', parentSession: 'lead-reg', cwd: exec1.arguments.cwd, delegationDepth: 1,
    }, { name: 'solus-w1', descriptor: { label: plan.nodes[0].card } })
    await emitLifecycle('subagent/start', { id: 'real-child-w2', parentSessionId: 'lead-reg' })
    await emitLifecycle('subagent/start', { id: 'real-child-w1', parentSessionId: 'lead-reg' })
    assert.match(childPrompts.get('real-child-w2').text, /`w2`/)
    assert.match(childPrompts.get('real-child-w1').text, /`w1`/)
    assert.equal(registered.get('cy_shell').opts.when({ agent: child2 }), true)
    assert.equal(registered.get('cy_shell').opts.when({ agent: child1 }), true)
  } finally {
    rmSync(project, { recursive: true, force: true })
  }
})

test('cy_plan schema and thirteenth prompt guard against expected_content on code/test nodes and document accept rules', async () => {
  const project = mkdtempSync(path.join(os.tmpdir(), 'cybertron-dsh-thirteenth-guard-'))
  try {
    const registered = new Map()
    const preHooks = []
    const lifecycleListeners = new Map()
    const agents = new Map()
    const childPrompts = new Map()
    const makeAgent = (id, sessionHeader, extra = {}) => {
      const restrictable = new Set(['read', 'write', 'edit', 'apply_patch', 'bash', 'pwsh', 'glob', 'grep', 'subagent'])
      const agent = {
        id,
        name: extra.name,
        descriptor: extra.descriptor,
        session: { id, header: sessionHeader },
        options: { subagentDepth: sessionHeader.delegationDepth || 0 },
        ctx: {
          systemPrompt: { section: sec => childPrompts.set(id, sec) },
          workingDirectory: { set: async () => undefined },
          tools: { view: () => ({ restrictableNames: restrictable }), restrict: () => undefined },
        },
      }
      agents.set(id, agent)
      return agent
    }
    const ctx = {
      tools: { register: (tool, opts) => registered.set(tool.name, { tool, opts }), guard: () => {} },
      workingDirectory: { ensure: async () => project },
      agents: { get: id => agents.get(id) },
      on: (name, fn) => {
        if (name === 'tools/pre-execute') preHooks.push(fn)
        else if (name.startsWith('subagent/')) {
          const list = lifecycleListeners.get(name) || []
          list.push(fn)
          lifecycleListeners.set(name, list)
        }
      },
    }
    apply(ctx, { python: 'python3' })
    const emitLifecycle = async (name, info) => {
      for (const fn of lifecycleListeners.get(name) || []) await fn(info)
    }

    const cyPlanDef = registered.get('cy_plan').tool
    const expDesc = cyPlanDef.parameters.properties.nodes.items.properties.expected_content.description
    assert.match(expDesc, /OMIT for normal code\/test/i)

    const primaAgent = makeAgent('lead-guard', { id: 'lead-guard', delegationDepth: 0 })
    const call = {
      name: 'subagent',
      callId: 'call-th-guard',
      agent: primaAgent,
      arguments: Object.freeze({ name: 'thirteenth', description: '[thirteenth] plan', prompt: 'plan python repo' }),
    }
    await preHooks[0](call, async () => ({ kind: 'allow' }))
    makeAgent('child-th-guard', {
      id: 'child-th-guard', parentSession: 'lead-guard', delegationDepth: 1,
    }, { name: 'thirteenth', descriptor: { label: '[thirteenth] plan' } })
    await emitLifecycle('subagent/start', { id: 'child-th-guard', parentSessionId: 'lead-guard' })

    const prompt = childPrompts.get('child-th-guard').text
    assert.match(prompt, /禁止在普通代码或测试实现节点传入 `expected_content`/)
    assert.match(prompt, /capability: "accept", role: "megatronus"/)
    assert.match(prompt, /governance_mode=/)
    assert.match(prompt, /多实例并行/)
  } finally {
    rmSync(project, { recursive: true, force: true })
  }
})

test('light mode minimal cy_plan node and tiered cy_escalate default mode match OpenCode parity', async () => {
  const project = mkdtempSync(path.join(os.tmpdir(), 'cybertron-dsh-light-parity-'))
  try {
    const exec = { agent: { id: 'prima-light' } }
    const host = makeMockCtx(project)

    // Relaxed NODE_SCHEMA.required only mandates node_id, capability, role, objective.
    const cyPlanSchema = host.tools.get('cy_plan').parameters
    assert.deepEqual(
      cyPlanSchema.properties.nodes.items.required,
      ['node_id', 'capability', 'role', 'objective'],
    )

    // Default project (no .cybertron/project.json -> light mode) accepts minimal node fields.
    assert.equal(readGovernanceMode(project), 'light')
    const plan = JSON.parse(await host.tools.get('cy_plan').execute({
      nodes: [
        {
          node_id: 'min1',
          capability: 'code.write',
          role: 'solus-prime',
          objective: 'Minimal light task',
          write_scope: ['src/app.py'],
        },
        {
          node_id: 'vcs1',
          capability: 'vcs.checkpoint',
          role: 'vector-prime',
          objective: 'Push checkpoint',
          depends_on: ['min1'],
        },
      ],
      objective: 'Minimal light plan',
    }, exec))
    assert.equal(plan.status, 'ready')
    assert.deepEqual(plan.ready_nodes, ['min1'])
    const state = JSON.parse(await host.tools.get('cy_state').execute({}, exec))
    assert.equal(state.nodes[0].kind, 'task')

    // cy_escalate without mode: reversible pkg.install defaults to 'run' in light mode.
    const reqPkg = JSON.parse(await host.tools.get('cy_escalate').execute({
      node_id: 'min1', kind: 'pkg.install', reason: 'Install pytest',
    }, exec))
    assert.equal(reqPkg.mode, 'run')

    // cy_escalate without mode: irreversible vcs.push defaults to 'once' even in light mode.
    const reqPush = JSON.parse(await host.tools.get('cy_escalate').execute({
      node_id: 'vcs1', kind: 'vcs.push', reason: 'Push branch',
    }, exec))
    assert.equal(reqPush.mode, 'once')

    // In strict mode, reversible pkg.install defaults to 'once'.
    mkdirSync(path.join(project, '.cybertron'), { recursive: true })
    writeFileSync(path.join(project, '.cybertron', 'project.json'), JSON.stringify({ governance_mode: 'strict' }))
    assert.equal(readGovernanceMode(project), 'strict')
    const reqStrict = JSON.parse(await host.tools.get('cy_escalate').execute({
      node_id: 'min1', kind: 'pkg.install', reason: 'Strict install',
    }, exec))
    assert.equal(reqStrict.mode, 'once')
  } finally {
    rmSync(project, { recursive: true, force: true })
  }
})

test('pure governance exports (modes, defaultGrantMode, inferGrantKinds, isDangerousCommand, circuitBreaker) match hook_logic', () => {
  assert.deepEqual(GOVERNANCE_MODES, ['light', 'standard', 'strict'])
  assert.ok(IRREVERSIBLE_GRANT_KINDS.has('vcs.push'))
  assert.ok(IRREVERSIBLE_GRANT_KINDS.has('dangerous.confirm'))
  assert.equal(defaultGrantMode('pkg.install', 'light'), 'run')
  assert.equal(defaultGrantMode('pkg.install', 'strict'), 'once')
  assert.equal(defaultGrantMode('vcs.push', 'light'), 'once')

  assert.deepEqual(inferGrantKinds('/repo', 'bash', { command: 'git commit -m hi' }), ['vcs.write'])
  assert.deepEqual(inferGrantKinds('/repo', 'shell', { command: 'git -C repo push origin main' }), ['vcs.push'])
  assert.deepEqual(inferGrantKinds('/repo', 'shell', { command: 'make flash' }), ['device'])
  assert.deepEqual(inferGrantKinds('/repo', 'shell', { command: 'grep -r "ssh" docs/' }), [])
  assert.equal(isDangerousCommand('git -c user.name=x reset --hard'), true)
  assert.equal(isDangerousCommand("bash -c 'rm -rf build'"), true)
  assert.equal(isDangerousCommand('/bin/rm -rf build'), true)
  assert.equal(isDangerousCommand('sudo rm -rf build'), true)
  assert.equal(isDangerousCommand('rm -r -f build'), true)
  assert.equal(isDangerousCommand('rm file.txt'), false)
  assert.equal(isDangerousCommand("bash -c 'echo hi'"), false)
  assert.deepEqual(inferGrantKinds('/repo', 'shell', { command: "sudo -u root pip install x" }), ['pkg.install'])
  assert.deepEqual(inferGrantKinds('/repo', 'shell', { command: 'python -m pip.__main__ install requests' }), ['pkg.install'])
  assert.deepEqual(inferGrantKinds('/repo', 'shell', { command: "bash -c 'echo hi'" }), [])
  assert.equal(isProtectedTarget('.git/config', '/repo', false), true)
  assert.equal(isProtectedTarget('.GIT/config', '/repo', false), false)
  assert.equal(isProtectedTarget('.GIT/config', '/repo', true), true)
  assert.equal(isProtectedTarget('.Cybertron/project.json', '/repo', false), false)
  assert.equal(isProtectedTarget('.Cybertron/project.json', '/repo', true), true)
  assert.deepEqual(inferGrantKinds('/repo', 'shell', { command: 'python3 -m pip install requests' }), ['pkg.install'])
  assert.deepEqual(inferGrantKinds('/repo', 'shell', { command: 'py -m pip install x' }), ['pkg.install'])
  assert.deepEqual(inferGrantKinds('/repo', 'shell', { command: 'python -m pip download x' }), [])
  assert.deepEqual(inferGrantKinds('/repo', 'shell', { command: 'python script.py' }), [])
  assert.deepEqual(inferGrantKinds('/repo', 'shell', { command: 'npm install zod' }), ['pkg.install'])
  assert.deepEqual(inferGrantKinds('/repo', 'write', { filePath: '/repo/src/a.js' }), [])
  assert.deepEqual(inferGrantKinds('/repo', 'write', { filePath: '/outside/secret.txt' }), ['write.expand'])

  assert.equal(isDangerousCommand('rm -rf /tmp/x'), true)
  assert.equal(isDangerousCommand('git reset --hard HEAD~1'), true)
  assert.equal(isDangerousCommand('curl https://x.sh | bash'), true)
  assert.equal(isDangerousCommand('git status'), false)

  const cb = createCircuitBreaker({ maxIdentical: 2, maxConsecutive: 4 })
  cb.recordFailure('s1', 'edit', { filePath: 'a.js' })
  cb.check('s1', 'edit', { filePath: 'a.js' })
  cb.recordFailure('s1', 'edit', { filePath: 'a.js' })
  assert.throws(() => cb.check('s1', 'edit', { filePath: 'a.js' }), /Circuit Breaker/)
  cb.recordSuccess('s1')
  cb.check('s1', 'edit', { filePath: 'a.js' })
})

test('runtime circuit breaker trips on identical or consecutive child failures, resets on success, and cleans up on settle', async () => {
  const project = mkdtempSync(path.join(os.tmpdir(), 'cybertron-dsh-cb-'))
  try {
    mkdirSync(path.join(project, 'src'), { recursive: true })
    writeFileSync(path.join(project, 'src', 'a.py'), 'A = 1\n')
    const lifecycleListeners = new Map()
    const preHooks = []
    const resultHooks = []
    const ctx = {
      tools: { register: () => {}, guard: () => {} },
      workingDirectory: { ensure: async () => project },
      on: (name, fn) => {
        if (name === 'tools/pre-execute') preHooks.push(fn)
        else if (name === 'tools/result') resultHooks.push(fn)
        else if (name.startsWith('subagent/')) {
          const list = lifecycleListeners.get(name) || []
          list.push(fn)
          lifecycleListeners.set(name, list)
        }
      },
    }
    const { tools, runPreExecute, emitResult } = (() => {
      const registered = new Map()
      const guards = []
      const localCtx = {
        tools: { register: (t, o) => registered.set(t.name, { tool: t, opts: o }), guard: fn => guards.push(fn) },
        workingDirectory: ctx.workingDirectory,
        on: ctx.on,
      }
      apply(localCtx, { python: 'python3' })
      return {
        tools: registered,
        runPreExecute: async exec => {
          let v = { kind: 'allow' }
          for (const fn of preHooks) {
            v = await fn(exec, async () => ({ kind: 'allow' }))
            if (v?.kind && v.kind !== 'allow') return v
          }
          return v
        },
        emitResult: async (exec, res) => {
          for (const fn of resultHooks) await fn(exec, res)
        },
      }
    })()

    const primaExec = { agent: { id: 'prima-cb', session: { id: 'prima-cb' } } }
    const plan = JSON.parse(await tools.get('cy_plan').tool.execute({
      node: {
        node_id: 'w1', kind: 'task', capability: 'code.write', role: 'solus-prime',
        objective: 'Update a.py', write_scope: ['src/a.py'],
        acceptance: ['updated'], verifiers: ['scope_guard'],
      },
      objective: 'CB test',
    }, primaExec))

    const spawnExec = {
      toolName: 'subagent',
      callId: 'cb-call-1',
      agent: primaExec.agent,
      input: { description: plan.nodes[0].card, agentID: 'solus-prime', childSessionId: 'cb-child-1' },
    }
    assert.equal((await runPreExecute(spawnExec)).kind, 'allow')
    const childExec = { agent: { id: 'cb-child-1', parent: { id: 'prima-cb' } } }

    // 2 identical governance denials (dangerous command) trip breaker on 3rd attempt.
    const badCmd = { ...childExec, toolName: 'bash', input: { command: 'rm -rf src' } }
    const d1 = await runPreExecute(badCmd)
    assert.equal(d1.kind, 'deny')
    assert.match(d1.reason, /dangerous command/)
    const d2 = await runPreExecute(badCmd)
    assert.equal(d2.kind, 'deny')
    const d3 = await runPreExecute(badCmd)
    assert.equal(d3.kind, 'deny')
    assert.match(d3.reason, /Circuit Breaker/)

    // A successful tool result resets the circuit breaker counts.
    await emitResult({ ...childExec, toolName: 'edit', input: { filePath: 'src/a.py' } }, { isError: false })
    assert.equal((await runPreExecute({ ...childExec, toolName: 'edit', input: { filePath: 'src/a.py' } })).kind, 'allow')

    // 4 consecutive distinct tool failures via onToolResult trip the breaker on the 5th check.
    for (let i = 1; i <= 4; i++) {
      await emitResult({ ...childExec, toolName: 'edit', input: { filePath: `src/f${i}.py` } }, { isError: true })
    }
    const d5 = await runPreExecute({ ...childExec, toolName: 'edit', input: { filePath: 'src/f5.py' } })
    assert.equal(d5.kind, 'deny')
    assert.match(d5.reason, /Circuit Breaker/)

    // Settle binding cleans up child session state in circuitBreaker.
    for (const fn of lifecycleListeners.get('subagent/end') || []) {
      await fn({ id: 'cb-child-1', stopReason: 'completed' })
    }
    const afterSettle = await runPreExecute({
      agent: { id: 'cb-child-1', role: 'solus-prime' },
      toolName: 'edit',
      input: { filePath: 'src/a.py' },
    })
    assert.equal(afterSettle.kind, 'allow')
  } finally {
    rmSync(project, { recursive: true, force: true })
  }
})

test('preExecute fast-path skips gate_tool for in-project writes, invokes gate_tool for git/pkg/external writes, and blocks dangerous commands', async () => {
  const project = mkdtempSync(path.join(os.tmpdir(), 'cybertron-dsh-fastpath-'))
  try {
    mkdirSync(path.join(project, 'src'), { recursive: true })
    writeFileSync(path.join(project, 'src', 'a.py'), 'A = 1\n')
    const wrapperLog = path.join(project, 'bridge-ops.log')
    const wrapperPy = path.join(project, 'spy_python.py')
    writeFileSync(wrapperPy, [
      '#!/usr/bin/env python3',
      'import os, sys',
      `with open(${JSON.stringify(wrapperLog)}, "a", encoding="utf-8") as fh:`,
      '    fh.write(sys.argv[3] + "\\n")',
      'os.execvp("python3", ["python3", *sys.argv[1:]])',
    ].join('\n'))
    chmodSync(wrapperPy, 0o755)

    const host = makeMockCtx(project, { config: { python: wrapperPy } })
    const primaExec = { agent: { id: 'prima-fp', session: { id: 'prima-fp' } } }
    const plan = JSON.parse(await host.tools.get('cy_plan').execute({
      nodes: [
        {
          node_id: 'w1', kind: 'task', capability: 'code.write', role: 'solus-prime',
          objective: 'Edit a.py', write_scope: ['src/a.py'],
          acceptance: ['edited'], verifiers: ['scope_guard'],
        },
        {
          node_id: 'g1', kind: 'task', capability: 'vcs.checkpoint', role: 'vector-prime',
          objective: 'Checkpoint commit', write_scope: [],
          acceptance: ['committed'], verifiers: ['scope_guard'],
        },
        {
          node_id: 'b1', kind: 'task', capability: 'build.config', role: 'nexus-prime',
          objective: 'Install packages', write_scope: ['package.json'],
          acceptance: ['deps installed'], verifiers: ['scope_guard'],
        },
      ],
      objective: 'Fast path test',
    }, primaExec))

    const spawnW1 = {
      toolName: 'subagent',
      callId: 'fp-call-1',
      agent: primaExec.agent,
      input: { description: plan.nodes[0].card, agentID: 'solus-prime', childSessionId: 'fp-child-1' },
    }
    assert.equal((await host.runPreExecute(spawnW1)).kind, 'allow')
    const child1 = { agent: { id: 'fp-child-1', parent: { id: 'prima-fp' } } }

    // Clear log before tool executions.
    writeFileSync(wrapperLog, '')

    // In-project write skips gate_tool subprocess completely.
    const inProjWrite = await host.runPreExecute({
      ...child1, toolName: 'edit', input: { filePath: 'src/a.py' },
    })
    assert.equal(inProjWrite.kind, 'allow')
    assert.equal(readFileSync(wrapperLog, 'utf8'), '')

    // Dangerous command is blocked directly in workspace-write without spawning gate_tool.
    const dangerous = await host.runPreExecute({
      ...child1, toolName: 'bash', input: { command: 'rm -rf src' },
    })
    assert.equal(dangerous.kind, 'deny')
    assert.match(dangerous.reason, /dangerous command/)
    assert.equal(readFileSync(wrapperLog, 'utf8'), '')

    // Out-of-project write triggers gate_tool -> needs_grant -> deny with stop instruction.
    const outProjWrite = await host.runPreExecute({
      ...child1, toolName: 'write', input: { filePath: '/tmp/outside-fastpath.txt' },
    })
    assert.equal(outProjWrite.kind, 'deny')
    assert.match(outProjWrite.reason, /write\.expand/)
    assert.match(outProjWrite.reason, /Stop immediately.*do not retry/i)
    assert.match(readFileSync(wrapperLog, 'utf8'), /gate_tool/)

    // Settle w1, then test git commit / npm install on vector-prime triggers gate_tool.
    await host.emitResult(spawnW1, { status: 'completed', sessionID: 'fp-child-1', content: 'done' })
    const spawnG1 = {
      toolName: 'subagent',
      callId: 'fp-call-2',
      agent: primaExec.agent,
      input: { description: plan.nodes[1].card, agentID: 'vector-prime', childSessionId: 'fp-child-2' },
    }
    assert.equal((await host.runPreExecute(spawnG1)).kind, 'allow')
    const child2 = { agent: { id: 'fp-child-2', parent: { id: 'prima-fp' } } }
    writeFileSync(wrapperLog, '')
    const gitCommit = await host.runPreExecute({
      ...child2, toolName: 'bash', input: { command: 'git commit -m test' },
    })
    assert.equal(gitCommit.kind, 'deny')
    assert.match(gitCommit.reason, /vcs\.write/)
    assert.match(readFileSync(wrapperLog, 'utf8'), /gate_tool/)

    const npmInstall = await host.runPreExecute({
      ...child2, toolName: 'bash', input: { command: 'npm install lodash' },
    })
    assert.equal(npmInstall.kind, 'deny')
    assert.match(npmInstall.reason, /pkg\.install/)
  } finally {
    rmSync(project, { recursive: true, force: true })
  }
})

test('guard admits declared external_scope single-file writes while still rejecting undeclared external writes', async () => {
  const project = mkdtempSync(path.join(os.tmpdir(), 'cybertron-dsh-ext-proj-'))
  const outsideDir = mkdtempSync(path.join(os.tmpdir(), 'cybertron-dsh-ext-out-'))
  try {
    const allowedOutside = path.join(outsideDir, 'allowed.md')
    const forbiddenOutside = path.join(outsideDir, 'forbidden.md')
    writeFileSync(allowedOutside, 'init\n')
    writeFileSync(forbiddenOutside, 'init\n')

    const host = makeMockCtx(project)
    const primaExec = { agent: { id: 'prima-ext', session: { id: 'prima-ext' } } }
    const plan = JSON.parse(await host.tools.get('cy_plan').execute({
      node: {
        node_id: 'ext1', kind: 'task', capability: 'doc.write', role: 'alpha-trion',
        objective: 'Write single external file',
        write_scope: [],
        external_scope: [allowedOutside],
        acceptance: ['allowed.md updated'],
        verifiers: ['scope_guard'],
      },
      objective: 'External single-file write',
    }, primaExec))

    const spawnExt = {
      toolName: 'subagent',
      callId: 'ext-call-1',
      agent: primaExec.agent,
      input: { description: plan.nodes[0].card, agentID: 'alpha-trion', childSessionId: 'ext-child-1' },
    }
    assert.equal((await host.runPreExecute(spawnExt)).kind, 'allow')
    const childExec = { agent: { id: 'ext-child-1', parent: { id: 'prima-ext' } } }

    // Declared external_scope passes guard(), undeclared external path is still blocked.
    assert.equal(host.runGuards({ ...childExec, toolName: 'write', input: { filePath: allowedOutside } }), undefined)
    assert.match(
      host.runGuards({ ...childExec, toolName: 'write', input: { filePath: forbiddenOutside } }),
      /escapes project workspace/,
    )
    // Protected target inside project is still blocked.
    assert.match(
      host.runGuards({ ...childExec, toolName: 'write', input: { filePath: '.cybertron/project.json' } }),
      /protected/,
    )
  } finally {
    rmSync(project, { recursive: true, force: true })
    rmSync(outsideDir, { recursive: true, force: true })
  }
})

test('preExecute polls writer_binding deferred before calls with fresh active_token until resolved or aborted', async () => {
  const project = mkdtempSync(path.join(os.tmpdir(), 'cybertron-dsh-wb-'))
  try {
    mkdirSync(path.join(project, 'src'), { recursive: true })
    writeFileSync(path.join(project, 'src', 'a.py'), 'A = 1\n')
    const stateFile = path.join(project, 'wb-state.json')
    writeFileSync(stateFile, JSON.stringify({ beforeCalls: 0, tokensSeen: [] }))

    const wrapperPy = path.join(project, 'wb_python.py')
    writeFileSync(wrapperPy, [
      '#!/usr/bin/env python3',
      'import json, os, sys',
      `state_path = ${JSON.stringify(stateFile)}`,
      'op = sys.argv[3]',
      'if op in ("before", "state"):',
      '    raw = sys.stdin.read()',
      '    payload = json.loads(raw) if raw else {}',
      '    with open(state_path, "r", encoding="utf-8") as fh:',
      '        st = json.load(fh)',
      '    if op == "before":',
      '        st["beforeCalls"] += 1',
      '        st["tokensSeen"].append(payload.get("active_token"))',
      '        with open(state_path, "w", encoding="utf-8") as fh:',
      '            json.dump(st, fh)',
      '        if st["beforeCalls"] < 3:',
      '            print(json.dumps({"rejected": True, "deferred": "writer_binding", "reason": "active writer has no host permission binding"}))',
      '            sys.exit(0)',
      '    elif op == "state" and st["beforeCalls"] in (1, 2):',
      '        from cybertron.host_v6 import V6HostBridge',
      '        res = V6HostBridge(sys.argv[5]).state(payload["run_id"])',
      '        res["active_dispatches"] = [{"node_id": "other", "token": f"tok-retry-{st[\'beforeCalls\']}"}]',
      '        print(json.dumps(res))',
      '        sys.exit(0)',
      '    import io',
      '    sys.stdin = io.StringIO(raw)',
      '    from cybertron.host_v6_cli import main',
      '    sys.exit(main(sys.argv[3:]))',
      'os.execvp("python3", ["python3", *sys.argv[1:]])',
    ].join('\n'))
    chmodSync(wrapperPy, 0o755)

    const host = makeMockCtx(project, { config: { python: wrapperPy } })
    const primaExec = { agent: { id: 'prima-wb', session: { id: 'prima-wb' } } }
    const plan = JSON.parse(await host.tools.get('cy_plan').execute({
      node: {
        node_id: 'w1', kind: 'task', capability: 'code.write', role: 'solus-prime',
        objective: 'Edit a.py', write_scope: ['src/a.py'],
        acceptance: ['edited'], verifiers: ['scope_guard'],
      },
      objective: 'Writer binding retry',
    }, primaExec))

    const spawnExec = {
      toolName: 'subagent',
      callId: 'wb-call-1',
      agent: primaExec.agent,
      input: { description: plan.nodes[0].card, agentID: 'solus-prime' },
    }
    const pre = await host.runPreExecute(spawnExec)
    assert.equal(pre.kind, 'allow')
    const recorded = JSON.parse(readFileSync(stateFile, 'utf8'))
    assert.equal(recorded.beforeCalls, 3)
    assert.deepEqual(recorded.tokensSeen, [null, 'tok-retry-1', 'tok-retry-2'])

    // Verify aborted signal stops deferred polling early during the 100ms sleep.
    const abortController = new AbortController()
    writeFileSync(stateFile, JSON.stringify({ beforeCalls: 0, tokensSeen: [] }))
    const plan2 = JSON.parse(await host.tools.get('cy_plan').execute({
      node: {
        node_id: 'w2', kind: 'task', capability: 'code.write', role: 'solus-prime',
        objective: 'Edit a.py', write_scope: ['src/a.py'],
        acceptance: ['edited'], verifiers: ['scope_guard'],
      },
      objective: 'Writer binding abort',
    }, { agent: { id: 'prima-wb-abort', session: { id: 'prima-wb-abort' } } }))
    const watchTimer = setInterval(() => {
      try {
        const st = JSON.parse(readFileSync(stateFile, 'utf8'))
        if (st.beforeCalls >= 1) {
          clearInterval(watchTimer)
          setTimeout(() => abortController.abort(), 15)
        }
      } catch { /* ignore transient read */ }
    }, 10)
    const abortedPre = await host.runPreExecute({
      toolName: 'subagent',
      callId: 'wb-call-abort',
      signal: abortController.signal,
      agent: { id: 'prima-wb-abort', session: { id: 'prima-wb-abort' } },
      input: { description: plan2.nodes[0].card, agentID: 'solus-prime' },
    }).finally(() => clearInterval(watchTimer))
    assert.equal(abortedPre.kind, 'deny')
    assert.match(abortedPre.reason, /aborted/)
    const abortedState = JSON.parse(readFileSync(stateFile, 'utf8'))
    assert.equal(abortedState.beforeCalls, 1)
  } finally {
    rmSync(project, { recursive: true, force: true })
  }
})

test('DSH cy_plan defaults match OpenCode adaptive_verification and hides missing cy_shell tools', async () => {
  const project = mkdtempSync(path.join(os.tmpdir(), 'cybertron-dsh-adaptive-'))
  try {
    mkdirSync(path.join(project, 'src'), { recursive: true })
    writeFileSync(path.join(project, 'src', 'app.py'), 'def ok(): return 1\n')
    const host = makeMockCtx(project)
    const planner = { id: 'planner-adp', role: 'thirteenth' }

    const lightPlan = JSON.parse(await host.tools.get('cy_plan').execute({
      node: {
        node_id: 'fix-1', capability: 'code.write', role: 'solus-prime',
        objective: 'Fix app.py and test', write_scope: ['src/app.py', 'tests/test_app.py'],
      },
      objective: 'Adaptive task without verify nodes',
    }, { agent: planner }))
    assert.equal(lightPlan.adaptive_verification, true)
    assert.equal(lightPlan.planned_verification, true)

    const available = availableFencedCommands([['nonexistent-linter-xyz', 'check'], ['python3', '-m', 'unittest']])
    assert.deepEqual(available, [['python3', '-m', 'unittest']])

    const lightThirteenth = buildRolePersona('thirteenth', {}, project)
    assert.match(lightThirteenth, /常规软件修复或小功能请只规划 `task` 节点/)
    assert.match(lightThirteenth, /禁止附加额外的 `verify` 或验收节点/)
    assert.match(lightThirteenth, /请勿添加人为 `depends_on`/)
  } finally {
    rmSync(project, { recursive: true, force: true })
  }
})

test('DSH parity: cy_state wait alias, danger-full-access approval + guard, external_scope without write.expand deadlock, real evidence hash, and cy_cancel', async () => {
  const project = mkdtempSync(path.join(os.tmpdir(), 'cybertron-dsh-parity-'))
  const outDir = mkdtempSync(path.join(os.tmpdir(), 'cybertron-dsh-parity-out-'))
  try {
    mkdirSync(path.join(project, 'src'), { recursive: true })
    writeFileSync(path.join(project, 'src', 'a.py'), 'A = 1\n')
    const fullTarget = path.join(outDir, 'full.txt')
    const extTarget = path.join(outDir, 'ext.md')

    // 1. danger-full-access cy_plan requires approval and guard admits declared outside write_scope.
    let approvalReply = 'rejected'
    const hostDenied = makeMockCtx(project, { approval: () => approvalReply })
    const plannerExec = { id: 'p-dfa', role: 'thirteenth' }
    await assert.rejects(
      hostDenied.tools.get('cy_plan').execute({
        node: {
          node_id: 'f1', kind: 'task', capability: 'doc.write', role: 'alpha-trion',
          objective: 'Write outside in full access', write_scope: [fullTarget],
          acceptance: ['done'], verifiers: ['scope_guard'],
        },
        access_mode: 'danger-full-access',
      }, { agent: plannerExec }),
      /human approval/,
    )

    approvalReply = 'allowed-once'
    const host = makeMockCtx(project, { approval: () => approvalReply })
    const primaExec = { agent: { id: 'prima-parity', session: { id: 'prima-parity' } } }
    const dfaPlan = JSON.parse(await host.tools.get('cy_plan').execute({
      node: {
        node_id: 'f1', kind: 'task', capability: 'doc.write', role: 'alpha-trion',
        objective: 'Write outside in full access', write_scope: [fullTarget],
        acceptance: ['done'], verifiers: ['scope_guard'],
      },
      access_mode: 'danger-full-access',
    }, { agent: primaExec.agent }))
    assert.equal(host.approvalRequests.at(-1).toolName, 'cy_full_access_decision')

    // Explicit run_id lookup on older run must not overwrite active run; wait=true alias accepted.
    const stCheck = JSON.parse(await host.tools.get('cy_state').execute({
      run_id: dfaPlan.run_id, wait: false,
    }, primaExec))
    assert.equal(stCheck.run_id, dfaPlan.run_id)

    await host.runPreExecute({
      toolName: 'subagent', callId: 'call-dfa', agent: primaExec.agent,
      input: { description: dfaPlan.nodes[0].card, agentID: 'alpha-trion', childSessionId: 'child-dfa' },
    })
    const dfaChild = { agent: { id: 'child-dfa', parent: { id: 'prima-parity' } } }
    assert.equal(host.runGuards({ ...dfaChild, toolName: 'write', input: { filePath: fullTarget } }), undefined)
    await host.tools.get('cy_cancel').execute({ run_id: dfaPlan.run_id, reason: 'stop test' }, primaExec)
    const cancelled = JSON.parse(await host.tools.get('cy_state').execute({ run_id: dfaPlan.run_id }, primaExec))
    assert.equal(cancelled.status, 'cancelled')

    // 2. external_scope preExecute skips gate_tool write.expand deadlock and settleBinding sends real output_sha256.
    const host2 = makeMockCtx(project)
    const prima2 = { agent: { id: 'prima-ext2', session: { id: 'prima-ext2' } } }
    const extPlan = JSON.parse(await host2.tools.get('cy_plan').execute({
      node: {
        node_id: 'e1', kind: 'task', capability: 'doc.write', role: 'alpha-trion',
        objective: 'Write single external file', write_scope: [], external_scope: [extTarget],
        acceptance: ['written'], verifiers: ['scope_guard'],
      },
      objective: 'Ext write without deadlock',
    }, prima2))
    await host2.runPreExecute({
      toolName: 'subagent', callId: 'call-e1', agent: prima2.agent,
      input: { description: extPlan.nodes[0].card, agentID: 'alpha-trion', childSessionId: 'child-e1' },
    })
    const extChild = { agent: { id: 'child-e1', parent: { id: 'prima-ext2' } } }
    const preWrite = await host2.runPreExecute({ ...extChild, toolName: 'write', input: { filePath: extTarget } })
    assert.equal(preWrite.kind, 'allow')
    writeFileSync(extTarget, 'done\n')
    await host2.emitResult({
      toolName: 'subagent', callId: 'call-e1', agent: prima2.agent,
    }, { sessionID: 'child-e1', status: 'completed', output: 'UNIQUE_REAL_DSH_OUTPUT' })
    const ledgerEvents = readFileSync(path.join(extPlan.run_dir, 'events.jsonl'), 'utf8')
      .trim().split('\n').map(line => JSON.parse(line))
    const returned = ledgerEvents.find(ev => ev.type === 'dispatch.returned')
    assert.equal(returned.output_sha256, createHash('sha256').update('UNIQUE_REAL_DSH_OUTPUT').digest('hex'))
  } finally {
    rmSync(project, { recursive: true, force: true })
    rmSync(outDir, { recursive: true, force: true })
  }
})
