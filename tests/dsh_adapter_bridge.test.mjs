import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import test from 'node:test'

import {
  callBridge,
  hostIdOf,
  isProtectedTarget,
  isSensitivePath,
  jsonResult,
  parseNodeCard,
  pythonPathRoots,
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
  'cy_plan', 'cy_state', 'cy_runs', 'cy_resume', 'cy_new_run',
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

test('all 17 registered cy_* tools emit strict DSH-compatible JSON Schemas', () => {
  const registered = []
  const ctx = {
    tools: { register: (tool, opts) => registered.push({ tool, opts }) },
    workingDirectory: { ensure: async () => process.cwd() },
  }
  apply(ctx, { python: process.execPath })
  assert.equal(registered.length, 17)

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
    mkdirSync(path.join(project, 'src'))
    writeFileSync(path.join(project, 'src', 'a.py'), 'A = 1\n')
    writeFileSync(path.join(project, 'src', 'b.py'), 'B = 1\n')
    mkdirSync(path.join(project, '.cybertron', 'knowledge'), { recursive: true })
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
    assert.equal(tools.size, 17)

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
  } finally {
    rmSync(project, { recursive: true, force: true })
  }
})
