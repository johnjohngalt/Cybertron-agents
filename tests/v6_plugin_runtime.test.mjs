import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { registerHooks } from 'node:module';
import test from 'node:test';

registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier === '@opencode/plugin') {
      return { url: 'data:text/javascript,export const Plugin={define:value=>value}', shortCircuit: true };
    }
    return nextResolve(specifier, context);
  },
});

const plugin = (await import('../cybertron/v6_plugin/cybertron.js')).default;

// Nested sandboxes deny sandbox_apply, so probe instead of trusting the binary path.
const sandboxAvailable = existsSync('/usr/bin/sandbox-exec') &&
  spawnSync('/usr/bin/sandbox-exec', ['-p', '(version 1)(allow default)', '/usr/bin/true'],
    { stdio: 'ignore' }).status === 0;

test('plugin registers native hooks and rejects invalid dispatch visibly', async () => {
  const project = mkdtempSync(path.join(tmpdir(), 'cybertron-plugin-test-'));
  mkdirSync(path.join(project, '.cybertron'));
  writeFileSync(path.join(project, '.cybertron', 'project.json'),
    JSON.stringify({ governance_mode: 'strict' }));
  writeFileSync(path.join(project, '.cybertron', 'models.json'),
    JSON.stringify({ schema_version: 1, agents: { prima: 'vendor/test' } }));
  const storage = new Map();
  const tools = new Map();
  const toolHooks = new Map();
  const sessionHooks = new Map();
  const sessionUpdates = [];
  const approvals = [];
  let approved = false;
  const ctx = {
    location: { project: { canonical: project } },
    storage: { get: async key => storage.get(key), set: async (key, value) => storage.set(key, value),
      remove: async key => storage.delete(key) },
    permission: { assert: async request => {
      approvals.push(request);
      if (!approved) throw new Error('human denied');
    } },
    session: {
      hook: async (name, fn) => sessionHooks.set(name, fn),
      get: async ({ sessionID }) => sessionID === 'child-1'
        ? { agent: 'alpha-trion', parentID: 'parent',
            permissions: sessionUpdates.at(-1)?.permissions.map(({ action, resource, effect }) =>
              ({ effect, resource, action })) }
        : sessionID === 'shell-child'
          ? { agent: 'solus-prime', parentID: 'parent', permissions: sessionUpdates.at(-1)?.permissions }
        : sessionID === 'preplan-child'
          ? { agent: 'thirteenth', parentID: 'preplan-parent' }
        : sessionID === 'direct-solus'
          ? { agent: 'solus-prime' }
          : { agent: 'prima' },
      update: async value => sessionUpdates.push(value),
      switchModel: async () => undefined,
      wait: async () => undefined,
    },
    tool: {
      transform: async fn => fn({ add: tool => tools.set(tool.name, tool) }),
      hook: async (name, fn) => toolHooks.set(name, fn),
    },
  };
  await plugin.setup(ctx);
  // Pre-plan: prima may dispatch thirteenth before any run exists.
  await toolHooks.get('execute.before')({ tool: 'subagent', sessionID: 'preplan-parent',
    callID: 'plan-call', input: { description: 'Clarify intent and plan', agentID: 'thirteenth' } });
  const preplanTools = { cy_plan: {}, cy_templates: {}, question: {}, cy_state: {},
    cy_ask: {}, cy_metrics: {}, cy_check: {}, cy_review_reject: {}, subagent: {} };
  const preplanContext = { agent: 'thirteenth', sessionID: 'preplan-child',
    tools: preplanTools, system: [], model: { providerID: 'vendor', id: 'test' } };
  await sessionHooks.get('context')(preplanContext);
  assert.ok(preplanTools.cy_plan);
  assert.ok(preplanTools.question);
  assert.ok(preplanTools.cy_templates);
  assert.equal(preplanTools.subagent, undefined);
  const preplan = JSON.parse((await tools.get('cy_plan').execute({
    template: { type: 'read_only_scan', objective: 'Pre-plan handoff test' },
  }, { agent: 'thirteenth', sessionID: 'preplan-child' })).content);
  assert.equal(preplan.access_mode, 'read-only');
  const preplanAdopted = JSON.parse((await tools.get('cy_state').execute({},
    { agent: 'prima', sessionID: 'preplan-parent' })).content);
  assert.equal(preplanAdopted.run_id, preplan.run_id);
  assert.equal(preplanAdopted.handoff.next_agent, 'prima');
  const discovered = JSON.parse((await tools.get('cy_runs').execute({},
    { agent: 'prima', sessionID: 'resume-parent' })).content);
  assert.ok(discovered.runs.some(item => item.run_id === preplan.run_id));
  const resumed = JSON.parse((await tools.get('cy_resume').execute({ run_id: preplan.run_id },
    { agent: 'prima', sessionID: 'resume-parent' })).content);
  assert.equal(resumed.run_id, preplan.run_id);
  assert.equal(storage.get('run/resume-parent'), preplan.run_id);
  const directContext = { agent: 'solus-prime', sessionID: 'direct-solus',
    tools: { read: {}, edit: {}, cy_shell: {} }, system: [] };
  await sessionHooks.get('context')(directContext);
  assert.deepEqual(Object.keys(directContext.tools), []);
  assert.ok(directContext.system.some(item => /不支持直接调用/.test(item.text)));
  await assert.rejects(toolHooks.get('execute.before')({ tool: 'edit', agent: 'solus-prime',
    sessionID: 'direct-solus', input: { path: 'src/a.py' } }), /without a Prima dispatch/);
  await assert.rejects(toolHooks.get('execute.before')({ tool: 'shell', agent: 'nexus-prime',
    sessionID: 'direct-solus', input: { command: 'openocd -f board.cfg' } }), /without a Prima dispatch/);
  await assert.rejects(toolHooks.get('execute.before')({ tool: 'read', agent: 'onyx-prime',
    sessionID: 'direct-solus', input: { path: 'README.md' } }), /without a Prima dispatch/);

  for (const sid of ['bound-shell-child', 'bound-shell-child-2', 'bound-shell-child-3', 'bound-shell-child-4']) {
    storage.set(`child/${sid}`, {
      run_id: preplan.run_id, call_id: 'shell-policy-call', node_id: 'n-shell',
      write_scope: [], external_scope: [], access_mode: 'workspace-write',
      parent_session_id: 'parent',
    });
  }
  const shell = async event => toolHooks.get('execute.before')(event);
  await shell({ tool: 'shell', agent: 'vector-prime', sessionID: 'bound-shell-child',
    input: { command: 'git show HEAD' } });
  await assert.rejects(shell({ tool: 'shell', agent: 'vector-prime', sessionID: 'bound-shell-child',
    input: { command: 'git push' } }), /not allow-listed/);
  await assert.rejects(shell({ tool: 'shell', agent: 'vector-prime', sessionID: 'bound-shell-child',
    input: { command: "sh -c 'rm -rf /'" } }), /dangerous command/);
  await assert.rejects(shell({ tool: 'shell', agent: 'micronus-prime', sessionID: 'bound-shell-child-2',
    input: { command: 'make all' } }), /not allow-listed/);
  await shell({ tool: 'shell', agent: 'nexus-prime', sessionID: 'bound-shell-child-2',
    input: { command: 'openocd -f board.cfg' } });
  await assert.rejects(shell({ tool: 'shell', agent: 'prima', sessionID: 'parent',
    input: { command: 'git status' } }), /no shell allow-list/);
  await assert.rejects(shell({ tool: 'read', agent: 'solus-prime', sessionID: 'bound-shell-child-3',
    input: { path: '.env' } }), /cannot read sensitive path/);
  await assert.rejects(shell({ tool: 'glob', agent: 'solus-prime', sessionID: 'bound-shell-child-3',
    input: { pattern: '.env*' } }), /cannot read sensitive path/);
  await assert.rejects(shell({ tool: 'grep', agent: 'alchemist', sessionID: 'bound-shell-child-4',
    input: { path: '.ssh/id_rsa', pattern: 'KEY' } }), /cannot read sensitive path/);
  await assert.rejects(shell({ tool: 'read', agent: 'thirteenth', sessionID: 'preplan-child',
    input: { path: '.env' } }), /cannot read sensitive path/);
  await assert.rejects(shell({ tool: 'edit', agent: 'solus-prime', sessionID: 'bound-shell-child-4',
    input: { path: '.cybertron/project.json' } }), /protected/);
  assert.deepEqual([...tools.keys()], ['cy_plan', 'cy_state', 'cy_runs', 'cy_resume',
    'cy_ask', 'cy_cancel', 'cy_new_run', 'cy_escalate',
    'cy_templates', 'cy_capabilities', 'cy_metrics', 'cy_shell', 'cy_check', 'cy_worktree_merge', 'cy_milestone', 'cy_verify', 'cy_delete', 'cy_review_reject']);
  await assert.rejects(tools.get('cy_milestone').execute({ action: 'list' },
    { agent: 'solus-prime', sessionID: 'bound-shell-child' }), /Only prima and thirteenth/);
  const milestones = JSON.parse((await tools.get('cy_milestone').execute({ action: 'list' },
    { agent: 'prima', sessionID: 'parent' })).content);
  assert.deepEqual(milestones.milestones, []);
  assert.deepEqual(tools.get('cy_plan').input.properties.nodes.items.properties.kind.enum,
    ['task', 'review', 'verify']);
  assert.deepEqual(tools.get('cy_plan').input.properties.node.properties.kind.enum,
    ['task', 'review', 'verify']);
  assert.ok(toolHooks.has('execute.before'));
  assert.ok(toolHooks.has('execute.after'));
  await assert.rejects(sessionHooks.get('context')({ agent: 'prima', tools: {}, system: [],
    model: { providerID: 'vendor', id: 'test' } }), /Native subagent tool is unavailable/);
  const context = { agent: 'prima', tools: { subagent: {}, cy_check: {} }, system: [],
    model: { providerID: 'vendor', id: 'test' } };
  await sessionHooks.get('context')(context);
  assert.equal(context.tools.cy_check, undefined);
  const mismatched = { agent: 'prima', tools: { subagent: {} }, system: [],
    model: { providerID: 'vendor', id: 'user-picked' } };
  await sessionHooks.get('context')(mismatched);
  const mismatchNote = mismatched.system.find(item => /differs from the configured Prima default/.test(item.text));
  assert.ok(mismatchNote);
  assert.match(mismatchNote.text, /user-picked/);
  assert.equal(context.tools.cy_plan, undefined);
  assert.match(context.system[0].text, /cy_state first/);
  assert.match(context.system[0].text, /cy_runs and cy_resume/);
  mkdirSync(path.join(project, '.cybertron', 'knowledge'), { recursive: true });
  writeFileSync(path.join(project, '.cybertron', 'knowledge', 'index.md'),
    '# Repo Map\n- packages/api: REST gateway\n');
  const planner = { agent: 'thirteenth', sessionID: 'planner',
    tools: { cy_plan: {}, cy_state: {}, cy_templates: {}, question: {}, subagent: {},
      cy_ask: {}, cy_metrics: {}, cy_check: {}, cy_review_reject: {} },
    system: [], model: { providerID: 'vendor', id: 'test' } };
  await sessionHooks.get('context')(planner);
  assert.ok(planner.tools.cy_plan);
  assert.ok(planner.tools.question);
  assert.equal(planner.tools.subagent, undefined);
  assert.ok(planner.system.some(item => /cross-run architecture memory/i.test(item.text) && /Repo Map/.test(item.text)));
  assert.match(planner.system[0].text, /submit clear requests directly/);
  const plannerPlan = JSON.parse((await tools.get('cy_plan').execute({
    template: { type: 'read_only_scan', objective: 'Planner handoff test' },
  }, { agent: 'thirteenth', sessionID: 'planner' })).content);
  assert.equal(plannerPlan.access_mode, 'read-only');
  await assert.rejects(tools.get('cy_state').execute({ wait: true },
    { agent: 'thirteenth', sessionID: 'planner' }), /prima owns wait/);
  const adopted = JSON.parse((await tools.get('cy_state').execute(
    {}, { agent: 'prima', sessionID: 'planner' })).content);
  assert.equal(adopted.run_id, plannerPlan.run_id);
  assert.deepEqual(tools.get('cy_plan').input.properties.template.properties.type.enum,
    ['bug_fix', 'read_only_scan']);
  await sessionHooks.get('prompt')({ sessionID: 'read-only-parent',
    prompt: { text: '请先准备一个只读检查计划，不要修改文件，先问我是否同意。' } });
  await assert.rejects(tools.get('cy_plan').execute({ node: {
    node_id: 'bad', kind: 'task', capability: 'doc.write', role: 'alpha-trion',
    objective: 'Write a report', write_scope: ['docs/report.md'],
    acceptance: ['report exists'], verifiers: ['scope_guard'],
  } }, { agent: 'thirteenth', sessionID: 'read-only-parent' }), /read-only/);
  const readonlyPlan = JSON.parse((await tools.get('cy_plan').execute({
    template: { type: 'read_only_scan', objective: 'Inspect the temporary directory layout' },
  }, { agent: 'thirteenth', sessionID: 'read-only-parent' })).content);
  assert.deepEqual(readonlyPlan.write_scope, []);
  assert.equal(readonlyPlan.access_mode, 'read-only');
  await sessionHooks.get('prompt')({ sessionID: 'full-parent',
    prompt: { text: '把 hello.c 写到桌面，允许项目外写入，使用完全权限。' } });
  const fullInput = {
    node: { node_id: 'hello', kind: 'task', capability: 'code.write', role: 'solus-prime',
      objective: 'Write hello.c to the Desktop', write_scope: ['Desktop/hello.c'],
      acceptance: ['hello.c exists'], verifiers: ['scope_guard'] },
  };
  await sessionHooks.get('prompt')({ sessionID: 'no-full-access',
    prompt: { text: '只写一个文件，不要使用完全权限。' } });
  const priorApprovals = approvals.length;
  await assert.rejects(tools.get('cy_plan').execute({ ...fullInput, access_mode: 'danger-full-access' },
    { agent: 'thirteenth', sessionID: 'no-full-access' }), /explicit request/);
  assert.equal(approvals.length, priorApprovals);
  await assert.rejects(tools.get('cy_plan').execute(fullInput,
    { agent: 'thirteenth', sessionID: 'full-parent' }), /human denied/);
  assert.equal(approvals.at(-1).action, 'cy_full_access_decision');
  approved = true;
  const fullPlan = JSON.parse((await tools.get('cy_plan').execute(fullInput,
    { agent: 'thirteenth', sessionID: 'full-parent' })).content);
  assert.equal(fullPlan.access_mode, 'danger-full-access');
  assert.match(readFileSync(fullPlan.events_path, 'utf8'), /approval.granted/);
  approved = false;
  await sessionHooks.get('prompt')({ sessionID: 'narrow-parent',
    prompt: { text: '帮我在桌面写一个 md 文件，只写这个文件，不要修改任何其他文件。' } });
  const approvalsBeforeNarrow = approvals.length;
  const narrowPlan = JSON.parse((await tools.get('cy_plan').execute({
    node: { node_id: 'note', kind: 'task', capability: 'doc.write', role: 'alpha-trion',
      objective: 'Write one requested file outside the project', write_scope: [],
      external_scope: [path.resolve(project, '..', 'requested-note.md')],
      acceptance: ['note exists'], verifiers: ['scope_guard'] },
  }, { agent: 'thirteenth', sessionID: 'narrow-parent' })).content);
  assert.equal(narrowPlan.access_mode, 'workspace-write');
  assert.equal(approvals.length, approvalsBeforeNarrow);
  assert.equal(readonlyPlan.nodes[0].role, 'onyx-prime');
  assert.equal(readonlyPlan.nodes[0].card, '[scan] scan.static | (read only)');
  const plan = JSON.parse((await tools.get('cy_plan').execute({ node: {
    node_id: 'n1', kind: 'task', capability: 'doc.write', role: 'alpha-trion',
    objective: 'Write notes.md', write_scope: ['notes.md'],
    acceptance: ['notes.md exists'], verifiers: ['scope_guard'],
  } }, { agent: 'thirteenth', sessionID: 'parent' })).content);
  assert.equal(plan.review_current, true);
  assert.equal(plan.adaptive_verification, true);
  assert.equal(tools.has('cy_plan_review'), false);
  await assert.rejects(tools.get('cy_plan').execute({},
    { agent: 'prima', sessionID: 'parent' }), /Only thirteenth/);
  await assert.rejects(tools.get('cy_ask').execute({ question: 'Confirm notes.md?' },
    { agent: 'prima', sessionID: 'parent', messageID: 'message-1', id: 'tool-1' }), /human denied/);
  assert.equal(readFileSync(JSON.parse((await tools.get('cy_state').execute({},
    { agent: 'prima', sessionID: 'parent' })).content).events_path, 'utf8').includes('human.requested'), false);
  approved = true;
  await tools.get('cy_ask').execute({ question: 'Confirm notes.md?' },
    { agent: 'prima', sessionID: 'parent', messageID: 'message-1', id: 'tool-1' });
  assert.equal(approvals.at(-1).action, 'cy_ask_decision');
  assert.deepEqual(approvals.at(-1).resources, ['Confirm notes.md?']);
  const approvedLog = readFileSync(JSON.parse((await tools.get('cy_state').execute({},
    { agent: 'prima', sessionID: 'parent' })).content).events_path, 'utf8');
  assert.match(approvedLog, /human.requested/);
  assert.match(approvedLog, /approval.granted/);
  const readonlyAsked = JSON.parse((await tools.get('cy_ask').execute({
    question: 'May I start the read-only scan?'
  }, { agent: 'prima', sessionID: 'read-only-parent', messageID: 'message-2', id: 'tool-2' })).content);
  assert.equal(readonlyAsked.run_id, readonlyPlan.run_id);
  assert.equal(readonlyAsked.status, 'ready');
  assert.match(readFileSync(readonlyAsked.events_path, 'utf8'), /human.requested/);
  await toolHooks.get('execute.after')({ tool: 'question', sessionID: 'parent', agent: 'prima',
    callID: 'question-1', status: 'completed',
    input: { questions: [{ header: 'Parser', question: 'Which parser?' }] },
    result: { metadata: { answers: [['native']] } } });
  const questionState = JSON.parse((await tools.get('cy_state').execute({},
    { agent: 'prima', sessionID: 'parent' })).content);
  const questionLog = readFileSync(questionState.events_path, 'utf8');
  assert.match(questionLog, /human.answered/);
  assert.match(questionLog, /native/);
  await assert.rejects(toolHooks.get('execute.before')({ tool: 'subagent', sessionID: 'parent',
    callID: 'bad-call', input: { description: 'bad card', agentID: 'alpha-trion' } }),
    /node card/);
  const event = { tool: 'subagent', sessionID: 'parent', callID: 'call-1',
    input: { description: plan.card, agentID: 'alpha-trion' } };
  await toolHooks.get('execute.before')(event);
  const activeDispatch = storage.get('dispatch/call-1');
  // A parallel rejection may have read the previous call's token before this
  // dispatch stored its own. It cannot replace a call-specific receipt.
  storage.set(`token/${plan.run_id}`, 'stale-run-token');
  await assert.rejects(toolHooks.get('execute.before')({ ...event, callID: 'call-2' }),
    /not ready/);
  assert.deepEqual(storage.get('dispatch/call-1'), activeDispatch);
  await toolHooks.get('execute.after')({ ...event, status: 'completed',
    result: { metadata: { sessionID: 'child-1' } } });
  await sessionHooks.get('context')({ agent: 'alpha-trion', sessionID: 'child-1',
    tools: {}, system: [], model: { providerID: 'vendor', id: 'test' } });
  assert.deepEqual(sessionUpdates[0].permissions.filter(rule => rule.action === 'edit'), [
    { action: 'edit', resource: '*', effect: 'deny' },
    { action: 'edit', resource: 'notes.md', effect: 'allow' },
  ]);
  assert.equal(JSON.parse((await tools.get('cy_state').execute({},
    { agent: 'prima', sessionID: 'parent' })).content).status, 'running');

  let releaseWait;
  let resolveStarted;
  const waitStarted = new Promise(resolve => { resolveStarted = resolve; });
  ctx.session.wait = ({ sessionID }) => new Promise(resolve => {
    releaseWait = resolve;
    resolveStarted(sessionID);
  });
  const timeout = new AbortController();
  const waiting = assert.rejects(tools.get('cy_state').execute({ wait: true },
    { agent: 'prima', sessionID: 'parent', signal: timeout.signal }), /test wait timeout/);
  assert.equal(await waitStarted, 'child-1');
  timeout.abort(new DOMException('test wait timeout', 'TimeoutError'));
  await waiting;
  releaseWait();
  ctx.session.wait = async () => undefined;
  const checkpoint = JSON.parse((await tools.get('cy_state').execute({},
    { agent: 'prima', sessionID: 'parent' })).content);
  assert.equal(checkpoint.last_interruption.call_id, 'call-1');
  assert.equal(checkpoint.last_interruption.reason, 'TimeoutError');
  assert.equal(checkpoint.run_id, plan.run_id);
  assert.equal(checkpoint.status, 'running');

  writeFileSync(path.join(project, 'notes.md'), 'done');
  const settled = JSON.parse((await tools.get('cy_state').execute({ wait: true },
    { agent: 'prima', sessionID: 'parent' })).content);
  assert.equal(settled.status, 'completed');
  const eventLog = readFileSync(settled.events_path, 'utf8');
  assert.match(eventLog, /plan.op.rejected/);
  assert.match(eventLog, /node.completed/);
  await assert.rejects(tools.get('cy_check').execute({ target: 'build' },
    { agent: 'prima', sessionID: 'parent' }), /cannot run cy_check/);
  await assert.rejects(tools.get('cy_review_reject').execute({
    affected_node_id: 'n1', diagnostic: 'finding',
  }, { agent: 'prima', sessionID: 'parent' }), /Only the L2 reviewer/);
  await assert.rejects(tools.get('cy_check').execute({ target: 'test' },
    { agent: 'nexus-prime', sessionID: 'child-1' }), /cannot run cy_check target test/);
  await assert.rejects(tools.get('cy_check').execute({ target: 'build' },
    { agent: 'nexus-prime', sessionID: 'child-1' }), /bound native verification child/);
  const child = storage.get('child/child-1');
  storage.set('child/child-1', { ...child, kind: 'review', planned_verification: true });
  const review = { agent: 'micronus-prime', sessionID: 'child-1',
    tools: { read: {}, cy_check: {}, shell: {} }, system: [] };
  await sessionHooks.get('context')(review);
  assert.deepEqual(Object.keys(review.tools), ['read']);
  assert.ok(review.system.some(item => /existing fixed-check receipts/.test(item.text)));

  // A second run uses the same host hooks and needs only its implementation child.
  writeFileSync(path.join(project, 'pyproject.toml'), '[project]\nname = "fixture"\n');
  mkdirSync(path.join(project, 'tests'));
  writeFileSync(path.join(project, 'tests', 'test_notes.py'),
    'import unittest\nfrom pathlib import Path\nclass Notes(unittest.TestCase):\n'
    + '    def test_contents(self): self.assertEqual(Path("notes.md").read_text(), "updated notes")\n');
  const checked = JSON.parse((await tools.get('cy_plan').execute({ node: {
    node_id: 'n2', kind: 'task', capability: 'doc.write', role: 'alpha-trion',
    objective: 'Write notes.md and run the declared test',
    write_scope: ['notes.md'], acceptance: ['notes.md exists'],
    verifiers: ['scope_guard', 'test'], satisfies: ['recorded'],
  }, intent: { goal: 'Verify notes', confirmed: false, done: [
    { id: 'recorded', criterion: 'The fixed test passes', evidence: 'test' },
  ] } }, { agent: 'thirteenth', sessionID: 'parent' })).content);
  storage.delete('bound/child-1');
  const checkedDispatch = { ...event, callID: 'check-implementation',
    input: { ...event.input, description: checked.card } };
  await toolHooks.get('execute.before')(checkedDispatch);
  await toolHooks.get('execute.after')({ ...checkedDispatch, status: 'completed',
    result: { metadata: { sessionID: 'child-1' } } });
  await sessionHooks.get('context')({ agent: 'alpha-trion', sessionID: 'child-1',
    tools: {}, system: [], model: { providerID: 'vendor', id: 'test' } });
  writeFileSync(path.join(project, 'notes.md'), 'updated notes');
  const result = JSON.parse((await tools.get('cy_state').execute({ wait: true },
    { agent: 'prima', sessionID: 'parent' })).content);
  const inlineReceipt = readFileSync(result.events_path, 'utf8').trim().split('\n')
    .map(line => JSON.parse(line)).find(item => item.type === 'gate.check');
  const checkPassed = inlineReceipt.status === 'pass';
  assert.equal(result.status, checkPassed ? 'completed' : 'blocked');
  assert.equal(result.nodes.length, 1);
  assert.equal(result.intent_coverage[0].satisfied, checkPassed);
  assert.equal(inlineReceipt.inline, true);
  assert.equal(inlineReceipt.node_id, 'n2');
  if (checkPassed) assert.equal(inlineReceipt.receipt.exit, 0);

  await assert.rejects(tools.get('cy_shell').execute({ commands: [['make']] },
    { agent: 'solus-prime', sessionID: 'shell-child' }), /verified project child/);
  await assert.rejects(shell({ tool: 'shell', agent: 'solus-prime', sessionID: 'shell-child',
    input: { command: 'make all' } }), /without a Prima dispatch/);
  await assert.rejects(shell({ tool: 'shell', agent: 'solus-prime', sessionID: 'bound-shell-child',
    input: { command: 'make all' } }), /use cy_shell/);
  if (sandboxAvailable) {
    mkdirSync(path.join(project, 'src'));
    writeFileSync(path.join(project, 'Makefile'), 'all:\n\tprintf ok > build/result.txt\n');
    const shellPlan = JSON.parse((await tools.get('cy_plan').execute({ node: {
      node_id: 'shell-code', kind: 'task', capability: 'code.write', role: 'solus-prime',
      objective: 'Check the build in a scratch workspace',
      write_scope: ['src/main.py'], acceptance: ['Make exits successfully'],
      verifiers: ['scope_guard'],
    } }, { agent: 'thirteenth', sessionID: 'parent' })).content);
    const shellDispatch = { ...event, callID: 'shell-build',
      input: { description: shellPlan.card, agentID: 'solus-prime' } };
    await toolHooks.get('execute.before')(shellDispatch);
    await toolHooks.get('execute.after')({ ...shellDispatch, status: 'completed',
      result: { metadata: { sessionID: 'shell-child' } } });
    const shellContext = { agent: 'solus-prime', sessionID: 'shell-child',
      tools: { cy_shell: {}, shell: {}, bash: {} }, system: [] };
    await sessionHooks.get('context')(shellContext);
    assert.deepEqual(Object.keys(shellContext.tools), ['cy_shell']);
    await assert.rejects(tools.get('cy_shell').execute({ commands: [['make']] },
      { agent: 'alchemist', sessionID: 'shell-child' }), /node and role/);
    approved = false;
    await assert.rejects(tools.get('cy_shell').execute({ commands: [['make']] },
      { agent: 'solus-prime', sessionID: 'shell-child' }), /human denied/);
    approved = true;
    const shellReceipt = JSON.parse((await tools.get('cy_shell').execute({ commands: [['make']] },
      { agent: 'solus-prime', sessionID: 'shell-child', messageID: 'build', id: 'cmd' })).content);
    assert.equal(approvals.at(-1).action, 'cy_shell');
    assert.equal(shellReceipt.status, 'pass', JSON.stringify(shellReceipt));
    assert.equal(shellReceipt.receipts[0].exit, 0);
    assert.equal(existsSync(path.join(project, 'build')), false);
    const receiptEvent = readFileSync(shellPlan.events_path, 'utf8').trim().split('\n')
      .map(line => JSON.parse(line)).find(entry => entry.type === 'shell.executed');
    assert.equal(receiptEvent.call_id, 'shell-build');
    assert.equal(receiptEvent.receipts[0].sha256, shellReceipt.receipts[0].sha256);
    assert.equal(receiptEvent.source_intact, true);
  }
});

test('plugin handles git worktree parallel isolation and MR/PR approval card', async () => {
  const project = mkdtempSync(path.join(tmpdir(), 'cybertron-wt-plugin-'));
  const git = (...args) => spawnSync('git', args, { cwd: project, encoding: 'utf8' });
  assert.equal(git('init').status, 0);
  assert.equal(git('config', 'user.name', 'Tester').status, 0);
  assert.equal(git('config', 'user.email', 'tester@example.com').status, 0);
  mkdirSync(path.join(project, '.cybertron'));
  writeFileSync(path.join(project, '.cybertron', 'project.json'),
    JSON.stringify({ governance_mode: 'strict' }));
  mkdirSync(path.join(project, 'src'));
  writeFileSync(path.join(project, 'src', 'a.py'), 'A = 1\n');
  writeFileSync(path.join(project, 'src', 'b.py'), 'B = 1\n');
  assert.equal(git('add', '.').status, 0);
  assert.equal(git('commit', '-m', 'init').status, 0);

  const storage = new Map();
  const tools = new Map();
  const toolHooks = new Map();
  const sessionHooks = new Map();
  const approvals = [];
  let approveMerge = true;
  const ctx = {
    location: { project: { canonical: project } },
    storage: { get: async k => storage.get(k), set: async (k, v) => storage.set(k, v), remove: async k => storage.delete(k) },
    permission: { assert: async req => { approvals.push(req); if (!approveMerge) throw new Error('declined'); } },
    session: {
      hook: async (n, fn) => sessionHooks.set(n, fn),
      get: async ({ sessionID }) => sessionID.startsWith('child-')
        ? { agent: 'solus-prime', parentID: 'parent', permissions: storage.get(`perms/${sessionID}`) }
        : sessionID === 'planner' ? { agent: 'thirteenth', parentID: 'parent' } : { agent: 'prima' },
      update: async ({ sessionID, permissions }) => storage.set(`perms/${sessionID}`, permissions),
      switchModel: async () => undefined,
      wait: async () => undefined,
    },
    tool: {
      transform: async fn => fn({ add: tool => tools.set(tool.name, tool) }),
      hook: async (n, fn) => toolHooks.set(n, fn),
    },
  };
  await plugin.setup(ctx);
  await toolHooks.get('execute.before')({ tool: 'subagent', sessionID: 'parent', callID: 'p-1',
    input: { description: 'plan', agentID: 'thirteenth' } });
  await toolHooks.get('execute.after')({ tool: 'subagent', sessionID: 'parent', callID: 'p-1',
    status: 'completed', input: { description: 'plan', agentID: 'thirteenth' },
    result: { metadata: { sessionID: 'planner' } } });
  const plan = JSON.parse((await tools.get('cy_plan').execute({
    nodes: [
      { node_id: 'w1', kind: 'task', capability: 'code.write', role: 'solus-prime',
        objective: 'Edit a.py', write_scope: ['src/a.py'], acceptance: ['a updated'], verifiers: ['scope_guard'] },
      { node_id: 'w2', kind: 'task', capability: 'code.write', role: 'solus-prime',
        objective: 'Edit b.py', write_scope: ['src/b.py'], acceptance: ['b updated'], verifiers: ['scope_guard'] },
    ],
  }, { agent: 'thirteenth', sessionID: 'planner' })).content);
  await tools.get('cy_state').execute({ wait: true }, { agent: 'prima', sessionID: 'parent' });

  for (const [idx, node] of plan.nodes.entries()) {
    const callID = `c-${idx}`;
    const childID = `child-${idx}`;
    await toolHooks.get('execute.before')({ tool: 'subagent', sessionID: 'parent', callID,
      input: { description: node.card, agentID: 'solus-prime' } });
    await toolHooks.get('execute.after')({ tool: 'subagent', sessionID: 'parent', callID, status: 'completed',
      result: { metadata: { sessionID: childID } } });
    const childCtx = { agent: 'solus-prime', sessionID: childID, tools: {}, system: [] };
    await sessionHooks.get('context')(childCtx);
    const binding = storage.get(`child/${childID}`);
    assert.ok(binding.worktree_path);
    const editEvent = { tool: 'edit', agent: 'solus-prime', sessionID: childID,
      input: { path: node.write_scope[0] } };
    await toolHooks.get('execute.before')(editEvent);
    assert.ok(editEvent.input.path.startsWith(binding.worktree_path));
    writeFileSync(editEvent.input.path, `${node.node_id} = 2\n`);
  }
  const settled = JSON.parse((await tools.get('cy_state').execute({ wait: true },
    { agent: 'prima', sessionID: 'parent' })).content);
  assert.equal(settled.pending_merges.length, 2);

  approveMerge = true;
  const merged = JSON.parse((await tools.get('cy_worktree_merge').execute({ node_id: 'w1' },
    { agent: 'prima', sessionID: 'parent', messageID: 'm1', id: 't1' })).content);
  assert.equal(approvals.at(-1).action, 'cy_worktree_merge_decision');
  assert.equal(merged.merge_result.status, 'merged');
  assert.equal(readFileSync(path.join(project, 'src', 'a.py'), 'utf8'), 'w1 = 2\n');

  approveMerge = false;
  const kept = JSON.parse((await tools.get('cy_worktree_merge').execute({ node_id: 'w2' },
    { agent: 'prima', sessionID: 'parent', messageID: 'm2', id: 't2' })).content);
  assert.equal(kept.merge_result.status, 'branch_preserved');
  assert.equal(readFileSync(path.join(project, 'src', 'b.py'), 'utf8'), 'B = 1\n');
  assert.equal(kept.pending_merges.length, 0);
  assert.equal(kept.preserved_branches.length, 1);
  assert.equal(kept.preserved_branches[0].node_id, 'w2');
});

test('plugin gates nexus-prime pkg.install shell execution until cy_escalate and cy_ask approve', async () => {
  const project = mkdtempSync(path.join(tmpdir(), 'cybertron-pkg-plugin-'));
  const storage = new Map();
  const tools = new Map();
  const toolHooks = new Map();
  const sessionHooks = new Map();
  const approvals = [];
  const ctx = {
    location: { project: { canonical: project } },
    storage: { get: async k => storage.get(k), set: async (k, v) => storage.set(k, v), remove: async k => storage.delete(k) },
    permission: { assert: async req => { approvals.push(req); } },
    session: {
      hook: async (n, fn) => sessionHooks.set(n, fn),
      get: async ({ sessionID }) => sessionID.startsWith('nexus-child')
        ? { agent: 'nexus-prime', parentID: 'parent', permissions: storage.get(`perms/${sessionID}`) }
        : sessionID === 'planner' ? { agent: 'thirteenth', parentID: 'parent' } : { agent: 'prima' },
      update: async ({ sessionID, permissions }) => storage.set(`perms/${sessionID}`, permissions),
      switchModel: async () => undefined,
      wait: async () => undefined,
    },
    tool: {
      transform: async fn => fn({ add: tool => tools.set(tool.name, tool) }),
      hook: async (n, fn) => toolHooks.set(n, fn),
    },
  };
  await plugin.setup(ctx);
  await toolHooks.get('execute.before')({ tool: 'subagent', sessionID: 'parent', callID: 'p-1',
    input: { description: 'plan pkg', agentID: 'thirteenth' } });
  await toolHooks.get('execute.after')({ tool: 'subagent', sessionID: 'parent', callID: 'p-1',
    status: 'completed', input: { description: 'plan pkg', agentID: 'thirteenth' },
    result: { metadata: { sessionID: 'planner' } } });
  const plan = JSON.parse((await tools.get('cy_plan').execute({
    node: {
      node_id: 'deps', kind: 'task', capability: 'build.config', role: 'nexus-prime',
      objective: 'Install zod in package.json', write_scope: ['package.json'],
      acceptance: ['dependency installed'], verifiers: ['scope_guard'],
    },
  }, { agent: 'thirteenth', sessionID: 'planner' })).content);
  await tools.get('cy_state').execute({ wait: true }, { agent: 'prima', sessionID: 'parent' });
  const node = plan.nodes[0];
  await toolHooks.get('execute.before')({ tool: 'subagent', sessionID: 'parent', callID: 'c-deps',
    input: { description: node.card, agentID: 'nexus-prime' } });
  await toolHooks.get('execute.after')({ tool: 'subagent', sessionID: 'parent', callID: 'c-deps',
    status: 'completed', result: { metadata: { sessionID: 'nexus-child' } } });

  // First dispatch: child attempts `npm install zod` without a grant and hits gate_tool.
  const binding = storage.get('child/nexus-child');
  storage.set('child/nexus-child', { ...binding, requires: ['pkg.install'] });
  const childCtx = { agent: 'nexus-prime', sessionID: 'nexus-child', tools: { shell: {}, bash: {}, edit: {} }, system: [] };
  await sessionHooks.get('context')(childCtx);
  assert.ok(childCtx.tools.shell, 'nexus-prime keeps shell for gated pkg.install');
  assert.equal(childCtx.tools.bash, undefined);

  await assert.rejects(toolHooks.get('execute.before')({
    tool: 'shell', agent: 'nexus-prime', sessionID: 'nexus-child',
    input: { command: 'npm install zod' },
  }), /grant required \(pkg\.install\)/);

  // Mark tool error and settle via cy_state(wait=true) so Prima leaves active dispatch before cy_ask.
  storage.set('tool_error/nexus-child', true);
  await tools.get('cy_state').execute({ wait: true }, { agent: 'prima', sessionID: 'parent' });

  const esc = JSON.parse((await tools.get('cy_escalate').execute({
    node_id: 'deps', kind: 'pkg.install', reason: 'Install zod package',
  }, { agent: 'prima', sessionID: 'parent' })).content);
  assert.ok(esc.request_id);
  await tools.get('cy_ask').execute({ question: 'Approve npm install zod?' },
    { agent: 'prima', sessionID: 'parent', messageID: 'm-ask', id: 't-ask' });
  assert.equal(approvals.at(-1).action, 'cy_ask_decision');

  // Retry dispatch after approval: gate_tool allows `npm install zod` cleanly.
  await toolHooks.get('execute.before')({ tool: 'subagent', sessionID: 'parent', callID: 'c-deps-2',
    input: { description: node.card, agentID: 'nexus-prime' } });
  await toolHooks.get('execute.after')({ tool: 'subagent', sessionID: 'parent', callID: 'c-deps-2',
    status: 'completed', result: { metadata: { sessionID: 'nexus-child-2' } } });
  storage.set('child/nexus-child-2', { ...storage.get('child/nexus-child-2'), requires: ['pkg.install'] });
  await sessionHooks.get('context')({
    agent: 'nexus-prime', sessionID: 'nexus-child-2', tools: { shell: {}, bash: {}, edit: {} }, system: [],
  });
  await toolHooks.get('execute.before')({
    tool: 'shell', agent: 'nexus-prime', sessionID: 'nexus-child-2',
    input: { command: 'npm install zod' },
  });
});

test('vector-prime node with requires vcs.write and once grant runs git add and git commit in one dispatch', async () => {
  const project = mkdtempSync(path.join(tmpdir(), 'cybertron-v6-vcs-grant-'));
  try {
    const tools = new Map();
    const sessionHooks = new Map();
    const toolHooks = new Map();
    const storage = new Map();
    const approvals = [];
    const ctx = {
      location: { project: { canonical: project } },
      storage: { get: async k => storage.get(k), set: async (k, v) => storage.set(k, v), remove: async k => storage.delete(k) },
      permission: { assert: async req => { approvals.push(req); } },
      session: {
        hook: async (n, fn) => sessionHooks.set(n, fn),
        get: async ({ sessionID }) => sessionID === 'vec-child'
          ? { agent: 'vector-prime', parentID: 'parent', permissions: storage.get(`perms/${sessionID}`) }
          : sessionID === 'planner' ? { agent: 'thirteenth', parentID: 'parent' } : { agent: 'prima' },
        update: async ({ sessionID, permissions }) => storage.set(`perms/${sessionID}`, permissions),
        switchModel: async () => undefined,
        wait: async () => undefined,
      },
      tool: {
        transform: async fn => fn({ add: tool => tools.set(tool.name, tool) }),
        hook: async (n, fn) => toolHooks.set(n, fn),
      },
    };
    await plugin.setup(ctx);
    await toolHooks.get('execute.before')({ tool: 'subagent', sessionID: 'parent', callID: 'p-vcs',
      input: { description: 'plan commit', agentID: 'thirteenth' } });
    await toolHooks.get('execute.after')({ tool: 'subagent', sessionID: 'parent', callID: 'p-vcs',
      status: 'completed', input: { description: 'plan commit', agentID: 'thirteenth' },
      result: { metadata: { sessionID: 'planner' } } });
    const plan = JSON.parse((await tools.get('cy_plan').execute({
      node: {
        node_id: 'commit_a', kind: 'task', capability: 'vcs.checkpoint', role: 'vector-prime',
        objective: 'Commit src/a.py', write_scope: [], requires: ['vcs.write'],
        acceptance: ['committed'], verifiers: ['scope_guard'],
      },
    }, { agent: 'thirteenth', sessionID: 'planner' })).content);
    await tools.get('cy_state').execute({ wait: true }, { agent: 'prima', sessionID: 'parent' });
    const node = plan.nodes[0];

    await tools.get('cy_escalate').execute({
      node_id: 'commit_a', kind: 'vcs.write', mode: 'once', reason: 'Commit src/a.py',
    }, { agent: 'prima', sessionID: 'parent' });
    await tools.get('cy_ask').execute({ question: 'Approve git add/commit?' },
      { agent: 'prima', sessionID: 'parent', messageID: 'm-vcs', id: 't-vcs' });

    await toolHooks.get('execute.before')({ tool: 'subagent', sessionID: 'parent', callID: 'c-vec',
      input: { description: node.card, agentID: 'vector-prime' } });
    await toolHooks.get('execute.after')({ tool: 'subagent', sessionID: 'parent', callID: 'c-vec',
      status: 'completed', result: { metadata: { sessionID: 'vec-child' } } });
    await sessionHooks.get('context')({
      agent: 'vector-prime', sessionID: 'vec-child', tools: { shell: {}, bash: {}, edit: {} }, system: [],
    });

    await toolHooks.get('execute.before')({
      tool: 'shell', agent: 'vector-prime', sessionID: 'vec-child',
      input: { command: 'git add -- src/a.py' },
    });
    await toolHooks.get('execute.before')({
      tool: 'shell', agent: 'vector-prime', sessionID: 'vec-child',
      input: { command: 'git commit -m "feat: add a"' },
    });
  } finally {
    rmSync(project, { recursive: true, force: true });
  }
});

test('light mode allows direct workspace roles while enforcing hard redlines and unified external edit guard', async () => {
  const project = mkdtempSync(path.join(tmpdir(), 'cybertron-light-plugin-'));
  try {
    mkdirSync(path.join(project, 'src'));
    const outsideTarget = path.join(realpathSync(path.resolve(project, '..')), `ext-edit-${Date.now()}.md`);
    writeFileSync(outsideTarget, 'hello\n');
    const storage = new Map();
    const tools = new Map();
    const toolHooks = new Map();
    const sessionHooks = new Map();
    const approvals = [];
    const ctx = {
      location: { project: { canonical: project } },
      storage: { get: async k => storage.get(k), set: async (k, v) => storage.set(k, v), remove: async k => storage.delete(k) },
      permission: {
        hook: async (_name, fn) => { ctx._evalPerm = fn; },
        assert: async req => { approvals.push(req); },
      },
      session: {
        hook: async (n, fn) => sessionHooks.set(n, fn),
        get: async ({ sessionID }) => {
          if (sessionID === 'direct-solus') return { agent: 'solus-prime' };
          if (sessionID === 'ext-child') return { agent: 'alpha-trion', parentID: 'parent-ext', permissions: storage.get('perms/ext-child') };
          if (sessionID === 'planner') return { agent: 'thirteenth', parentID: 'parent-ext' };
          return { agent: 'prima' };
        },
        update: async ({ sessionID, permissions }) => storage.set(`perms/${sessionID}`, permissions),
        switchModel: async () => undefined,
        wait: async () => undefined,
      },
      tool: {
        transform: async fn => fn({ add: tool => tools.set(tool.name, tool) }),
        hook: async (n, fn) => toolHooks.set(n, fn),
      },
    };
    await plugin.setup(ctx);

    // 1. Direct light mode works for solus-prime without prima dispatch.
    const directTools = { read: {}, edit: {}, glob: {}, grep: {}, cy_plan: {}, cy_escalate: {}, subagent: {} };
    const directCtx = { agent: 'solus-prime', sessionID: 'direct-solus', tools: directTools, system: [] };
    await sessionHooks.get('context')(directCtx);
    assert.ok(directTools.edit);
    assert.equal(directTools.cy_plan, undefined);
    assert.equal(directTools.cy_escalate, undefined);
    assert.equal(directTools.subagent, undefined);
    await toolHooks.get('execute.before')({
      tool: 'edit', agent: 'solus-prime', sessionID: 'direct-solus',
      input: { path: 'src/app.py' },
    });

    // Hard redlines remain enforced in light direct mode.
    await assert.rejects(toolHooks.get('execute.before')({
      tool: 'read', agent: 'solus-prime', sessionID: 'direct-solus',
      input: { path: '.env' },
    }), /sensitive path/);
    await assert.rejects(toolHooks.get('execute.before')({
      tool: 'edit', agent: 'solus-prime', sessionID: 'direct-solus',
      input: { path: '.cybertron/project.json' },
    }), /protected/);
    await assert.rejects(toolHooks.get('execute.before')({
      tool: 'shell', agent: 'solus-prime', sessionID: 'direct-solus',
      input: { command: 'rm -rf /tmp/foo' },
    }), /dangerous command/);
    await assert.rejects(toolHooks.get('execute.before')({
      tool: 'shell', agent: 'solus-prime', sessionID: 'direct-grant',
      input: { command: 'make flash' },
    }), /device requires human approval via prima/);
    await assert.rejects(toolHooks.get('execute.before')({
      tool: 'shell', agent: 'vector-prime', sessionID: 'direct-grant-push',
      input: { command: 'git -C repo push origin main' },
    }), /vcs.push requires human approval via prima/);
    await assert.rejects(toolHooks.get('execute.before')({
      tool: 'shell', agent: 'vector-prime', sessionID: 'direct-grant-push-plain',
      input: { command: 'git push origin main' },
    }), /vcs.push requires human approval via prima/);
    await assert.rejects(toolHooks.get('execute.before')({
      tool: 'shell', agent: 'vector-prime', sessionID: 'direct-grant-reset',
      input: { command: 'git -c user.name=x reset --hard' },
    }), /dangerous command/);
    const wrapped = [
      ["direct-wrap-sh-pip", "sh -c 'pip install requests'", /pkg\.install requires human approval/],
      ["direct-wrap-bash-pip", "bash -c 'pip install requests'", /pkg\.install requires human approval/],
      ["direct-wrap-bash-npm", "bash -lc 'npm install lodash'", /pkg\.install requires human approval/],
      ["direct-wrap-sh-push", "sh -c 'git push origin main'", /vcs\.push requires human approval/],
      ["direct-wrap-make", "bash -c 'make flash'", /device requires human approval/],
      ["direct-wrap-zsh-push", "zsh -c 'git push origin main'", /vcs\.push requires human approval/],
      ["direct-wrap-eval", "eval 'pip install requests'", /pkg\.install requires human approval/],
      ["direct-wrap-cmd", "cmd /c pip install requests", /pkg\.install requires human approval/],
      ["direct-wrap-ps", "powershell -Command pip install requests", /pkg\.install requires human approval/],
      ["direct-wrap-timeout", "timeout 5 pip install x", /pkg\.install requires human approval/],
      ["direct-wrap-nice", "nice pip install x", /pkg\.install requires human approval/],
      ["direct-wrap-nohup", "nohup pip install x", /pkg\.install requires human approval/],
      ["direct-wrap-env", "env -i pip install x", /pkg\.install requires human approval/],
      ["direct-wrap-sudo-u", "sudo -u root pip install x", /pkg\.install requires human approval/],
      ["direct-wrap-mpip", "python3 -mpip install requests", /pkg\.install requires human approval/],
      ["direct-wrap-main", "python -m pip.__main__ install requests", /pkg\.install requires human approval/],
      ["direct-wrap-py3", "py -3 -mpip install requests", /pkg\.install requires human approval/],
      ["direct-wrap-rm-bash", "bash -c 'rm -rf build'", /dangerous command/],
      ["direct-wrap-rm-sh", "sh -c 'rm -fr src'", /dangerous command/],
      ["direct-wrap-rm-path", "/bin/rm -rf build", /dangerous command/],
      ["direct-wrap-rm-sudo", "sudo rm -rf build", /dangerous command/],
      ["direct-wrap-rm-split", "rm -r -f build", /dangerous command/],
    ];
    for (const [sessionID, command, pattern] of wrapped) {
      await assert.rejects(toolHooks.get('execute.before')({
        tool: 'shell', agent: 'solus-prime', sessionID,
        input: { command },
      }), pattern);
    }
    await toolHooks.get('execute.before')({
      tool: 'shell', agent: 'solus-prime', sessionID: 'direct-wrap-echo',
      input: { command: "bash -c 'echo hi'" },
    });
    await toolHooks.get('execute.before')({
      tool: 'shell', agent: 'solus-prime', sessionID: 'direct-wrap-ls',
      input: { command: "sh -c 'ls'" },
    });
    await toolHooks.get('execute.before')({
      tool: 'shell', agent: 'solus-prime', sessionID: 'direct-harmless',
      input: { command: 'grep -r "ssh" docs/' },
    });
    await toolHooks.get('execute.before')({
      tool: 'shell', agent: 'vector-prime', sessionID: 'direct-harmless-rg',
      input: { command: 'rg "git push" README.md' },
    });
    // Case folding follows the host filesystem. A Linux file named ".GIT" is
    // not repository metadata; on macOS and Windows it is the same path.
    const caseFold = process.platform === 'darwin' || process.platform === 'win32';
    const foldedEdit = async (sessionID, filePath) => {
      const event = {
        tool: 'edit', agent: 'solus-prime', sessionID,
        input: { path: filePath },
      };
      if (caseFold) {
        await assert.rejects(toolHooks.get('execute.before')(event), /protected/);
      } else {
        await toolHooks.get('execute.before')(event);
      }
    };
    await foldedEdit('direct-case', '.GIT/config');
    await assert.rejects(toolHooks.get('execute.before')({
      tool: 'edit', agent: 'solus-prime', sessionID: 'direct-case-git',
      input: { path: '.git/config' },
    }), /protected/);
    await foldedEdit('direct-case-cyber', '.Cybertron/project.json');
    await assert.rejects(toolHooks.get('execute.before')({
      tool: 'edit', agent: 'solus-prime', sessionID: 'direct-solus',
      input: { path: outsideTarget },
    }), /external file writes require/);

    // 2. Child context strips cy_escalate and cy_new_run, and external edit triggers single-file approval gate.
    await toolHooks.get('execute.before')({
      tool: 'subagent', sessionID: 'parent-ext', callID: 'p-ext',
      input: { description: 'plan ext edit', agentID: 'thirteenth' },
    });
    await toolHooks.get('execute.after')({
      tool: 'subagent', sessionID: 'parent-ext', callID: 'p-ext',
      status: 'completed', input: { description: 'plan ext edit', agentID: 'thirteenth' },
      result: { metadata: { sessionID: 'planner' } },
    });
    const plan = JSON.parse((await tools.get('cy_plan').execute({
      node: {
        node_id: 'ext_edit', capability: 'doc.write', role: 'alpha-trion',
        objective: 'Edit outside note', write_scope: [], external_scope: [outsideTarget],
      },
    }, { agent: 'thirteenth', sessionID: 'planner' })).content);
    await tools.get('cy_state').execute({ wait: true }, { agent: 'prima', sessionID: 'parent-ext' });
    await toolHooks.get('execute.before')({
      tool: 'subagent', sessionID: 'parent-ext', callID: 'c-ext',
      input: { description: plan.nodes[0].card, agentID: 'alpha-trion' },
    });
    await toolHooks.get('execute.after')({
      tool: 'subagent', sessionID: 'parent-ext', callID: 'c-ext',
      status: 'completed', result: { metadata: { sessionID: 'ext-child' } },
    });
    const childTools = { read: {}, edit: {}, cy_escalate: {}, cy_new_run: {}, cy_ask: {} };
    await sessionHooks.get('context')({ agent: 'alpha-trion', sessionID: 'ext-child', tools: childTools, system: [] });
    assert.equal(childTools.cy_escalate, undefined);
    assert.equal(childTools.cy_new_run, undefined);
    assert.equal(childTools.cy_ask, undefined);

    await toolHooks.get('execute.before')({
      id: 'tc-ext-edit', tool: 'edit', agent: 'alpha-trion', sessionID: 'ext-child',
      input: { path: outsideTarget, oldString: 'hello', newString: 'world' },
    });
    const evalEvent = {
      sessionID: 'ext-child', agent: 'alpha-trion', action: 'edit',
      resources: [outsideTarget], source: { id: 'tc-ext-edit' }, effect: 'ask', metadata: {},
    };
    await ctx._evalPerm(evalEvent);
    assert.equal(evalEvent.effect, 'allow');
    assert.equal(approvals.at(-1).action, 'edit');
    rmSync(outsideTarget, { force: true });
  } finally {
    rmSync(project, { recursive: true, force: true });
  }
});

test('OpenCode cy_ask denial calls grant_deny, cy_cancel stops run, and prima is exempt from circuit breaker', async () => {
  const project = mkdtempSync(path.join(tmpdir(), 'cybertron-v6-deny-runtime-'));
  try {
    mkdirSync(path.join(project, 'src'), { recursive: true });
    writeFileSync(path.join(project, 'src', 'app.py'), 'X = 1\n');
    let denyAsk = true;
    const storage = new Map();
    const tools = new Map();
    const toolHooks = new Map();
    const sessionHooks = new Map();
    const ctx = {
      location: { project: { canonical: project } },
      tool: {
        registry: { edit: editor => {} },
        hook: (name, fn) => toolHooks.set(name, fn),
      },
      permission: {
        assert: async ({ action }) => {
          if (action === 'cy_ask_decision' && denyAsk) throw new Error('user denied permission');
        },
      },
      session: {
        hook: (name, fn) => sessionHooks.set(name, fn),
        get: async ({ sessionID }) => ({ id: sessionID, agent: sessionID.startsWith('plan') ? 'thirteenth' : 'prima', parentID: sessionID.startsWith('plan') ? 'parent-deny' : null }),
        wait: async () => {},
        update: async () => {},
      },
      storage: {
        get: async key => storage.get(key),
        set: async (key, value) => storage.set(key, value),
        remove: async key => storage.delete(key),
      },
    };
    const plugin = (await import('../cybertron/v6_plugin/cybertron.js')).default;
    await plugin.setup({
      ...ctx,
      tool: {
        ...ctx.tool,
        transform: fn => fn({ add: t => tools.set(t.name, t), update: () => {} }),
      },
    });
    const plan = JSON.parse((await tools.get('cy_plan').execute({
      node: {
        node_id: 'deps', kind: 'task', capability: 'build.config', role: 'nexus-prime',
        objective: 'Add dep', write_scope: ['package.json'], requires: ['pkg.install'],
      },
      objective: 'Test deny cleanup',
    }, { agent: 'thirteenth', sessionID: 'plan-deny' })).content);
    await storage.set('run/parent-deny', plan.run_id);

    await tools.get('cy_escalate').execute({
      run_id: plan.run_id, node_id: 'deps', kind: 'pkg.install', reason: 'install zod',
    }, { agent: 'prima', sessionID: 'parent-deny' });

    await assert.rejects(
      tools.get('cy_ask').execute({ question: 'Approve install?' }, { agent: 'prima', sessionID: 'parent-deny' }),
      /denied/,
    );
    const afterDeny = JSON.parse((await tools.get('cy_state').execute({}, { agent: 'prima', sessionID: 'parent-deny' })).content);
    assert.ok(afterDeny.denied_nodes?.deps);
    assert.deepEqual(afterDeny.ready_nodes, []);

    // Even after 5 prima errors, circuit breaker does not brick prima session.
    for (let i = 0; i < 5; i++) {
      await assert.rejects(toolHooks.get('execute.before')({
        tool: 'bash', agent: 'prima', sessionID: 'parent-deny', callID: `err-${i}`, input: { command: 'echo x' },
      }));
    }
    await tools.get('cy_cancel').execute({ run_id: plan.run_id, reason: 'clean stop' }, { agent: 'prima', sessionID: 'parent-deny' });
    const cancelled = JSON.parse((await tools.get('cy_state').execute({}, { agent: 'prima', sessionID: 'parent-deny' })).content);
    assert.equal(cancelled.status, 'cancelled');

    const primaTools = { cy_delete: {}, cy_verify: {}, subagent: {} };
    await sessionHooks.get('context')({ agent: 'prima', sessionID: 'parent-deny', model: { providerID: 'x', id: 'y' }, tools: primaTools, system: [] });
    assert.equal(primaTools.cy_delete, undefined);
  } finally {
    rmSync(project, { recursive: true, force: true });
  }
});
