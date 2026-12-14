import { Plugin } from '@opencode/plugin';
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { accessSync, constants as fsConstants, existsSync, lstatSync, readFileSync, realpathSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { nativeDispatch, childSession, nativeToolStatus, childPermissionRules, samePermissionRules,
  outsideProject, toolPath, externalFileState, runIsTerminal, reviewerPathDenied,
  LIGHT_DIRECT_ROLES, readGovernanceMode, defaultGrantMode, inferGrantKinds,
  isDangerousCommand, directLightPermissionRules, createCircuitBreaker } from './hook_logic.mjs';
import shellPolicy from './shell_policy.mjs';

const pluginDirectory = path.dirname(fileURLToPath(import.meta.url));
const ENTRY_ROLES = new Set(['prima', 'thirteenth']);
const SYSTEM_BIN_DIRS = ['/opt/homebrew/bin', '/opt/homebrew/opt/llvm/bin', '/usr/local/bin', '/usr/bin', '/bin'];
function binaryAvailable(command) {
  if (!command || typeof command !== 'string') return false;
  if (command.includes('/') || command.includes(path.sep)) {
    try {
      accessSync(command, fsConstants.X_OK);
      return true;
    } catch {
      return false;
    }
  }
  for (const dir of SYSTEM_BIN_DIRS) {
    try {
      accessSync(path.join(dir, command), fsConstants.X_OK);
      return true;
    } catch { /* try next system bin entry */ }
  }
  return false;
}
const digest = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');
const contentDigest = value => createHash('sha256').update(value, 'utf8').digest('hex');
const globToRegExp = pattern => {
  let source = '^';
  for (const char of pattern) {
    if (char === '*') source += '.*';
    else if (char === '?') source += '.';
    else source += char.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }
  return new RegExp(source + '$');
};
const shellVerdict = (policy, command) => {
  const match = pattern => globToRegExp(pattern).test(command);
  if ((policy.deny || []).some(match)) return 'deny';
  if ((policy.ask || []).some(match)) return 'ask';
  if ((policy.allow || []).some(match)) return 'allow';
  return 'unlisted';
};
const noWriteRequested = text =>
  /^(?:\s*)(?:只读(?:检查|分析|模式|[：:，。\s]|$)|read[- ]only\b)|本次(?:任务|操作|检查)(?:仅限|保持|为)只读|(?:项目|工作区)(?:保持|设为)只读|不(?:要|得)?(?:创建|修改|删除|写入)(?:任何|所有|全部)?文件(?:[。！；，,.!;\s]|$)|\b(?:keep|leave|set) (?:the )?(?:workspace|project) read[- ]only\b|\bdo not (?:write|modify|create|delete) (?:(?:any|all) )?files?(?:[.,;!]|$)/i.test(text);
const fullAccessRequested = text =>
  !/(?:不要|禁止|不得|无需|不需要|不允许|不用|不能)[^，。！？\n]{0,16}(?:完全权限|全局权限|无限制|danger[- ]full[- ]access)|(?:no|without|never|don.t)\s+(?:use |request )?(?:full access|unrestricted access|danger[- ]full[- ]access)/i.test(text) &&
  /完全权限|无限制(?:访问|写入)|full access|danger[- ]full[- ]access|unrestricted (?:access|write)|blanket (?:access|write)|(?:允许|授权|同意).*(?:所有|任意|整个).*(?:项目外|电脑|磁盘|文件|目录|路径)|(?:write|access) (?:anywhere|everywhere)/i.test(text);

function protectedTarget(target) {
  const parts = target.split(path.sep);
  return parts.some((part, i) => ['.git', '.opencode', 'opencode.jsonc'].includes(part) ||
    part === '.cybertron' && ['runs', 'templates', 'worktrees', 'milestones', 'project.json'].includes(parts[i + 1]) ||
    part === 'cybertron' && parts[i + 1] === 'registry.py');
}

function runtimePath() {
  const bundled = path.resolve(pluginDirectory, '..', 'cybertron-runtime');
  if (existsSync(path.join(bundled, 'cybertron', 'host_v6_cli.py'))) return bundled;
  const checkout = path.resolve(pluginDirectory, '..', '..');
  if (existsSync(path.join(checkout, 'cybertron', 'host_v6_cli.py'))) return checkout;
  throw new Error('Cybertron v6 Python runtime is missing; rebuild the payload');
}

function primaryModel(project) {
  const configHome = process.env.XDG_CONFIG_HOME || path.join(os.homedir(), '.config');
  const local = path.join(project, '.cybertron', 'models.json');
  const global = path.join(configHome, 'cybertron', 'models.json');
  const file = existsSync(local) ? local : global;
  if (!existsSync(file)) return null;
  const profile = JSON.parse(readFileSync(file, 'utf8'));
  if (profile.schema_version !== 1 || typeof profile.agents?.prima !== 'string') {
    throw new Error('Cybertron model profile is invalid; run cybertron models doctor');
  }
  const separator = profile.agents.prima.indexOf('/');
  if (separator < 1) throw new Error('Cybertron prima model ID is invalid');
  const providerID = profile.agents.prima.slice(0, separator);
  const rest = profile.agents.prima.slice(separator + 1);
  const variantSeparator = rest.lastIndexOf('#');
  const id = variantSeparator < 0 ? rest : rest.slice(0, variantSeparator);
  const variant = variantSeparator < 0 ? undefined : rest.slice(variantSeparator + 1);
  return { providerID, id, ...(variant ? { variant } : {}) };
}

const BRIDGE_TIMEOUT_MS = 300000;
const BRIDGE_MAX_OUTPUT = 2 * 1024 * 1024;

function bridge(operation, project, payload, signal) {
  return new Promise((resolve, reject) => {
    const runtime = runtimePath();
    const child = spawn(process.env.CYBERTRON_PYTHON || 'python3',
      ['-m', 'cybertron.host_v6_cli', operation, '--project', project], {
        cwd: runtime, shell: false, signal,
        env: { ...process.env, PYTHONPATH: [runtime, process.env.PYTHONPATH].filter(Boolean).join(path.delimiter) },
        stdio: ['pipe', 'pipe', 'pipe'],
      });
    let stdout = '';
    let stderr = '';
    let finished = false;
    const finish = (err, res) => {
      if (finished) return;
      finished = true;
      clearTimeout(timeoutTimer);
      clearTimeout(killTimer);
      if (err) reject(err);
      else resolve(res);
    };
    let killTimer;
    const timeoutTimer = setTimeout(() => {
      try { child.kill('SIGTERM'); } catch { /* ignore */ }
      killTimer = setTimeout(() => { try { child.kill('SIGKILL'); } catch { /* ignore */ } }, 2000);
      finish(new Error(`Cybertron host bridge timed out after ${BRIDGE_TIMEOUT_MS}ms`));
    }, BRIDGE_TIMEOUT_MS);
    child.stdout.on('data', chunk => {
      stdout += chunk;
      if (stdout.length > BRIDGE_MAX_OUTPUT) {
        try { child.kill('SIGKILL'); } catch { /* ignore */ }
        finish(new Error('Cybertron host bridge output exceeded the limit'));
      }
    });
    child.stderr.on('data', chunk => { stderr += chunk; });
    child.on('error', err => finish(err));
    child.on('close', code => {
      let result;
      try { result = JSON.parse(stdout); } catch { result = null; }
      if (code !== 0) return finish(new Error(result?.error || stderr.slice(-500) || 'Cybertron host bridge failed'));
      if (!result) return finish(new Error('Cybertron host bridge returned invalid JSON'));
      finish(null, result);
    });
    child.stdin.end(JSON.stringify(payload));
  });
}

const nodeInput = {
  type: 'object',
  properties: {
    node_id: { type: 'string' }, kind: { type: 'string', enum: ['task', 'review', 'verify'] },
    capability: { type: 'string' }, role: { type: 'string' }, objective: { type: 'string' },
    depends_on: { type: 'array', items: { type: 'string' } },
    read_scope: { type: 'array', items: { type: 'string' } },
    write_scope: { type: 'array', items: { type: 'string' } },
    external_scope: { type: 'array', items: { type: 'string' } },
    acceptance: { type: 'array', items: { type: 'string' } },
    verifiers: { type: 'array', items: { type: 'string', pattern: '^[a-z][a-z0-9:_-]{0,47}$' },
      description: 'Include scope_guard. In workspace-write, a task may declare fixed checks such as test or project-defined targets.' },
    satisfies: { type: 'array', items: { type: 'string' },
      description: 'Lowercase IDs of the acceptance criteria this node covers.' },
    requires: { type: 'array', items: { type: 'string' } },
    check_target: { type: 'string', pattern: '^[a-z][a-z0-9:_-]{0,47}$',
      description: 'Only for a fixed verify node or diagnostic reproduction. Omit for implementation, inline checks, review and acceptance.' },
    expected_content: { type: 'string',
      description: 'ONLY for a single-file delivery whose exact literal text was explicitly requested by the user (include trailing newline if requested). OMIT for normal code or test implementation nodes.' },
  },
  required: ['node_id', 'capability', 'role', 'objective'],
  additionalProperties: false,
};

export default Plugin.define({
  id: 'cybertron.v6.runtime',
  async setup(ctx) {
    const project = ctx.location.project.canonical;
    const externalWrites = new Map();
    const requests = new Map();
    const failedBeforeCalls = new Set();
    const circuitBreaker = createCircuitBreaker();
    const grantQueueKey = (sessionID, runID) => `grant_requests/${sessionID}/${runID}`;
    const eventCallKey = event => event?.callID || event?.id || event?.toolCallID || null;
    const interruptionEvents = new AbortController();
    const externalWriteKey = (session, call) => JSON.stringify([session, call]);
    const recordExternalWrite = (write, outcome, detail) =>
      bridge('external_write', project, { ...write.receipt, outcome, detail,
        changed_lines: write.changedLines });
    const checkpoint = (run_id, session_id, stage, reason, event_id) =>
      bridge('record_interruption', project, { run_id, session_id, stage, reason, event_id });
    if (ctx.event?.subscribe) {
      void (async () => {
        for await (const event of ctx.event.subscribe({
          types: ['session.execution.failed', 'session.execution.interrupted'],
          signal: interruptionEvents.signal,
        })) {
          const { sessionID, reason, error } = event.data;
          const binding = await ctx.storage.get(`child/${sessionID}`);
          const runID = binding?.run_id || await ctx.storage.get(`run/${sessionID}`);
          if (!runID) continue;
          const cause = reason || (error?.status === 408 || error?.status === 504
            || /timeout|timed out/i.test(error?.message || '') ? 'model response timed out'
              : error?.type || 'model execution failed');
          try {
            await checkpoint(runID, sessionID, 'model', cause, event.id);
          } catch (failure) {
            console.warn(`Cybertron: could not record model interruption: ${failure.message}`);
          }
        }
      })().catch(error => {
        if (!interruptionEvents.signal.aborted)
          console.warn(`Cybertron: model event stream ended: ${error.message}`);
      });
    }
    const waitForChild = async (runID, waitingOn, stage, signal) => {
      let abort;
      try {
        const waiting = Promise.race(waitingOn.map(async sessionID => {
          await ctx.session.wait({ sessionID });
          return sessionID;
        }));
        if (!signal) {
          return await waiting;
        } else {
          const stopped = new Promise((_, reject) => {
            abort = () => reject(signal.reason || new Error('wait interrupted'));
            signal.addEventListener('abort', abort, { once: true });
            if (signal.aborted) abort();
          });
          return await Promise.race([waiting, stopped]);
        }
      } catch (error) {
        if (runID) await checkpoint(runID, waitingOn.length === 1 ? waitingOn[0] : null,
          stage, error.name || 'wait interrupted');
        throw error;
      } finally {
        if (abort) signal.removeEventListener('abort', abort);
      }
    };
    await ctx.session.hook('prompt', async event => {
      const selected = await ctx.session.get({ sessionID: event.sessionID });
      if (!selected.parentID) {
        const prompt = event.prompt?.text || '';
        requests.set(event.sessionID, prompt);
        await ctx.storage.set(`full-access-requested/${event.sessionID}`, fullAccessRequested(prompt));
        if (noWriteRequested(prompt)) {
          await ctx.storage.set(`read-only/${event.sessionID}`, true);
          await ctx.storage.set(`access/${event.sessionID}`, 'read-only');
        } else if (fullAccessRequested(prompt)) {
          await ctx.storage.set(`read-only/${event.sessionID}`, false);
          await ctx.storage.set(`access/${event.sessionID}`, 'danger-full-access');
        } else {
          await ctx.storage.set(`read-only/${event.sessionID}`, false);
          await ctx.storage.set(`access/${event.sessionID}`, 'workspace-write');
        }
        const model = selected.agent === 'prima' ? primaryModel(project) : null;
        if (model) {
          const sameModel = (left, right) => left && right
            && left.providerID === right.providerID && left.id === right.id
            && (left.variant || undefined) === (right.variant || undefined);
          const selectedModel = selected.model;
          const lastAuto = await ctx.storage.get(`model/auto/${event.sessionID}`);
          // Respect a model the user explicitly picked in OpenCode. The
          // configured Prima model is a default, not a hard override.
          const userPicked = selectedModel && !sameModel(selectedModel, model)
            && !sameModel(selectedModel, lastAuto);
          if (!userPicked) {
            try {
              await ctx.session.switchModel({ sessionID: event.sessionID, model });
              await ctx.storage.set(`model/auto/${event.sessionID}`, model);
            } catch (error) {
              console.warn(`Cybertron: could not switch to configured Prima model: ${error.message}`);
            }
          } else {
            await ctx.storage.set(`model/override/${event.sessionID}`, selectedModel);
          }
        }
      }
    });
    await ctx.tool.transform(editor => {
      editor.update?.('subagent', tool => {
        const dispatch = tool.execute;
        tool.execute = async (input, context) => {
          const result = await dispatch(input, context);
          if (context.agent !== 'prima' || !childSession(result)) return result;
          return { ...result, content: 'Cybertron native child dispatched in the background. '
            + 'Dispatch any other ready independent nodes before calling cy_state(wait=true) to settle.' };
        };
      });
      editor.add({
        name: 'cy_plan', description: 'Create a validated v6 task graph. Derive each write_scope and external_scope from the current user request. A named outside file uses workspace-write plus that exact external_scope and host approval. Danger-full-access means unrestricted outside writes and always requires a separate host approval. Include an intent contract, node satisfies mapping, acceptance criteria, and scope_guard. Use read_only_scan for read-only requests. A controlled cy_delete tool handles declared deletions after dangerous.confirm approval. Returns ready native subagent cards.',
        input: { type: 'object', properties: {
          node: nodeInput, nodes: { type: 'array', items: nodeInput, minItems: 1 },
          template: { type: 'object', properties: {
            type: { type: 'string', enum: ['bug_fix', 'read_only_scan'] }, objective: { type: 'string' },
            write_scope: { type: 'array', items: { type: 'string' }, minItems: 1 },
          }, required: ['type', 'objective'], additionalProperties: false },
          template_id: { type: 'string' },
          objective: { type: 'string' },
          gates: { type: 'array', items: { type: 'string' } },
          slug: { type: 'string' },
          write_scope: { type: 'array', items: { type: 'string' } },
          test_scope: { type: 'array', items: { type: 'string' } },
          skip: { type: 'array', items: { type: 'string' } },
          request_class: { type: 'string', description: 'Optional metadata. Omit unless a registered request class is known, for example bug-fix.' },
          new_run: { type: 'boolean' },
          supersedes_run_id: { type: 'string' },
          require_approval: { type: 'boolean' },
          change_reason: { type: 'string' },
          seed_from_run_id: { type: 'string' },
          satisfies: { type: 'object', description: 'For templates only, map node IDs to arrays of criterion IDs.', additionalProperties: {
            type: 'array', items: { type: 'string' },
          } },
          intent: { type: 'object', properties: {
            goal: { type: 'string' },
            source: { type: 'string' },
            done: { type: 'array', minItems: 1, items: { type: 'object', properties: {
            id: { type: 'string', pattern: '^[a-z][a-z0-9_-]{0,31}$' }, criterion: { type: 'string' },
              evidence: { type: 'string', enum: ['artifact', 'test', 'review', 'receipt'],
                description: 'Use artifact ONLY for files actually written by a writing node; use review or receipt for read-only/unchanged checks (for example keeping tests untouched).' },
            }, required: ['id', 'criterion'], additionalProperties: false } },
            non_goals: { type: 'array', items: { type: 'string' } },
            forbidden_capabilities: { type: 'array', items: { type: 'string' } },
            forbidden_paths: { type: 'array', items: { type: 'string' } },
            confirmed: { type: 'boolean' },
          }, required: ['goal', 'done', 'confirmed'], additionalProperties: false },
          access_mode: { type: 'string', enum: ['read-only', 'workspace-write', 'danger-full-access'] },
          operation: { type: 'object', properties: {
            op: { type: 'string', enum: ['revise'] },
            op_id: { type: 'string' },
            plan_revision: { type: 'integer' },
            reason: { type: 'string' },
            nodes: { type: 'array', items: nodeInput },
            remove_nodes: { type: 'array', items: { type: 'string' } },
            retry_nodes: { type: 'array', items: { type: 'string' } },
            gates: { type: 'array', items: { type: 'string' } },
          }, required: ['op', 'op_id', 'plan_revision', 'reason'], additionalProperties: false },
        }, additionalProperties: false },
        execute: async (input, context) => {
          if (context.agent !== 'thirteenth') throw new Error('Only thirteenth may author plans');
          const hashNodeContent = ({ expected_content, ...node }) => expected_content === undefined
            ? node : { ...node, expected_content_sha256: contentDigest(expected_content) };
          const session = await ctx.session.get({ sessionID: context.sessionID });
          const entry = session?.parentID || context.sessionID;
          const handoff = session?.parentID && await ctx.storage.get(`planning-request/${entry}`);
          const pendingSupersede = session?.parentID && await ctx.storage.get(`supersede/${entry}`);
          let run_id = handoff?.run_id || await ctx.storage.get(`run/${context.sessionID}`);
          const current = run_id ? await bridge('state', project, { run_id }, context.signal) : null;
          const readOnly = await ctx.storage.get(`read-only/${entry}`);
          if (input.operation) {
            if (!run_id || input.operation.op !== 'revise' ||
                (session?.parentID && !handoff?.run_id))
              throw new Error('A revision needs the current planning handoff or an existing planner session');
            if (handoff && input.operation.plan_revision !== handoff.plan_revision)
              throw new Error('Use the revision from the current planning handoff');
            if (readOnly && current.access_mode !== 'read-only')
              throw new Error('A writing run cannot continue in a read-only turn');
            if (input.new_run || input.intent || input.access_mode || input.node || input.nodes ||
                input.template || input.template_id || input.gates || input.seed_from_run_id)
              throw new Error('A revision preserves the current intent and access mode. Submit only operation.');
            const operation = { ...input.operation, nodes: (input.operation.nodes || []).map(hashNodeContent) };
            const result = await bridge('plan_op', project, {
              run_id, operation, planner_session_id: context.sessionID,
            }, context.signal);
            return { content: JSON.stringify(result) };
          }
          if (handoff?.run_id) throw new Error('Use revise on the same run with the supplied revision');
          const previous_run_id = runIsTerminal(current) ? run_id : null;
          if (previous_run_id) run_id = null;
          if (run_id && (!input.new_run || !input.change_reason?.trim()))
            throw new Error('An existing run requires a revision. Use a new run only if the user changes the goal.');
          if (current?.active_dispatches?.length) throw new Error('An active dispatch must settle first');
          if ([input.node, input.nodes, input.template, input.template_id, input.seed_from_run_id].filter(Boolean).length !== 1)
            throw new Error('New run requires exactly one node, nodes, template, template_id, or seed_from_run_id');
          let access_mode = input.access_mode || await ctx.storage.get(`access/${entry}`) || 'workspace-write';
          if (readOnly || input.template?.type === 'read_only_scan') access_mode = 'read-only';
          if (input.template_id && !input.objective) throw new Error('A template seed requires the new objective');
          if (input.skip && !input.template_id) throw new Error('skip is only valid with a template seed');
          if (input.intent && (input.template || input.template_id || input.seed_from_run_id) && !input.satisfies)
            throw new Error('intent with a template or seed requires a satisfies map');
          const supersede = Boolean(run_id);
          if ((supersede || !run_id) && access_mode === 'danger-full-access') {
            const entry = session?.parentID || context.sessionID;
            if (!await ctx.storage.get(`full-access-requested/${entry}`))
              throw new Error('Unrestricted access requires an explicit request in the current user message');
            await ctx.permission.assert({
              sessionID: context.sessionID, agent: context.agent,
              source: { type: 'tool', messageID: context.messageID, id: context.id },
              action: 'cy_full_access_decision', resources: ['*'],
              metadata: { project, reason: 'Unrestricted project and external writes' },
            });
          }
          const nodesList = Array.isArray(input.nodes) ? input.nodes : (input.node ? [input.node] : []);
          const hasExplicitVerify = nodesList.some(item => item?.kind === 'verify');
          const result = await bridge('plan', project, {
            node: input.node && hashNodeContent(input.node), nodes: input.nodes?.map(hashNodeContent),
            template: input.template, template_id: input.template_id, objective: input.objective,
            write_scope: input.write_scope, test_scope: input.test_scope, skip: input.skip,
            request_class: input.request_class, intent: input.intent, satisfies: input.satisfies,
            parent_run_id: run_id || pendingSupersede?.run_id || previous_run_id,
            supersedes_run_id: input.supersedes_run_id || run_id || pendingSupersede?.run_id,
            change_reason: input.change_reason || pendingSupersede?.change_reason || '',
            seed_from_run_id: input.seed_from_run_id, access_mode,
            require_approval: Boolean(input.require_approval),
            session_title: session?.title || input.objective || '', slug: input.slug || '',
            host_session_id: entry, host: 'opencode',
            planned_verification: hasExplicitVerify || access_mode !== 'workspace-write',
            adaptive_verification: !hasExplicitVerify && access_mode === 'workspace-write', gates: input.gates,
          }, context.signal);
          if ((supersede || !run_id) && access_mode === 'danger-full-access') {
            await bridge('ask', project, { run_id: result.run_id,
              question: 'Approve unrestricted project and external writes',
              approved: true }, context.signal);
          }
          const entryQuestionsKey = `intake/questions/${entry}`;
          const selfQuestionsKey = `intake/questions/${context.sessionID}`;
          for (const qKey of new Set([entryQuestionsKey, selfQuestionsKey])) {
            for (const answer of await ctx.storage.get(qKey) || [])
              await bridge('ask', project, { run_id: result.run_id, ...answer }, context.signal);
            await ctx.storage.remove(qKey);
          }
          if (supersede || !run_id) {
            if (pendingSupersede && session?.parentID)
              await ctx.storage.remove(`supersede/${session.parentID}`);
            await ctx.storage.set(`run/${context.sessionID}`, result.run_id);
            await ctx.storage.set(`access/${context.sessionID}`, result.access_mode || access_mode);
            // A planning child gives the parent its run id, so prima can adopt
            // the plan without the human copying the id between agents.
            if (session?.parentID)
              await ctx.storage.set(`run/${session.parentID}`, result.run_id);
          }
          return { content: JSON.stringify(result) };
        },
      });
      editor.add({
        name: 'cy_state', description: 'Read the run, ready cards, and recorded evidence. With wait=true, settle native children and run pending fixed checks. Fix failed inputs before checking again. The kernel reuses receipts for identical inputs.',
        input: { type: 'object', properties: {
          wait: { type: 'boolean' },
          retry_checks: { type: 'boolean' },
        }, additionalProperties: false },
        execute: async (input, context) => {
          if (!['prima', 'thirteenth'].includes(context.agent))
            throw new Error('Only prima may settle and thirteenth may read the run state');
          if (context.agent === 'thirteenth' && input.wait)
            throw new Error('The planner may read the run but prima owns wait/settle');
          if (input.retry_checks && !input.wait)
            throw new Error('Retrying fixed checks requires wait=true');
          const session = await ctx.session.get({ sessionID: context.sessionID });
          const handoff = session?.parentID && await ctx.storage.get(`planning-request/${session.parentID}`);
          let run_id = handoff?.run_id || await ctx.storage.get(`run/${context.sessionID}`);
          if (context.agent === 'prima') {
            const planner = await ctx.storage.get(`planning-child/${context.sessionID}`);
            if (planner) {
              if (!input.wait)
                return { content: JSON.stringify({ status: 'planning',
                  next_actions: [{ tool: 'cy_state', arguments: { wait: true } }] }) };
              await waitForChild(run_id, [planner], 'planning', context.signal);
              await ctx.storage.remove(`planning-child/${context.sessionID}`);
              await ctx.storage.remove(`planning-request/${context.sessionID}`);
              run_id = await ctx.storage.get(`run/${context.sessionID}`);
            } else if (input.wait) {
              await ctx.storage.remove(`planning-request/${context.sessionID}`);
            }
          }
          if (!run_id) return { content: JSON.stringify({ status: 'no_run',
            next_actions: [{ tool: 'subagent', agent: 'thirteenth', reason: 'plan the request' }] }) };
          let state = await bridge('state', project, { run_id }, context.signal);
          await ctx.storage.set(`access/${context.sessionID}`, state.access_mode);
          const verifyPending = current => {
            const activeWriter = current.nodes.some(node => node.status === 'running' &&
              (node.write_scope.length || node.external_scope.length));
            if (!current.pending_checks?.length || activeWriter) return current;
            return bridge('state', project, {
              run_id, verify_pending: true, retry_checks: input.retry_checks === true,
            }, context.signal);
          };
          if (input.wait && (state.status === 'running' ||
              (state.active_dispatches || []).length > 0)) {
            while (state.active_dispatches?.length) {
              const waiting = state.active_dispatches.filter(active => active.child_session_id);
              if (!waiting.length) {
                for (const orphan of state.active_dispatches) {
                  state = await bridge('recover_dispatch', project, {
                    run_id, call_id: orphan.call_id, reason: 'missing native child session',
                  }, context.signal);
                }
                break;
              }
              const sessionID = await waitForChild(run_id,
                waiting.map(active => active.child_session_id), 'wait', context.signal);
              const active = waiting.find(entry => entry.child_session_id === sessionID);
              const dispatch = await ctx.storage.get(`dispatch/${active.call_id}`);
              if (!dispatch) throw new Error('Missing bound native dispatch receipt');
              const child_error = Boolean(await ctx.storage.get(
                `tool_error/${active.child_session_id}`));
              state = await bridge('finish', project,
                { run_id, token: dispatch.token, call_id: active.call_id,
                  child_session_id: active.child_session_id, child_error }, context.signal);
              await ctx.storage.remove(`tool_error/${active.child_session_id}`);
              if (state.active_dispatches.length) state = await verifyPending(state);
              if (state.ready_nodes?.length) break;
            }
          }
          if (input.wait) state = await verifyPending(state);
          return { content: JSON.stringify(state) };
        },
      });
      editor.add({
        name: 'cy_runs', description: 'List persisted Cybertron runs in this project, including status and next actions. Use when a new OpenCode session needs to find unfinished work.',
        input: { type: 'object', properties: {}, additionalProperties: false },
        execute: async (input, context) => {
          if (context.agent !== 'prima') throw new Error('Only prima may discover runs');
          const result = await bridge('runs', project, {}, context.signal);
          return { content: JSON.stringify(result) };
        },
      });
      editor.add({
        name: 'cy_resume', description: 'Adopt a persisted run found by cy_runs in this OpenCode session. Does not execute or settle a node.',
        input: { type: 'object', properties: { run_id: { type: 'string' } },
          required: ['run_id'], additionalProperties: false },
        execute: async (input, context) => {
          if (context.agent !== 'prima') throw new Error('Only prima may resume a run');
          if (typeof input.run_id !== 'string' || !input.run_id.trim())
            throw new Error('run_id must be a non-empty string');
          const currentID = await ctx.storage.get(`run/${context.sessionID}`);
          if (currentID && currentID !== input.run_id) {
            const current = await bridge('state', project, { run_id: currentID }, context.signal);
            if (!runIsTerminal(current))
              throw new Error('Current run is unfinished; use cy_new_run before switching runs');
          }
          const state = await bridge('state', project, { run_id: input.run_id }, context.signal);
          if (state.status === 'superseded')
            throw new Error('This run was superseded; resume its replacement instead');
          await ctx.storage.set(`run/${context.sessionID}`, state.run_id);
          await ctx.storage.set(`access/${context.sessionID}`, state.access_mode);
          return { content: JSON.stringify(state) };
        },
      });
      editor.add({
        name: 'cy_ask', description: 'Formal host approval gate for one yes/no decision. Prefer the native question tool for user questions; this opens the OpenCode permission card and records approval.granted in the run ledger.',
        input: { type: 'object', properties: { question: { type: 'string' } },
          required: ['question'], additionalProperties: false },
        execute: async (input, context) => {
          if (context.agent !== 'prima') throw new Error('Only prima may request human input');
          const run_id = await ctx.storage.get(`run/${context.sessionID}`);
          if (!run_id) throw new Error('No v6 run in this session');
          if (typeof input.question !== 'string' || !input.question.trim())
            throw new Error('question is required');
          const state = await bridge('state', project, { run_id }, context.signal);
          if (state.status === 'running')
            throw new Error('cannot request human input during an active dispatch');
          const qKey = grantQueueKey(context.sessionID, run_id);
          const queue = await ctx.storage.get(qKey);
          const legacyId = await ctx.storage.get(`grant_request/${context.sessionID}`);
          const nextPending = Array.isArray(queue) && queue.length
            ? queue[0] : (legacyId ? { request_id: legacyId } : null);
          const consumePending = async () => {
            if (Array.isArray(queue) && queue.length) {
              const rest = queue.slice(1);
              if (rest.length) await ctx.storage.set(qKey, rest);
              else await ctx.storage.remove(qKey);
            }
            if (legacyId) await ctx.storage.remove(`grant_request/${context.sessionID}`);
          };
          try {
            await ctx.permission.assert({
              sessionID: context.sessionID, agent: context.agent,
              source: { type: 'tool', messageID: context.messageID, id: context.id },
              action: 'cy_ask_decision', resources: [input.question.trim()],
              metadata: { question: input.question.trim(), run_id },
            });
          } catch (error) {
            if (nextPending?.request_id) {
              await bridge('grant_deny', project, {
                run_id, request_id: nextPending.request_id,
                reason: 'Human denied request via OpenCode permission card',
              }, context.signal).catch(() => {});
              await consumePending();
            } else if (state.awaiting_approval) {
              await bridge('cancel_run', project, {
                run_id, reason: 'Human declined plan approval via OpenCode permission card',
              }, context.signal).catch(() => {});
            }
            throw error;
          }
          const result = await bridge('ask', project,
            { run_id, question: input.question, approved: true }, context.signal);
          if (nextPending?.request_id) {
            const grant = await bridge('grant_approve', project, {
              run_id, request_id: nextPending.request_id, approver: 'human',
              via: 'opencode.permission',
            }, context.signal);
            await consumePending();
            return { content: JSON.stringify({ ...result, grant }) };
          }
          return { content: JSON.stringify(result) };
        },
      });
      editor.add({
        name: 'cy_cancel', description: 'Cancel an active, awaiting_approval, or unfinished Cybertron run so no further nodes or sibling dispatches can execute.',
        input: { type: 'object', properties: {
          run_id: { type: 'string' },
          reason: { type: 'string' },
        }, additionalProperties: false },
        execute: async (input, context) => {
          if (context.agent !== 'prima') throw new Error('Only prima may cancel a run');
          const run_id = input.run_id || await ctx.storage.get(`run/${context.sessionID}`);
          if (!run_id) throw new Error('No v6 run in this session');
          const result = await bridge('cancel_run', project, {
            run_id, reason: input.reason || 'cancelled by user',
          }, context.signal);
          return { content: JSON.stringify(result) };
        },
      });
      editor.add({
        name: 'cy_new_run', description: 'Freeze planning on the current run and prepare a replacement run. Call this before dispatching thirteenth when the user changes requirements while the current run is not terminal; then dispatch thirteenth, which must pass supersedes_run_id via cy_plan.',
        input: { type: 'object', properties: {
          run_id: { type: 'string' },
          change_reason: { type: 'string' },
        }, required: ['change_reason'], additionalProperties: false },
        execute: async (input, context) => {
          if (context.agent !== 'prima') throw new Error('Only prima may start a replacement run');
          const run_id = input.run_id || await ctx.storage.get(`run/${context.sessionID}`);
          if (!run_id) throw new Error('No v6 run in this session');
          if (typeof input.change_reason !== 'string' || !input.change_reason.trim())
            throw new Error('change_reason is required');
          const state = await bridge('state', project, { run_id }, context.signal);
          if (state.status === 'running' || (state.active_dispatches || []).length)
            throw new Error('Cannot replace a run during an active dispatch');
          await ctx.storage.set(`supersede/${context.sessionID}`,
            { run_id, change_reason: input.change_reason.trim() });
          return { content: JSON.stringify({ old_run_id: run_id,
            status: 'ready_for_replacement_plan' }) };
        },
      });
      editor.add({
        name: 'cy_escalate', description: 'Request a capability grant for one node. Does not approve it: after this returns, call cy_ask so the human opens the host approval card. Kinds: read.expand, network.read, write.expand, exec.expand, pkg.install, vcs.write, vcs.push, external.write, deploy, device, dangerous.confirm. A gate named dangerous.confirm requires kind dangerous.confirm.',
        input: { type: 'object', properties: {
          run_id: { type: 'string' },
          node_id: { type: 'string' },
          kind: { type: 'string' },
          scope: { type: 'object' },
          constraints: { type: 'object' },
          reason: { type: 'string' },
          ttl_seconds: { type: 'integer' },
          mode: { type: 'string', enum: ['once', 'run', 'standing'] },
        }, required: ['node_id', 'kind'], additionalProperties: false },
        execute: async (input, context) => {
          if (context.agent !== 'prima') throw new Error('Only prima may request a capability grant');
          const run_id = input.run_id || await ctx.storage.get(`run/${context.sessionID}`);
          if (!run_id) throw new Error('No v6 run in this session');
          if (input.kind === 'external.write') {
            const state = await bridge('state', project, { run_id }, context.signal);
            const node = state.nodes.find(node => node.node_id === input.node_id);
            if (state.access_mode === 'workspace-write' && node?.external_scope.length)
              return { content: JSON.stringify({ status: 'approval_at_write',
                message: 'Dispatch the declared file node. OpenCode will request approval for the actual write.' }) };
          }
          const result = await bridge('grant_request', project, {
            run_id, node_id: input.node_id, kind: input.kind,
            scope: input.scope || {}, constraints: input.constraints || {},
            reason: input.reason || '', ttl_seconds: input.ttl_seconds,
            mode: input.mode || defaultGrantMode(input.kind, readGovernanceMode(project)),
          }, context.signal);
          const qKey = grantQueueKey(context.sessionID, result.run_id || run_id);
          const existing = await ctx.storage.get(qKey);
          const nextQueue = [...(Array.isArray(existing) ? existing : []), {
            request_id: result.request_id, node_id: input.node_id, kind: input.kind,
          }];
          await ctx.storage.set(qKey, nextQueue);
          return { content: JSON.stringify(result) };
        },
      });
      editor.add({
        name: 'cy_templates', description: 'List learned plan templates from completed runs, with their node, dispatch, and human-intervention counts.',
        input: { type: 'object', properties: {}, additionalProperties: false },
        execute: async (input, context) => {
          if (!['prima', 'thirteenth'].includes(context.agent))
            throw new Error('Only thirteenth and prima may read templates');
          const result = await bridge('templates', project, {}, context.signal);
          return { content: JSON.stringify(result) };
        },
      });
      editor.add({
        name: 'cy_capabilities', description: 'List registered capability -> role mappings. Call this before cy_plan when you are unsure which role can perform an action.',
        input: { type: 'object', properties: {}, additionalProperties: false },
        execute: async (_input, context) => {
          if (!['prima', 'thirteenth'].includes(context.agent))
            throw new Error('Only prima and thirteenth may read the capability catalog');
          const result = await bridge('planning_tools', project, {}, context.signal);
          return { content: JSON.stringify(result) };
        },
      });
      editor.add({
        name: 'cy_metrics', description: 'Read the run metrics panel or one run ledger projection; pass run_id for a single run.',
        input: { type: 'object', properties: { run_id: { type: 'string' } }, additionalProperties: false },
        execute: async (input, context) => {
          if (context.agent !== 'prima') throw new Error('Only prima may read metrics');
          const result = await bridge('metrics', project, { run_id: input.run_id }, context.signal);
          return { content: JSON.stringify(result) };
        },
      });
      editor.add({
        name: 'cy_shell',
        description: 'Run role-approved software commands in a disposable project copy. Each command is a 2D argv array, e.g. [["python3", "-m", "unittest", "discover", "-s", "tests"]]. Commands share build, dist, and target directories for this call. Returns sandbox output and receipts.',
        input: { type: 'object', properties: {
          commands: { type: 'array', minItems: 1, maxItems: 4,
            items: { type: 'array', minItems: 1, maxItems: 32, items: { type: 'string' } } },
          cwd: { type: 'string', description: 'Project-relative working directory. Defaults to the project root.' },
        }, required: ['commands'], additionalProperties: false },
        execute: async (input, context) => {
          const binding = await ctx.storage.get(`child/${context.sessionID}`);
          if (!shellPolicy.fencedShellCommands[context.agent] ||
              binding?.access_mode !== 'workspace-write' || binding.check_target ||
              !['task', 'review'].includes(binding.kind) ||
              !await ctx.storage.get(`bound/${context.sessionID}`))
            throw new Error('cy_shell requires an allowed role and a verified project child');
          await ctx.permission.assert({
            sessionID: context.sessionID,
            source: { type: 'tool', messageID: context.messageID, id: context.id },
            action: 'cy_shell', resources: input.commands.map(argv => argv[0]),
          });
          const result = await bridge('fenced_shell', project, {
            run_id: binding.run_id, call_id: binding.call_id, child_session_id: context.sessionID,
            role: context.agent, commands: input.commands, cwd: input.cwd,
          }, context.signal);
          return { content: JSON.stringify(result) };
        },
      });
      editor.add({
        name: 'cy_check', description: 'Run a fixed lint, build, test, simulation, or project-configured check target in an isolated project copy and return tool receipts.',
        input: { type: 'object', properties: {
          target: { type: 'string', pattern: '^[a-z][a-z0-9:_-]{0,47}$' },
          run_id: { type: 'string' },
          node_id: { type: 'string' },
        }, required: ['target'], additionalProperties: false },
        execute: async (input, context) => {
          const targets = { 'micronus-prime': ['lint'], alchemist: ['test', 'sim'],
            'quintus-prime': ['test', 'sim'], 'nexus-prime': ['build'] };
          let customRole = null;
          try {
            const cfgFile = path.join(project, '.cybertron', 'project.json');
            if (existsSync(cfgFile) && !lstatSync(cfgFile).isSymbolicLink()) {
              customRole = JSON.parse(readFileSync(cfgFile, 'utf8'))?.checks?.[input.target]?.role || null;
            }
          } catch { /* ignore unreadable config */ }
          if (!['quintus-prime', 'micronus-prime', 'nexus-prime', 'alchemist'].includes(context.agent) ||
              (customRole && customRole !== context.agent) ||
              (!customRole && ['lint', 'build', 'test', 'sim'].includes(input.target) && !targets[context.agent]?.includes(input.target))) {
            throw new Error(`This role cannot run cy_check target ${input.target}`);
          }
          const binding = await ctx.storage.get(`child/${context.sessionID}`);
          if (!binding || !await ctx.storage.get(`bound/${context.sessionID}`) ||
              (input.run_id && input.run_id !== binding.run_id) ||
              (input.node_id && input.node_id !== binding.node_id))
            throw new Error('cy_check requires its verified native node binding');
          const result = await bridge('check', project, {
            target: input.target, run_id: binding.run_id, call_id: binding.call_id,
            node_id: binding.node_id, child_session_id: context.sessionID,
          }, context.signal);
          return { content: JSON.stringify({ target: result.target, status: result.status,
            receipts: result.receipts, diagnostic: result.diagnostic,
            reused: result.reused, check_id: result.check_id }) };
        },
      });
      editor.add({
        name: 'cy_worktree_merge',
        description: 'Open an MR/PR approval card for a completed parallel worktree branch. Approved merges the branch into the current branch and cleans up the worktree; declined keeps the branch intact for manual merge.',
        input: { type: 'object', properties: {
          run_id: { type: 'string' },
          node_id: { type: 'string' },
        }, required: ['node_id'], additionalProperties: false },
        execute: async (input, context) => {
          if (context.agent !== 'prima') throw new Error('Only prima may request worktree merge approval');
          const run_id = input.run_id || await ctx.storage.get(`run/${context.sessionID}`);
          if (!run_id) throw new Error('No v6 run in this session');
          const state = await bridge('state', project, { run_id }, context.signal);
          const mr = (state.pending_merges || []).find(item => item.node_id === input.node_id);
          if (!mr) throw new Error(`No pending merge request for node ${input.node_id}`);
          let decision = 'merge';
          try {
            await ctx.permission.assert({
              sessionID: context.sessionID, agent: context.agent,
              source: { type: 'tool', messageID: context.messageID, id: context.id },
              action: 'cy_worktree_merge_decision', resources: [mr.branch],
              metadata: {
                kind: 'merge_request', run_id, node_id: mr.node_id,
                branch: mr.branch, base_branch: mr.base_branch,
                commit_sha: mr.commit_sha, changed_paths: mr.changed_paths,
                diff_stat: mr.diff_stat,
              },
            });
          } catch (error) {
            if (error?.name === 'AbortError' || error?.code === 'ABORT_ERR' ||
                (/abort|cancel|timeout|timed out/i.test(error?.message || '') &&
                 !/reject|deny|blocked|permission/i.test(error?.message || ''))) {
              throw error;
            }
            decision = 'keep_branch';
          }
          const result = await bridge('worktree_merge', project, {
            run_id, node_id: mr.node_id, decision, via: 'opencode.permission',
          }, context.signal);
          return { content: JSON.stringify(result) };
        },
      });
      editor.add({
        name: 'cy_milestone',
        description: 'Manage multi-run milestones and prepare or record approved vector-prime Git checkpoints.',
        input: { type: 'object', properties: {
          action: { type: 'string', enum: ['create', 'list', 'status', 'attach_run', 'prepare_checkpoint', 'record_checkpoint'] },
          milestone_id: { type: 'string' },
          title: { type: 'string' },
          goal: { type: 'string' },
          stages: { type: 'array', items: { type: 'object' } },
          stage_id: { type: 'string' },
          run_id: { type: 'string' },
          status: { type: 'string', enum: ['created', 'skipped', 'rejected'] },
          commit_sha: { type: 'string' },
          tag: { type: 'string' },
          checkpoint_run_id: { type: 'string' },
        }, required: ['action'], additionalProperties: false },
        execute: async (input, context) => {
          if (!['prima', 'thirteenth'].includes(context.agent))
            throw new Error('Only prima and thirteenth may manage milestones');
          const result = await bridge('milestone', project, input, context.signal);
          return { content: JSON.stringify(result) };
        },
      });
      editor.add({
        name: 'cy_verify', description: 'Record independent acceptance findings against the bound evidence.',
        input: { type: 'object', properties: {
          passed: { type: 'boolean' }, findings: { type: 'string' },
        }, required: ['passed', 'findings'], additionalProperties: false },
        execute: async (input, context) => {
          if (context.agent !== 'megatronus') throw new Error('Only megatronus may verify acceptance');
          const binding = await ctx.storage.get(`child/${context.sessionID}`);
          if (!binding || !await ctx.storage.get(`bound/${context.sessionID}`))
            throw new Error('cy_verify requires its verified native node binding');
          const result = await bridge('verify_acceptance', project, {
            run_id: binding.run_id, call_id: binding.call_id,
            child_session_id: context.sessionID, passed: input.passed, findings: input.findings,
          }, context.signal);
          return { content: JSON.stringify(result) };
        },
      });
      editor.add({
        name: 'cy_delete', description: 'Delete exactly one path declared in the node write_scope. Requires a dangerous.confirm grant; this is the controlled replacement for rm -rf in a subagent without a shell.',
        input: { type: 'object', properties: { path: { type: 'string' } },
          required: ['path'], additionalProperties: false },
        execute: async (input, context) => {
          if (!['solus-prime', 'nexus-prime'].includes(context.agent))
            throw new Error('This role may not delete paths');
          const binding = await ctx.storage.get(`child/${context.sessionID}`);
          if (!binding || !await ctx.storage.get(`bound/${context.sessionID}`))
            throw new Error('cy_delete needs a verified node binding');
          const result = await bridge('delete_path', project, {
            run_id: binding.run_id, node_id: binding.node_id, path: input.path,
            call_id: binding.call_id,
          }, context.signal);
          if (result.status === 'needs_grant')
            throw new Error(`Cybertron: dangerous.confirm grant required for node ${binding.node_id}. You cannot call cy_escalate or cy_ask; stop immediately and return this blocker to prima.`);
          return { content: JSON.stringify(result) };
        },
      });
      editor.add({
        name: 'cy_review_reject',
        description: 'Record a blocking L2 finding against a direct producer of this review node.',
        input: { type: 'object', properties: {
          affected_node_id: { type: 'string' }, diagnostic: { type: 'string' },
        }, required: ['affected_node_id', 'diagnostic'], additionalProperties: false },
        execute: async (input, context) => {
          if (context.agent !== 'liege-maximo') throw new Error('Only the L2 reviewer may reject');
          const binding = await ctx.storage.get(`child/${context.sessionID}`);
          if (!binding || !await ctx.storage.get(`bound/${context.sessionID}`))
            throw new Error('L2 reviewer has no verified native node binding');
          const dispatch = await ctx.storage.get(`dispatch/${binding.call_id}`);
          if (!dispatch) throw new Error('Missing bound native dispatch receipt');
          const result = await bridge('review_reject', project, {
            run_id: binding.run_id, call_id: binding.call_id, token: dispatch.token,
            child_session_id: context.sessionID, affected_node_id: input.affected_node_id,
            diagnostic: input.diagnostic,
          }, context.signal);
          return { content: JSON.stringify(result) };
        },
      });
    });
    await ctx.tool.hook('execute.before', async event => {
      const childBinding = await ctx.storage.get(`child/${event.sessionID}`);
      const actorRole = event.agent || (await ctx.session.get({ sessionID: event.sessionID }))?.agent;
      const governanceMode = readGovernanceMode(project);
      const isDirectLight = governanceMode === 'light' && LIGHT_DIRECT_ROLES.has(actorRole) && !childBinding;
      if (shellPolicy.cybertronRoles.includes(actorRole) && !ENTRY_ROLES.has(actorRole)) {
        circuitBreaker.check(event.sessionID, event.tool, event.input);
      }
      try {
      if (shellPolicy.cybertronRoles.includes(actorRole) && !ENTRY_ROLES.has(actorRole) && !childBinding && !isDirectLight) {
        throw new Error(`Cybertron: ${actorRole} cannot run directly without a Prima dispatch; switch to prima or thirteenth`);
      }
      const boundRun = childBinding?.run_id || await ctx.storage.get(`run/${event.sessionID}`);
      const boundAccess = await ctx.storage.get(`access/${event.sessionID}`)
        || childBinding?.access_mode || (isDirectLight ? 'workspace-write' : undefined);
      const rawWritePath = event.input?.path ?? event.input?.filePath;
      let boundBase = childBinding?.worktree_path || project;
      if (childBinding?.worktree_path && typeof rawWritePath === 'string' && !path.isAbsolute(rawWritePath)) {
        const relWt = path.relative(project, childBinding.worktree_path).split(path.sep).join('/');
        const normalizedRaw = rawWritePath.replace(/\\/g, '/').replace(/^\.\//, '');
        if (relWt && (normalizedRaw === relWt || normalizedRaw.startsWith(relWt + '/'))) {
          boundBase = project;
        }
      }
      const writeTarget = ['write', 'edit'].includes(event.tool)
        ? toolPath(boundBase, rawWritePath) : null;
      if (writeTarget && shellPolicy.cybertronRoles.includes(actorRole)) {
        if (boundAccess === 'read-only') throw new Error('This run is read-only');
        if (isDirectLight && actorRole === 'onyx-prime')
          throw new Error('Cybertron: onyx-prime is read-only even in light mode');
        if (isDirectLight && outsideProject(project, writeTarget))
          throw new Error('Cybertron: external file writes require prima/host single-file approval');
        if (existsSync(writeTarget) && lstatSync(writeTarget).nlink > 1 &&
            lstatSync(writeTarget).isFile()) throw new Error('Cybertron cannot edit a hard-linked file');
        let ancestor = writeTarget;
        while (!existsSync(ancestor) && path.dirname(ancestor) !== ancestor)
          ancestor = path.dirname(ancestor);
        const canonical = path.join(realpathSync(ancestor), path.relative(ancestor, writeTarget));
        const targetCheck = childBinding?.worktree_path
          ? path.relative(childBinding.worktree_path, writeTarget)
          : writeTarget;
        const canonicalCheck = childBinding?.worktree_path
          ? path.relative(childBinding.worktree_path, canonical)
          : canonical;
        if (protectedTarget(targetCheck) || protectedTarget(canonicalCheck))
          throw new Error('Cybertron configuration and run state are protected');
        if (childBinding && canonical !== writeTarget)
          throw new Error('Cybertron write target must use its canonical path');
        if (childBinding?.worktree_path) {
          if (outsideProject(childBinding.worktree_path, canonical))
            throw new Error('Cybertron: worktree child must write inside its isolated worktree');
          if (event.input && typeof event.input.path === 'string') event.input.path = canonical;
          if (event.input && typeof event.input.filePath === 'string') event.input.filePath = canonical;
        }
      }
      if (['write', 'edit'].includes(event.tool) && writeTarget && childBinding?.external_scope.length && outsideProject(project, writeTarget)) {
        if (typeof ctx.permission?.hook !== 'function' || !event.id ||
            !await ctx.storage.get(`bound/${event.sessionID}`))
          throw new Error('External write needs a verified OpenCode child permission binding');
        if (childBinding.external_scope.length !== 1)
          throw new Error('An external write node must declare exactly one file');
        const declared = childBinding.external_scope[0];
        const canonical = path.join(realpathSync(path.dirname(writeTarget)), path.basename(writeTarget));
        if (canonical !== declared)
          throw new Error(`External write is restricted to ${declared}`);
        let payloadDigest;
        if (event.tool === 'write') {
          if (typeof event.input.content !== 'string')
            throw new Error('External write requires exact text content');
          payloadDigest = contentDigest(event.input.content);
        } else {
          payloadDigest = contentDigest(JSON.stringify({
            oldString: event.input?.oldString ?? '',
            newString: event.input?.newString ?? '',
            target: declared,
          }));
        }
        const receipt = { run_id: childBinding.run_id, call_id: childBinding.call_id,
          tool_call_id: event.id, target: declared, content_sha256: payloadDigest };
        if ([...externalWrites.values()].some(active => active.receipt.target === declared))
          throw new Error('An exact-file write is already active for this target');
        const key = externalWriteKey(event.sessionID, event.id);
        const write = { receipt, file: externalFileState(declared), approval: 'pending' };
        externalWrites.set(key, write);
        try {
          const status = await recordExternalWrite(write, 'inspect');
          if (status.outcome !== 'available')
            throw new Error(`Previous external write outcome: ${status.outcome}. Do not retry this action.`);
          if (typeof event.input.path === 'string') event.input.path = declared;
          if (typeof event.input.filePath === 'string') event.input.filePath = declared;
          if (!event.input.path && !event.input.filePath) event.input.path = declared;
          return;
        } catch (error) {
          externalWrites.delete(key);
          throw error;
        }
      }
      if (boundRun && ['bash', 'shell', 'write', 'edit'].includes(event.tool)) {
        const inferredKinds = inferGrantKinds(project, event.tool, event.input);
        const dispatch = inferredKinds.length && childBinding?.call_id
          ? await ctx.storage.get(`dispatch/${childBinding.call_id}`) : null;
        if (dispatch?.node_id) {
          const gate = await bridge('gate_tool', project, {
            run_id: boundRun, node_id: dispatch.node_id,
            tool: event.tool, input: event.input,
            call_id: childBinding?.call_id,
          }, event.signal);
          if (gate.action === 'needs_grant')
            throw new Error(`Cybertron: grant required (${gate.kinds.join(', ')}) for node ${gate.node_id}. Stop immediately and report this to prima so prima can request human approval via cy_escalate and cy_ask.`);
        }
      }
      if (boundRun && boundAccess === 'danger-full-access' &&
          ['bash', 'shell', 'write', 'edit'].includes(event.tool)) {
        const verdict = await bridge('intercept', project, {
          run_id: boundRun, tool: event.tool, input: event.input,
          node_id: childBinding?.node_id,
        }, event.signal);
        if (verdict.action === 'confirm') {
          await ctx.storage.set(`danger/${event.sessionID}`, {
            command_sha256: verdict.command_sha256, tool: event.tool,
            at: Date.now(),
          });
          throw new Error(`Cybertron: full-access dangerous action requires confirmation. ${verdict.instruction}`);
        }
      }
      if (['read', 'glob', 'grep'].includes(event.tool) &&
          shellPolicy.cybertronRoles.includes(actorRole)) {
        const candidates = [
          event.input?.filePath, event.input?.path, event.input?.file,
          event.input?.pattern, event.input?.dir, event.input?.include, event.input?.glob,
        ];
        for (const raw of candidates) {
          const values = Array.isArray(raw) ? raw : [raw];
          for (const value of values)
            if (reviewerPathDenied(value))
              throw new Error(`Cybertron: ${actorRole} cannot read sensitive path: ${value}`);
        }
      }
      if (event.tool === 'shell' || event.tool === 'bash') {
        const role = actorRole;
        const command = typeof event.input === 'string'
          ? event.input : (event.input?.command ?? event.input?.cmd);
        if (typeof command !== 'string' || !command.trim())
          throw new Error('Cybertron: shell command must be a non-empty string');
        if (/[\n\r;|&<>`]|\$\(/.test(command)) {
          await ctx.storage.set(`tool_error/${event.sessionID}`, true);
          throw new Error('Cybertron: shell chaining, redirection, or substitution is denied');
        }
        if (boundAccess !== 'danger-full-access' && isDangerousCommand(command)) {
          await ctx.storage.set(`tool_error/${event.sessionID}`, true);
          throw new Error(`Cybertron: dangerous command requires explicit approval: ${command}`);
        }
        if (isDirectLight) {
          const kinds = inferGrantKinds(project, event.tool, event.input);
          if (kinds.some(kind => ['vcs.push', 'device', 'deploy', 'pkg.install'].includes(kind)))
            throw new Error(`Cybertron: ${kinds.join(', ')} requires human approval via prima`);
          return;
        }
        const policy = shellPolicy.roles?.[role];
        if (!policy) {
          if ((shellPolicy.cybertronRoles || []).includes(role))
            throw new Error(`Cybertron: ${role} has no shell allow-list`);
          return;
        }
        const verdict = shellVerdict(policy, command);
        if (verdict === 'deny') {
          await ctx.storage.set(`tool_error/${event.sessionID}`, true);
          throw new Error(`Cybertron: shell command denied by policy: ${command}`);
        }
        if (verdict === 'unlisted') {
          await ctx.storage.set(`tool_error/${event.sessionID}`, true);
          throw new Error(`Cybertron: shell command is not allow-listed for ${role}: ${command}`);
        }
        if (verdict === 'allow' && shellPolicy.fencedShellCommands[role])
          throw new Error('Cybertron: use cy_shell for software commands in a verified project node');
        return;
      }
      if (event.tool !== 'subagent') return;
      const actor = actorRole;
      const target = event.input?.agentID || event.input?.agent || event.input?.agentId;
      if (actor !== 'prima') {
        if (shellPolicy.cybertronRoles.includes(actor) || shellPolicy.cybertronRoles.includes(target))
          throw new Error('Only prima may dispatch a Cybertron subagent');
        return;
      }
      let run_id = await ctx.storage.get(`run/${event.sessionID}`);
      if (run_id) {
        const current = await bridge('state', project, { run_id }, event.signal);
        if (runIsTerminal(current)) {
          // Without this, a planner dispatch after a finished run is treated
          // as a node dispatch and fails with 'requires node card'.
          await ctx.storage.remove(`run/${event.sessionID}`);
          run_id = null;
        }
      }
      if (target === 'thirteenth') {
        if (await ctx.storage.get(`planning-request/${event.sessionID}`))
          throw new Error('Wait for the active planning handoff using cy_state(wait=true)');
        const supersede = await ctx.storage.get(`supersede/${event.sessionID}`);
        const state = run_id && !supersede
          ? await bridge('planning_handoff', project, { run_id, parent_session_id: event.sessionID }, event.signal)
          : null;
        await ctx.storage.set(`planning-request/${event.sessionID}`,
          state ? { run_id, plan_revision: state.plan_revision } : {});
        return;
      }
      if (!run_id) throw new Error('No ready Cybertron node; dispatch thirteenth to plan first');
      if (await ctx.storage.get(`planning-request/${event.sessionID}`))
        throw new Error('Wait for the planning handoff before dispatching an execution node');
      if (event.input?.sessionID || event.input?.sessionId || event.input?.task_id)
        throw new Error('A Cybertron node needs a fresh native child. Omit the previous child session ID.');
      if (await ctx.storage.get(`read-only/${event.sessionID}`) &&
          (await bridge('state', project, { run_id }, event.signal)).access_mode !== 'read-only')
        throw new Error('A writing run cannot dispatch during a read-only turn');
      const { nodeID, role, callID, card } = nativeDispatch(event);
      const args = { run_id, node_id: nodeID, role, card, call_id: callID };
      let result = await bridge('before', project, args, event.signal);
      // The previous background child binds its scope before its first model call.
      // A parallel writer waits for that binding, not for its peer to finish.
      const deadline = Date.now() + 5000;
      while (result.deferred === 'writer_binding' && Date.now() < deadline && !event.signal?.aborted) {
        await new Promise(resolve => setTimeout(resolve, 100));
        result = await bridge('before', project, args, event.signal);
      }
      if (result.rejected) {
        if (result.needs_grant) {
          throw new Error(`Cybertron: grant required for ${result.node_id}: ${result.needs_grant.join(', ')}; call cy_escalate, then cy_ask for human approval`);
        }
        throw new Error(result.reason);
      }
      await ctx.storage.set(`dispatch/${callID}`, { run_id, token: result.token,
        node_id: result.node_id, write_scope: result.write_scope,
        kind: result.kind, check_target: result.check_target,
        planned_verification: result.planned_verification,
        external_scope: result.external_scope || [],
        requires: result.requires || [],
        access_mode: result.access_mode || 'workspace-write',
        worktree_path: result.worktree_path || null,
        worktree_branch: result.worktree_branch || null,
        started_ms: Date.now(), parent_session_id: event.sessionID });
      } catch (err) {
        if (!err?.isCircuitBreaker && shellPolicy.cybertronRoles.includes(actorRole) && !ENTRY_ROLES.has(actorRole)) {
          const cid = eventCallKey(event);
          if (cid) failedBeforeCalls.add(cid);
          circuitBreaker.recordFailure(event.sessionID, event.tool, event.input);
        }
        throw err;
      }
    });
    await ctx.tool.hook('execute.after', async event => {
      const actorRole = event.agent || (await ctx.session.get({ sessionID: event.sessionID }))?.agent;
      const afterCallKey = eventCallKey(event);
      const alreadyCountedInBefore = afterCallKey && failedBeforeCalls.delete(afterCallKey);
      if (shellPolicy.cybertronRoles.includes(actorRole) && !ENTRY_ROLES.has(actorRole)) {
        if ((event.status === 'error' || event.error) && !alreadyCountedInBefore) {
          circuitBreaker.recordFailure(event.sessionID, event.tool, event.input);
        } else if (event.status === 'completed' && !event.error) {
          circuitBreaker.recordSuccess(event.sessionID);
        }
      }
      const key = externalWriteKey(event.sessionID, event.id);
      const write = externalWrites.get(key);
      if (write && ['write', 'edit'].includes(event.tool)) {
        externalWrites.delete(key);
        if (event.status === 'completed' && write.approval === 'approved') {
          await recordExternalWrite(write, 'applied');
        } else if (write.approval !== 'denied') {
          const reason = event.error?.error?.permission ?? event.error?.permission;
          const detail = typeof reason === 'string' ? reason : 'write outcome unverified';
          await recordExternalWrite(write,
            write.approval === 'approved' ? 'unverified' : 'blocked_by_host', detail);
        }
      }
      if ((event.status === 'error' || event.error) &&
          ['bash', 'shell', 'write', 'edit'].includes(event.tool))
        await ctx.storage.set(`tool_error/${event.sessionID}`, true);
      if (event.tool === 'read' && event.status === 'completed' &&
          ['micronus-prime', 'liege-maximo'].includes(actorRole)) {
        const binding = await ctx.storage.get(`child/${event.sessionID}`);
        const target = toolPath(project, event.input?.path ?? event.input?.filePath);
        if (binding && target && await ctx.storage.get(`bound/${event.sessionID}`))
          await bridge('review_read', project, { run_id: binding.run_id, call_id: binding.call_id,
            child_session_id: event.sessionID, path: target, output_sha256: digest(event.result) });
      }
      if (event.tool === 'question') {
        // The native OpenCode question card is the only user-facing ask UI.
        // Persist its question and the structured answer in the run ledger so
        // the plan is auditable without a second text prompt.
        const call_id = event.callID || event.id || event.toolCallID;
        if (event.status !== 'completed') return;
        const selected = await ctx.session.get({ sessionID: event.sessionID });
        if (!['prima', 'thirteenth'].includes(event.agent || selected.agent)) return;
        const handoff = selected.parentID && await ctx.storage.get(`planning-request/${selected.parentID}`);
        const run_id = handoff?.run_id || await ctx.storage.get(`run/${event.sessionID}`);
        const asked = Array.isArray(event.input?.questions)
          ? event.input.questions.map(item => String(item?.question || '').trim()).filter(Boolean) : [];
        const answers = event.result?.metadata?.answers || event.result?.answers;
        if (!asked.length || !Array.isArray(answers)) return;
        for (let index = 0; index < asked.length; index += 1) {
          const answer = Array.isArray(answers[index]) ? answers[index].map(String) : [];
          try {
            const entry = { question: asked[index], answers: answer };
            if (run_id) {
              await bridge('ask', project, { run_id, ...entry }, ctx.signal);
            } else {
              const key = `intake/questions/${event.sessionID}`;
              await ctx.storage.set(key, [...await ctx.storage.get(key) || [], entry]);
            }
          } catch (error) {
            // Never turn a completed user answer into a failed tool call.
            console.warn(`Cybertron: could not record question answer (${call_id || 'no call id'}): ${error.message}`);
          }
        }
        return;
      }
      if (event.tool !== 'subagent') return;
      const call_id = event.callID || event.id || event.toolCallID;
      const started = call_id ? await ctx.storage.get(`dispatch/${call_id}`) : null;
      if (!started) {
        const target = event.input?.agentID || event.input?.agent || event.input?.agentId;
        const child = childSession(event.result);
        if (target === 'thirteenth' && child) {
          await ctx.storage.set(`planning-child/${event.sessionID}`, child);
        } else if (target === 'thirteenth') {
          await ctx.storage.remove(`planning-request/${event.sessionID}`);
        }
        return; // A rejected before-hook has no dispatch to settle.
      }
      const child_session_id = childSession(event.result);
      const tool_status = nativeToolStatus(event);
      if (!child_session_id && tool_status === 'completed') {
        await bridge('recover_dispatch', project, {
          run_id: started.run_id, call_id, reason: 'native subagent returned without child session ID',
        }, event.signal).catch(() => {});
        throw new Error('native subagent session ID is required');
      }
      await bridge('after', project, {
        run_id: started.run_id, call_id, token: started.token, child_session_id,
        tool_status, duration_ms: Math.max(0, Date.now() - started.started_ms),
        output_sha256: digest(event.result || event.error?.message || ''),
      }, event.signal);
      if (child_session_id && tool_status === 'completed') {
        await ctx.storage.set(`child/${child_session_id}`, {
          run_id: started.run_id, call_id, node_id: started.node_id,
          kind: started.kind, check_target: started.check_target,
          planned_verification: started.planned_verification,
          write_scope: started.write_scope, external_scope: started.external_scope || [],
          requires: started.requires || [],
          access_mode: started.access_mode || 'workspace-write',
          worktree_path: started.worktree_path || null,
          worktree_branch: started.worktree_branch || null,
          parent_session_id: started.parent_session_id,
        });
        await ctx.storage.set(`access/${child_session_id}`,
          started.access_mode || 'workspace-write');
      }
    });
    if (typeof ctx.permission?.hook === 'function') {
      await ctx.permission.hook('evaluate', async evaluation => {
        if (!['edit', 'external_directory'].includes(evaluation.action) ||
            evaluation.effect === 'deny') return;
        const binding = await ctx.storage.get(`child/${evaluation.sessionID}`);
        if (!binding?.external_scope.length) return;
        const resources = evaluation.resources || [];
        if (evaluation.action === 'edit' &&
            !resources.some(resource => path.isAbsolute(resource))) return;
        const write = externalWrites.get(externalWriteKey(evaluation.sessionID, evaluation.source?.id));
        const deny = message => {
          evaluation.effect = 'deny';
          evaluation.message = message;
        };
        if (!write || resources.length !== 1)
          return deny('External access is restricted to the active single-file write');
        const { target } = write.receipt;
        if (evaluation.action === 'external_directory') {
          if (resources[0] !== path.join(path.dirname(target), '*'))
            return deny('External directory does not match the active file');
          // The directory resource is only a routing check for this exact
          // native write. There is no directory approval or saved directory rule.
          evaluation.effect = 'allow';
          return;
        }
        if (resources[0] !== target)
          return deny('External edit does not match the declared file');
        if (evaluation.metadata?.cybertron_single_file_approval === true) {
          evaluation.effect = 'ask';
          evaluation.message = write.file.exists ? 'Approve replacement of this file' : 'Approve creation of this file';
          return;
        }

        const diff = evaluation.metadata?.files?.[0];
        if (diff?.file === target && Number.isSafeInteger(diff.additions)
            && Number.isSafeInteger(diff.deletions))
          write.changedLines = diff.additions + diff.deletions;
        const status = await recordExternalWrite(write, 'requested');
        if (status.outcome !== 'requested')
          return deny(`Previous external write outcome: ${status.outcome}`);
        try {
          // Native edit uses save=["*"]. Use the same host permission action
          // with an exact resource and no reusable approval.
          await ctx.permission.assert({
            sessionID: evaluation.sessionID, agent: evaluation.agent,
            source: evaluation.source, action: 'edit', resources: [target], save: [],
            metadata: { cybertron_single_file_approval: true, target,
              operation: write.file.exists ? 'replace' : 'create',
              content_sha256: write.receipt.content_sha256 },
          });
        } catch (error) {
          write.approval = 'denied';
          const detail = error?._tag === 'Permission.BlockedError' ? 'edit' : undefined;
          await recordExternalWrite(write, detail ? 'blocked_by_host' : 'denied', detail);
          return deny(detail ? 'OpenCode denied this edit' : 'External file approval did not succeed');
        }
        let sameFile = false;
        try {
          sameFile = externalFileState(target).identity === write.file.identity;
        } catch { /* The target or its parent is no longer safe to use. */ }
        if (!sameFile) {
          write.approval = 'denied';
          await recordExternalWrite(write, 'blocked_by_host', 'target changed while awaiting approval');
          return deny('External write target changed while awaiting approval');
        }
        await recordExternalWrite(write, 'approved');
        write.approval = 'approved';
        evaluation.effect = 'allow';
      });
    }
    await ctx.session.hook('context', async event => {
      if (!shellPolicy.cybertronRoles.includes(event.agent)) return;
      const session = await ctx.session.get({ sessionID: event.sessionID });
      const governanceMode = readGovernanceMode(project);
      if (event.agent === 'thirteenth') {
        const handoff = session.parentID && await ctx.storage.get(`planning-request/${session.parentID}`);
        if (session.parentID && !handoff) throw new Error('Planner has no active handoff from prima');
        for (const tool of ['cy_ask', 'cy_runs', 'cy_resume', 'cy_escalate', 'cy_new_run', 'cy_cancel',
          'cy_worktree_merge', 'cy_metrics', 'cy_check', 'cy_shell', 'cy_verify', 'cy_review_reject', 'cy_delete', 'subagent']) delete event.tools[tool];
        const original = session.parentID && requests.get(session.parentID);
        event.system.push({ type: 'text', text: handoff?.run_id
          ? `Cybertron replanning: call cy_state for run ${handoff.run_id} revision ${handoff.plan_revision}. Use cy_plan with operation {op: "revise", op_id, plan_revision, reason, nodes, retry_nodes}. Supply only changed/new nodes. Keep the goal, acceptance criteria, and authorized scopes. Preserve unrelated receipts. Retry failed checks after fixing their inputs.`
          : 'Cybertron planning: submit clear requests directly. Ask a native question only for a consequential ambiguity. For one exact Markdown document use alpha-trion, kind task, capability doc.write, verifiers ["scope_guard"], expected_content, and one artifact criterion bound by satisfies. For a clear one-file fix with existing regression tests, use template {type:"bug_fix", objective, write_scope:[exact file]} and satisfies {fix:[artifact and test criterion IDs]}. It produces one solus-prime task and runs the fixed test in the kernel. Omit review, accept, and diagnose for that case unless the user explicitly requests an independent judgment or has a concrete diagnostic need. Use forbidden_paths to protect tests from edits; a forbidden test.write capability would also forbid running the fixed test. For known cross-module or high-risk changes, plan disjoint implementations with only actual dependencies, a review.l2 node covering every affected producer, and an accept node depending on that reviewer. Attach routine tests to the implementations with verifiers ["scope_guard", "test"] and bind test criteria there. The kernel executes the test once for shared inputs and supplies its receipt to both judgment roles. Omit fixed verify nodes for routine tests. Supply kind on every explicit node. Submit narrow scopes. Prima takes over in this session.' });
        event.system.push({ type: 'text', text: governanceMode === 'light'
          ? 'Cybertron governance_mode=light: solus-prime may update both source and test files in a single node when convenient; omit L2/accept nodes for routine software tasks unless requested or touching firmware/device.'
          : `Cybertron governance_mode=${governanceMode}: follow standard/strict separation and verification requirements.` });
        if (original && !handoff?.run_id) event.system.push({ type: 'text', text:
          'Original user request, which takes precedence over assumptions in the handoff: ' + JSON.stringify(original) });
        const knowledgeDir = path.join(project, '.cybertron', 'knowledge');
        const knowledgeIndex = path.join(knowledgeDir, 'index.md');
        if (!handoff?.run_id && existsSync(knowledgeDir) && !lstatSync(knowledgeDir).isSymbolicLink()) {
          let excerpt = '';
          if (existsSync(knowledgeIndex) && !lstatSync(knowledgeIndex).isSymbolicLink()) {
            try { excerpt = readFileSync(knowledgeIndex, 'utf8').slice(0, 2000).trim(); } catch { /* ignore */ }
          }
          if (excerpt) {
            event.system.push({ type: 'text', text:
              `Cybertron cross-run architecture memory (.cybertron/knowledge/index.md):\n${excerpt}` });
          } else {
            event.system.push({ type: 'text', text:
              'Cybertron cross-run architecture memory exists under .cybertron/knowledge/. Inspect relevant docs before decomposing large multi-module plans.' });
          }
        }
        return;
      }
      if (event.agent !== 'prima') {
        const parentRun = session.parentID && await ctx.storage.get(`run/${session.parentID}`);
        if (!parentRun) {
          if (governanceMode === 'light' && LIGHT_DIRECT_ROLES.has(event.agent)) {
            if (!await ctx.storage.get(`direct-bound/${event.sessionID}`)) {
              const permissions = directLightPermissionRules({ role: event.agent });
              await ctx.session.update({ sessionID: event.sessionID, permissions });
              await ctx.storage.set(`direct-bound/${event.sessionID}`, true);
            }
            for (const tool of ['cy_state', 'cy_runs', 'cy_resume', 'cy_worktree_merge',
              'cy_milestone', 'cy_capabilities', 'cy_plan', 'cy_ask', 'cy_escalate',
              'cy_new_run', 'cy_cancel', 'cy_templates', 'cy_metrics', 'subagent', 'cy_verify',
              'cy_review_reject', 'cy_check', 'cy_shell']) delete event.tools[tool];
            if (!['solus-prime', 'nexus-prime'].includes(event.agent)) delete event.tools.cy_delete;
            event.system.push({
              type: 'text',
              text: `Cybertron light direct mode (${event.agent}): you may work directly inside the workspace. Hard red lines remain enforced (protected config/ledger paths, sensitive secret files, outside-project writes, and irreversible commands require prima/approval). Circuit breaker will stop repeated failed tool calls.`,
            });
            return;
          }
          for (const name of Object.keys(event.tools || {})) delete event.tools[name];
          event.system.push({
            type: 'text',
            text: `Cybertron: 角色 "${event.agent}" 只能由 prima 在受控任务图中派发，不支持直接调用。请不要执行任务，请直接告知用户切回默认入口 prima（或按 Shift+Tab 切到 thirteenth 规划）。`,
          });
          return;
        }
        let allowFencedShell = false;
        if (parentRun) {
          let binding;
          for (let attempt = 0; attempt < 100; attempt++) {
            binding = await ctx.storage.get(`child/${event.sessionID}`);
            if (binding) break;
            await new Promise(resolve => setTimeout(resolve, 50));
          }
          if (!binding || binding.run_id !== parentRun ||
              binding.parent_session_id !== session.parentID) {
            throw new Error('Native child has no verified Cybertron node binding');
          }
          if (!await ctx.storage.get(`bound/${event.sessionID}`)) {
            const permissions = childPermissionRules({
              project,
              accessMode: binding.access_mode === 'danger-full-access' && !binding.write_scope.length
                ? 'read-only' : binding.access_mode,
              writeScope: binding.write_scope,
              externalScope: binding.external_scope,
              worktreePath: binding.worktree_path,
            });
            if (event.agent === 'vector-prime' && binding.access_mode !== 'read-only') {
              for (const effect of ['allow', 'ask', 'deny'])
                for (const resource of shellPolicy.roles[event.agent][effect])
                  permissions.push({ action: 'shell', resource, effect });
            } else if (event.agent === 'vector-prime') {
              for (const resource of shellPolicy.roles[event.agent].allow)
                permissions.push({ action: 'shell', resource, effect: 'allow' });
              for (const resource of shellPolicy.roles[event.agent].deny)
                permissions.push({ action: 'shell', resource, effect: 'deny' });
            } else if (event.agent === 'nexus-prime' && binding.access_mode !== 'read-only' &&
                (binding.requires || []).some(kind => ['pkg.install', 'device', 'deploy'].includes(kind))) {
              for (const effect of ['ask', 'deny'])
                for (const resource of shellPolicy.roles[event.agent][effect] || [])
                  permissions.push({ action: 'shell', resource, effect });
            }
            await ctx.session.update({ sessionID: event.sessionID, permissions });
            const updated = await ctx.session.get({ sessionID: event.sessionID });
            if (!samePermissionRules(updated.permissions, permissions))
              throw new Error('Native child permission binding was not persisted');
            const dispatch = await ctx.storage.get(`dispatch/${binding.call_id}`);
            if (!dispatch || dispatch.run_id !== binding.run_id)
              throw new Error('Missing bound native dispatch receipt');
            await bridge('bind', project, { run_id: binding.run_id, call_id: binding.call_id,
              token: dispatch.token, child_session_id: event.sessionID,
              write_scope: binding.write_scope,
              external_scope: binding.external_scope || [] });
            await ctx.storage.set(`bound/${event.sessionID}`, true);
          }
          const commands = shellPolicy.fencedShellCommands[event.agent];
          const availableCommands = commands ? commands.filter(argv => binaryAvailable(argv[0])) : [];
          allowFencedShell = Boolean(availableCommands.length && binding.access_mode === 'workspace-write' &&
            !binding.check_target && ['task', 'review'].includes(binding.kind));
          const allowGrantedAskShell = event.agent === 'nexus-prime' && binding.access_mode !== 'read-only' &&
            (binding.requires || []).some(kind => ['pkg.install', 'device', 'deploy'].includes(kind));
          if (commands) {
            if (!allowGrantedAskShell) delete event.tools.shell;
            delete event.tools.bash;
          }
          if (allowFencedShell) event.system.push({ type: 'text', text:
            'Use cy_shell for this node. Allowed argv prefixes: ' + JSON.stringify(availableCommands) });
          if (binding.worktree_path) {
            event.system.push({ type: 'text', text:
              `Cybertron isolated worktree: work exclusively inside ${binding.worktree_path} (branch ${binding.worktree_branch}). Use paths inside this worktree directory when reading or editing your write_scope. For cy_shell, cwd is already rooted at the worktree — pass "." or omit cwd.` });
          }
          if (binding.check_target) {
            event.system.push({ type: 'text', text: `This node requires cy_check with target "${binding.check_target}". Run that tool once now and return its real receipt to Prima.` });
          } else if (binding.planned_verification && binding.kind === 'review') {
            for (const tool of ['cy_check', 'shell', 'bash']) delete event.tools[tool];
            event.system.push({ type: 'text', text: 'Review the supplied diff and existing fixed-check receipts. Read the relevant project files with permitted read-only tools, then report findings.' });
            const state = await bridge('state', project, { run_id: binding.run_id });
            event.system.push({ type: 'text', text: JSON.stringify({
              scope: state.verification_scope, diffs: state.planning_context.diffs,
              checks: state.planning_context.checks.map(({ node_id, gate, status, receipt }) =>
                ({ node_id, gate, status, receipt })),
            }) });
          } else if (binding.kind === 'verify' && event.agent === 'megatronus') {
            const state = await bridge('state', project, { run_id: binding.run_id });
            const receipts = state.planning_context.checks.map(check => ({
              node_id: check.node_id, target: check.gate, status: check.status,
              plan_revision: check.plan_revision, receipt: check.receipt,
            }));
            event.system.push({ type: 'text', text: 'Check these kernel-bound results against the criteria, '
              + 'then call cy_verify with passed and findings. The kernel already verified the binding and hashes. '
              + 'Use the received evidence, without searching ledger files. '
              + JSON.stringify({ run_id: state.run_id, revision: state.plan_revision,
                criteria: state.intent_coverage, gates: state.passed_gates, receipts,
                reviews: state.planning_context.receipts.filter(result => result.review_reads)
                  .map(({ node_id, review_reads, evidence }) => ({ node_id, review_reads, evidence })) }) });
          }
        }
        delete event.tools.cy_state;
        delete event.tools.cy_runs;
        delete event.tools.cy_resume;
        delete event.tools.cy_worktree_merge;
        delete event.tools.cy_milestone;
        delete event.tools.cy_capabilities;
        delete event.tools.cy_plan;
        delete event.tools.cy_ask;
        delete event.tools.cy_escalate;
        delete event.tools.cy_new_run;
        delete event.tools.cy_cancel;
        delete event.tools.question;
        delete event.tools.cy_templates;
        delete event.tools.cy_metrics;
        delete event.tools.subagent;
        if (!allowFencedShell) delete event.tools.cy_shell;
        if (event.agent !== 'liege-maximo') delete event.tools.cy_review_reject;
        if (!['quintus-prime', 'micronus-prime', 'nexus-prime', 'alchemist'].includes(event.agent))
          delete event.tools.cy_check;
        if (!['solus-prime', 'nexus-prime'].includes(event.agent)) delete event.tools.cy_delete;
        if (event.agent !== 'megatronus') delete event.tools.cy_verify;
        return;
      }
      delete event.tools.cy_review_reject;
      delete event.tools.cy_plan;
      if (event.tools.subagent) event.tools.subagent.description +=
        ' For Cybertron nodes set input.description to the exact card from cy_state, including the square brackets and |. A planning handoff to thirteenth uses a short description.';
      if (!event.tools.subagent && !event.tools.execute)
        throw new Error('Native subagent tool is unavailable for prima; disable the legacy cybertron.runtime plugin in this project with plugins: ["-cybertron.runtime"] and restart OpenCode');
      const expected = primaryModel(project);
      if (expected && (event.model.providerID !== expected.providerID ||
          event.model.id !== expected.id || event.model.variant !== expected.variant)) {
        // The user can switch models in OpenCode at any time. Adapt to the
        // active session model instead of failing the whole turn; the note
        // makes the mismatch visible without discarding the user's choice.
        const expectedName = `${expected.providerID}/${expected.id}${expected.variant ? '#' + expected.variant : ''}`;
        const activeName = `${event.model.providerID}/${event.model.id}${event.model.variant ? '#' + event.model.variant : ''}`;
        await ctx.storage.set(`model/override/${event.sessionID}`, event.model);
        event.system.push({ type: 'text', text:
          `Cybertron: active session model ${activeName} differs from the configured Prima default ${expectedName}. Continue with the session-selected model; do not claim a model switch.` });
      }
      delete event.tools.cy_verify;
      delete event.tools.cy_check;
      delete event.tools.cy_shell;
      delete event.tools.cy_delete;
      event.system.push({ type: 'text', text:
        `Cybertron dispatcher (governance_mode=${governanceMode}): call cy_state first to discover a same-session plan. In another session, use cy_runs and cy_resume if the user wants to continue a persisted run. For a new request send the original user request to thirteenth. A clear one-file fix with existing tests should have one implementation node and a kernel-run test. Let the plan and actual risk determine additional review or acceptance. Follow next_actions and use each exact kernel card. Dispatch all ready independent nodes in the background before waiting with cy_state(wait=true). After a failed check keep dispatching unrelated ready nodes. When next_actions names thirteenth, give it the existing run ID, revision and failure evidence for a local revision. Pass existing kernel evidence to review and acceptance. Continue until the ledger completes, the user must decide, or the ledger identifies an unresolved blocker.` });
    });
    return () => interruptionEvents.abort();
  },
});
