import path from 'node:path';
import os from 'node:os';
import { existsSync, lstatSync, readFileSync, realpathSync } from 'node:fs';

export function nativeDispatch(event) {
  const card = event.input?.description;
  const match = /^\[([^\]]+)\] ([^|]+) \| (.+)$/.exec(card || '');
  const role = event.input?.agentID || event.input?.agent || event.input?.agentId;
  const callID = event.callID || event.id || event.toolCallID;
  if (!match || !role || !callID) {
    throw new Error('Native subagent requires node card, role, and call ID');
  }
  return { nodeID: match[1], capability: match[2].trim(), writeScope: match[3].trim(),
    role, callID, card };
}

export function childSession(result) {
  const direct = result?.sessionID || result?.sessionId || result?.metadata?.sessionID;
  if (typeof direct === 'string' && direct) return direct;
  const content = result?.content;
  if (typeof content === 'string') {
    try {
      const parsed = JSON.parse(content);
      return parsed.sessionID || parsed.sessionId || null;
    } catch { /* Host result is free text. */ }
  }
  return null;
}

export function nativeToolStatus(event) {
  if (event.status === 'completed') return 'completed';
  if (event.error?.name === 'AbortError') return 'cancelled';
  return 'error';
}

/**
 * Build the child-session permission rules for one dispatch. Under
 * workspace-write the project scopes are allowed directly; every declared
 * external path is `ask`, so the host gates it per call and the kernel can
 * record that the gate ran. `danger-full-access` keeps the existing open set.
 */
export function childPermissionRules({ project, accessMode, writeScope, externalScope, worktreePath }) {
  if (accessMode === 'danger-full-access') {
    return [
      { action: 'edit', resource: '*', effect: 'allow' },
      { action: 'external_directory', resource: '*', effect: 'allow' },
      { action: 'edit', resource: '.git/**', effect: 'deny' },
      { action: 'edit', resource: '.opencode/**', effect: 'deny' },
      { action: 'edit', resource: '.cybertron/runs/**', effect: 'deny' },
      { action: 'edit', resource: '.cybertron/templates/**', effect: 'deny' },
      { action: 'edit', resource: '.cybertron/worktrees/**', effect: 'deny' },
      { action: 'edit', resource: '.cybertron/milestones/**', effect: 'deny' },
      { action: 'edit', resource: '.cybertron/project.json', effect: 'deny' },
      { action: 'edit', resource: 'opencode.jsonc', effect: 'deny' },
      { action: 'shell', resource: '*', effect: 'deny' },
    ]
  }
  if (worktreePath) {
    const absScopes = (writeScope || []).map(resource => path.join(worktreePath, resource));
    let relScopes = [];
    if (project && !outsideProject(project, worktreePath)) {
      const relWt = path.relative(project, worktreePath).split(path.sep).join('/');
      if (relWt) {
        relScopes = (writeScope || []).map(resource =>
          path.posix.join(relWt, String(resource).replace(/\\/g, '/')));
      }
    }
    const wtScopes = [...new Set([...absScopes, ...relScopes])];
    return [
      { action: 'edit', resource: '*', effect: 'deny' },
      ...wtScopes.map(resource => ({ action: 'edit', resource, effect: 'allow' })),
      { action: 'shell', resource: '*', effect: 'deny' },
      { action: 'external_directory', resource: '*', effect: 'deny' },
      { action: 'external_directory', resource: path.join(worktreePath, '*'), effect: 'allow' },
    ];
  }
  const external = externalScope?.length === 1 ? [
    // V2 checks dirname(target)/* before checking the exact file with edit.
    // Both still require the plugin's per-tool scope check.
    { action: 'external_directory', resource: path.join(path.dirname(externalScope[0]), '*'), effect: 'ask' },
    { action: 'edit', resource: externalScope[0], effect: 'ask' },
  ] : [];
  return [
    { action: 'edit', resource: '*', effect: 'deny' },
    ...(writeScope || []).map(resource => ({ action: 'edit', resource, effect: 'allow' })),
    { action: 'shell', resource: '*', effect: 'deny' },
    { action: 'external_directory', resource: '*', effect: 'deny' },
    ...external,
  ]
}

export function samePermissionRules(actual, expected) {
  return Array.isArray(actual) && actual.length === expected.length &&
    expected.every((rule, index) => {
      const current = actual[index];
      return current?.action === rule.action && current.resource === rule.resource &&
        current.effect === rule.effect;
    });
}

export function outsideProject(project, target) {
  const relative = path.relative(project, target);
  return relative === '..' || relative.startsWith('..' + path.sep) || path.isAbsolute(relative);
}

export function toolPath(project, value) {
  if (typeof value !== 'string' || !value) return null;
  return path.resolve(project, value.startsWith('~/') ? path.join(os.homedir(), value.slice(2)) : value);
}

/** Identify the exact leaf before and after the approval wait. */
export function externalFileState(target) {
  const parent = path.dirname(target);
  if (realpathSync(parent) !== parent || !lstatSync(parent).isDirectory())
    throw new Error('External write requires an existing canonical parent directory');
  const directory = lstatSync(parent, { bigint: true });
  const file = lstatSync(target, { throwIfNoEntry: false, bigint: true });
  if (file && (!file.isFile() || file.nlink !== 1n))
    throw new Error('External write requires a regular file with no symbolic or hard links');
  return {
    exists: Boolean(file),
    identity: [directory.dev, directory.ino, file?.dev, file?.ino,
      file?.ctimeNs, file?.size].map(String).join(':'),
  };
}

/** A run that can no longer accept nodes; a new request may start a fresh run. */
export function runIsTerminal(state) {
  return Boolean(state) && (state.status === 'completed' || state.status === 'superseded' || state.status === 'cancelled');
}
const REVIEWER_DENY = [
  '.env', '.env.*', '*.pem', '*.key', '*.p12', '*.pfx', '*.keystore',
  '*.jks', 'id_rsa*', 'id_ed25519*', '.ssh/**', '.aws/**',
  '.config/gcloud/**', '.npmrc', '.pypirc', '.netrc', '.docker/config.json',
  'kubeconfig*', 'secrets/**', '**/secrets/**', 'credentials*', '.git/**',
];
const globToRegExp = pattern => '^' + pattern
  .replace(/[.+^${}()|[\]\\]/g, '\\$&')
  .replace(/\*\*/g, '.*')
  .replace(/\*/g, '[^/]*')
  .replace(/\?/g, '.') + '$';

export const GOVERNANCE_MODES = ['light', 'standard', 'strict'];
export const LIGHT_DIRECT_ROLES = new Set([
  'solus-prime', 'onyx-prime', 'alchemist', 'alpha-trion', 'quintus-prime', 'vector-prime',
]);
const LIGHT_WRITE_ROLES = new Set(['solus-prime', 'alchemist', 'alpha-trion', 'quintus-prime']);
const IRREVERSIBLE_GRANT_KINDS = new Set([
  'device', 'deploy', 'vcs.push', 'external.write', 'dangerous.confirm',
]);

export function readGovernanceMode(project) {
  try {
    const cfgPath = path.join(project, '.cybertron', 'project.json');
    if (!existsSync(cfgPath) || lstatSync(cfgPath).isSymbolicLink()) return 'light';
    const raw = JSON.parse(readFileSync(cfgPath, 'utf8'));
    if (GOVERNANCE_MODES.includes(raw?.governance_mode)) return raw.governance_mode;
  } catch { /* Fall back to default light mode when config is absent or unreadable. */ }
  return 'light';
}

export function defaultGrantMode(kind, governanceMode = 'light') {
  return (IRREVERSIBLE_GRANT_KINDS.has(kind) || governanceMode === 'strict') ? 'once' : 'run';
}

const GRANT_COMMAND_RULES = [
  [/\bgit\s+push\b/i, 'vcs.push'],
  [/\bgit\s+(?:add|commit|tag)\b/i, 'vcs.write'],
  [/\b(?:openocd|esptool|st-flash)\b|\bpio\s+run\b[^\n]*-t\s*upload/i, 'device'],
  [/\b(?:docker\s+push|kubectl\s+(?:apply|delete)|ssh|scp|rsync)\b/i, 'deploy'],
  [/\b(?:pip3?|pipx|uv|npm|pnpm|yarn|cargo|go)\s+(?:install|add|sync|ci|fetch|get|mod\s+tidy)\b/i, 'pkg.install'],
  [/\b(?:curl|wget)\b/i, 'network.read'],
];

export function inferGrantKinds(project, tool, payload) {
  if (tool === 'bash' || tool === 'shell') {
    const command = typeof payload === 'string' ? payload : (payload?.command ?? payload?.cmd);
    if (typeof command !== 'string' || !command.trim()) return [];
    const kinds = [];
    for (const [pattern, kind] of GRANT_COMMAND_RULES) {
      if (pattern.test(command) && !kinds.includes(kind)) kinds.push(kind);
    }
    return kinds;
  }
  if ((tool === 'write' || tool === 'edit') && payload && typeof payload === 'object') {
    const rawPath = payload.filePath ?? payload.path ?? payload.file;
    const resolved = toolPath(project, rawPath);
    if (resolved && outsideProject(project, resolved)) return ['write.expand'];
  }
  return [];
}

const DANGEROUS_COMMAND_PATTERNS = [
  /(^|[;&|]\s*)rm\s+-(?:[a-zA-Z]*r[a-zA-Z]*f|f[a-zA-Z]*r)\b/i,
  /\brm\b[^\n]*(?:--recursive[^\n]*--force|--force[^\n]*--recursive)/i,
  /\bmkfs(?:\.|\s|$)/i,
  /\bdd\b[^\n]*\bof\s*=\s*\/dev\//i,
  /\bshred\b/i,
  /\btruncate\b[^\n]*-s\s*0\b/i,
  /\bdrop\s+(?:database|table)\b/i,
  /\bgit\s+push\b[^\n]*(?:--force|-f)\b/i,
  /\bgit\s+reset\s+--hard\b/i,
  /\b(?:shutdown|reboot|halt|poweroff)\b/i,
  /\b(?:curl|wget)\b[^\n]*\|\s*(?:ba)?sh\b/i,
];

export function isDangerousCommand(command) {
  if (typeof command !== 'string' || !command.trim()) return false;
  return DANGEROUS_COMMAND_PATTERNS.some(pattern => pattern.test(command));
}

export function directLightPermissionRules({ role }) {
  const rules = [
    { action: 'read', resource: '*', effect: 'allow' },
    { action: 'glob', resource: '*', effect: 'allow' },
    { action: 'grep', resource: '*', effect: 'allow' },
    { action: 'edit', resource: '*', effect: LIGHT_WRITE_ROLES.has(role) ? 'allow' : 'deny' },
    { action: 'edit', resource: '.git/**', effect: 'deny' },
    { action: 'edit', resource: '.opencode/**', effect: 'deny' },
    { action: 'edit', resource: '.cybertron/**', effect: 'deny' },
    { action: 'edit', resource: 'opencode.jsonc', effect: 'deny' },
    { action: 'edit', resource: 'cybertron/registry.py', effect: 'deny' },
    { action: 'external_directory', resource: '*', effect: 'ask' },
  ];
  for (const pattern of REVIEWER_DENY) {
    rules.push({ action: 'read', resource: pattern, effect: 'deny' });
    rules.push({ action: 'glob', resource: pattern, effect: 'deny' });
    rules.push({ action: 'grep', resource: pattern, effect: 'deny' });
  }
  return rules;
}

export function createCircuitBreaker({ maxIdentical = 2, maxConsecutive = 4 } = {}) {
  const identicalCounts = new Map();
  const consecutiveCounts = new Map();

  const signature = (tool, input) => {
    let target = '';
    if (typeof input === 'string') target = input.slice(0, 200);
    else if (input && typeof input === 'object') {
      if (Array.isArray(input.commands)) {
        target = JSON.stringify(input.commands).slice(0, 200);
      } else if (Array.isArray(input.nodes)) {
        target = `nodes:${input.nodes.map(n => n?.node_id || '').join(',')}:${input.objective || ''}`.slice(0, 200);
      } else if (input.node_id && input.kind) {
        target = `${input.node_id}:${input.kind}:${input.reason || ''}`.slice(0, 200);
      } else if (input.agentID || input.agent || input.agentId || input.description) {
        target = `${input.agentID ?? input.agent ?? input.agentId ?? ''}:${input.description ?? ''}`.slice(0, 200);
      } else {
        target = String(
          input.path ?? input.filePath ?? input.file ?? input.command ?? input.cmd ?? input.target ?? input.pattern ?? '',
        ).slice(0, 200);
        if (!target) {
          try { target = JSON.stringify(input).slice(0, 200); } catch { target = ''; }
        }
      }
    }
    return `${tool}:${target}`;
  };

  return {
    signature,
    check(sessionID, tool, input) {
      if (!sessionID) return;
      const sig = signature(tool, input);
      const idMap = identicalCounts.get(sessionID);
      const identical = idMap?.get(sig) || 0;
      const consecutive = consecutiveCounts.get(sessionID) || 0;
      if (identical >= maxIdentical || consecutive >= maxConsecutive) {
        const err = new Error(
          `Cybertron Circuit Breaker: ${tool} repeated failed attempts (identical=${identical}, consecutive=${consecutive}). Stop immediately and report this blocker to prima or the user without retrying.`,
        );
        err.isCircuitBreaker = true;
        throw err;
      }
    },
    recordFailure(sessionID, tool, input) {
      if (!sessionID) return { identical: 0, consecutive: 0, tripped: false };
      const sig = signature(tool, input);
      let idMap = identicalCounts.get(sessionID);
      if (!idMap) {
        idMap = new Map();
        identicalCounts.set(sessionID, idMap);
      }
      const identical = (idMap.get(sig) || 0) + 1;
      idMap.set(sig, identical);
      const consecutive = (consecutiveCounts.get(sessionID) || 0) + 1;
      consecutiveCounts.set(sessionID, consecutive);
      return { identical, consecutive, tripped: identical >= maxIdentical || consecutive >= maxConsecutive };
    },
    recordSuccess(sessionID) {
      if (!sessionID) return;
      consecutiveCounts.delete(sessionID);
      identicalCounts.delete(sessionID);
    },
  };
}

export function reviewerPathDenied(value) {
  if (typeof value !== 'string' || !value) return false;
  let normalized = value.replace(/\\/g, '/');
  if (normalized.startsWith('./')) normalized = normalized.slice(2);
  if (normalized.split('/').includes('.git')) return true;
  if (normalized === '.env*' || normalized.endsWith('/.env*')) return true;
  return REVIEWER_DENY.some(pattern => new RegExp(globToRegExp(pattern)).test(normalized));
}
