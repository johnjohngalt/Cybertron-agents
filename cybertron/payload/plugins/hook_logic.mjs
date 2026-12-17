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

// Same command segmentation as cybertron/toolgate.py. The regexes are only the
// fallback Python uses when shlex cannot tokenize an unmatched quote.
const FALLBACK_GRANT_RULES = [
  [/\bgit\s+push\b/i, 'vcs.push'],
  [/\bgit\s+(?:add|commit|tag|reset|rebase|clean|merge|cherry-pick|revert)\b/i, 'vcs.write'],
  [/\b(?:openocd|esptool|st-flash)\b|\bpio\s+run\b[^\n]*(?:-t\s*upload|--target(?:=|\s+)upload|--upload-port)\b|\bmake\s+flash\b/i, 'device'],
  [/\b(?:docker\s+push|kubectl\s+(?:apply|delete)|ssh|scp|rsync)\b/i, 'deploy'],
  [/\b(?:pip3?|pipx|uv|npm|pnpm|yarn|cargo|go)\s+(?:install|i|add|sync|ci|fetch|get|mod\s+tidy)\b/i, 'pkg.install'],
  [/\b(?:curl|wget)\b/i, 'network.read'],
];
const GIT_VALUE_FLAGS = new Set(['-C', '-c', '--git-dir', '--work-tree', '--namespace', '--super-prefix', '--config-env']);
const GIT_WRITE_SUBCOMMANDS = new Set(['add', 'commit', 'tag', 'reset', 'rebase', 'clean', 'merge', 'cherry-pick', 'revert']);
const PKG_WRITE_SUBCOMMANDS = {
  pip: new Set(['install']),
  pip3: new Set(['install']),
  pipx: new Set(['install', 'upgrade', 'reinstall']),
  uv: new Set(['add', 'sync', 'pip']),
  npm: new Set(['install', 'i', 'ci', 'add', 'update']),
  pnpm: new Set(['install', 'i', 'add', 'update']),
  yarn: new Set(['add', 'install', 'up', 'upgrade']),
  cargo: new Set(['install', 'add', 'fetch', 'update']),
  go: new Set(['install', 'get']),
};
const SHELL_SEPARATORS = new Set([';', '&&', '||', '|', '\n', '&']);
const ENV_ASSIGN_RE = /^[A-Za-z_][A-Za-z0-9_]*=.*/;
const COMMAND_SUFFIXES = ['.exe', '.cmd', '.bat'];

class ShellSplitError extends Error {}

function commandName(token) {
  const base = String(token).split(/[/\\]/).pop().toLowerCase();
  for (const suffix of COMMAND_SUFFIXES) {
    if (base.endsWith(suffix) && base.length > suffix.length) return base.slice(0, -suffix.length);
  }
  return base;
}

/** POSIX shlex with punctuation_chars=";&|" and whitespace_split, matching toolgate.py. */
function splitShellTokens(command) {
  const punctuation = new Set(';&|');
  const whitespace = new Set(' \t\r\n');
  const quotes = new Set(`'"`);
  const pushback = [];
  let i = 0;

  const readChar = () => {
    if (pushback.length) return pushback.pop();
    if (i >= command.length) return '';
    return command[i++];
  };
  const skipComment = () => {
    let ch = readChar();
    while (ch && ch !== '\n') ch = readChar();
  };

  const readToken = () => {
    let state = ' ';
    let token = '';
    let quoted = false;
    let escapedState = ' ';
    const finish = result => (!quoted && result === '' ? null : result);
    while (true) {
      const next = readChar();
      if (state === ' ') {
        if (!next) return null;
        if (whitespace.has(next)) continue;
        if (next === '#') { skipComment(); continue; }
        if (next === '\\') { escapedState = 'a'; state = '\\'; continue; }
        if (punctuation.has(next)) { token = next; state = 'c'; continue; }
        if (quotes.has(next)) { state = next; continue; }
        token = next;
        state = 'a';
        continue;
      }
      if (quotes.has(state)) {
        quoted = true;
        if (!next) throw new ShellSplitError('No closing quotation');
        if (next === state) { state = 'a'; continue; }
        if (next === '\\' && state === '"') { escapedState = state; state = '\\'; continue; }
        token += next;
        continue;
      }
      if (state === '\\') {
        if (!next) throw new ShellSplitError('No escaped character');
        if ((escapedState === "'" || escapedState === '"') && next !== '\\' && next !== escapedState) token += '\\';
        token += next;
        state = escapedState;
        continue;
      }
      if (!next) return token || quoted ? finish(token) : null;
      if (whitespace.has(next)) {
        if (token || quoted) return finish(token);
        state = ' ';
        continue;
      }
      if (next === '#') {
        skipComment();
        if (token || quoted) return finish(token);
        state = ' ';
        continue;
      }
      if (state === 'c') {
        if (punctuation.has(next)) { token += next; continue; }
        if (!whitespace.has(next)) pushback.push(next);
        return finish(token);
      }
      if (quotes.has(next)) { state = next; continue; }
      if (next === '\\') { escapedState = 'a'; state = '\\'; continue; }
      if (!punctuation.has(next)) { token += next; continue; }
      pushback.push(next);
      return finish(token);
    }
  };

  const tokens = [];
  while (true) {
    const tok = readToken();
    if (tok == null) break;
    tokens.push(tok);
  }
  return tokens;
}

function splitSegments(command) {
  let tokens;
  try {
    tokens = splitShellTokens(command);
  } catch (error) {
    if (error instanceof ShellSplitError) return null;
    throw error;
  }
  const segments = [];
  let current = [];
  for (const token of tokens) {
    const punctuationOnly = token && [...token].every(ch => ';&|\n'.includes(ch));
    if (SHELL_SEPARATORS.has(token) || punctuationOnly) {
      if (current.length) segments.push(current);
      current = [];
    } else {
      current.push(token);
    }
  }
  if (current.length) segments.push(current);
  return segments;
}

const PYTHON_EXE_RE = /^(?:py|python\d*(?:\.\d+)?)$/;
const PYTHON_VALUE_FLAGS = new Set(['-X', '-W', '-c']);
const PIP_MODULES = new Set(['pip', 'pip.__main__']);
const INLINE_SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh']);
const MAX_UNWRAP = 4;
const DYNAMIC_RE = /[$`]|%[^%\s]+%/;
const SUDO_VALUE_FLAGS = new Set(['-u', '-g', '-h', '-p', '-C', '-T', '-r', '-t', '-U', '-D', '-R', '--user', '--group', '--host', '--prompt', '--close-from', '--role', '--type', '--other-user', '--command-timeout', '--chdir']);
const ENV_VALUE_FLAGS = new Set(['-u', '--unset', '-C', '--chdir', '-S', '--split-string']);
const TIMEOUT_VALUE_FLAGS = new Set(['-k', '--kill-after', '-s', '--signal']);
const UNSTATIC = Symbol('unstatic');

function isPythonInterpreter(exe) {
  return PYTHON_EXE_RE.test(exe);
}

function isStaticText(text) {
  return !DYNAMIC_RE.test(text);
}

function consumeValuedOptions(tokens, index, valueFlags) {
  while (index < tokens.length) {
    const tok = tokens[index];
    if (tok === '--') return index + 1;
    if (!tok.startsWith('-')) return index;
    const flag = tok.split('=')[0];
    index += valueFlags.has(flag) && !tok.includes('=') ? 2 : 1;
  }
  return index;
}

function skipOneWrapper(name, tokens, index) {
  if (name === 'sudo') return consumeValuedOptions(tokens, index + 1, SUDO_VALUE_FLAGS);
  if (name === 'env') {
    let cursor = index + 1;
    while (cursor < tokens.length) {
      const tok = tokens[cursor];
      if (tok === '--') return cursor + 1;
      if (ENV_ASSIGN_RE.test(tok)) { cursor += 1; continue; }
      if (tok.startsWith('-')) {
        const flag = tok.split('=')[0];
        cursor += ENV_VALUE_FLAGS.has(flag) && !tok.includes('=') ? 2 : 1;
        continue;
      }
      return cursor;
    }
    return cursor;
  }
  if (name === 'command') {
    let cursor = index + 1;
    while (cursor < tokens.length && ['-p', '-v', '-V'].includes(tokens[cursor])) cursor += 1;
    if (cursor < tokens.length && tokens[cursor] === '--') return cursor + 1;
    return cursor;
  }
  if (name === 'timeout') {
    let cursor = index + 1;
    while (cursor < tokens.length) {
      const tok = tokens[cursor];
      if (tok === '--') { cursor += 1; break; }
      if (tok.startsWith('-')) {
        const flag = tok.split('=')[0];
        cursor += TIMEOUT_VALUE_FLAGS.has(flag) && !tok.includes('=') ? 2 : 1;
        continue;
      }
      cursor += 1;
      break;
    }
    return cursor;
  }
  if (name === 'nice') {
    const cursor = index + 1;
    if (cursor >= tokens.length) return cursor;
    const tok = tokens[cursor];
    if (tok === '-n' || tok === '--adjustment') return cursor + 2;
    if (tok.startsWith('--adjustment=')) return cursor + 1;
    if (/^-\d+$/.test(tok)) return cursor + 1;
    return cursor;
  }
  if (name === 'nohup') {
    const cursor = index + 1;
    if (cursor < tokens.length && tokens[cursor] === '--') return cursor + 1;
    return cursor;
  }
  if (name === 'time') {
    const cursor = index + 1;
    if (cursor < tokens.length && (tokens[cursor] === '-p' || tokens[cursor] === '--portability')) return cursor + 1;
    return cursor;
  }
  if (name === 'exec') {
    let cursor = index + 1;
    while (cursor < tokens.length) {
      const tok = tokens[cursor];
      if (tok === '--') return cursor + 1;
      if (tok === '-a' || tok === '--argv0') { cursor += 2; continue; }
      if (tok.startsWith('-') && !tok.startsWith('--')) { cursor += 1; continue; }
      return cursor;
    }
    return cursor;
  }
  return null;
}

function commandStart(tokens) {
  let index = 0;
  while (index < tokens.length) {
    if (ENV_ASSIGN_RE.test(tokens[index])) { index += 1; continue; }
    const nxt = skipOneWrapper(commandName(tokens[index]), tokens, index);
    if (nxt == null || nxt <= index) return index;
    index = nxt;
  }
  return index;
}

function joinedStatic(tokens) {
  if (!tokens.length) return null;
  const text = tokens.length === 1 ? tokens[0] : tokens.join(' ');
  return isStaticText(text) ? text : UNSTATIC;
}

function inlineShellScript(rest) {
  let pos = 0;
  while (pos < rest.length) {
    const tok = rest[pos];
    if (tok === '--') return null;
    if (tok.startsWith('-') && !tok.startsWith('--') && tok.slice(1).includes('c')) {
      if (pos + 1 >= rest.length) return null;
      return isStaticText(rest[pos + 1]) ? rest[pos + 1] : UNSTATIC;
    }
    if (tok.startsWith('-')) { pos += 1; continue; }
    return null;
  }
  return null;
}

function switchScript(rest, flags) {
  for (let index = 0; index < rest.length; index += 1) {
    if (flags.has(rest[index].toLowerCase())) return joinedStatic(rest.slice(index + 1));
  }
  return null;
}

function powershellScript(rest) {
  const encoded = new Set(['-e', '-enc', '-encodedcommand', '/e', '/encodedcommand']);
  const commandFlags = new Set(['-c', '-command', '/c', '/command']);
  for (let index = 0; index < rest.length; index += 1) {
    const tok = rest[index];
    const flag = tok.toLowerCase().split('=')[0];
    if (encoded.has(flag)) return UNSTATIC;
    if (commandFlags.has(flag)) {
      if (tok.includes('=')) {
        const text = tok.split('=').slice(1).join('=');
        if (!text || !isStaticText(text)) return UNSTATIC;
        return text;
      }
      return joinedStatic(rest.slice(index + 1));
    }
  }
  return null;
}

function innerScript(exe, rest) {
  if (INLINE_SHELLS.has(exe)) return inlineShellScript(rest);
  if (exe === 'eval') return joinedStatic(rest);
  if (exe === 'cmd') return switchScript(rest, new Set(['/c', '/k', '-c', '-k']));
  if (exe === 'powershell' || exe === 'pwsh') return powershellScript(rest);
  return null;
}

function moduleAfterM(tok, rest, pos) {
  if (tok === '-m') {
    if (pos + 1 >= rest.length) return null;
    return { name: rest[pos + 1], next: pos + 2 };
  }
  if (tok.startsWith('-m') && !tok.startsWith('--') && tok.length > 2) {
    return { name: tok.slice(2), next: pos + 1 };
  }
  return null;
}

function pythonPipTail(rest) {
  let pos = 0;
  while (pos < rest.length) {
    const tok = rest[pos];
    const module = moduleAfterM(tok, rest, pos);
    if (module) {
      if (!PIP_MODULES.has(module.name.toLowerCase())) return null;
      return rest.slice(module.next);
    }
    if (!tok.startsWith('-')) return null;
    const flag = tok.split('=')[0];
    pos += PYTHON_VALUE_FLAGS.has(flag) && !tok.includes('=') ? 2 : 1;
  }
  return null;
}

function pythonPipInstall(rest) {
  const tail = pythonPipTail(rest);
  if (!tail) return false;
  const subs = tail.filter(tok => !tok.startsWith('-')).map(tok => tok.toLowerCase());
  return subs.length > 0 && subs[0] === 'install';
}

function inferSegment(tokens, depth = 0) {
  if (depth > MAX_UNWRAP) return [];
  const idx = commandStart(tokens);
  if (idx >= tokens.length) return [];
  const args = tokens.slice(idx);
  const exe = commandName(args[0]);
  const rest = args.slice(1);
  const inner = innerScript(exe, rest);
  if (inner === UNSTATIC) return [];
  if (typeof inner === 'string') return commandKinds(inner, depth + 1);
  const kinds = [];
  if (exe === 'git') {
    let pos = 0;
    while (pos < rest.length && rest[pos].startsWith('-')) {
      const flag = rest[pos];
      if (GIT_VALUE_FLAGS.has(flag) && !flag.includes('=')) pos += 2;
      else pos += 1;
    }
    if (pos < rest.length) {
      const sub = rest[pos].toLowerCase();
      if (sub === 'push') kinds.push('vcs.push');
      else if (GIT_WRITE_SUBCOMMANDS.has(sub)) kinds.push('vcs.write');
      else if ((sub === 'checkout' || sub === 'switch') && rest.slice(pos + 1).some(arg =>
        arg === '-f' || arg === '--force' || arg === '-b' || arg === '-B' || arg === '-c' || arg === '--orphan')) {
        kinds.push('vcs.write');
      }
    }
  } else if (exe === 'openocd' || exe === 'esptool' || exe === 'esptool.py' || exe === 'st-flash') {
    kinds.push('device');
  } else if ((exe === 'pio' || exe === 'platformio') && rest.length && rest[0].toLowerCase() === 'run') {
    for (let j = 0; j < rest.length - 1; j += 1) {
      const tok = rest[j + 1];
      if (tok === '--upload-port' || tok.startsWith('--upload-port=') || tok === '--target=upload' || tok === '-tupload') {
        kinds.push('device');
        break;
      }
      if ((tok === '-t' || tok === '--target') && j + 2 < rest.length && rest[j + 2].toLowerCase() === 'upload') {
        kinds.push('device');
        break;
      }
    }
  } else if (exe === 'make' && rest.some(tok => !tok.startsWith('-') && tok.toLowerCase() === 'flash')) {
    kinds.push('device');
  } else if (exe === 'cmake' && rest.includes('--build')) {
    for (let j = 0; j < rest.length; j += 1) {
      const tok = rest[j];
      if (tok === '--target=flash' || ((tok === '-t' || tok === '--target') && j + 1 < rest.length && rest[j + 1].toLowerCase() === 'flash')) {
        kinds.push('device');
        break;
      }
    }
  } else if (exe === 'docker' && rest.length && rest[0].toLowerCase() === 'push') {
    kinds.push('deploy');
  } else if (exe === 'kubectl') {
    const subs = rest.filter(tok => !tok.startsWith('-')).map(tok => tok.toLowerCase());
    if (subs.length && (subs[0] === 'apply' || subs[0] === 'delete')) kinds.push('deploy');
  } else if (exe === 'ssh' || exe === 'scp' || exe === 'rsync') {
    kinds.push('deploy');
  } else if (exe === 'curl' || exe === 'wget') {
    kinds.push('network.read');
  } else if (isPythonInterpreter(exe) && pythonPipInstall(rest)) {
    kinds.push('pkg.install');
  } else if (Object.hasOwn(PKG_WRITE_SUBCOMMANDS, exe)) {
    const subs = rest.filter(tok => !tok.startsWith('-')).map(tok => tok.toLowerCase());
    if (exe === 'yarn' && subs.length === 0) kinds.push('pkg.install');
    else if (exe === 'go' && subs.length >= 2 && subs[0] === 'mod' && subs[1] === 'tidy') kinds.push('pkg.install');
    else if (exe === 'uv' && subs.length >= 2 && subs[0] === 'pip' && subs[1] === 'install') kinds.push('pkg.install');
    else if (subs.length && PKG_WRITE_SUBCOMMANDS[exe].has(subs[0])) kinds.push('pkg.install');
  }
  return kinds;
}

function commandKinds(command, depth = 0) {
  if (depth > MAX_UNWRAP) return [];
  const segments = splitSegments(command);
  const found = [];
  if (!segments) {
    for (const [pattern, kind] of FALLBACK_GRANT_RULES) {
      if (pattern.test(command)) found.push(kind);
    }
  } else {
    for (const segment of segments) found.push(...inferSegment(segment, depth));
  }
  return [...new Set(found)];
}

function payloadPath(payload) {
  if (!payload || typeof payload !== 'object') return null;
  for (const key of ['filePath', 'file_path', 'path', 'file']) {
    if (typeof payload[key] === 'string') return payload[key];
  }
  return null;
}

export function inferGrantKinds(project, tool, payload) {
  if (tool === 'bash' || tool === 'shell') {
    const command = typeof payload === 'string' ? payload : (payload?.command ?? payload?.cmd);
    if (typeof command !== 'string' || !command.trim()) return [];
    return commandKinds(command);
  }
  if ((tool === 'write' || tool === 'edit' || tool === 'apply_patch') && payload && typeof payload === 'object') {
    const rawPath = payloadPath(payload);
    const resolved = toolPath(project, rawPath);
    if (resolved && outsideProject(project, resolved)) return ['write.expand'];
  }
  return [];
}

function normalizedGitCommands(command) {
  const segments = splitSegments(command);
  if (!segments) return [];
  const lines = [];
  for (const tokens of segments) {
    let idx = 0;
    while (idx < tokens.length && (ENV_ASSIGN_RE.test(tokens[idx]) || tokens[idx] === 'env' || tokens[idx] === 'command' || tokens[idx] === 'sudo')) {
      idx += 1;
    }
    if (idx >= tokens.length || commandName(tokens[idx]) !== 'git') continue;
    const rest = tokens.slice(idx + 1);
    let pos = 0;
    while (pos < rest.length && rest[pos].startsWith('-')) {
      const flag = rest[pos];
      if (GIT_VALUE_FLAGS.has(flag) && !flag.includes('=')) pos += 2;
      else pos += 1;
    }
    const args = rest.slice(pos);
    if (args.length) lines.push(['git', ...args].join(' '));
  }
  return lines;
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

function rmIsForcedRecursive(tokens) {
  const idx = commandStart(tokens);
  if (idx >= tokens.length || commandName(tokens[idx]) !== 'rm') return false;
  let recursive = false;
  let force = false;
  for (let i = idx + 1; i < tokens.length; i += 1) {
    const tok = tokens[i];
    if (tok === '--') break;
    if (tok.startsWith('--')) {
      if (tok === '--recursive' || tok.startsWith('--recursive=')) recursive = true;
      if (tok === '--force' || tok.startsWith('--force=')) force = true;
      continue;
    }
    if (tok.startsWith('-')) {
      const letters = tok.slice(1);
      if (letters.includes('r') || letters.includes('R')) recursive = true;
      if (letters.includes('f')) force = true;
      continue;
    }
    break;
  }
  return recursive && force;
}

export function isDangerousCommand(command, depth = 0) {
  if (typeof command !== 'string' || !command.trim()) return false;
  if (DANGEROUS_COMMAND_PATTERNS.some(pattern => pattern.test(command))) return true;
  // git -c/-C hides "git reset --hard" and "git push --force" from the raw regex.
  if (normalizedGitCommands(command).some(normalized =>
    DANGEROUS_COMMAND_PATTERNS.some(pattern => pattern.test(normalized)))) return true;
  if (depth > MAX_UNWRAP) return false;
  const segments = splitSegments(command);
  if (!segments) return false;
  for (const segment of segments) {
    if (rmIsForcedRecursive(segment)) return true;
    const idx = commandStart(segment);
    if (idx >= segment.length) continue;
    const inner = innerScript(commandName(segment[idx]), segment.slice(idx + 1));
    if (typeof inner === 'string' && inner && isDangerousCommand(inner, depth + 1)) return true;
  }
  return false;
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

export function isProtectedPath(target, caseInsensitive = process.platform === 'darwin' || process.platform === 'win32') {
  const fold = part => (caseInsensitive ? part.toLowerCase() : part);
  const parts = String(target).split(/[/\\]/).filter(Boolean).map(fold);
  const state = new Set(['runs', 'templates', 'worktrees', 'milestones', 'project.json'].map(fold));
  return parts.some((part, index) => part === fold('.git') || part === fold('.opencode') ||
    part === fold('opencode.jsonc') ||
    (part === fold('.cybertron') && state.has(parts[index + 1])) ||
    (part === fold('cybertron') && parts[index + 1] === fold('registry.py')));
}

export function reviewerPathDenied(value) {
  if (typeof value !== 'string' || !value) return false;
  let normalized = value.replace(/\\/g, '/');
  if (normalized.startsWith('./')) normalized = normalized.slice(2);
  if (normalized.split('/').includes('.git')) return true;
  if (normalized === '.env*' || normalized.endsWith('/.env*')) return true;
  return REVIEWER_DENY.some(pattern => new RegExp(globToRegExp(pattern)).test(normalized));
}
