/**
 * Transport and 13-Prime governance helpers for the Cybertron DeepSeek Harness
 * (DSH) adapter. This module has zero DSH internal package imports so it can be
 * loaded from a standalone bundle or tested directly under Node against the
 * Python kernel bridge.
 */
import { spawn } from 'node:child_process'
import { createHash } from 'node:crypto'
import { accessSync, constants as fsConstants, existsSync, lstatSync, readFileSync, realpathSync } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import rolesManifest from './roles_manifest.mjs'

const MAX_OUTPUT = 2 * 1024 * 1024
const ADAPTER_DIR = path.dirname(fileURLToPath(import.meta.url))

const READ_TOOLS = new Set(['read', 'glob', 'grep', 'view_file', 'list_dir'])
const WRITE_TOOLS = new Set(['write', 'edit', 'apply_patch', 'patch', 'delete_file'])
const SHELL_TOOLS = new Set(['bash', 'pwsh', 'shell', 'exec', 'run_command'])
const SYSTEM_BIN_DIRS = ['/opt/homebrew/bin', '/opt/homebrew/opt/llvm/bin', '/usr/local/bin', '/usr/bin', '/bin']

export function binaryAvailable(binary) {
  if (typeof binary !== 'string' || !binary) return false
  if (binary.includes('/') || binary.includes(path.sep)) {
    try {
      accessSync(binary, fsConstants.X_OK)
      return true
    } catch {
      return false
    }
  }
  return SYSTEM_BIN_DIRS.some(dir => {
    try {
      accessSync(path.join(dir, binary), fsConstants.X_OK)
      return true
    } catch {
      return false
    }
  })
}

export function availableFencedCommands(commands = []) {
  if (!Array.isArray(commands)) return []
  return commands.filter(argv => Array.isArray(argv) && argv.length > 0 && binaryAvailable(argv[0]))
}

export { rolesManifest }

export const GOVERNANCE_MODES = ['light', 'standard', 'strict']
export const IRREVERSIBLE_GRANT_KINDS = new Set([
  'device', 'deploy', 'vcs.push', 'external.write', 'dangerous.confirm',
])

export function readGovernanceMode(project) {
  try {
    const cfgPath = path.join(project, '.cybertron', 'project.json')
    if (!existsSync(cfgPath) || lstatSync(cfgPath).isSymbolicLink()) return 'light'
    const raw = JSON.parse(readFileSync(cfgPath, 'utf8'))
    if (GOVERNANCE_MODES.includes(raw?.governance_mode)) return raw.governance_mode
  } catch { /* Fall back to default light mode when config is absent or unreadable. */ }
  return 'light'
}

export function defaultGrantMode(kind, governanceMode = 'light') {
  return (IRREVERSIBLE_GRANT_KINDS.has(kind) || governanceMode === 'strict') ? 'once' : 'run'
}

function outsideProject(project, target) {
  const relative = path.relative(project, target)
  return relative === '..' || relative.startsWith('..' + path.sep) || path.isAbsolute(relative)
}

function toolPath(project, value) {
  if (typeof value !== 'string' || !value) return null
  return path.resolve(project, value.startsWith('~/') ? path.join(os.homedir(), value.slice(2)) : value)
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
]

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

export function createCircuitBreaker({ maxIdentical = 2, maxConsecutive = 4 } = {}) {
  const identicalCounts = new Map()
  const consecutiveCounts = new Map()

  const signature = (tool, input) => {
    let target = ''
    if (typeof input === 'string') target = input.slice(0, 200)
    else if (input && typeof input === 'object') {
      if (Array.isArray(input.commands)) {
        target = JSON.stringify(input.commands).slice(0, 200)
      } else if (Array.isArray(input.nodes)) {
        target = `nodes:${input.nodes.map(n => n?.node_id || '').join(',')}:${input.objective || ''}`.slice(0, 200)
      } else if (input.node_id && input.kind) {
        target = `${input.node_id}:${input.kind}:${input.reason || ''}`.slice(0, 200)
      } else if (input.agentID || input.agent || input.agentId || input.description) {
        target = `${input.agentID ?? input.agent ?? input.agentId ?? ''}:${input.description ?? ''}`.slice(0, 200)
      } else {
        target = String(
          input.path ?? input.filePath ?? input.file ?? input.command ?? input.cmd ?? input.target ?? input.pattern ?? input.target_file ?? input.script ?? '',
        ).slice(0, 200)
        if (!target) {
          try { target = JSON.stringify(input).slice(0, 200) } catch { target = '' }
        }
      }
    }
    return `${tool}:${target}`
  }

  return {
    signature,
    check(sessionID, tool, input) {
      if (!sessionID) return
      const sig = signature(tool, input)
      const idMap = identicalCounts.get(sessionID)
      const identical = idMap?.get(sig) || 0
      const consecutive = consecutiveCounts.get(sessionID) || 0
      if (identical >= maxIdentical || consecutive >= maxConsecutive) {
        const err = new Error(
          `Cybertron Circuit Breaker: ${tool} repeated failed attempts (identical=${identical}, consecutive=${consecutive}). Stop immediately and report this blocker to prima or the user without retrying.`,
        )
        err.isCircuitBreaker = true
        throw err
      }
    },
    recordFailure(sessionID, tool, input) {
      if (!sessionID) return { identical: 0, consecutive: 0, tripped: false }
      const sig = signature(tool, input)
      let idMap = identicalCounts.get(sessionID)
      if (!idMap) {
        idMap = new Map()
        identicalCounts.set(sessionID, idMap)
      }
      const identical = (idMap.get(sig) || 0) + 1
      idMap.set(sig, identical)
      const consecutive = (consecutiveCounts.get(sessionID) || 0) + 1
      consecutiveCounts.set(sessionID, consecutive)
      return { identical, consecutive, tripped: identical >= maxIdentical || consecutive >= maxConsecutive }
    },
    recordSuccess(sessionID) {
      if (!sessionID) return
      consecutiveCounts.delete(sessionID)
      identicalCounts.delete(sessionID)
    },
  }
}

export const SENSITIVE_PATH_PATTERNS = [
  '.env', '.env.*', '*.pem', '*.key', '*.p12', '*.pfx', '*.keystore',
  '*.jks', 'id_rsa*', 'id_ed25519*', '.ssh/**', '.aws/**',
  '.config/gcloud/**', '.npmrc', '.pypirc', '.netrc', '.docker/config.json',
  'kubeconfig*', 'secrets/**', '**/secrets/**', 'credentials*', '.git/**',
]

export function execToolName(exec) {
  return String(exec?.name || exec?.toolName || exec?.tool || '')
}

export function execArgs(exec) {
  const args = exec?.arguments ?? exec?.input
  return args && typeof args === 'object' ? args : {}
}

function setExecCwd(exec, cwd) {
  if (!exec || typeof exec !== 'object' || !cwd) return
  for (const key of ['arguments', 'input']) {
    const obj = exec[key]
    if (!obj || typeof obj !== 'object') continue
    if (!Object.isFrozen(obj)) {
      obj.cwd = cwd
    } else {
      const desc = Object.getOwnPropertyDescriptor(exec, key)
      if (!desc || desc.writable) {
        exec[key] = Object.freeze({ ...obj, cwd })
      }
    }
  }
}

function globToRegExp(pattern) {
  const escaped = pattern
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*\*/g, '__DOUBLE_STAR__')
    .replace(/\*/g, '[^/]*')
    .replace(/__DOUBLE_STAR__/g, '.*')
    .replace(/\?/g, '.')
  return new RegExp('^' + escaped + '$')
}

function normalizePosix(value) {
  let normalized = String(value || '').replace(/\\/g, '/')
  while (normalized.startsWith('./')) normalized = normalized.slice(2)
  return normalized.replace(/\/+/g, '/').replace(/\/$/, '')
}

export function isSensitivePath(value) {
  if (typeof value !== 'string' || !value.trim()) return false
  const normalized = normalizePosix(value)
  if (!normalized) return false
  if (normalized.split('/').includes('.git')) return true
  if (normalized === '.env*' || normalized.endsWith('/.env*')) return true
  const base = path.posix.basename(normalized)
  return SENSITIVE_PATH_PATTERNS.some(pattern => {
    const re = globToRegExp(pattern)
    return re.test(normalized) || (!pattern.includes('/') && re.test(base))
  })
}

export function isProtectedTarget(target, baseDir, caseInsensitive = process.platform === 'darwin' || process.platform === 'win32') {
  if (typeof target !== 'string' || !target) return false
  const fold = value => (caseInsensitive ? value.toLowerCase() : value)
  let relative = target
  if (baseDir && path.isAbsolute(target)) {
    relative = path.relative(baseDir, target)
  }
  const normalized = fold(normalizePosix(relative))
  if (!normalized) return false
  if (normalized === '.git' || normalized.startsWith('.git/')) return true
  if (normalized === '.opencode' || normalized.startsWith('.opencode/')) return true
  if (normalized === 'opencode.jsonc') return true
  if (normalized === 'cybertron/registry.py') return true
  if (normalized === '.cybertron/project.json') return true
  for (const stateDir of ['runs', 'templates', 'worktrees', 'milestones']) {
    if (normalized === `.cybertron/${stateDir}` || normalized.startsWith(`.cybertron/${stateDir}/`)) {
      return true
    }
  }
  return false
}

export function parsePlannerDispatch(args) {
  const desc = String(args?.description || '').trim()
  const name = String(args?.name || '').trim()
  const explicitRole = String(args?.role || args?.agentID || args?.agent || args?.agentId || '').trim()
  if (explicitRole === 'thirteenth') return true
  if (/^thirteenth(?:-|$)/i.test(name)) return true
  if (/^\[thirteenth\]/i.test(desc)) return true
  if (/^thirteenth(?:\s*:|\s+plan\b|$)/i.test(desc)) return true
  return false
}

export function parseNodeCard(text) {
  if (typeof text !== 'string' || !text.trim()) return null
  if (/^\[thirteenth\]/i.test(text.trim())) return null
  const v6Match = /\[([^\]]+)\]\s*([^|]+)\|\s*(.+)$/.exec(text.trim())
  if (v6Match) {
    return {
      nodeId: v6Match[1].trim(),
      capability: v6Match[2].trim(),
      writeScopeText: v6Match[3].trim(),
      role: null,
      card: text.trim(),
    }
  }
  const tagged = /cybertron:v6\s+node=([^\s]+)(?:\s+role=([^\s]+))?/.exec(text.trim())
  if (tagged) {
    return {
      nodeId: tagged[1].trim(),
      capability: null,
      writeScopeText: null,
      role: tagged[2] ? tagged[2].trim() : null,
      card: text.trim(),
    }
  }
  return null
}

export function scopeAllowsPath(relativePath, writeScope) {
  const normalized = normalizePosix(relativePath)
  if (!normalized || normalized.startsWith('..') || path.isAbsolute(normalized)) return false
  if (!Array.isArray(writeScope) || writeScope.length === 0) return false
  return writeScope.some(rawPattern => {
    const pattern = normalizePosix(rawPattern)
    if (!pattern) return false
    if (pattern.endsWith('/**')) {
      const prefix = pattern.slice(0, -3)
      if (normalized === prefix || normalized.startsWith(prefix + '/')) return true
    }
    return globToRegExp(pattern).test(normalized)
  })
}

export function buildRolePersona(roleId, binding = {}, project = '') {
  const spec = rolesManifest.roles[roleId]
  if (!spec) return ''
  const parts = [
    `# ${spec.cnName} (${spec.enName} · \`${spec.id}\`) — 神器：${spec.artifact}`,
    `- **角色定位**：${spec.exclusiveDomain}`,
    `- **红线约束**：${spec.strictProhibitions}`,
    '',
    spec.systemPrompt,
  ]
  if (roleId === 'thirteenth') {
    if (binding?.run_id && !binding?.supersede) {
      parts.push(
        '',
        `Cybertron 重规划指令：先调用 \`cy_state(run_id="${binding.run_id}")\`（当前版本 ${binding.plan_revision}），再用 \`cy_plan\` 提交局部修订 \`operation: {"op": "revise", "op_id": "...", "plan_revision": ${binding.plan_revision}, "reason": "...", "nodes": [...], "retry_nodes": [...]}\`。保持原始目标、验收标准与授权范围不变，保留无关已完成节点回执。`,
      )
    } else if (binding?.supersede) {
      parts.push(
        '',
        `Cybertron 需求替换指令：本次建图必须在 \`cy_plan\` 中传入 \`"supersedes_run_id": "${binding.supersede.run_id}"\` 与 \`"change_reason": ${JSON.stringify(binding.supersede.change_reason)}\`。`,
      )
    } else {
      parts.push(
        '',
        'Cybertron 规划交接指令：按用户目标与约束调用 `cy_templates`、`cy_capabilities` 与 `cy_plan` 建图；简单单文件修复优先使用 `template: {"type": "bug_fix", ...}`；多写节点声明互不重叠的 `write_scope` 以启用并行 `git worktree` 隔离。',
      )
    }
    const governanceMode = project ? readGovernanceMode(project) : 'light'
    const modeGuidance = governanceMode === 'light'
      ? `节点字段速查（当前 governance_mode=light）：每个节点核心必填 \`node_id\`、\`capability\`、\`role\`、\`objective\`；新建计划省略 \`kind\`（默认 \`"task"\`）、\`write_scope\`（默认 \`[]\`）、\`verifiers\`（默认 \`["scope_guard"]\`）与 \`acceptance\` 时将由内核自动补齐（注意 \`revise\` 重规划仍需显式传入要修改节点的完整字段）。常规软件修复或小功能请只规划 \`task\` 节点（把源码与对应 \`tests/**\` 合并在单个 \`solus-prime\` 节点中即可，内核会自动运行轻量内联验证），禁止附加额外的 \`verify\` 或验收节点；仅当涉及固件/硬件风险或用户明确要求独立验收时，才额外规划验收节点（\`kind: "verify", capability: "accept", role: "megatronus"\`，须设 \`write_scope: []\`、不填 \`check_target\`/\`requires\`，并覆盖非自身 \`receipt\` 项）。多模块独立任务请勿添加人为 \`depends_on\` 串行依赖：给互不重叠 \`write_scope\` 的同一角色（如 \`solus-prime\`）规划多个并行节点（多实例并行），各自自动分配独立 \`git worktree\` 隔离并发执行。声明 \`satisfies\` 时须同时提供 \`intent: {"goal": "...", "done": [{"id": "<小写id>", "criterion": "...", "evidence": "artifact|test|review|receipt"}]}\`。若需要向用户提问确认，请调用 DSH 的 \`ask_user\` 工具。禁止在普通代码或测试实现节点传入 \`expected_content\`（仅用户字面指定唯一全文的单文件交付才可传入）。`
      : `节点字段速查（当前 governance_mode=${governanceMode}）：每个节点核心必填 \`node_id\`、\`capability\`、\`role\`、\`objective\`。\`standard\`/\`strict\` 模式须显式填写 \`kind\`（\`task\`/\`review\`/\`verify\`）、\`write_scope\`（数组，只读/审查/验证填 \`[]\`）、\`acceptance\`（非空字符串数组）及 \`verifiers\`（含 \`"scope_guard"\`）。同一角色（如 \`solus-prime\`）可按不同 \`node_id\` 规划多个互不重叠 \`write_scope\` 的并行节点（多实例并行），各自自动分配独立 \`git worktree\` 隔离执行。声明 \`satisfies\` 时须同时提供 \`intent: {"goal": "...", "done": [{"id": "<小写id>", "criterion": "...", "evidence": "artifact|test|review|receipt"}]}\`。若需要向用户提问确认，请调用 DSH 的 \`ask_user\` 工具。禁止在普通代码或测试实现节点传入 \`expected_content\`（仅用户字面指定唯一全文的单文件交付才可传入）。若规划验收节点（\`kind: "verify", capability: "accept", role: "megatronus"\`），须设 \`write_scope: []\`、不填 \`check_target\`/\`requires\`，并确保其 \`depends_on\` 上游已覆盖所有非自身 \`receipt\` 的 \`intent.done\` 项。`
    parts.push('', modeGuidance)
    if (project && !binding?.run_id) {
      try {
        const knowledgeDir = path.join(project, '.cybertron', 'knowledge')
        const knowledgeIndex = path.join(knowledgeDir, 'index.md')
        if (existsSync(knowledgeDir) && !lstatSync(knowledgeDir).isSymbolicLink()) {
          let excerpt = ''
          if (existsSync(knowledgeIndex) && !lstatSync(knowledgeIndex).isSymbolicLink()) {
            excerpt = readFileSync(knowledgeIndex, 'utf8').slice(0, 2000).trim()
          }
          if (excerpt) {
            parts.push('', `Cybertron 跨 Run 架构记忆（.cybertron/knowledge/index.md）：\n${excerpt}`)
          } else {
            parts.push('', '提示：项目中存在 `.cybertron/knowledge/` 架构文档目录，分解大型模块任务前请先只读核查。')
          }
        }
      } catch { /* ignore unreadable knowledge dir */ }
    }
  } else if (binding?.node_id) {
    parts.push('', `## 当前受绑定节点：\`${binding.node_id}\``)
    if (binding.card) parts.push(`- 节点卡：\`${binding.card}\``)
    if (Array.isArray(binding.write_scope) && binding.write_scope.length) {
      parts.push(`- 允许写入范围（write_scope）：\`${binding.write_scope.join(', ')}\``)
    } else if (Array.isArray(binding.external_scope) && binding.external_scope.length) {
      parts.push(`- 受批外部单文件范围：\`${binding.external_scope.join(', ')}\``)
    } else {
      parts.push('- 本节点只读，禁止修改任何项目文件。')
    }
    if (binding.worktree_path) {
      parts.push(
        `- **并行隔离 Worktree**：请仅在 \`${binding.worktree_path}\`（分支 \`${binding.worktree_branch}\`）内读写，不得修改主工作区文件。`,
      )
    }
    if (binding.check_target) {
      parts.push(`- 本节点要求调用 \`cy_check(target="${binding.check_target}", node_id="${binding.node_id}")\` 并向 Prima 返回真实工具回执。`)
    } else if (spec.fencedShellCommands.length && binding.access_mode === 'workspace-write') {
      const available = availableFencedCommands(spec.fencedShellCommands)
      if (available.length) {
        parts.push(
          `- 隔离软件命令工具 \`cy_shell\` 当前环境已安装可用前缀：${JSON.stringify(available)}（\`commands\` 必须为二维数组，如 \`[["python3", "-m", "unittest", "discover", "-s", "tests"]]\`；\`cwd\` 留空或传 \`"."\`）。未在列表中的命令（例如未安装的 \`ruff\`）不要调用。`,
        )
      }
    }
  }
  return parts.join('\n')
}

function canonicalizeTarget(baseDir, rawPath) {
  if (typeof rawPath !== 'string' || !rawPath.trim()) return null
  const expanded = rawPath.startsWith('~/') ? path.join(os.homedir(), rawPath.slice(2)) : rawPath
  const resolved = path.resolve(baseDir, expanded)
  let ancestor = resolved
  while (!existsSync(ancestor) && path.dirname(ancestor) !== ancestor) {
    ancestor = path.dirname(ancestor)
  }
  if (!existsSync(ancestor)) return resolved
  return path.join(realpathSync(ancestor), path.relative(ancestor, resolved))
}

function outsideDirectory(baseDir, target) {
  const canonicalBase = existsSync(baseDir) ? realpathSync(baseDir) : path.resolve(baseDir)
  const rel = path.relative(canonicalBase, target)
  return rel === '..' || rel.startsWith('..' + path.sep) || path.isAbsolute(rel)
}

function extractWriteTargets(exec) {
  const input = execArgs(exec)
  const targets = []
  for (const key of ['path', 'filePath', 'file', 'target', 'target_file']) {
    if (typeof input[key] === 'string' && input[key].trim()) targets.push(input[key])
  }
  if (Array.isArray(input.paths)) {
    for (const item of input.paths) if (typeof item === 'string' && item.trim()) targets.push(item)
  }
  if (typeof input.patch === 'string') {
    for (const match of input.patch.matchAll(/^\*\*\*\s+(?:Update|Add|Delete)\s+File:\s*(.+)$/gm)) {
      if (match[1]?.trim()) targets.push(match[1].trim())
    }
  }
  return [...new Set(targets)]
}

function extractReadCandidates(exec) {
  const input = execArgs(exec)
  const out = []
  for (const key of ['filePath', 'path', 'file', 'pattern', 'dir', 'include', 'glob', 'target']) {
    const val = input[key]
    if (Array.isArray(val)) out.push(...val.filter(v => typeof v === 'string'))
    else if (typeof val === 'string' && val.trim()) out.push(val)
  }
  return out
}

function extractShellCommand(exec) {
  const input = execArgs(exec)
  const raw = input.command ?? input.cmd ?? input.script
  return typeof raw === 'string' ? raw.trim() : ''
}

function shellRuleVerdict(rules, command) {
  let effect = 'unlisted'
  const globMatch = (pattern, value) => globToRegExp(pattern).test(value)
  for (const pat of rules?.allow || []) if (globMatch(pat, command)) effect = 'allow'
  for (const pat of rules?.ask || []) if (globMatch(pat, command)) effect = 'ask'
  for (const pat of rules?.deny || []) if (globMatch(pat, command)) effect = 'deny'
  return effect
}

function digestText(value) {
  const text = typeof value === 'string' ? value : JSON.stringify(value ?? '')
  return createHash('sha256').update(text).digest('hex')
}

export function pythonPathRoots(project) {
  return [...new Set([
    path.resolve(ADAPTER_DIR, '..', 'cybertron-runtime'),
    path.resolve(ADAPTER_DIR, '..', '..'),
    project,
  ].filter(Boolean))]
}

export function callBridge(operation, project, payload, signal, config = {}) {
  const python = config.python || process.env.CYBERTRON_PYTHON || 'python3'
  const timeoutMs = Number(config.timeoutMs) > 0 ? Number(config.timeoutMs) : 300000
  return new Promise((resolve, reject) => {
    const child = spawn(python, ['-m', 'cybertron.host_v6_cli', operation, '--project', project], {
      cwd: project,
      shell: false,
      env: { ...process.env,
        PYTHONPATH: [...pythonPathRoots(project), process.env.PYTHONPATH]
          .filter(Boolean).join(path.delimiter) },
      stdio: ['pipe', 'pipe', 'pipe'],
    })
    let stdout = ''
    let stderr = ''
    let settled = false
    let killTimer
    const finish = (error, value) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      clearTimeout(killTimer)
      if (error) reject(error)
      else resolve(value)
    }
    const timer = setTimeout(() => {
      try { child.kill('SIGTERM') } catch { /* ignore */ }
      killTimer = setTimeout(() => { try { child.kill('SIGKILL') } catch { /* ignore */ } }, 2000)
      finish(new Error(`Cybertron bridge timed out after ${timeoutMs}ms`))
    }, timeoutMs)
    child.on('error', error => finish(error))
    child.stdout.on('data', chunk => {
      stdout += chunk
      if (stdout.length > MAX_OUTPUT) {
        child.kill('SIGKILL')
        finish(new Error('Cybertron bridge output exceeded the limit'))
      }
    })
    child.stderr.on('data', chunk => { stderr += chunk })
    child.on('close', code => {
      let result
      try { result = JSON.parse(stdout) } catch { result = null }
      if (code !== 0) {
        finish(new Error(result?.error || stderr.slice(-800) || 'Cybertron bridge failed'))
        return
      }
      if (!result) {
        finish(new Error('Cybertron bridge returned invalid JSON'))
        return
      }
      finish(undefined, result)
    })
    if (signal) {
      if (signal.aborted) {
        child.kill('SIGKILL')
        finish(new Error('tool call aborted'))
        return
      }
      signal.addEventListener('abort', () => {
        child.kill('SIGKILL')
        finish(new Error('tool call aborted'))
      }, { once: true })
    }
    child.stdin.end(JSON.stringify(payload))
  })
}

export function jsonResult(value) {
  return JSON.stringify(value)
}

export function hostIdOf(exec) {
  const agent = exec?.agent || exec
  for (const value of [agent?.id, agent?.session?.id, agent?.session?.header?.id, agent?.sessionID]) {
    if (typeof value === 'string' && value) return value
  }
  return 'dsh'
}

export function getService(targetCtx, serviceName) {
  if (!targetCtx || typeof targetCtx !== 'object') return null
  if (typeof targetCtx.get === 'function') return targetCtx.get(serviceName) ?? null
  return targetCtx[serviceName] ?? null
}

function buildChildDenyList(roleId, entry, restrictableNames) {
  const roleSpec = rolesManifest.roles[roleId]
  if (!roleSpec) return []
  const candidates = new Set()
  if (!roleSpec.canRead) {
    for (const name of READ_TOOLS) candidates.add(name)
  }
  const isTaskWithWriteScope = entry?.kind === 'node'
    && entry?.nodeKind === 'task'
    && ((Array.isArray(entry?.write_scope) && entry.write_scope.length > 0)
      || (Array.isArray(entry?.external_scope) && entry.external_scope.length > 0))
  if (!roleSpec.canEdit || !isTaskWithWriteScope) {
    candidates.add('write')
    candidates.add('edit')
    candidates.add('apply_patch')
  }
  const allowRawShell = roleId === 'vector-prime'
    || (roleId === 'nexus-prime' && (entry?.requires || []).some(k => ['pkg.install', 'device', 'deploy'].includes(k)))
  if (!allowRawShell) {
    candidates.add('bash')
    candidates.add('pwsh')
    candidates.add('pty')
    candidates.add('pty_panel')
  }
  candidates.add('subagent')
  if (restrictableNames instanceof Set) {
    return [...candidates].filter(name => restrictableNames.has(name))
  }
  return [...candidates]
}

export function createDshGovernance(ctx, projectOf, config = {}) {
  const activeRuns = new Map()
  const pendingGrants = new Map()
  const pendingSupersede = new Map()
  const activeDispatches = new Map()
  const childBindings = new Map()
  const resumableBindings = new Map()
  const pendingSpawns = []
  const execCallIds = new WeakMap()
  const circuitBreaker = createCircuitBreaker({ maxIdentical: 2, maxConsecutive: 4 })
  let callCounter = 0

  const nextCallId = exec => {
    if (typeof exec?.callId === 'string' && exec.callId) return exec.callId
    if (typeof exec?.callID === 'string' && exec.callID) return exec.callID
    if (typeof exec?.id === 'string' && exec.id) return exec.id
    if (exec && typeof exec === 'object' && execCallIds.has(exec)) return execCallIds.get(exec)
    callCounter += 1
    const generated = `dsh-call-${callCounter}`
    if (exec && typeof exec === 'object') execCallIds.set(exec, generated)
    return generated
  }

  const getApprovalService = () => getService(ctx, 'approval')
  const getAgentsService = () => getService(ctx, 'agents')
  const getSandboxPolicyService = () => getService(ctx, 'sandboxPolicy')

  async function requestApproval(exec, toolName, reason) {
    const approval = getApprovalService()
    if (!approval || typeof approval.request !== 'function') return 'unavailable'
    return approval.request({
      agent: exec?.agent,
      toolName,
      callId: exec?.callId || exec?.callID || toolName,
      reason,
      signal: exec?.signal,
    })
  }

  function claimPendingSpawn(parentSessionId, execCwd, childLabel, childName) {
    if (!pendingSpawns.length) return null
    let index = -1
    if (execCwd) {
      const resolvedCwd = path.resolve(execCwd)
      index = pendingSpawns.findIndex(item => item.worktree_path && path.resolve(item.worktree_path) === resolvedCwd)
    }
    if (index < 0 && childLabel) {
      index = pendingSpawns.findIndex(item => (item.label && item.label === childLabel) || (item.card && item.card === childLabel))
    }
    if (index < 0 && childName) {
      index = pendingSpawns.findIndex(item => item.spawnName && item.spawnName === childName)
    }
    if (index < 0 && parentSessionId) {
      const matches = pendingSpawns
        .map((item, idx) => ({ item, idx }))
        .filter(({ item }) => item.parentSessionId === parentSessionId)
      if (matches.length >= 1) index = matches[0].idx
    }
    if (index < 0 && pendingSpawns.length === 1) index = 0
    if (index < 0) return null
    const [claimed] = pendingSpawns.splice(index, 1)
    return claimed
  }

  function resolveChildBinding(exec) {
    const id = hostIdOf(exec)
    if (childBindings.has(id)) return childBindings.get(id)
    const agent = exec?.agent
    const parentId = agent?.session?.header?.parentSession || agent?.parent?.id || agent?.parentID || null
    const execCwd = exec?.cwd || agent?.session?.header?.cwd || agent?.cwd || agent?.workingDirectory || execArgs(exec)?.cwd
    if (execCwd) {
      const resolvedCwd = path.resolve(execCwd)
      for (const dispatch of activeDispatches.values()) {
        if (dispatch.worktree_path && resolvedCwd === path.resolve(dispatch.worktree_path)) {
          const binding = { ...dispatch, child_session_id: id }
          childBindings.set(id, binding)
          return binding
        }
      }
    }
    const childLabel = agent?.descriptor?.label || agent?.label || null
    const childName = agent?.name || agent?.descriptor?.name || null
    const depth = Number(agent?.session?.header?.delegationDepth ?? agent?.options?.subagentDepth ?? 0)
    if (depth >= 1) {
      const claimed = claimPendingSpawn(parentId, execCwd, childLabel, childName)
      if (claimed) {
        const binding = { ...claimed, child_session_id: id }
        childBindings.set(id, binding)
        return binding
      }
    }
    if (parentId) {
      const parentMatches = [...activeDispatches.values()].filter(d => d.parentSessionId === parentId)
      if (parentMatches.length === 1) {
        const binding = { ...parentMatches[0], child_session_id: id }
        childBindings.set(id, binding)
        return binding
      }
    }
    return null
  }

  function roleOfAgent(agent) {
    if (!agent) return null
    const id = hostIdOf({ agent })
    if (childBindings.has(id)) return childBindings.get(id).role
    if (typeof agent.role === 'string' && rolesManifest.roles[agent.role]) return agent.role
    if (agent.session?.header) {
      const depth = Number(agent.session.header.delegationDepth ?? agent.options?.subagentDepth ?? 0)
      if (depth >= 1) {
        const binding = resolveChildBinding({ agent })
        if (binding?.role) return binding.role
        return 'unknown-subagent'
      }
      return 'prima'
    }
    return null
  }

  function admitsCyTool(agent, toolName) {
    if (!agent) return false
    const role = roleOfAgent(agent)
    if (role === null) return true
    const spec = rolesManifest.roles[role]
    if (!spec || !spec.allowedCyTools.includes(toolName)) return false
    if (toolName === 'cy_shell') {
      const binding = resolveChildBinding({ agent })
      return Boolean(binding && binding.kind === 'node'
        && binding.access_mode === 'workspace-write'
        && !binding.check_target
        && ['task', 'review'].includes(binding.nodeKind || binding.kind)
        && availableFencedCommands(spec.fencedShellCommands).length > 0)
    }
    return true
  }

  async function ensureChildBound(binding, signal) {
    if (!binding || binding.kind !== 'node' || binding.bound) return binding
    if (!binding.bindPromise) {
      binding.bindPromise = (async () => {
        const res = await callBridge('bind', binding.project, {
          run_id: binding.run_id,
          call_id: binding.call_id,
          token: binding.token,
          child_session_id: binding.child_session_id,
          write_scope: binding.write_scope || [],
          external_scope: binding.external_scope || [],
        }, signal, config)
        binding.bound = true
        const active = activeDispatches.get(binding.call_id)
        if (active) active.bound = true
        return res
      })().catch(error => {
        binding.bindPromise = null
        throw error
      })
    }
    await binding.bindPromise
    return binding
  }

  function guard(exec) {
    const toolName = execToolName(exec)
    const args = execArgs(exec)
    const binding = resolveChildBinding(exec)
    const role = binding?.role || roleOfAgent(exec?.agent)
    const childSessionId = binding?.child_session_id || hostIdOf(exec)
    const recordChildGuardDenial = message => {
      if (binding || (role !== null && role !== 'prima')) {
        circuitBreaker.recordFailure(childSessionId, toolName, args)
      }
      return message
    }

    if (READ_TOOLS.has(toolName)) {
      if (role === 'prima') {
        return 'Cybertron: prima cannot read project files directly; dispatch thirteenth, onyx-prime, or a specialist subagent'
      }
      if (role && rolesManifest.roles[role] && !rolesManifest.roles[role].canRead) {
        return recordChildGuardDenial(`Cybertron: role ${role} is not permitted to read project files`)
      }
      for (const candidate of extractReadCandidates(exec)) {
        if (isSensitivePath(candidate)) {
          return recordChildGuardDenial(`Cybertron: cannot read sensitive path: ${candidate}`)
        }
      }
      return undefined
    }

    if (WRITE_TOOLS.has(toolName)) {
      if (!binding && config.enforceOrchestratorOnly !== false) {
        return 'Cybertron: prima cannot write files directly; dispatch a governed subagent node'
      }
      if (role && rolesManifest.roles[role] && !rolesManifest.roles[role].canEdit) {
        return recordChildGuardDenial(`Cybertron: role ${role} has read-only file policy and cannot edit files`)
      }
      let baseDir = binding?.worktree_path || binding?.project || exec?.cwd || process.cwd()
      const targets = extractWriteTargets(exec)
      for (const rawTarget of targets) {
        let resolvedBase = baseDir
        if (binding?.worktree_path && binding?.project && typeof rawTarget === 'string' && !path.isAbsolute(rawTarget)) {
          const relWt = normalizePosix(path.relative(binding.project, binding.worktree_path))
          const normRaw = normalizePosix(rawTarget)
          if (relWt && (normRaw === relWt || normRaw.startsWith(relWt + '/'))) {
            resolvedBase = binding.project
          }
        }
        const canonical = canonicalizeTarget(resolvedBase, rawTarget)
        if (!canonical) return recordChildGuardDenial('Cybertron: invalid write target')
        const checkDir = binding?.worktree_path || baseDir
        const canonicalCheckBase = existsSync(checkDir) ? realpathSync(checkDir) : checkDir
        const rel = normalizePosix(path.relative(canonicalCheckBase, canonical))
        if (!binding?.worktree_path && isProtectedTarget(rawTarget, baseDir)) {
          return recordChildGuardDenial(`Cybertron configuration and run state are protected: ${rawTarget}`)
        }
        if (existsSync(canonical) && lstatSync(canonical).nlink > 1 && lstatSync(canonical).isFile()) {
          return recordChildGuardDenial('Cybertron cannot edit a hard-linked file')
        }
        if (isProtectedTarget(rel, checkDir)) {
          return recordChildGuardDenial(`Cybertron configuration and run state are protected: ${rel}`)
        }
        if (binding) {
          if (binding.access_mode === 'read-only') {
            return recordChildGuardDenial('This run is read-only')
          }
          const declaredExternal = !binding.worktree_path
            && Array.isArray(binding.external_scope)
            && binding.external_scope.some(extPath => {
              const canonicalExt = canonicalizeTarget(baseDir, extPath)
              return canonicalExt !== null && canonicalExt === canonical
            })
          const declaredFullAccessOutside = !binding.worktree_path
            && binding.access_mode === 'danger-full-access'
            && Array.isArray(binding.write_scope)
            && binding.write_scope.some(scopePath => {
              if (scopePath === '**') return true
              const canonicalScope = canonicalizeTarget(baseDir, scopePath.replace(/\/\*\*$/, ''))
              if (!canonicalScope) return false
              if (scopePath.endsWith('/**')) {
                return canonical === canonicalScope || canonical.startsWith(canonicalScope + path.sep)
              }
              return canonical === canonicalScope
            })
          if (outsideDirectory(checkDir, canonical)) {
            if (declaredExternal || declaredFullAccessOutside) {
              continue
            }
            return recordChildGuardDenial(binding.worktree_path
              ? 'Cybertron: worktree child must write inside its isolated worktree'
              : 'Cybertron: child write target escapes project workspace')
          }
          if (binding.access_mode !== 'danger-full-access' && !scopeAllowsPath(rel, binding.write_scope)) {
            return recordChildGuardDenial(`Cybertron: write target "${rel}" is outside node write_scope`)
          }
        }
      }
      return undefined
    }

    if (SHELL_TOOLS.has(toolName)) {
      if (!binding && config.enforceOrchestratorOnly !== false) {
        return 'Cybertron: prima cannot execute shell commands directly; dispatch a governed subagent node or use cy_check'
      }
      if (binding && role && rolesManifest.roles[role]) {
        const spec = rolesManifest.roles[role]
        const command = extractShellCommand(exec)
        if (command && /[\n\r;|&<>`]|\$\(/.test(command)) {
          return recordChildGuardDenial('Cybertron: shell chaining, redirection, or substitution is denied')
        }
        const allowGrantedAskShell = role === 'nexus-prime' && binding.access_mode !== 'read-only'
          && (binding.requires || []).some(k => ['pkg.install', 'device', 'deploy'].includes(k))
        if (spec.fencedShellCommands.length && !allowGrantedAskShell) {
          return recordChildGuardDenial(`Cybertron: role ${role} must use cy_shell for software commands instead of raw ${toolName}`)
        }
        if (!spec.canRawShell) {
          return recordChildGuardDenial(`Cybertron: role ${role} has no shell allow-list`)
        }
        if (command) {
          const verdict = shellRuleVerdict(spec.shellRules, command)
          if (verdict === 'deny') return recordChildGuardDenial(`Cybertron: shell command denied by policy for ${role}: ${command}`)
          if (verdict === 'unlisted') return recordChildGuardDenial(`Cybertron: shell command is not allow-listed for ${role}: ${command}`)
          if (role === 'vector-prime' && binding.access_mode === 'read-only' && verdict === 'ask') {
            return recordChildGuardDenial(`Cybertron: git write command is not allowed in read-only mode: ${command}`)
          }
          if (allowGrantedAskShell && spec.fencedShellCommands.length && verdict === 'allow') {
            return recordChildGuardDenial(`Cybertron: role ${role} must use cy_shell for allow-listed build commands; raw ${toolName} is only for approved ask-level grants`)
          }
        }
      }
      return undefined
    }

    return undefined
  }

  async function preExecute(exec, next) {
    const pass = () => (typeof next === 'function' ? next() : { kind: 'allow' })
    const toolName = execToolName(exec)
    const args = execArgs(exec)
    const hostId = hostIdOf(exec)
    const binding = resolveChildBinding(exec)
    const callerRole = binding?.role || roleOfAgent(exec?.agent)
    const childSessionId = binding?.child_session_id || hostId
    const isChildToolCall = toolName !== 'subagent' && (Boolean(binding) || (callerRole !== null && callerRole !== 'prima'))

    if (isChildToolCall) {
      try {
        circuitBreaker.check(childSessionId, toolName, args)
      } catch (err) {
        return { kind: 'deny', reason: err.message }
      }
    }

    const denyChild = reason => {
      if (isChildToolCall) {
        circuitBreaker.recordFailure(childSessionId, toolName, args)
      }
      return { kind: 'deny', reason }
    }

    if (toolName === 'subagent') {
      if (binding || (callerRole !== null && callerRole !== 'prima')) {
        return { kind: 'deny', reason: 'Only prima may dispatch a Cybertron subagent' }
      }
      const project = await projectOf(exec)
      let runId = args.run_id || activeRuns.get(hostId)
      if (runId) {
        const current = await callBridge('state', project, { run_id: runId }, exec?.signal, config)
        if (current?.status === 'completed' || current?.status === 'superseded' || current?.status === 'cancelled') {
          activeRuns.delete(hostId)
          runId = null
        }
      }

      if (parsePlannerDispatch(args)) {
        const supersede = pendingSupersede.get(hostId) || null
        let handoff = null
        if (runId && !supersede) {
          handoff = await callBridge('planning_handoff', project, {
            run_id: runId,
            parent_session_id: hostId,
          }, exec?.signal, config)
        }
        pendingSpawns.push({
          kind: 'planner',
          role: 'thirteenth',
          parentSessionId: hostId,
          run_id: handoff?.run_id || null,
          plan_revision: handoff?.plan_revision || null,
          supersede,
          project,
          spawnName: args.name || null,
          label: args.description || null,
          startedAt: Date.now(),
        })
        return pass()
      }

      const parsed = parseNodeCard(args.description || args.prompt || args.task || '')
      if (!runId) {
        return { kind: 'deny', reason: 'No ready Cybertron run; dispatch thirteenth via subagent(description="[thirteenth] plan", prompt=...) first' }
      }
      if (!parsed) {
        return { kind: 'deny', reason: 'Cybertron subagent dispatch requires exact node card [node_id] capability | write_scope from cy_state (or [thirteenth] for planning)' }
      }
      const state = await callBridge('state', project, { run_id: runId }, exec?.signal, config)
      const node = (state.nodes || []).find(item => item.node_id === parsed.nodeId)
      if (!node) {
        return { kind: 'deny', reason: `Unknown Cybertron node ${parsed.nodeId}` }
      }
      const role = args.role || args.agentID || args.agent || args.agentId || parsed.role || node.role
      const callId = nextCallId(exec)
      let currentState = state
      let activeEntry = (currentState.active_dispatches || []).find(item => item.node_id !== parsed.nodeId)
      let before = await callBridge('before', project, {
        run_id: runId,
        node_id: parsed.nodeId,
        role,
        card: node.card || parsed.card,
        call_id: callId,
        active_token: activeEntry?.token,
      }, exec?.signal, config)
      const deadline = Date.now() + 5000
      while (before.deferred === 'writer_binding' && Date.now() < deadline && !exec?.signal?.aborted) {
        await new Promise(resolve => {
          const onAbort = () => {
            clearTimeout(timer)
            resolve()
          }
          const timer = setTimeout(() => {
            exec?.signal?.removeEventListener?.('abort', onAbort)
            resolve()
          }, 100)
          exec?.signal?.addEventListener?.('abort', onAbort, { once: true })
        })
        if (exec?.signal?.aborted) break
        currentState = await callBridge('state', project, { run_id: runId }, exec?.signal, config)
        activeEntry = (currentState.active_dispatches || []).find(item => item.node_id !== parsed.nodeId)
        before = await callBridge('before', project, {
          run_id: runId,
          node_id: parsed.nodeId,
          role,
          card: node.card || parsed.card,
          call_id: callId,
          active_token: activeEntry?.token ?? before.token,
        }, exec?.signal, config)
      }
      if (exec?.signal?.aborted) {
        return { kind: 'deny', reason: 'tool call aborted' }
      }
      if (before.rejected) {
        if (before.needs_grant) {
          return {
            kind: 'deny',
            reason: `Cybertron: grant required for ${before.node_id || parsed.nodeId}: ${before.needs_grant.join(', ')}; call cy_escalate, then cy_ask for human approval`,
          }
        }
        return { kind: 'deny', reason: before.reason || `Cannot dispatch node ${parsed.nodeId}` }
      }
      const dispatch = {
        kind: 'node',
        run_id: runId,
        node_id: parsed.nodeId,
        role,
        call_id: callId,
        token: before.token,
        nodeKind: before.kind || node.kind,
        card: node.card || parsed.card,
        check_target: before.check_target || node.check_target || null,
        write_scope: before.write_scope || node.write_scope || [],
        external_scope: before.external_scope || node.external_scope || [],
        requires: before.requires || node.requires || [],
        access_mode: before.access_mode || currentState.access_mode || 'workspace-write',
        worktree_path: before.worktree_path || null,
        worktree_branch: before.worktree_branch || null,
        parentSessionId: hostId,
        project,
        spawnName: args.name || null,
        label: node.card || parsed.card || args.description || null,
        startedAt: Date.now(),
        bound: false,
        afterSent: false,
        bindPromise: null,
      }
      activeDispatches.set(callId, dispatch)
      pendingSpawns.push(dispatch)
      if (dispatch.worktree_path) {
        setExecCwd(exec, dispatch.worktree_path)
        try {
          const targetSession = exec?.agent?.session ?? exec?.agent
          if (targetSession) {
            await getSandboxPolicyService()?.registerWritableRoot?.(targetSession, dispatch.worktree_path)
          }
        } catch { /* opportunistic sandbox extension */ }
      }
      const explicitChild = args.childSessionId || args.child_session_id
      try {
        if (explicitChild) {
          const boundEntry = { ...dispatch, child_session_id: explicitChild }
          childBindings.set(explicitChild, boundEntry)
          await ensureChildBound(boundEntry, exec?.signal)
        }
        return pass()
      } catch (error) {
        activeDispatches.delete(callId)
        const pendingIdx = pendingSpawns.indexOf(dispatch)
        if (pendingIdx >= 0) pendingSpawns.splice(pendingIdx, 1)
        if (explicitChild) childBindings.delete(explicitChild)
        await callBridge('recover_dispatch', project, {
          run_id: runId,
          call_id: callId,
          reason: `DSH preExecute aborted: ${error?.message || error}`,
        }, undefined, config).catch(() => {})
        throw error
      }
    }

    if (binding && binding.kind === 'node') {
      if (WRITE_TOOLS.has(toolName) || SHELL_TOOLS.has(toolName)) {
        const isShell = SHELL_TOOLS.has(toolName)
        const mappedTool = isShell ? 'shell' : (toolName === 'write' ? 'write' : 'edit')
        let inferred = []
        let gateInput = args

        if (isShell) {
          const command = extractShellCommand(exec)
          if (command && isDangerousCommand(command) && binding.access_mode !== 'danger-full-access') {
            return denyChild(`Cybertron: dangerous command requires explicit approval: ${command}`)
          }
          if (command) {
            inferred = inferGrantKinds(binding.project, 'shell', { command })
            gateInput = { ...args, command }
          }
        } else {
          const canonicalProject = existsSync(binding.project)
            ? realpathSync(binding.project)
            : path.resolve(binding.project)
          const baseDir = binding.worktree_path || binding.project
          const externalSet = new Set(
            (binding.external_scope || []).map(ext => canonicalizeTarget(binding.project, ext)).filter(Boolean),
          )
          const targets = extractWriteTargets(exec)
          const kinds = new Set()
          let triggerTarget = null
          for (const rawTarget of targets) {
            const canonicalTarget = canonicalizeTarget(baseDir, rawTarget)
            const targetForInfer = canonicalTarget || rawTarget
            if (binding.worktree_path && canonicalTarget && !outsideDirectory(binding.worktree_path, canonicalTarget)) {
              continue
            }
            if (canonicalTarget && externalSet.has(canonicalTarget)) {
              continue
            }
            const targetKinds = inferGrantKinds(canonicalProject, mappedTool, { filePath: targetForInfer })
            for (const kind of targetKinds) {
              kinds.add(kind)
              if (!triggerTarget) triggerTarget = targetForInfer
            }
          }
          inferred = [...kinds]
          if (triggerTarget) {
            gateInput = { ...args, filePath: triggerTarget }
          }
        }

        if (inferred.length > 0) {
          const gate = await callBridge('gate_tool', binding.project, {
            run_id: binding.run_id,
            node_id: binding.node_id,
            tool: mappedTool,
            input: gateInput,
            call_id: binding.call_id,
          }, exec?.signal, config)
          if (gate.action === 'needs_grant') {
            return denyChild(
              `Cybertron: grant required (${gate.kinds.join(', ')}) for node ${gate.node_id}. Stop immediately and report this to prima so prima can request human approval via cy_escalate and cy_ask; do not retry.`,
            )
          }
        }

        if (binding.access_mode === 'danger-full-access') {
          const verdict = await callBridge('intercept', binding.project, {
            run_id: binding.run_id,
            node_id: binding.node_id,
            tool: mappedTool,
            input: gateInput,
          }, exec?.signal, config)
          if (verdict.action === 'confirm') {
            return denyChild(`Cybertron: full-access dangerous action requires confirmation. ${verdict.instruction}`)
          }
        }
      }
    }

    return pass()
  }

  async function onSubagentStart(info) {
    if (!info?.id) return null
    const child = getAgentsService()?.get?.(info.id)
    const childCwd = child?.session?.header?.cwd || child?.cwd || child?.workingDirectory || null
    const childLabel = child?.descriptor?.label || child?.label || info?.label || null
    const childName = child?.name || child?.descriptor?.name || null
    let binding = childBindings.get(info.id)
    if (!binding) {
      const claimed = claimPendingSpawn(info.parentSessionId, childCwd, childLabel, childName)
      if (claimed) {
        binding = { ...claimed, child_session_id: info.id }
      } else if (resumableBindings.has(info.id)) {
        binding = { ...resumableBindings.get(info.id), child_session_id: info.id }
      } else if (parsePlannerDispatch({ description: childLabel, name: childName })) {
        binding = {
          kind: 'planner',
          role: 'thirteenth',
          parentSessionId: info.parentSessionId,
          run_id: activeRuns.get(info.parentSessionId) || null,
          project: childCwd || process.cwd(),
          child_session_id: info.id,
          spawnName: childName,
          label: childLabel,
        }
      }
      if (!binding) return null
      childBindings.set(info.id, binding)
    }

    if (child?.ctx) {
      let personaText = buildRolePersona(binding.role, binding, binding.project)
      if (binding.kind === 'node' && ['micronus-prime', 'liege-maximo', 'megatronus'].includes(binding.role)) {
        try {
          const st = await callBridge('state', binding.project, { run_id: binding.run_id }, undefined, config)
          if (binding.role === 'megatronus' && binding.nodeKind === 'verify') {
            const receipts = (st?.planning_context?.checks || []).map(check => ({
              node_id: check.node_id, target: check.gate, status: check.status,
              plan_revision: check.plan_revision, receipt: check.receipt,
            }))
            personaText += '\n\n' + JSON.stringify({
              run_id: st.run_id, revision: st.plan_revision,
              criteria: st.intent_coverage, gates: st.passed_gates, receipts,
              reviews: (st?.planning_context?.receipts || []).filter(r => r.review_reads)
                .map(({ node_id, review_reads, evidence }) => ({ node_id, review_reads, evidence })),
            })
          } else if (binding.nodeKind === 'review' && st?.planning_context) {
            personaText += '\n\n' + JSON.stringify({
              scope: st.verification_scope,
              diffs: st.planning_context.diffs,
              checks: (st.planning_context.checks || []).map(({ node_id, gate, status, receipt }) => ({
                node_id, gate, status, receipt,
              })),
            })
          }
        } catch { /* non-fatal context fetch */ }
      }
      const childSystemPrompt = getService(child.ctx, 'systemPrompt')
      const childWorkingDirectory = getService(child.ctx, 'workingDirectory')
      const childTools = getService(child.ctx, 'tools')
      try {
        childSystemPrompt?.section?.({
          name: 'deployment:persona-prefix',
          order: 0,
          interpolate: false,
          text: personaText,
        })
      } catch { /* host mock may omit section */ }
      if (binding.worktree_path) {
        try {
          await childWorkingDirectory?.set?.(child, binding.worktree_path, new AbortController().signal)
        } catch { /* ignore if cwd already bound */ }
        try {
          await getSandboxPolicyService()?.registerWritableRoot?.(child.session, binding.worktree_path)
        } catch { /* ignore sandbox registration error */ }
      }
      try {
        const restrictable = childTools?.view?.(child)?.restrictableNames
        const deny = buildChildDenyList(binding.role, binding, restrictable)
        if (deny.length) {
          childTools?.restrict?.({ deny })
        }
      } catch { /* tool restrict failed cleanly */ }
    }

    if (binding.kind === 'node') {
      await ensureChildBound(binding).catch(() => undefined)
    }
    return binding
  }

  async function settleBinding(binding, stopReason, outputText) {
    if (!binding) return null
    if (binding.call_id) activeDispatches.delete(binding.call_id)
    if (binding.child_session_id) {
      circuitBreaker.recordSuccess(binding.child_session_id)
      if (binding.kind === 'planner') {
        resumableBindings.set(binding.child_session_id, { ...binding })
      }
      childBindings.delete(binding.child_session_id)
    }
    if (binding.kind !== 'node') return null

    const toolStatus = stopReason === 'aborted' ? 'cancelled' : (stopReason === 'completed' ? 'completed' : 'error')
    const durationMs = Math.max(1, Date.now() - (binding.startedAt || Date.now()))
    const outputSha256 = digestText(outputText || '')
    const childSessionId = binding.child_session_id || `${binding.call_id}-child`

    try {
      if (!binding.afterSent) {
        await callBridge('after', binding.project, {
          run_id: binding.run_id,
          call_id: binding.call_id,
          token: binding.token,
          child_session_id: childSessionId,
          tool_status: toolStatus,
          duration_ms: durationMs,
          output_sha256: outputSha256,
        }, undefined, config)
        binding.afterSent = true
      }
      if (toolStatus === 'completed' && !binding.bound) {
        await ensureChildBound(binding)
      }
      return await callBridge('finish', binding.project, {
        run_id: binding.run_id,
        token: binding.token,
        child_session_id: childSessionId,
        call_id: binding.call_id,
        child_error: toolStatus !== 'completed',
      }, undefined, config)
    } catch (error) {
      await callBridge('recover_dispatch', binding.project, {
        run_id: binding.run_id,
        call_id: binding.call_id,
        reason: `DSH settleBinding recovery: ${error?.message || error}`,
      }, undefined, config).catch(() => {})
      throw error
    }
  }

  async function onSubagentEnd(info) {
    if (!info?.id) return null
    const binding = childBindings.get(info.id)
    if (!binding) return null
    return settleBinding(binding, info.stopReason || 'completed', info.lastAssistantMessage ?? '')
  }

  async function onToolResult(exec, result) {
    const toolName = execToolName(exec)
    if (toolName !== 'subagent') {
      const binding = resolveChildBinding(exec)
      const role = binding?.role || roleOfAgent(exec?.agent)
      const isChildTool = Boolean(binding) || (role !== null && role !== 'prima')
      if (isChildTool) {
        const childSessionId = binding?.child_session_id || hostIdOf(exec)
        if (result?.isError || result?.error || result?.status === 'error') {
          circuitBreaker.recordFailure(childSessionId, toolName, execArgs(exec))
        } else {
          circuitBreaker.recordSuccess(childSessionId)
        }
      }
      if (READ_TOOLS.has(toolName) && !result?.isError) {
        if (binding?.kind === 'node' && ['micronus-prime', 'liege-maximo'].includes(binding.role)) {
          const baseDir = binding.worktree_path || binding.project
          for (const candidate of extractReadCandidates(exec)) {
            const canonical = canonicalizeTarget(baseDir, candidate)
            if (canonical && !outsideDirectory(binding.project, canonical)
                && existsSync(canonical) && lstatSync(canonical).isFile()) {
              try {
                await callBridge('review_read', binding.project, {
                  run_id: binding.run_id,
                  call_id: binding.call_id,
                  child_session_id: binding.child_session_id || hostIdOf(exec),
                  path: canonical,
                  output_sha256: digestText(result?.value ?? result ?? ''),
                }, exec?.signal, config)
              } catch { /* non-fatal review read observation */ }
            }
          }
        }
      }
      return null
    }
    // Real DSH async activations settle in `subagent/end`, not immediately when `subagent` returns { kind: 'activation' }.
    if (!result?.isError && (result?.kind === 'activation' || result?.value?.kind === 'activation')) return null

    const callId = exec?.callId || exec?.callID || exec?.id || (exec && typeof exec === 'object' ? execCallIds.get(exec) : null)
    const dispatch = callId ? activeDispatches.get(callId) : null
    if (!dispatch) {
      const idx = pendingSpawns.findIndex(item => item.kind === 'planner' && item.parentSessionId === hostIdOf(exec))
      if (idx >= 0) pendingSpawns.splice(idx, 1)
      return null
    }
    const pendingIdx = pendingSpawns.indexOf(dispatch)
    if (pendingIdx >= 0) pendingSpawns.splice(pendingIdx, 1)

    const parsedChild = result?.sessionID || result?.sessionId || result?.metadata?.sessionID || result?.metadata?.sessionId
    const childSessionId = parsedChild || dispatch.child_session_id || `${callId}-child`
    const existingBinding = childBindings.get(childSessionId) || { ...dispatch, child_session_id: childSessionId }
    const isError = Boolean(result?.isError || result?.error || result?.status === 'error')
    const stopReason = result?.status === 'cancelled' ? 'aborted' : (isError ? 'error' : 'completed')
    return settleBinding(existingBinding, stopReason, result?.content ?? result?.output ?? result?.text ?? '')
  }

  const grantKey = (hostId, runId) => `${hostId}:${runId || '*'}`
  const pushPendingGrant = (hostId, runId, requestId) => {
    if (!hostId || !requestId) return
    const key = grantKey(hostId, runId)
    const list = pendingGrants.get(key) || []
    list.push(requestId)
    pendingGrants.set(key, list)
  }
  const peekPendingGrant = (hostId, runId) => {
    const exact = pendingGrants.get(grantKey(hostId, runId))
    if (exact?.length) return exact[0]
    if (runId) {
      const fallback = pendingGrants.get(grantKey(hostId, null))
      if (fallback?.length) return fallback[0]
    }
    return null
  }
  const shiftPendingGrant = (hostId, runId) => {
    for (const key of runId ? [grantKey(hostId, runId), grantKey(hostId, null)] : [grantKey(hostId, null)]) {
      const list = pendingGrants.get(key)
      if (list?.length) {
        const popped = list.shift()
        if (!list.length) pendingGrants.delete(key)
        return popped
      }
    }
    return null
  }

  return {
    getActiveRun: hostId => activeRuns.get(hostId) || null,
    setActiveRun: (hostId, runId) => { if (hostId && runId) activeRuns.set(hostId, runId) },
    getPendingGrant: (hostId, runId) => peekPendingGrant(hostId, runId),
    setPendingGrant: (hostId, requestIdOrRunId, maybeRequestId) => {
      if (maybeRequestId !== undefined) pushPendingGrant(hostId, requestIdOrRunId, maybeRequestId)
      else pushPendingGrant(hostId, null, requestIdOrRunId)
    },
    clearPendingGrant: (hostId, runId) => shiftPendingGrant(hostId, runId),
    getPendingSupersede: hostId => pendingSupersede.get(hostId) || null,
    setPendingSupersede: (hostId, entry) => { if (hostId) pendingSupersede.set(hostId, entry) },
    clearPendingSupersede: hostId => pendingSupersede.delete(hostId),
    resolveChildBinding,
    roleOfAgent,
    admitsCyTool,
    ensureChildBound,
    requestApproval,
    guard,
    preExecute,
    onSubagentStart,
    onSubagentEnd,
    onToolResult,
  }
}
