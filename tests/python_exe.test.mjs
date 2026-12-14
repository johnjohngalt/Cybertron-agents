import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { callBridge } from '../cybertron/dsh_adapter/bridge.js';
import { resetPythonCache, resolvePython } from '../lib/python_exe.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const cli = path.join(root, 'bin', 'cybertron.mjs');
const skipStubs = process.platform === 'win32'
  ? 'shell stubs stand in for python.exe; run this suite on macOS or Linux'
  : false;

function writeStub(dir, name, body) {
  const file = path.join(dir, name);
  writeFileSync(file, body, { mode: 0o755 });
  chmodSync(file, 0o755);
  return file;
}

function exitStub(dir, name, code, log) {
  return writeStub(
    dir,
    name,
    `#!/bin/sh\nprintf '%s\\n' '${name}' >> '${log}'\nexit ${code}\n`,
  );
}

function envFor(dir) {
  return { PATH: dir, PATHEXT: '' };
}

test('resolver copies stay identical to lib/python_exe.mjs', () => {
  const canonical = readFileSync(path.join(root, 'lib', 'python_exe.mjs'));
  for (const relative of [
    'cybertron/v6_plugin/python_exe.mjs',
    'cybertron/dsh_adapter/python_exe.mjs',
    'cybertron/payload/plugins/python_exe.mjs',
    'cybertron/payload/dsh-adapter/python_exe.mjs',
  ]) {
    assert.deepEqual(readFileSync(path.join(root, relative)), canonical, relative);
  }
});

test('entry points resolve Python in one place', () => {
  for (const relative of [
    'bin/cybertron.mjs',
    'cybertron/v6_plugin/cybertron.js',
    'cybertron/dsh_adapter/bridge.js',
    'cybertron/payload/plugins/cybertron.js',
    'cybertron/payload/dsh-adapter/bridge.js',
  ]) {
    const text = readFileSync(path.join(root, relative), 'utf8');
    assert.match(text, /resolvePython/);
    assert.equal(text.includes("|| 'python3'"), false, relative);
  }
});

test('override and CYBERTRON_PYTHON win without probing', { skip: skipStubs }, () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'cybertron-python-override-'));
  const log = path.join(dir, 'log');
  exitStub(dir, 'python3', 0, log);
  try {
    resetPythonCache();
    const override = resolvePython({
      override: 'C:\\Tools\\python.exe',
      env: { ...envFor(dir), CYBERTRON_PYTHON: '/from/env' },
      platform: 'win32',
    });
    assert.deepEqual(override, { command: 'C:\\Tools\\python.exe', prefixArgs: [] });

    resetPythonCache();
    const fromEnv = resolvePython({
      env: { ...envFor(dir), CYBERTRON_PYTHON: '/from/env' },
      platform: 'linux',
    });
    assert.deepEqual(fromEnv, { command: '/from/env', prefixArgs: [] });
    assert.equal(existsSync(log), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('non-Windows order skips a failing python3 and uses python', { skip: skipStubs }, () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'cybertron-python-order-'));
  const log = path.join(dir, 'log');
  writeFileSync(log, '');
  exitStub(dir, 'python3', 1, log);
  exitStub(dir, 'python', 0, log);
  try {
    resetPythonCache();
    const found = resolvePython({ env: envFor(dir), platform: 'linux' });
    assert.deepEqual(found, { command: 'python', prefixArgs: [] });
    assert.deepEqual(readFileSync(log, 'utf8').trim().split('\n'), ['python3', 'python']);
    resolvePython({ env: envFor(dir), platform: 'linux' });
    assert.deepEqual(readFileSync(log, 'utf8').trim().split('\n'), ['python3', 'python']);
    resetPythonCache();
    resolvePython({ env: envFor(dir), platform: 'linux' });
    assert.deepEqual(readFileSync(log, 'utf8').trim().split('\n'), ['python3', 'python', 'python3', 'python']);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('non-Windows prefers a working python3 over python', { skip: skipStubs }, () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'cybertron-python3-first-'));
  const log = path.join(dir, 'log');
  writeFileSync(log, '');
  exitStub(dir, 'python3', 0, log);
  exitStub(dir, 'python', 0, log);
  try {
    resetPythonCache();
    const found = resolvePython({ env: envFor(dir), platform: 'darwin' });
    assert.deepEqual(found, { command: 'python3', prefixArgs: [] });
    assert.equal(readFileSync(log, 'utf8').trim(), 'python3');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Windows order is python, then py -3, then python3', { skip: skipStubs }, () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'cybertron-python-win-'));
  const log = path.join(dir, 'log');
  writeFileSync(log, '');
  exitStub(dir, 'python', 1, log);
  writeStub(dir, 'py', `#!/bin/sh\nprintf '%s\\n' "py $1" >> '${log}'\nif [ "$1" = "-3" ]; then exit 0; fi\nexit 1\n`);
  exitStub(dir, 'python3', 0, log);
  try {
    resetPythonCache();
    const found = resolvePython({ env: envFor(dir), platform: 'win32' });
    assert.deepEqual(found, { command: 'py', prefixArgs: ['-3'] });
    assert.deepEqual(readFileSync(log, 'utf8').trim().split('\n'), ['python', 'py -3']);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('failing candidates fall back to python3', { skip: skipStubs }, () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'cybertron-python-fallback-'));
  const log = path.join(dir, 'log');
  writeFileSync(log, '');
  exitStub(dir, 'python3', 1, log);
  exitStub(dir, 'python', 1, log);
  try {
    resetPythonCache();
    const found = resolvePython({ env: envFor(dir), platform: 'linux' });
    assert.deepEqual(found, { command: 'python3', prefixArgs: [] });
    assert.deepEqual(readFileSync(log, 'utf8').trim().split('\n'), ['python3', 'python']);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('CLI and DSH bridge use the override as the interpreter', { skip: skipStubs }, async () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'cybertron-python-cli-'));
  const log = path.join(dir, 'args.txt');
  const cliStub = writeStub(dir, 'cli-stub', `#!/bin/sh\nprintf '%s\\n' "$*" > '${log}'\nexit 9\n`);
  const bridgeStub = writeStub(dir, 'bridge-stub', `#!/bin/sh\ncat >/dev/null\nprintf '%s\\n' "$*" > '${log}'\nexit 9\n`);
  const previous = process.env.CYBERTRON_PYTHON;
  process.env.CYBERTRON_PYTHON = path.join(dir, 'missing-python');
  try {
    const cliResult = spawnSync(process.execPath, [cli, 'v6', 'runs'], {
      cwd: dir,
      env: { ...process.env, CYBERTRON_PYTHON: cliStub },
      encoding: 'utf8',
    });
    assert.equal(cliResult.status, 9, `${cliResult.stdout}\n${cliResult.stderr}`);
    assert.match(readFileSync(log, 'utf8').trim(), /^-m cybertron\.v6_cli runs$/);

    await assert.rejects(callBridge('templates', dir, {}, undefined, { python: bridgeStub }));
    assert.match(readFileSync(log, 'utf8').trim(), /^-m cybertron\.host_v6_cli templates /);
  } finally {
    if (previous === undefined) delete process.env.CYBERTRON_PYTHON;
    else process.env.CYBERTRON_PYTHON = previous;
    rmSync(dir, { recursive: true, force: true });
  }
});
