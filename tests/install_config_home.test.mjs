import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { configHome, targetBase } from '../lib/install.mjs';

const cli = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../bin/cybertron.mjs');

function withConfigEnv(overrides, fn) {
  const keys = ['HOME', 'XDG_CONFIG_HOME'];
  const saved = Object.fromEntries(keys.map((key) => [key, process.env[key]]));
  try {
    for (const key of keys) {
      if (overrides[key] === undefined) delete process.env[key];
      else process.env[key] = overrides[key];
    }
    return fn();
  } finally {
    for (const key of keys) {
      if (saved[key] === undefined) delete process.env[key];
      else process.env[key] = saved[key];
    }
  }
}

function accountConfigDir() {
  const saved = process.env.HOME;
  const savedXdg = process.env.XDG_CONFIG_HOME;
  if (saved === '') delete process.env.HOME;
  delete process.env.XDG_CONFIG_HOME;
  try {
    return path.join(os.homedir(), '.config', 'opencode');
  } finally {
    if (saved === undefined) delete process.env.HOME;
    else process.env.HOME = saved;
    if (savedXdg === undefined) delete process.env.XDG_CONFIG_HOME;
    else process.env.XDG_CONFIG_HOME = savedXdg;
  }
}

test('global target uses os.homedir when HOME and XDG_CONFIG_HOME are unset', () => {
  withConfigEnv({ HOME: undefined, XDG_CONFIG_HOME: undefined }, () => {
    const expected = path.join(os.homedir(), '.config', 'opencode');
    assert.equal(path.isAbsolute(expected), true);
    assert.equal(targetBase({ global: true }), expected);
    assert.equal(configHome(), path.join(os.homedir(), '.config'));
  });
});

test('empty HOME does not resolve to a cwd-relative .config/opencode', () => {
  const expected = accountConfigDir();
  withConfigEnv({ HOME: '', XDG_CONFIG_HOME: undefined }, () => {
    const actual = targetBase({ global: true });
    assert.equal(actual, expected);
    assert.equal(path.isAbsolute(actual), true);
    assert.notEqual(actual, path.join('.config', 'opencode'));
    assert.notEqual(path.resolve(actual), path.resolve(path.join('.config', 'opencode')));
  });
});

test('XDG_CONFIG_HOME selects the global target when HOME is unset', () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'cybertron-config-home-'));
  try {
    withConfigEnv({ HOME: undefined, XDG_CONFIG_HOME: dir }, () => {
      assert.equal(configHome(), dir);
      assert.equal(targetBase({ global: true }), path.join(dir, 'opencode'));
    });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('CLI resolves the global config when HOME is unset or empty', () => {
  const project = mkdtempSync(path.join(os.tmpdir(), 'cybertron-doctor-home-'));
  const expected = accountConfigDir();
  try {
    for (const home of [undefined, '']) {
      const env = { ...process.env };
      if (home === undefined) delete env.HOME;
      else env.HOME = home;
      delete env.XDG_CONFIG_HOME;

      const doctor = spawnSync(process.execPath, [cli, 'doctor', '--project', project], {
        cwd: project, env, encoding: 'utf8',
      });
      const doctorOutput = `${doctor.stdout ?? ''}\n${doctor.stderr ?? ''}`;
      assert.equal(doctor.error, undefined, doctorOutput);
      assert.doesNotMatch(doctorOutput, /The "path" argument must be of type string/);
      assert.match(doctor.stdout, /安装模式: 项目/);

      const init = spawnSync(process.execPath, [cli, 'init', '--dry-run'], {
        cwd: project, env, encoding: 'utf8',
      });
      const initOutput = `${init.stdout ?? ''}\n${init.stderr ?? ''}`;
      assert.equal(init.error, undefined, initOutput);
      assert.doesNotMatch(initOutput, /The "path" argument must be of type string/);
      assert.ok(init.stdout.includes(`安装目标: ${expected}`), initOutput);
    }
  } finally {
    rmSync(project, { recursive: true, force: true });
  }
});
