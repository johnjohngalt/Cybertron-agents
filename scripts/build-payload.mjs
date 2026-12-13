import { cpSync, mkdirSync, readdirSync, rmSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const payload = path.join(root, 'payload');
const bundledPayload = path.join(root, 'cybertron', 'payload');
const pluginSource = path.join(root, 'cybertron', 'v6_plugin', 'cybertron.js');
const hookSource = path.join(root, 'cybertron', 'v6_plugin', 'hook_logic.mjs');
const shellPolicySource = path.join(root, 'cybertron', 'v6_plugin', 'shell_policy.mjs');
const copyFilter = (src) => {
  const name = path.basename(src);
  return name !== '__pycache__' && name !== '.DS_Store' && !name.endsWith('.pyc') && !name.endsWith('.pyo');
};

for (const dir of [payload, bundledPayload]) {
  rmSync(dir, { recursive: true, force: true });
}

for (const kind of ['agents', 'commands']) {
  const src = path.join(root, '.opencode', kind);
  const dest = path.join(payload, kind);
  mkdirSync(dest, { recursive: true });
  cpSync(src, dest, { recursive: true, filter: copyFilter });
  const bundled = path.join(bundledPayload, kind);
  mkdirSync(bundled, { recursive: true });
  cpSync(src, bundled, { recursive: true, filter: copyFilter });
}
const pyFiles = [...new Set(readdirSync(path.join(root, 'cybertron')).filter(name => name.endsWith('.py')))].sort();
for (const base of [payload, bundledPayload]) {
  cpSync(path.join(root, 'cybertron', 'dsh_adapter'),
    path.join(base, 'dsh-adapter'), { recursive: true, filter: copyFilter });
  const pluginDir = path.join(base, 'plugins');
  const runtimeDir = path.join(base, 'cybertron-runtime', 'cybertron');
  mkdirSync(pluginDir, { recursive: true });
  mkdirSync(runtimeDir, { recursive: true });
  cpSync(pluginSource,
    path.join(pluginDir, 'cybertron.js'));
  cpSync(hookSource, path.join(pluginDir, 'hook_logic.mjs'));
  cpSync(shellPolicySource, path.join(pluginDir, 'shell_policy.mjs'));
  for (const filename of pyFiles) {
    cpSync(path.join(root, 'cybertron', filename), path.join(runtimeDir, filename));
  }
}
console.log(`payload 已生成: ${payload}`);
