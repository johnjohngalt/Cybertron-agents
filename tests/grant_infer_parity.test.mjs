import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

import { inferGrantKinds as pluginInfer } from '../cybertron/v6_plugin/hook_logic.mjs';
import { inferGrantKinds as dshInfer } from '../cybertron/dsh_adapter/bridge.js';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

test('Python and JS grant detectors agree on the security-lock cases', () => {
  const script = `
import ast, json, pathlib
from cybertron.toolgate import infer
tree = ast.parse(pathlib.Path("tests/test_security_and_denial_locks_v6.py").read_text())
cases = []
for node in ast.walk(tree):
    if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
        continue
    if node.func.attr != "assertEqual" or len(node.args) != 2:
        continue
    inner = node.args[0]
    if not isinstance(inner, ast.Call) or not isinstance(inner.func, ast.Name) or inner.func.id != "infer":
        continue
    tool = ast.literal_eval(inner.args[0])
    payload = ast.literal_eval(inner.args[1])
    expected = ast.literal_eval(node.args[1])
    actual = infer(tool, payload, pathlib.Path("."))
    cases.append({"tool": tool, "payload": payload, "expected": expected, "actual": actual})
if not any(item.get("payload", {}).get("command") == 'grep -r "ssh" docs/' and item["actual"] == [] for item in cases):
    raise SystemExit("missing harmless grep case")
if not any(item.get("payload", {}).get("command") == 'rg "git push" README.md' and item["actual"] == [] for item in cases):
    raise SystemExit("missing harmless rg case")
print(json.dumps(cases))
`;
  const result = spawnSync('python3', ['-c', script], { cwd: root, encoding: 'utf8' });
  assert.equal(result.status, 0, result.stderr);
  const cases = JSON.parse(result.stdout);
  assert.ok(cases.length >= 8);
  for (const item of cases) {
    assert.deepEqual(item.actual, item.expected, JSON.stringify(item));
    assert.deepEqual(pluginInfer('/repo', item.tool, item.payload), item.actual, JSON.stringify(item));
    assert.deepEqual(dshInfer('/repo', item.tool, item.payload), item.actual, JSON.stringify(item));
  }
});
