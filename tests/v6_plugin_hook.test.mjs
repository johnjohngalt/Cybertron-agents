import assert from 'node:assert/strict';
import test from 'node:test';
import { nativeDispatch, childSession, nativeToolStatus, childPermissionRules, outsideProject, toolPath, runIsTerminal, reviewerPathDenied, createCircuitBreaker, inferGrantKinds, isDangerousCommand, isProtectedPath, directLightPermissionRules, defaultGrantMode } from '../cybertron/v6_plugin/hook_logic.mjs';

test('native card binds node, capability, scope, role, and call', () => {
  assert.deepEqual(nativeDispatch({ input: { description: '[n1] doc.write | notes.md', agentID: 'alpha-trion' },
    callID: 'call-1' }), {
    nodeID: 'n1', capability: 'doc.write', writeScope: 'notes.md',
    role: 'alpha-trion', callID: 'call-1', card: '[n1] doc.write | notes.md',
  });
});

test('missing card, role, or call ID is rejected', () => {
  for (const event of [
    { input: { description: 'write notes', agentID: 'alpha-trion' }, callID: 'x' },
    { input: { description: '[n1] doc.write | notes.md' }, callID: 'x' },
    { input: { description: '[n1] doc.write | notes.md', agentID: 'alpha-trion' } },
  ]) assert.throws(() => nativeDispatch(event));
});

test('child session and cancellation semantics', () => {
  assert.equal(childSession({ metadata: { sessionID: 'child-1' } }), 'child-1');
  assert.equal(childSession({ content: '{"sessionID":"child-2"}' }), 'child-2');
  assert.equal(childSession({ content: 'background' }), null);
  assert.equal(nativeToolStatus({ status: 'completed' }), 'completed');
  assert.equal(nativeToolStatus({ status: 'error', error: { name: 'AbortError' } }), 'cancelled');
  assert.equal(nativeToolStatus({ status: 'error', error: { name: 'Other' } }), 'error');
});

test('workspace-write child rules allow project scope and ask for external paths', () => {
  const rules = childPermissionRules({
    accessMode: 'workspace-write',
    writeScope: ['docs/**'],
    externalScope: ['/tmp/report.md'],
  });
  const last = (action, resource) => [...rules].reverse()
    .find(rule => rule.action === action && rule.resource === resource);
  assert.deepEqual(last('edit', 'docs/**'), { action: 'edit', resource: 'docs/**', effect: 'allow' });
  assert.equal(last('external_directory', '/tmp/*').effect, 'ask');
  assert.equal(last('external_directory', '/tmp/report.md'), undefined);
  assert.equal(last('edit', '/tmp/report.md/*'), undefined);
  assert.equal(last('edit', '/tmp/report.md').effect, 'ask');
  assert.equal(last('edit', '*').effect, 'deny');
  assert.equal(last('shell', '*').effect, 'deny');
});

test('workspace-write child rules bind to worktreePath when provided', () => {
  const rules = childPermissionRules({
    accessMode: 'workspace-write',
    writeScope: ['src/a.py'],
    externalScope: [],
    worktreePath: '/tmp/repo/.cybertron/worktrees/r1/w1',
  });
  assert.deepEqual(rules.find(r => r.action === 'edit' && r.effect === 'allow'),
    { action: 'edit', resource: '/tmp/repo/.cybertron/worktrees/r1/w1/src/a.py', effect: 'allow' });
  assert.deepEqual(rules.find(r => r.action === 'external_directory' && r.effect === 'allow'),
    { action: 'external_directory', resource: '/tmp/repo/.cybertron/worktrees/r1/w1/*', effect: 'allow' });

  const withProject = childPermissionRules({
    project: '/tmp/repo',
    accessMode: 'workspace-write',
    writeScope: ['src/a.py'],
    externalScope: [],
    worktreePath: '/tmp/repo/.cybertron/worktrees/r1/w1',
  });
  const editAllows = withProject.filter(r => r.action === 'edit' && r.effect === 'allow').map(r => r.resource);
  assert.deepEqual(editAllows, [
    '/tmp/repo/.cybertron/worktrees/r1/w1/src/a.py',
    '.cybertron/worktrees/r1/w1/src/a.py',
  ]);
});

test('danger-full-access keeps the open rule set and ignores external scope', () => {
  const rules = childPermissionRules({ accessMode: 'danger-full-access', writeScope: [], externalScope: [] });
  assert.equal(rules[0].effect, 'allow');
  assert.equal(rules.find(rule => rule.action === 'external_directory').effect, 'allow');
  assert.equal(rules.find(rule => rule.resource === '.git/**').effect, 'deny');
});

test('outsideProject resolves relative paths without prefix collisions', () => {
  assert.equal(outsideProject('/tmp/x', toolPath('/tmp/x', 'docs/report.md')), false);
  assert.equal(outsideProject('/tmp/x', toolPath('/tmp/x', '../xy/report.md')), true);
  assert.equal(outsideProject('/tmp/x', '/tmp/x'), false);
});

test('only a completed run frees the session for a new plan', () => {
  assert.equal(runIsTerminal({ status: 'completed' }), true);
  assert.equal(runIsTerminal({ status: 'ready' }), false);
  assert.equal(runIsTerminal({ status: 'running' }), false);
  assert.equal(runIsTerminal({ status: 'blocked' }), false);
  assert.equal(runIsTerminal({ status: 'superseded' }), true);
  assert.equal(runIsTerminal({ status: 'cancelled' }), true);
  assert.equal(runIsTerminal(null), false);
  assert.equal(reviewerPathDenied('.env'), true);
  assert.equal(reviewerPathDenied('.ssh/id_rsa'), true);
  assert.equal(reviewerPathDenied('.git/config'), true);
  assert.equal(reviewerPathDenied('services/auth/a.py'), false);
});

test('runtime circuit breaker trips on identical and consecutive failures and resets on success', () => {
  const cb = createCircuitBreaker({ maxIdentical: 2, maxConsecutive: 4 });
  cb.check('s1', 'edit', { path: 'src/a.py' });
  cb.recordFailure('s1', 'edit', { path: 'src/a.py' });
  cb.recordFailure('s1', 'edit', { path: 'src/a.py' });
  assert.throws(() => cb.check('s1', 'edit', { path: 'src/a.py' }), /Circuit Breaker/);
  cb.recordSuccess('s1');
  cb.check('s1', 'edit', { path: 'src/a.py' });

  for (let i = 0; i < 4; i++) {
    cb.recordFailure('s2', 'shell', { command: `cmd-${i}` });
  }
  assert.throws(() => cb.check('s2', 'shell', { command: 'cmd-other' }), /Circuit Breaker/);

  // Distinct cy_shell/cy_plan/cy_escalate arguments do not collide on identical signature.
  cb.recordFailure('s3', 'cy_shell', { commands: [['python3', '-m', 'unittest']] });
  cb.recordFailure('s3', 'cy_shell', { commands: [['node', '--test']] });
  cb.check('s3', 'cy_shell', { commands: [['ruff', 'check']] });
  cb.recordFailure('s4', 'cy_escalate', { node_id: 'n1', kind: 'pkg.install' });
  cb.recordFailure('s4', 'cy_escalate', { node_id: 'n2', kind: 'vcs.write' });
  cb.check('s4', 'cy_escalate', { node_id: 'n3', kind: 'deploy' });
});

test('JS grant inference, dangerous commands, and direct light permission rules match policy', () => {
  assert.deepEqual(inferGrantKinds('/repo', 'edit', { path: 'src/a.py' }), []);
  assert.deepEqual(inferGrantKinds('/repo', 'edit', { path: '/etc/hosts' }), ['write.expand']);
  assert.deepEqual(inferGrantKinds('/repo', 'shell', { command: 'npm install zod' }), ['pkg.install']);
  assert.deepEqual(inferGrantKinds('/repo', 'shell', { command: 'git push origin main' }), ['vcs.push']);
  assert.deepEqual(inferGrantKinds('/repo', 'shell', { command: 'git -C repo push origin main' }), ['vcs.push']);
  assert.deepEqual(inferGrantKinds('/repo', 'shell', { command: 'git -c user.name=x reset --hard' }), ['vcs.write']);
  assert.deepEqual(inferGrantKinds('/repo', 'shell', { command: 'make flash' }), ['device']);
  assert.deepEqual(inferGrantKinds('/repo', 'shell', { command: 'pip install requests' }), ['pkg.install']);
  assert.deepEqual(inferGrantKinds('/repo', 'shell', { command: 'python3 -m pip install requests' }), ['pkg.install']);
  assert.deepEqual(inferGrantKinds('/repo', 'shell', { command: 'python -X utf8 -m pip install x' }), ['pkg.install']);
  assert.deepEqual(inferGrantKinds('/repo', 'shell', { command: 'python -m pip list' }), []);
  assert.deepEqual(inferGrantKinds('/repo', 'shell', { command: 'python script.py' }), []);
  assert.deepEqual(inferGrantKinds('/repo', 'shell', { command: 'grep -r "ssh" docs/' }), []);
  assert.deepEqual(inferGrantKinds('/repo', 'shell', { command: 'rg "git push" README.md' }), []);
  assert.equal(isDangerousCommand('rm -rf /'), true);
  assert.equal(isDangerousCommand('git -c user.name=x reset --hard'), true);
  assert.equal(isDangerousCommand("bash -c 'rm -rf build'"), true);
  assert.equal(isDangerousCommand("sh -c 'rm -fr src'"), true);
  assert.equal(isDangerousCommand('/bin/rm -rf build'), true);
  assert.equal(isDangerousCommand('sudo rm -rf build'), true);
  assert.equal(isDangerousCommand('rm -r -f build'), true);
  assert.equal(isDangerousCommand('rm file.txt'), false);
  assert.equal(isDangerousCommand("bash -c 'echo hi'"), false);
  assert.equal(isDangerousCommand("sh -c 'ls'"), false);
  assert.deepEqual(inferGrantKinds('/repo', 'shell', { command: "bash -c 'pip install requests'" }), ['pkg.install']);
  assert.deepEqual(inferGrantKinds('/repo', 'shell', { command: 'python3 -mpip install requests' }), ['pkg.install']);
  assert.deepEqual(inferGrantKinds('/repo', 'shell', { command: "sh -c 'ls'" }), []);
  assert.equal(isProtectedPath('.git/config', false), true);
  assert.equal(isProtectedPath('.GIT/config', false), false);
  assert.equal(isProtectedPath('.GIT/config', true), true);
  assert.equal(isProtectedPath('.Cybertron/project.json', false), false);
  assert.equal(isProtectedPath('.Cybertron/project.json', true), true);
  assert.equal(isProtectedPath('src/app.py', true), false);
  assert.equal(isDangerousCommand('git push --force origin main'), true);
  assert.equal(isDangerousCommand('pytest -q'), false);
  assert.equal(defaultGrantMode('pkg.install', 'light'), 'run');
  assert.equal(defaultGrantMode('vcs.push', 'light'), 'once');
  assert.equal(defaultGrantMode('pkg.install', 'strict'), 'once');

  const rules = directLightPermissionRules({ role: 'solus-prime' });
  assert.equal(rules.find(r => r.action === 'edit' && r.resource === '*').effect, 'allow');
  assert.equal(rules.find(r => r.action === 'edit' && r.resource === '.git/**').effect, 'deny');
  assert.equal(rules.find(r => r.action === 'read' && r.resource === '.env').effect, 'deny');
  assert.equal(rules.find(r => r.action === 'external_directory').effect, 'ask');
});
