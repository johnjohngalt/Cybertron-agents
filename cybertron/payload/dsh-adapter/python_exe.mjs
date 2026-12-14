/**
 * Find a Python >= 3.9 interpreter for the CLI and the host bridges.
 *
 * An explicit override (CYBERTRON_PYTHON, or a caller-supplied command) is
 * used as a single executable path and is not probed. Otherwise the first
 * candidate that exits 0 for a version check wins and is cached for this
 * process. The check rejects Python 2 and the Windows Store alias stub, which
 * does not run the snippet. If nothing qualifies, the historical default
 * `python3` is returned so macOS and Linux installs that already provide it
 * keep the same command.
 */
import { spawnSync } from 'node:child_process';

const VERSION_CHECK = 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)';
const PROBE_TIMEOUT_MS = 15000;
const FALLBACK = { command: 'python3', prefixArgs: [] };

let cached = null;

export function resetPythonCache() {
  cached = null;
}

function candidatesFor(platform) {
  // Windows python.org installs ship python.exe and the py launcher, not python3.exe.
  if (platform === 'win32') {
    return [
      { command: 'python', prefixArgs: [] },
      { command: 'py', prefixArgs: ['-3'] },
      { command: 'python3', prefixArgs: [] },
    ];
  }
  return [
    { command: 'python3', prefixArgs: [] },
    { command: 'python', prefixArgs: [] },
  ];
}

function qualifies(candidate, env) {
  const result = spawnSync(candidate.command, [...candidate.prefixArgs, '-c', VERSION_CHECK], {
    env,
    stdio: 'ignore',
    windowsHide: true,
    timeout: PROBE_TIMEOUT_MS,
    shell: false,
  });
  return result.status === 0;
}

function copyInvocation(value) {
  return { command: value.command, prefixArgs: [...value.prefixArgs] };
}

/**
 * @param {{ override?: string, env?: NodeJS.ProcessEnv, platform?: string }} [options]
 * `override` wins over CYBERTRON_PYTHON. Both are used as-is (one argv element,
 * no version probe). `py -3` is only produced as a discovered candidate: the
 * command is `py` and `-3` is a prefix argument placed before `-m`.
 */
export function resolvePython({ override, env = process.env, platform = process.platform } = {}) {
  if (override) return { command: override, prefixArgs: [] };
  if (env.CYBERTRON_PYTHON) return { command: env.CYBERTRON_PYTHON, prefixArgs: [] };
  const key = `${platform}\0${env.PATH ?? ''}\0${env.PATHEXT ?? ''}`;
  if (cached?.key === key) return copyInvocation(cached.value);
  let value = FALLBACK;
  for (const candidate of candidatesFor(platform)) {
    if (qualifies(candidate, env)) {
      value = candidate;
      break;
    }
  }
  cached = { key, value: copyInvocation(value) };
  return copyInvocation(cached.value);
}
