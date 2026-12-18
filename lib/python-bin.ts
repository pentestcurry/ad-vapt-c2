/**
 * Validation for the configured Python interpreter path.
 *
 * Lives in `lib/` rather than inside the settings route so it can be tested
 * directly — the other trust-boundary validators (`isWithin`, `validateOllamaUrl`)
 * are here for the same reason, and a validator that can only be reached through
 * an HTTP request is a validator nobody will re-test when it is edited.
 */

import { execFile } from 'child_process';
import { promisify } from 'util';

export type ValidationResult = { ok: true } | { ok: false; error: string };

/**
 * An interpreter path is a program name, not a command line.
 *
 * `pythonBin` is passed straight to `spawn(pythonBin, [...])` in /api/execute.
 * Without this check, an unauthenticated PUT could store `/bin/sh` and the next
 * execute call would run the engine's arguments through it. So the value has to
 * look like a path to an executable and nothing else: no whitespace (which would
 * smuggle a second argv entry past the array form), no shell metacharacters, and
 * no arguments of its own.
 *
 * This is a shape check, not a proof of legitimacy — it constrains what can be
 * *named*, so an attacker cannot select an arbitrary program, but it cannot
 * verify that the named program is a Python interpreter. The behavioural
 * probe below (`verifyPythonBin`) closes that gap, and the Wave-1 session
 * guard closes the open-port angle.
 */
const PYTHON_BIN_RE = /^[A-Za-z0-9._/\\:-]{1,260}$/;

export function validatePythonBin(value: string): ValidationResult {
  if (typeof value !== 'string' || value.length === 0) {
    return { ok: false, error: 'pythonBin must be a non-empty string' };
  }
  if (!PYTHON_BIN_RE.test(value)) {
    return {
      ok: false,
      error: 'pythonBin must be a bare path to an executable — no spaces, arguments, or shell characters',
    };
  }
  return { ok: true };
}

// ─── Behavioural probe (Wave 1) ───────────────────────────────────────────────

/**
 * Injection point for tests: the default runs the real binary; a fake runner
 * lets vitest exercise the verdict logic without spawning python.
 */
export type ExecRunner = (cmd: string, args: string[], timeoutMs: number) => Promise<{ stdout: string; stderr: string }>;

const execFileP = promisify(execFile);
const defaultRunner: ExecRunner = (cmd, args, timeoutMs) =>
  execFileP(cmd, args, { timeout: timeoutMs, encoding: 'utf-8' });

/** A passing probe forgives transient probe flakiness for a day. */
const PROBE_CACHE_TTL_MS = 24 * 60 * 60 * 1000;

const probeCache = new Map<string, { result: ValidationResult; at: number }>();

/** Opt-out for environments where the run/verify exec cannot work (CI). */
const PROBE_DISABLED = () => process.env.AD_VAPT_SKIP_PYTHON_PROBE === '1';

/** Extension shells (evil.sh) and bare basename shells (/bin/sh, /usr/bin/zsh). */
const SHELL_SUFFIX = /\.(sh|bash|dash|zsh|ksh|fish|csh|tcsh)$/i;
const SHELL_BASENAME = /(?:^|[/\\])(?:sh|bash|dash|zsh|ksh|fish|csh|tcsh)$/i;

/**
 * The shape check above cannot tell  `/bin/sh`  from `/usr/bin/python3` —
 * both are single, spaceless, metacharacter-free program paths, and passing
 * `/bin/sh` to `spawn()` gives dash the entire engine argument list to
 * decode, which is an arbitrary command execution just waiting for someone
 * to edit one line of a page. So PUT /api/settings now also verifies the
 * binary BEHAVES like a Python: probe `bin -c "print('python-ok')"` and
 * demand the marker back. Genuine shells print usage/errors instead; shells
 * renamed to a non-`.sh` name still fail because they do not print the
 * marker either.
 *
 * Shoeboxing note: this deliberately does NOT try to judge *which* Python —
 * venvs, sdists and pyenv shims are all valid answers. Pass = "the named
 * program executes source code the way a Python does", nothing more.
 */
export async function verifyPythonBin(
  value: string,
  opts: { runner?: ExecRunner; now?: () => number } = {},
): Promise<ValidationResult> {
  const shape = validatePythonBin(value);
  if (!shape.ok) return shape;
  if (PROBE_DISABLED()) return { ok: true };

  const extRefusal = SHELL_SUFFIX.test(value) || SHELL_BASENAME.test(value);
  if (extRefusal) {
    return { ok: false, error: `pythonBin points at a shell script (${value}) — shells must not receive the engine's argv` };
  }

  const now = opts.now ?? Date.now;
  const cached = probeCache.get(value);
  if (cached && now() - cached.at < PROBE_CACHE_TTL_MS) return cached.result;

  const runner = opts.runner ?? defaultRunner;
  let result: ValidationResult;
  try {
    const { stdout } = await runner(value, ['-c', "print('python-ok')"], 10_000);
    if (!stdout.includes('python-ok')) {
      result = { ok: false, error: `pythonBin ran but did not answer the Python probe (got: ${stdout.slice(0, 80) || '<empty>'})` };
    } else {
      result = { ok: true };
    }
  } catch (err) {
    const e = err as (Error & { code?: string | number; stderr?: string });
    if (e.code === 'ENOENT') result = { ok: false, error: `pythonBin does not exist: ${value}` };
    else if (typeof e.code === 'number') result = { ok: false, error: `pythonBin probe exited ${e.code}: ${(e.stderr ?? '').slice(0, 120)}` };
    else result = { ok: false, error: `pythonBin probe failed: ${e.message?.slice(0, 120)}` };
  }

  // Negative results stay cached too (same TTL) — repeated PUT spam must not
  // re-exec an Endless loop of failing probes.
  probeCache.set(value, { result, at: now() });
  return result;
}

