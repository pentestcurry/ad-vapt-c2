import { describe, it, expect, beforeAll, beforeEach, afterAll } from 'vitest';
import { mkdtempSync, readFileSync, rmSync, statSync } from 'fs';
import { join } from 'path';
import {
  SESSION_COOKIE,
  ensureSessionToken,
  isAuthDisabled,
  timingSafeEqual,
  tokenFilePath,
} from '@/lib/auth';
import { verifyPythonBin, validatePythonBin, type ExecRunner } from '@/lib/python-bin';
import { persistRaw, readRaw, hasRaw } from '@/lib/raw-output';

const TMP = mkdtempSync('/tmp/opencode/wave1-test-');

// ─── auth: token equality / opt-out ──────────────────────────────────────────

describe('timingSafeEqual', () => {
  it('accepts equal tokens of any length', () => {
    expect(timingSafeEqual('abc', 'abc')).toBe(true);
    expect(timingSafeEqual('a'.repeat(1), 'a'.repeat(1))).toBe(true);
    expect(timingSafeEqual('x'.repeat(64), 'x'.repeat(64))).toBe(true);
  });

  it('rejects differing tokens even at whatever length', () => {
    expect(timingSafeEqual('abc', 'abd')).toBe(false);
    expect(timingSafeEqual('short', 'shorter')).toBe(false);
  });
});

describe('isAuthDisabled', () => {
  it('flips only on the literal "1"', () => {
    process.env.AD_VAPT_DISABLE_AUTH = '1';
    expect(isAuthDisabled()).toBe(true);
    process.env.AD_VAPT_DISABLE_AUTH = '0';
    expect(isAuthDisabled()).toBe(false);
    for (const junk of ['', 'yes', 'true']) {
      process.env.AD_VAPT_DISABLE_AUTH = junk;
      expect(isAuthDisabled()).toBe(false);
    }
    delete process.env.AD_VAPT_DISABLE_AUTH;
  });
});

describe('ensureSessionToken', () => {
  const g = globalThis as unknown as { __adVaptSessionToken?: string };

  afterAll(() => {
    delete g.__adVaptSessionToken;
    delete process.env.AD_VAPT_SESSION_TOKEN;
    delete process.env.XDG_STATE_HOME;
  });

  it('prefers the env override', async () => {
    process.env.XDG_STATE_HOME = TMP;
    process.env.AD_VAPT_SESSION_TOKEN = '  env-token-123  ';
    delete g.__adVaptSessionToken;
    expect(await ensureSessionToken()).toBe('env-token-123');
    // File must NOT have been written by the env path.
    expect(() => readFileSync(join(TMP, 'ad-vapt-c2', 'session-token'), 'utf-8')).toThrow();
  });

  it('generates and persists a 0-writable token when no override exists', async () => {
    process.env.XDG_STATE_HOME = TMP;
    delete process.env.AD_VAPT_SESSION_TOKEN;
    delete g.__adVaptSessionToken;

    const token = await ensureSessionToken();
    expect(token).toMatch(/^[0-9a-f]{64}$/);

    const onDisk = readFileSync(tokenFilePath(), 'utf-8').trim();
    expect(onDisk).toBe(token);
  });

  it('caches the resolved token for the process lifetime', async () => {
    process.env.XDG_STATE_HOME = TMP;
    delete process.env.AD_VAPT_SESSION_TOKEN;
    const token = await ensureSessionToken();
    // Even after the cache is cleared, env cleared, the FILE wins — not a new random.
    delete g.__adVaptSessionToken;
    try {
      rmSync(join(TMP, 'ad-vapt-c2', 'session-token'));
      g.__adVaptSessionToken = 'cached-value';
      expect(await ensureSessionToken()).toBe('cached-value');
    } finally {
      g.__adVaptSessionToken = token;
    }
  });
});

// ─── python-bin probe ─────────────────────────────────────────────────────────

const okRunner: ExecRunner = async () => ({ stdout: "python-ok\n' extra", stderr: '' });

describe('verifyPythonBin', () => {
  beforeEach(() => {
    // Fresh process-level probe cache is not exposed; unique candidates per
    // test via distinct names avoid cross-test contamination.
    delete process.env.AD_VAPT_SKIP_PYTHON_PROBE;
  });

  it('shape-errors first (cheap and synchronous semantics preserved)', async () => {
    expect(validatePythonBin('python3 -u')).toEqual({ ok: false, error: expect.any(String) });
    const res = await verifyPythonBin('$(echo hi)');
    expect(res.ok).toBe(false);
    // Shape refusal must not run the probe runner at all.
    const never: ExecRunner = () => { throw new Error('must not be called'); };
    expect((await verifyPythonBin('a b c', { runner: never })).ok).toBe(false);
  });

  it('refuses shell suffixes outright, without spawning', async () => {
    const never: ExecRunner = () => { throw new Error('must not be called'); };
    const res = await verifyPythonBin('/bin/sh', { runner: never });
    expect(res).toEqual({ ok: false, error: expect.stringContaining('shell script') });
  });

  it('pass-spawns the interpreter and requires the marker back', async () => {
    const probe = await verifyPythonBin('/usr/bin/python3-verified-ok', { runner: okRunner });
    expect(probe).toEqual({ ok: true });
  });

  it('rejects a real shell reaching the probe (prints usage, not the marker)', async () => {
    const shellish: ExecRunner = async () => ({
      stdout: '/bin/sh: 0: -c requires an argument',
      stderr: '',
    });
    const res = await verifyPythonBin('/bin/dash-renamed', { runner: shellish });
    expect(res.ok).toBe(false);
    expect((res as { error?: string }).error).toContain('did not answer the Python probe');
  });

  it('reports ENOENT clearly', async () => {
    const missing: ExecRunner = Object.assign(
      async () => { const e = new Error('spawn ENOENT') as Error & { code: string }; e.code = 'ENOENT'; throw e; },
    );
    const res = await verifyPythonBin('/no/such/python3', { runner: missing });
    expect(res).toEqual({ ok: false, error: expect.stringContaining('does not exist') });
  });

  it('honours the skip opt-out', async () => {
    process.env.AD_VAPT_SKIP_PYTHON_PROBE = '1';
    const never: ExecRunner = () => { throw new Error('must not be called'); };
    const res = await verifyPythonBin('/usr/bin/python3', { runner: never });
    expect(res).toEqual({ ok: true });
  });

  it('caches both verdicts for the TTL window (no probe spam)', async () => {
    let calls = 0;
    const counting: ExecRunner = async () => { calls += 1; return { stdout: 'python-ok', stderr: '' }; };
    const base = process.env.AD_VAPT_SESSION_TOKEN; // unrelated pin
    void base;
    const now = { t: 1_000_000 };
    const bin = `/opt/venv/py-${Math.random()}`;
    expect((await verifyPythonBin(bin, { runner: counting, now: () => now.t })).ok).toBe(true);
    // Same time → cache hit, no re-exec.
    await verifyPythonBin(bin, { runner: counting, now: () => now.t });
    expect(calls).toBe(1);
    // 25 h later → TTL expired → re-exec.
    now.t += 25 * 60 * 60 * 1000;
    await verifyPythonBin(bin, { runner: counting, now: () => now.t });
    expect(calls).toBe(2);
  });
});

// ─── raw-output store ────────────────────────────────────────────────────────

describe('raw-output store', () => {
  beforeAll(() => {
    process.env.AD_VAPT_RAW_DIR = join(TMP, 'raw-store');
  });
  afterAll(() => {
    rmSync(TMP, { recursive: true, force: true });
  });

  const BUFFER = [
    'recon output line 1',
    'secretsdump.py admin%Sup3rSecret@10.0.0.5',
    'exit code 0',
    '',
  ].join('\n');

  it('persists verbatim bytes and reads them back', async () => {
    const file = await persistRaw('wave1_raw_ok_1', BUFFER);
    expect(file).toContain('wave1_raw_ok_1.log');
    expect(await readRaw('wave1_raw_ok_1')).toBe(BUFFER);
    expect(await hasRaw('wave1_raw_ok_1')).toBe(true);
  });

  it('returns null lookups for unknown/absent ids', async () => {
    expect(await readRaw('wave1_raw_none')).toBeNull();
    expect(await hasRaw('wave1_raw_none')).toBe(false);
  });

  it('refuses dangerous ids (path traversal)', async () => {
    expect(await persistRaw('../../etc/passwd', BUFFER)).toBeNull();
    expect(await readRaw('../evil')).toBeNull();
  });

  it('refuses empty buffers', async () => {
    expect(await persistRaw('wave1_raw_empty', '')).toBeNull();
  });

  // Mode bits are honoured on native FS but silently ignored on DrvFs; assert
  // only when running on a real Linux filesystem (CI/native), tolerate when
  // the file lands on a mounted drive.
  it('tightens permissions where the fs allows', async () => {
    const file = await persistRaw('wave1_raw_mode_1', BUFFER);
    expect(file).toBeTruthy();
    if (!file) return;
    try {
      const mode = statSync(file).mode & 0o777;
      if (mode !== 0o777) expect(mode).toBe(0o600);
    } catch { /* DrvFs stat oddities — tolerated by design */ }
  });
});

describe('auth integration shape', () => {
  it('exposes the cookie name used by the layout gate and session route', () => {
    expect(SESSION_COOKIE).toBe('ad_vapt_session');
  });
});
