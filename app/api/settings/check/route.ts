/**
 * GET /api/settings/check
 * ───────────────────────
 * Reports whether the *stored* engine paths actually resolve on this machine.
 *
 * This exists because a wrong `scriptsDir` or `outputBaseDir` is the single
 * most common reason a run produces nothing: the spawn fails, or the artifacts
 * land somewhere the BloodHound / filesystem routes are not allowed to read,
 * and the UI gives no indication which. The other pages cannot show this —
 * they only learn the truth after a run has already been started.
 *
 * Deliberately takes no request body. Checking a caller-supplied path would
 * turn this into a filesystem-existence oracle; it only ever reports on the
 * configured values, which GET /api/settings already discloses verbatim.
 * (Wave 1 sits a session guard in front of it as well.)
 */

import { NextRequest, NextResponse } from 'next/server';
import { statSync } from 'fs';
import { isAbsolute, join, resolve } from 'path';
import { getSettings } from '@/lib/settings';
import { assertSession } from '@/lib/auth';

export const runtime = 'nodejs';

/** The three engines /api/execute is allowed to spawn. Mirrors its allowlist. */
const ENGINES = [
  'recon.py',
  'phase2a_initial_exploitation.py',
  'phase2b_post_exploitation.py',
] as const;

type DirStatus = {
  path: string;
  ok: boolean;
  /** Populated only when `ok` is false. */
  problem?: string;
};

function checkDir(path: string): DirStatus {
  if (!path.trim()) return { path, ok: false, problem: 'Not set' };
  if (!isAbsolute(path)) {
    // spawn() would resolve it against the server's cwd, which is not
    // something the operator controls — almost always a typo.
    return { path, ok: false, problem: 'Not an absolute path' };
  }
  try {
    const s = statSync(path);
    if (!s.isDirectory()) return { path, ok: false, problem: 'Exists but is not a directory' };
    return { path: resolve(path), ok: true };
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    return {
      path,
      ok: false,
      problem: code === 'ENOENT' ? 'Directory does not exist on this machine' : (err as Error).message,
    };
  }
}

function checkFile(path: string): boolean {
  try {
    return statSync(path).isFile();
  } catch {
    return false;
  }
}

export async function GET(_req: NextRequest) {
  const deny = await assertSession(_req);
  if (deny) return deny;
  const settings = await getSettings();

  const scripts = checkDir(settings.scriptsDir);
  const output = checkDir(settings.outputBaseDir);

  // Only probe for engine files once the directory itself resolves — otherwise
  // every engine reports "missing" and buries the real problem (a bad path).
  const engines = scripts.ok
    ? ENGINES.map(name => ({ name, present: checkFile(join(scripts.path, name)) }))
    : [];

  const missing = engines.filter(e => !e.present).map(e => e.name);

  return NextResponse.json({
    scriptsDir: scripts,
    outputBaseDir: output,
    engines,
    missingEngines: missing,
    ok: scripts.ok && output.ok && missing.length === 0,
  });
}
