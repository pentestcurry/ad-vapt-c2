/**
 * raw-output.ts — verbatim engine output store.
 *
 * ── WHY THIS EXISTS ──────────────────────────────────────────────────────────
 * PhaseRun.rawOutput used to be the *only* copy of a run's terminal stream,
 * stored plaintext (credentials and all) in SQLite. Wave 1 split persistence
 * in two:
 *
 *   • DB copy (`PhaseRun.rawOutput`)  → REDACTED (lib/redact.ts). Safe to
 *     open in the UI, back up, or exfiltrate by anyone who can run queries.
 *   • File copy (`<run-id>.log` here) → VERBATIM, bytes as received, 0600 —
 *     the operator's forensic "reveal" copy. Deny-by-default permission,
 *     exposed only through GET /api/phase-runs/[id]/raw which (after the auth
 *     wave) requires a session and returns it explicitly on request.
 *
 * Location: honour AD_VAPT_RAW_DIR, then XDG_STATE_HOME
 * (~/.local/state/ad-vapt-c2/raw), then ./.runtime/raw inside the project —
 * the fallback exists for containers/root-less installs where $HOME is odd.
 * mkdir with mode 0700 and writeFile with mode 0600: enforced on native Linux;
 * on WSL DrvFs (our project often lives on /mnt/d) chmod is silently ignored —
 * the store degrades gracefully and files inherit mount ACLs, same as the
 * SQLite dev.db already does.
 *
 * Everything is fail-open-nullable BY DESIGN: a raw-store hiccup must never
 * crash a run's finish() path or an SSE reader.
 */

import { mkdir, readFile, stat, writeFile } from 'fs/promises';
import { homedir } from 'os';
import path from 'path';

/** Only cuid-shaped ids may become filenames — path-traversal defence. */
const SAFE_ID = /^[A-Za-z0-9_-]{1,64}$/;

let cachedDir: string | null = null;

/** Resolve (and create) the raw-output directory. Never throws. */
export async function ensureRawDir(): Promise<string | null> {
  if (cachedDir) return cachedDir;

  const xdgState = process.env.XDG_STATE_HOME;
  const base = process.env.AD_VAPT_RAW_DIR
    ?? (xdgState
      ? path.join(xdgState, 'ad-vapt-c2', 'raw')
      : path.join(homedir(), '.local', 'state', 'ad-vapt-c2', 'raw'));

  for (const candidate of [base, path.join(process.cwd(), '.runtime', 'raw')]) {
    try {
      await mkdir(candidate, { recursive: true, mode: 0o700 });
      cachedDir = candidate;
      if (candidate !== base) {
        console.warn(`[raw-output] could not create ${base}, using fallback ${candidate}`);
      }
      return cachedDir;
    } catch (err) {
      // Only the fallback remains; if it also fails we give up below.
      if (candidate === base) console.warn(`[raw-output] mkdir failed:`, err);
    }
  }
  return null;
}

/**
 * Persist the verbatim terminal buffer for a run. Returns the absolute file
 * path, or null if the store could not accept it (caller keeps DB-only copy).
 */
export async function persistRaw(runId: string, buffer: string): Promise<string | null> {
  if (!SAFE_ID.test(runId) || !buffer) return null;
  const dir = await ensureRawDir();
  if (!dir) return null;
  const file = path.join(dir, `${runId}.log`);
  try {
    await writeFile(file, buffer, { mode: 0o600 });
    return file;
  } catch (err) {
    console.warn(`[raw-output] persist failed for ${runId}:`, err);
    return null;
  }
}

/** Read a run's verbatim output back. Null when absent or unreadable. */
export async function readRaw(runId: string): Promise<string | null> {
  if (!SAFE_ID.test(runId)) return null;
  const dir = await ensureRawDir();
  if (!dir) return null;
  try {
    return await readFile(path.join(dir, `${runId}.log`), 'utf-8');
  } catch {
    return null;
  }
}

/** True when the file copy exists for a run (drives the reveal button state). */
export async function hasRaw(runId: string): Promise<boolean> {
  const dir = await ensureRawDir();
  if (!dir) return false;
  try {
    await stat(path.join(dir, `${runId}.log`));
    return true;
  } catch {
    return false;
  }
}
