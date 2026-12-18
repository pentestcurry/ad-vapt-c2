/**
 * auth.ts — single-operator session token.
 *
 * ── THREAT MODEL ────────────────────────────────────────────────────────────
 * Before Wave 1 the dashboard API was a fully-open remote-execution surface:
 * any host on the LAN (oranything on the WSL NAT side) that could reach
 * :3000 could POST /api/execute with an engine script and an attacker's
 * subnet. PhaseRun rows, Settings, Ollama and Bloodhound browsing were all
 * equally open. This module puts ONE shared bearer token in front of it.
 *
 * A single shared token is the right fit here: the tool is a single-operator
 * cockpit, not a multi-user service — there is no user database, no roles,
 * and no way to revoke an individual anyone. Operators authenticate with the
 * token printed/generated at `~/.local/state/ad-vapt-c2/session-token`
 * (0600), which becomes an httpOnly `ad_vapt_session` cookie for browser
 * flows. API-only consumers (cli scripts, the GUI checker) send the raw token
 * via `Authorization: Bearer <token>` or `x-session-token`.
 *
 * Opt-out: AD_VAPT_DISABLE_AUTH=1 (localhost-homing smoke tests, CI).
 *
 * LOCAL/WASM MUST: no Edge middleware. The token file lives in the Node FS;
 * edge runtime sees no `fs` — so the guard is a normal helper called at the
 * top of every API route + one `redirect()` in the (dashboard) server layout.
 * Timing-safe compares via sha256 pre-hash (avoids length-leak/mismatch
 * throws on arbitrary-length candidate strings).
 */

import crypto from 'crypto';
import { mkdir, readFile, writeFile } from 'fs/promises';
import { homedir } from 'os';
import path from 'path';
import { cookies } from 'next/headers';
import { NextRequest, NextResponse } from 'next/server';

export const SESSION_COOKIE = 'ad_vapt_session';

const globalForAuth = globalThis as unknown as { __adVaptSessionToken?: string };

/** State directory (XDG_STATE_HOME honouring), same convention as raw-output. */
export function sessionStateDir(): string {
  const xdgState = process.env.XDG_STATE_HOME;
  return xdgState
    ? path.join(xdgState, 'ad-vapt-c2')
    : path.join(homedir(), '.local', 'state', 'ad-vapt-c2');
}

export function tokenFilePath(): string {
  return path.join(sessionStateDir(), 'session-token');
}

/** Cheap env opt-out — read per call so tests and toggles behave predictably. */
export function isAuthDisabled(): boolean {
  return process.env.AD_VAPT_DISABLE_AUTH === '1';
}

/** Constant-time equality for token candidates (sha256 pre-hash). Exported for the session route's direct validation. */
export function timingSafeEqual(a: string, b: string): boolean {
  const ha = crypto.createHash('sha256').update(a).digest();
  const hb = crypto.createHash('sha256').update(b).digest();
  return crypto.timingSafeEqual(ha, hb);
}

/**
 * Resolve the session token: AD_VAPT_SESSION_TOKEN env override, else the
 * token file, else generate 32 random bytes, persist them 0600, and log where
 * they went. Cached for the process lifetime — rotating an existing file
 * requires a server restart (documented in README).
 */
export async function ensureSessionToken(): Promise<string> {
  if (globalForAuth.__adVaptSessionToken) return globalForAuth.__adVaptSessionToken;

  const envToken = process.env.AD_VAPT_SESSION_TOKEN?.trim();
  if (envToken) {
    globalForAuth.__adVaptSessionToken = envToken;
    return envToken;
  }

  const file = tokenFilePath();
  try {
    const stored = (await readFile(file, 'utf-8')).trim();
    if (stored) {
      globalForAuth.__adVaptSessionToken = stored;
      return stored;
    }
  } catch { /* missing — generate below */ }

  const generated = crypto.randomBytes(32).toString('hex');
  try {
    await mkdir(sessionStateDir(), { recursive: true, mode: 0o700 });
    await writeFile(file, `${generated}\n`, { mode: 0o600 });
    console.log(`[auth] generated session token at ${file}`);
  } catch (err) {
    // Refuse the impulse to fall back to a well-known file inside the project:
    // a token readable by others defeats the whole module. Generated fallback
    // token dies with the process instead — sessions survive via cookie while
    // the process lives, and the operator is told loudly in the console.
    console.error('[auth] cannot persist session token file:', err);
    console.error('[auth] EPHEMERAL token in effect — restart without filesystem access issues; set AD_VAPT_SESSION_TOKEN to pin one.');
  }
  globalForAuth.__adVaptSessionToken = generated;
  return generated;
}

/** Cookie check without a NextRequest (server layout + pages use this). */
export async function isRequestAuthenticated(): Promise<boolean> {
  if (isAuthDisabled()) return true;
  const token = await ensureSessionToken();
  const jar = await cookies();
  const cookieVal = jar.get(SESSION_COOKIE)?.value;
  return Boolean(cookieVal && timingSafeEqual(cookieVal, token));
}

/**
 * Full token == check for API routes: cookie first, then bearer/x-session-token
 * headers for non-browser callers.
 */
export async function checkSession(req: NextRequest): Promise<boolean> {
  if (isAuthDisabled()) return true;
  const token = await ensureSessionToken();

  const jar = await cookies();
  const cookieVal = jar.get(SESSION_COOKIE)?.value;
  if (cookieVal && timingSafeEqual(cookieVal, token)) return true;

  const authz = req.headers.get('authorization');
  if (authz?.startsWith('Bearer ') && timingSafeEqual(authz.slice(7).trim(), token)) return true;

  const xtok = req.headers.get('x-session-token');
  if (xtok && timingSafeEqual(xtok.trim(), token)) return true;

  return false;
}

function unauthorized(): NextResponse {
  return NextResponse.json(
    { error: 'Unauthorized — authenticate via the login page or send the session token as a Bearer header' },
    { status: 401 },
  );
}

/**
 * Route guard. `const deny = await assertSession(req); if (deny) return deny;`
 * at the top of every handler with an argument after this module lands.
 * Accepts plain `Request` too — scans/[id] handlers are typed that way and
 * NextRequest extends Request anyway.
 */
export async function assertSession(req: Request): Promise<NextResponse | null> {
  if (isAuthDisabled()) return null;
  const token = await ensureSessionToken();

  const jar = await cookies();
  const cookieVal = jar.get(SESSION_COOKIE)?.value;
  if (cookieVal && timingSafeEqual(cookieVal, token)) return null;

  const authz = req.headers.get('authorization');
  if (authz?.startsWith('Bearer ') && timingSafeEqual(authz.slice(7).trim(), token)) return null;

  const xtok = req.headers.get('x-session-token');
  if (xtok && timingSafeEqual(xtok.trim(), token)) return null;

  return unauthorized();
}

