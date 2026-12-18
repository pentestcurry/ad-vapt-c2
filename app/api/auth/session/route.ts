/**
 * /api/auth/session — single-operator token login.
 *
 * GET    → { authEnabled, authenticated } (no secrets leaked; used by login page + dashboards)
 * POST   → { token }: validate against the resolved session token, set the
 *          httpOnly cookie, return 200 | 401.
 * DELETE → clear the cookie (logout).
 *
 * The cookie is the ONLY credential this route ever writes: browsers are
 * better off with httpOnly than with asking every page to keep a token in
 * localStorage (plain XSS-replayable). CLI/tooling callers keep using the raw
 * token via headers and never land here.
 */

import { NextRequest, NextResponse } from 'next/server';
import { SESSION_COOKIE, checkSession, ensureSessionToken, isAuthDisabled, timingSafeEqual, tokenFilePath } from '@/lib/auth';

export const runtime = 'nodejs';

export async function GET(req: NextRequest) {
  const authEnabled = !isAuthDisabled();
  const authenticated = await checkSession(req);
  return NextResponse.json({
    authEnabled,
    authenticated,
    // Surface only while locked: tells the operator where the token file is
    // without exposing the token itself. Lowercase path, no secrets.
    tokenPath: authEnabled && !authenticated ? tokenFilePath() : undefined,
  });
}

export async function POST(req: NextRequest) {
  if (isAuthDisabled()) return NextResponse.json({ ok: true, note: 'auth disabled — nothing to log in to' });

  let body: { token?: string };
  try { body = await req.json(); } catch {
    return NextResponse.json({ error: 'Invalid JSON' }, { status: 400 });
  }
  const candidate = body.token?.trim();
  if (!candidate) return NextResponse.json({ error: 'Token required' }, { status: 400 });

  const expected = await ensureSessionToken();
  if (!timingSafeEqual(candidate, expected)) {
    // Small deliberate delay: blunts trivial token brute-force loops.
    await new Promise(r => setTimeout(r, 300));
    return NextResponse.json({ error: 'Invalid token' }, { status: 401 });
  }

  const res = NextResponse.json({ ok: true });
  res.cookies.set(SESSION_COOKIE, expected, {
    httpOnly: true,
    sameSite: 'lax',
    path: '/',
    maxAge: 60 * 60 * 24 * 30, // 30 d — single-operator tool, refreshable login
    secure: false,             // LAN tool on http://127.0.0.1; Secure would break plain http
  });
  return res;
}

export async function DELETE() {
  const res = NextResponse.json({ ok: true });
  res.cookies.set(SESSION_COOKIE, '', { httpOnly: true, path: '/', maxAge: 0 });
  return res;
}
