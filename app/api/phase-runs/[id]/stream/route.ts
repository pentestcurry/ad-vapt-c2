/**
 * GET /api/phase-runs/[id]/stream
 * ───────────────────────────────
 * Cockpit reattach: stream a RUNNING managed engine into any consumer.
 * This is what makes a page refresh (or a second tab) safe: the fresh UI
 * opens this endpoint, replays the buffer, and continues tailing live.
 *
 * Responses:
 *   200  SSE     replay → pid → stdout/stderr/finding → exit (then close)
 *   404  JSON    unknown PhaseRun id
 *   409  JSON    not running server-side (client falls back to the DB row —
 *                this is the normal case for terminal runs)
 */

import { NextRequest, NextResponse } from 'next/server';
import prisma from '@/lib/prisma';
import { get as getRun } from '@/lib/run-manager';
import { bridgeRunToResponse } from '@/lib/run-stream';
import { assertSession } from '@/lib/auth';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

type Params = { params: Promise<{ id: string }> };

export async function GET(req: NextRequest, { params }: Params) {
  const deny = await assertSession(req);
  if (deny) return deny;
  const { id } = await params;

  const row = await prisma.phaseRun.findUnique({
    where:  { id },
    select: { id: true },
  });
  if (!row) {
    return NextResponse.json({ error: 'Not found' }, { status: 404 });
  }

  const m = getRun(id);
  if (!m || m.settled) {
    // Not failed — a reattach for a finished run legitimately 409s so the
    // client can switch to its DB-view path instead of retrying.
    return NextResponse.json({ error: 'not-running' }, { status: 409 });
  }

  return bridgeRunToResponse(req, m, { replay: true, attached: true });
}
