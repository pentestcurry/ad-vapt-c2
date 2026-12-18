/**
 * POST /api/phase-runs/[id]/kill
 * ──────────────────────────────
 * Explicit operator kill for a running engine. The analogue of the old
 * client-side abort, but available from anywhere and after refresh — the
 * pid lives server-side now, not in an open fetch.
 *
 * Cases:
 *   • Managed live run (RunManager) → SIGTERM, escalation to SIGKILL after
 *     KILL_ESCALATION_MS, settled as ABORTED by the close handler, exit
 *     broadcast on attached streams + bus.
 *   • RUNNING row with stale/no managed process (server restarted mid-run,
 *     pid orphaned) → kill the recorded pid directly, write ABORTED, publish.
 *     An ESRCH there still settles the row — the process is already gone.
 *
 * Responses:
 *   200 { ok: true, pid, signal }
 *   404 unknown PhaseRun
 *   409 run not running (idempotent double-kill is a 200 — see below)
 */

import { NextRequest, NextResponse } from 'next/server';
import prisma from '@/lib/prisma';
import { publish } from '@/lib/event-bus';
import {
  get as getRun,
  kill,
  refreshScanJobStatus,
} from '@/lib/run-manager';
import { assertSession } from '@/lib/auth';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

type Params = { params: Promise<{ id: string }> };

export async function POST(_req: NextRequest, { params }: Params) {
  const deny = await assertSession(_req);
  if (deny) return deny;
  const { id } = await params;

  // ── Case 1: live managed run ───────────────────────────────────────────────
  const m = getRun(id);
  if (m && !m.settled) {
    const terminated = kill(id);
    if (terminated) {
      return NextResponse.json({ ok: true, pid: m.pid, signal: 'SIGTERM' });
    }
  }

  // ── Case 2: RUNNING row outside the manager (orphaned pid) ───────────────
  const row = await prisma.phaseRun.findUnique({
    where:  { id },
    select: { pid: true, status: true, phase: true, scanJobId: true },
  });
  if (!row) return NextResponse.json({ error: 'Not found' }, { status: 404 });

  if (row.status !== 'RUNNING' || !row.pid) {
    // Terminal rows: idempotent no-op — the caller asked for an exit state
    // the row already has.
    return NextResponse.json({ ok: true, pid: null, signal: null, already: true });
  }

  try {
    process.kill(row.pid, 'SIGTERM');
  } catch (err) {
    // ESRCH: nothing to kill — proceed so the orphaned row still settles.
    const code = (err as NodeJS.ErrnoException | null)?.code;
    if (code && code !== 'ESRCH') {
      return NextResponse.json({ error: `kill failed (${code ?? 'unknown'})` }, { status: 500 });
    }
  }

  await prisma.phaseRun.update({
    where: { id },
    data:  { status: 'ABORTED', pid: null, exitCode: null, completedAt: new Date() },
  });
  await refreshScanJobStatus(row.scanJobId);

  publish('phase', {
    phaseRunId: id,
    phase:      row.phase,
    status:     'ABORTED',
    exitCode:   null,
    scanJobId:  row.scanJobId,
  });

  return NextResponse.json({ ok: true, pid: row.pid, signal: 'SIGTERM', reaped: true });
}
