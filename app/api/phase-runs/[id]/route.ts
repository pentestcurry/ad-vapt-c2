/**
 * GET    /api/phase-runs/[id]  → fetch one PhaseRun + AiReview
 * PATCH  /api/phase-runs/[id]  → update status/rawOutput/exitCode
 * DELETE /api/phase-runs/[id]  → delete the PhaseRun
 */

import { NextRequest, NextResponse } from 'next/server';
import prisma from '@/lib/prisma';
import { publish, type PhaseEvent } from '@/lib/event-bus';
import { refreshScanJobStatus } from '@/lib/run-manager';
import { redactText, stripAnsi } from '@/lib/redact';
import { assertSession } from '@/lib/auth';

export const runtime = 'nodejs';

type Params = { params: Promise<{ id: string }> };

// Hydrate JSON text fields so callers always get parsed types, not raw strings.
function hydrateRun(run: Record<string, unknown>) {
  return {
    ...run,
    cliArgs:  typeof run.cliArgs === 'string'  ? JSON.parse(run.cliArgs)  : run.cliArgs,
    aiReview: run.aiReview ? hydrateReview(run.aiReview as Record<string, unknown>) : null,
  };
}
function hydrateReview(r: Record<string, unknown>) {
  return {
    ...r,
    criticalFindings: typeof r.criticalFindings === 'string' ? JSON.parse(r.criticalFindings) : r.criticalFindings,
    nextSteps:        typeof r.nextSteps        === 'string' ? JSON.parse(r.nextSteps)        : r.nextSteps,
  };
}

export async function GET(_req: NextRequest, { params }: Params) {
  const deny = await assertSession(_req);
  if (deny) return deny;
  const { id } = await params;
  const run = await prisma.phaseRun.findUnique({
    where:   { id },
    include: { aiReview: true },
  });
  if (!run) return NextResponse.json({ error: 'Not found' }, { status: 404 });
  return NextResponse.json(hydrateRun(run as unknown as Record<string, unknown>));
}

export async function PATCH(req: NextRequest, { params }: Params) {
  const deny = await assertSession(req);
  if (deny) return deny;
  const { id } = await params;
  let body: Record<string, unknown>;
  try { body = await req.json(); } catch {
    return NextResponse.json({ error: 'Invalid JSON' }, { status: 400 });
  }

  const allowedFields = ['status', 'rawOutput', 'exitCode', 'pid', 'completedAt'];
  const data: Record<string, unknown> = {};
  for (const key of allowedFields) {
    if (key in body) data[key] = body[key];
  }
  // The DB rawOutput column is a redacted-at-rest zone. Manual writes (status
  // resets etc.) get the same treatment finish() gives live output.
  if (typeof data.rawOutput === 'string') {
    data.rawOutput = redactText(stripAnsi(data.rawOutput));
    // Keep the list-payload size metadata in step with the body.
    data.outputBytes = Buffer.byteLength(data.rawOutput, 'utf8');
  }

  const existingRun = await prisma.phaseRun.findUnique({
    where:  { id },
    select: { scanJobId: true },
  });
  if (!existingRun) return NextResponse.json({ error: 'Not found' }, { status: 404 });

  const run = await prisma.phaseRun.update({ where: { id }, data });
  await refreshScanJobStatus(existingRun.scanJobId);
  // Cockpit: manual edits (e.g. status resets via the history tab) also land here.
  publish('phase', {
    phaseRunId: id,
    phase:      run.phase,
    status:     ((data.status as string | undefined) ?? run.status) as PhaseEvent['status'],
    exitCode:   run.exitCode,
    scanJobId:  existingRun.scanJobId,
  });
  return NextResponse.json(run);
}

export async function DELETE(_req: NextRequest, { params }: Params) {
  const deny = await assertSession(_req);
  if (deny) return deny;
  const { id } = await params;
  // ScanJob id is needed for the cockpit broadcast, and it is gone once
  // the row is.
  const row = await prisma.phaseRun.delete({ where: { id }, select: { scanJobId: true } }).catch(() => null);
  if (row) publish('scan', { scanJobId: row.scanJobId });
  return new NextResponse(null, { status: 204 });
}
