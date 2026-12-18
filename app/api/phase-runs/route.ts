/**
 * GET  /api/phase-runs?scanJobId=...  → list PhaseRuns (metadata-only — no
 *                                       rawOutput; JSON fields parsed)
 * POST /api/phase-runs                → create a PhaseRun record
 */

import { NextRequest, NextResponse } from 'next/server';
import prisma from '@/lib/prisma';
import { getSettings } from '@/lib/settings';
import { hydrateRun } from '@/lib/hydrate';
import { publish } from '@/lib/event-bus';
import { assertSession } from '@/lib/auth';

export const runtime = 'nodejs';

export async function GET(req: NextRequest) {
  const deny = await assertSession(req);
  if (deny) return deny;
  const scanJobId = req.nextUrl.searchParams.get('scanJobId');
  if (!scanJobId) {
    return NextResponse.json({ error: 'scanJobId query param required' }, { status: 400 });
  }

  // rawOutput can be several MB per run, and every page that lists runs
  // (recon / phase2a / phase2b / report) only needs the body for the one run
  // on screen — the client lazy-fetches GET /api/phase-runs/[id] for it.
  // `outputBytes` drives the "N kb output" chips without moving the text.
  const runs = await prisma.phaseRun.findMany({
    where:   { scanJobId },
    orderBy: { startedAt: 'desc' },
    select: {
      id: true, scanJobId: true, phase: true, scriptPath: true, cliArgs: true,
      outputBytes: true, exitCode: true, pid: true, startedAt: true,
      completedAt: true, status: true, aiReview: true,
    },
  });
  return NextResponse.json(runs.map((r) => hydrateRun(r as unknown as Record<string, unknown>)));
}

export async function POST(req: NextRequest) {
  const deny = await assertSession(req);
  if (deny) return deny;
  let body: {
    scanJobId:  string;
    phase:      string;
    scriptPath: string;
    cliArgs:    string[];
  };

  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: 'Invalid JSON' }, { status: 400 });
  }

  const required = ['scanJobId', 'phase', 'scriptPath', 'cliArgs'] as const;
  for (const k of required) {
    if (!body[k]) return NextResponse.json({ error: `${k} is required` }, { status: 400 });
  }

  // Verify the scan job exists before attempting to create a phase run
  const scanJob = await prisma.scanJob.findUnique({ where: { id: body.scanJobId } });
  if (!scanJob) {
    return NextResponse.json(
      { error: `Engagement not found: "${body.scanJobId}". It may have been deleted. Please select a valid engagement.` },
      { status: 404 },
    );
  }

  const settings = await getSettings();

  const run = await prisma.phaseRun.create({
    data: {
      scanJobId:  body.scanJobId,
      phase:      body.phase,
      scriptPath: body.scriptPath,
      cliArgs:    JSON.stringify(body.cliArgs),
      status:     'PENDING',
    },
  });

  await prisma.scanJob.updateMany({
    where: { id: body.scanJobId, status: 'PENDING' },
    data:  { status: 'RUNNING' },
  });

  // Cockpit: a run row exists now — timeline/history views refetch.
  publish('scan', { scanJobId: body.scanJobId });

  return NextResponse.json(
    { run: hydrateRun(run as unknown as Record<string, unknown>), pythonBin: settings.pythonBin },
    { status: 201 },
  );
}
