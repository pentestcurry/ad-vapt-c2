/**
 * GET  /api/scans  → list all ScanJobs (newest first)
 * POST /api/scans  → create a new ScanJob
 */

import { NextRequest, NextResponse } from 'next/server';
import { Prisma } from '@prisma/client';
import prisma from '@/lib/prisma';
import { publish } from '@/lib/event-bus';
import { assertSession } from '@/lib/auth';

export const runtime = 'nodejs';

/**
 * Declared once and used for both the query and the payload type, so the
 * `include` shape and the `Pick<…>` below cannot drift apart. Note that
 * `ReturnType<typeof prisma.scanJob.findMany>` does NOT work here — with no
 * arguments it resolves to the base model payload, which has no relations.
 */
const scanListArgs = {
  orderBy: { createdAt: 'desc' },
  include: {
    phaseRuns: {
      orderBy: { startedAt: 'desc' },
      select:  { status: true, phase: true, completedAt: true, exitCode: true },
    },
  },
} satisfies Prisma.ScanJobFindManyArgs;

type ScanWithPhaseRuns = Prisma.ScanJobGetPayload<typeof scanListArgs>;

function deriveScanStatus(scan: Pick<ScanWithPhaseRuns, 'status' | 'phaseRuns'>): string {
  const latestByPhase = new Map<string, ScanWithPhaseRuns['phaseRuns'][number]>();

  for (const run of scan.phaseRuns) {
    if (!latestByPhase.has(run.phase)) latestByPhase.set(run.phase, run);
  }

  const latestRuns = [...latestByPhase.values()];
  if (latestRuns.length === 0) return scan.status;
  if (latestRuns.some(run => run.status === 'RUNNING')) return 'RUNNING';
  if (latestRuns.some(run => run.status === 'PENDING')) return 'PENDING';
  if (latestRuns.some(run => run.status === 'FAILED')) return 'FAILED';
  if (latestRuns.some(run => run.status === 'ABORTED')) return 'ABORTED';
  if (latestRuns.every(run => run.status === 'COMPLETED')) return 'COMPLETED';
  return scan.status;
}

export async function GET(_req: NextRequest) {
  const deny = await assertSession(_req);
  if (deny) return deny;
  const scans = await prisma.scanJob.findMany(scanListArgs);

  return NextResponse.json(scans.map(scan => ({
    ...scan,
    status: deriveScanStatus(scan),
  })));
}

export async function POST(req: NextRequest) {
  const deny = await assertSession(req);
  if (deny) return deny;
  let body: {
    name:         string;
    targetSubnet?: string;
    dcIp?:         string;
    domain?:       string;
    notes?:        string;
  };

  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: 'Invalid JSON' }, { status: 400 });
  }

  if (!body.name?.trim()) {
    return NextResponse.json({ error: 'name is required' }, { status: 400 });
  }

  const scan = await prisma.scanJob.create({
    data: {
      name:         body.name.trim(),
      targetSubnet: body.targetSubnet?.trim() || null,
      dcIp:         body.dcIp?.trim()         || null,
      domain:       body.domain?.trim()        || null,
      notes:        body.notes?.trim()         || null,
      status:       'PENDING',
    },
  });

  // Cockpit: engagement-picker / dashboard lists can refetch.
  publish('scan', { scanJobId: scan.id });

  return NextResponse.json(scan, { status: 201 });
}
