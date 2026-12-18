import { NextResponse } from 'next/server';
import prisma from '@/lib/prisma';
import { publish } from '@/lib/event-bus';
import { assertSession } from '@/lib/auth';

export const runtime = 'nodejs';

type RouteContext = {
  params: Promise<{
    id: string;
  }>;
};

export async function GET(_req: Request, context: RouteContext) {
  const deny = await assertSession(_req);
  if (deny) return deny;
  const { id } = await context.params;

  // The only GET consumer (report page) uses `name` and `engagementReport`.
  // phaseRuns used to ride along with full rawOutput — a second copy of the
  // multi-MB payload the list endpoint already serves metadata-only.
  const scan = await prisma.scanJob.findUnique({
    where: { id },
    select: {
      id: true, name: true, targetSubnet: true, dcIp: true, domain: true,
      outputDir: true, notes: true, status: true, createdAt: true,
      updatedAt: true, engagementReport: true,
    },
  });

  if (!scan) {
    return NextResponse.json({ error: 'Scan job not found' }, { status: 404 });
  }

  return NextResponse.json(scan);
}

/**
 * DELETE /api/scans/[id]
 *
 * Removes the engagement and its phase runs. `PhaseRun.scanJobId` is declared
 * `onDelete: Cascade`, so the child rows go with it — but note that the
 * on-disk artifacts under recon_output/ and attack_output/ are NOT touched;
 * they are written by the Python engines and are left in place for the record.
 */
export async function DELETE(_req: Request, context: RouteContext) {
  const deny = await assertSession(_req);
  if (deny) return deny;
  const { id } = await context.params;

  try {
    const { count } = await prisma.scanJob.deleteMany({ where: { id } });

    if (count === 0) {
      return NextResponse.json({ error: 'Scan job not found' }, { status: 404 });
    }

    // Cockpit: any tab still showing this engagement refreshes (and drops it).
    publish('scan', { scanJobId: id });

    return NextResponse.json({ deleted: true, id });
  } catch (err) {
    console.error(`[DELETE /api/scans/${id}]`, err);
    return NextResponse.json({ error: 'Failed to delete scan job' }, { status: 500 });
  }
}
