/**
 * GET /api/phase-runs/[id]/raw → reveal a run's VERBATIM terminal output.
 *
 * Wave 1: PhaseRun.rawOutput in the DB is credential-redacted (lib/redact.ts)
 * and the untouched bytes live in the 0600 raw store (lib/raw-output.ts).
 * This route is the only sanctioned way to read them.
 *
 * Source precedence:
 *   1. raw-store file — the verbatim copy written by run-manager finish().
 *   2. DB rawOutput — fallback for pre-Wave-1 rows (written before the
 *      redaction split, i.e. possibly unredacted plaintext) and for runs
 *      where the file write failed. Callers can distinguish via `source` and
 *      label the response accordingly.
 *
 * Forensic nuance: a 'db' source result predating the split may contain
 * credentials — the same data the row in the DB always contained, now gated
 * behind an explicit request rather than shipped with every list response.
 */

import { NextRequest, NextResponse } from 'next/server';
import prisma from '@/lib/prisma';
import { readRaw } from '@/lib/raw-output';
import { assertSession } from '@/lib/auth';

export const runtime = 'nodejs';

type Params = { params: Promise<{ id: string }> };

export async function GET(_req: NextRequest, { params }: Params) {
  const deny = await assertSession(_req);
  if (deny) return deny;
  const { id } = await params;

  // Must exist — reveal on a foreign/garbage id is still a (cheap) 404, and
  // we need the row for the DB fallback path.
  const run = await prisma.phaseRun.findUnique({
    where:  { id },
    select: { rawOutput: true },
  });
  if (!run) return NextResponse.json({ error: 'Not found' }, { status: 404 });

  const fromFile = await readRaw(id);
  if (fromFile !== null) {
    return NextResponse.json({ source: 'file', raw: fromFile });
  }
  if (run.rawOutput) {
    return NextResponse.json({
      source: 'db',
      raw:    run.rawOutput,
      note: 'Verbatim file copy missing; serving the DB copy (pre-redaction rows may be unredacted).',
    });
  }
  return NextResponse.json({ error: 'No output stored for this run' }, { status: 404 });
}
