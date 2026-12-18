/**
 * GET /api/debug-ai?phaseRunId=xxx
 * Returns the rawResponse stored from the last Ollama call for a PhaseRun.
 * Use this to diagnose what Ollama actually returned.
 */
import { NextRequest, NextResponse } from 'next/server';
import prisma from '@/lib/prisma';
import { stripAnsi } from '@/lib/utils';
import { assertSession } from '@/lib/auth';

export const runtime = 'nodejs';

export async function GET(req: NextRequest) {
  const deny = await assertSession(req);
  if (deny) return deny;
  const phaseRunId = req.nextUrl.searchParams.get('phaseRunId');
  if (!phaseRunId) return NextResponse.json({ error: 'phaseRunId required' }, { status: 400 });

  const run = await prisma.phaseRun.findUnique({
    where:   { id: phaseRunId },
    include: { aiReview: true },
  });
  if (!run) return NextResponse.json({ error: 'not found' }, { status: 404 });

  const cleanOutput = run.rawOutput ? stripAnsi(run.rawOutput) : null;

  return NextResponse.json({
    phaseRunId:        run.id,
    phase:             run.phase,
    rawOutputLength:   run.rawOutput?.length ?? 0,
    cleanOutputLength: cleanOutput?.length ?? 0,
    cleanOutputPreview: cleanOutput?.slice(0, 500),
    aiReviewExists:    !!run.aiReview,
    rawOllamaResponse: run.aiReview?.rawResponse ?? null,
    executiveSummary:  run.aiReview?.executiveSummary ?? null,
    findingsCount:     run.aiReview
      ? JSON.parse(run.aiReview.criticalFindings as string)?.length
      : null,
  });
}
