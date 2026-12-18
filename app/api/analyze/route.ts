/**
 * POST /api/analyze
 * Body: { phaseRunId: string; rawOutput?: string; phase?: string }
 * If rawOutput is provided (path mode), it overrides the DB value.
 */

import { NextRequest, NextResponse } from 'next/server';
import { analysePhaseRun } from '@/lib/ollama';
import { publish } from '@/lib/event-bus';
import { assertSession } from '@/lib/auth';

export const runtime = 'nodejs';

export async function POST(req: NextRequest) {
  const deny = await assertSession(req);
  if (deny) return deny;
  let body: { phaseRunId?: string; rawOutput?: string; phase?: string };
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: 'Invalid JSON' }, { status: 400 });
  }

  const { phaseRunId, rawOutput, phase } = body;
  if (!phaseRunId) {
    return NextResponse.json({ error: 'phaseRunId is required' }, { status: 400 });
  }

  try {
    const { aiReview, ollamaFailed, ollamaError } = await analysePhaseRun(phaseRunId, rawOutput, phase);
    // Cockpit: this is what replaces the 6–10 s "analysis is taking a while"
    // polling loops in the phase pages and the report — they refetch on this.
    publish('analyze', { phaseRunId });
    return NextResponse.json({ ...aiReview, ollamaFailed, ollamaError });
  } catch (err: unknown) {
    return NextResponse.json({ error: (err as Error).message }, { status: 500 });
  }
}
