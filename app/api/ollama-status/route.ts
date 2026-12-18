/**
 * GET /api/ollama-status
 * Quick connectivity check: is Ollama running and does the configured model exist?
 */

import { NextRequest, NextResponse } from 'next/server';
import { pingOllama } from '@/lib/ollama';
import prisma from '@/lib/prisma';
import { assertSession } from '@/lib/auth';

export const runtime = 'nodejs';

export async function GET(_req: NextRequest) {
  const deny = await assertSession(_req);
  if (deny) return deny;
  const settings = await prisma.settings.upsert({
    where: { id: 'singleton' }, create: {}, update: {},
  });

  const result = await pingOllama(settings.ollamaUrl);

  const modelInstalled = result.ok && result.models
    ? result.models.some(m => m.startsWith(settings.ollamaModel))
    : false;

  return NextResponse.json({
    ok:             result.ok,
    url:            settings.ollamaUrl,
    model:          settings.ollamaModel,
    modelInstalled,
    models:         result.models ?? [],
    error:          result.error,
  });
}
