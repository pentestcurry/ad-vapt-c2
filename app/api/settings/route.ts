/**
 * GET  /api/settings         → return Settings singleton
 * PUT  /api/settings         → update Settings singleton
 * POST /api/settings/test    → test Ollama connectivity
 */

import { NextRequest, NextResponse } from 'next/server';
import prisma from '@/lib/prisma';
import { getSettings } from '@/lib/settings';
import { pingOllama, validateOllamaUrl } from '@/lib/ollama';
import { verifyPythonBin } from '@/lib/python-bin';
import { assertSession } from '@/lib/auth';

export const runtime = 'nodejs';

export async function GET(_req: NextRequest) {
  const deny = await assertSession(_req);
  if (deny) return deny;
  const settings = await getSettings();
  return NextResponse.json(settings);
}

export async function PUT(req: NextRequest) {
  const deny = await assertSession(req);
  if (deny) return deny;
  let body: {
    ollamaUrl?:    string;
    ollamaModel?:  string;
    scriptsDir?:   string;
    outputBaseDir?: string;
    pythonBin?:    string;
  };

  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: 'Invalid JSON' }, { status: 400 });
  }

  // Validate ollamaUrl to prevent SSRF. Protocol alone was not enough: the
  // stored value is fetched by /api/ollama-test and /api/analyze/*, so a public
  // host (or a bare hostname that resolves anywhere) turns this app into a proxy.
  if (body.ollamaUrl !== undefined && body.ollamaUrl !== '') {
    const check = validateOllamaUrl(body.ollamaUrl);
    if (!check.ok) {
      return NextResponse.json({ error: check.error }, { status: 400 });
    }
  }

  // Validate the interpreter before it is stored. It is executed on the next
  // /api/execute call, so an unvalidated value here is code execution. The
  // shape check runs first (cheap, synchronous); the behavioural probe —
  // actually spawning the binary with `-c print(...)` and requiring the
  // marker back — then refuses anything that is not a Python (notably /bin/sh
  // and friends, whose RAW acceptance was the load-bearing hole).
  if (body.pythonBin !== undefined && body.pythonBin !== '') {
    const check = await verifyPythonBin(body.pythonBin);
    if (!check.ok) {
      return NextResponse.json({ error: check.error }, { status: 400 });
    }
  }

  const allowedFields = ['ollamaUrl', 'ollamaModel', 'scriptsDir', 'outputBaseDir', 'pythonBin'] as const;
  const data: Partial<typeof body> = {};
  for (const key of allowedFields) {
    if (key in body && body[key] !== undefined && body[key] !== '') {
      data[key] = body[key];
    }
  }

  const settings = await prisma.settings.upsert({
    where:  { id: 'singleton' },
    create: data,
    update: data,
  });

  return NextResponse.json(settings);
}

// POST /api/settings/test — quick Ollama connectivity ping
export async function POST(req: NextRequest) {
  const deny = await assertSession(req);
  if (deny) return deny;
  let body: { ollamaUrl?: string };
  try { body = await req.json(); } catch { body = {}; }

  const settings = await getSettings();
  const url = body.ollamaUrl ?? settings.ollamaUrl;
  const result = await pingOllama(url);
  return NextResponse.json(result);
}
