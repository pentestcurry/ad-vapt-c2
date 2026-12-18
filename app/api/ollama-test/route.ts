/**
 * POST /api/ollama-test
 * Sends a tiny test prompt to Ollama and returns the raw result + timing.
 * Used to verify the AI pipeline is working end-to-end before running real analysis.
 */

import { NextRequest, NextResponse } from 'next/server';
import { getSettings } from '@/lib/settings';
import { assertSession } from '@/lib/auth';

export const runtime = 'nodejs';

export async function POST(_req: NextRequest) {
  const deny = await assertSession(_req);
  if (deny) return deny;
  const settings = await getSettings();

  const url   = `${settings.ollamaUrl}/api/generate`;
  const start = Date.now();

  try {
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        model:  settings.ollamaModel,
        prompt: 'Reply with ONLY this exact JSON, nothing else: {"status":"ok","message":"Ollama is working"}',
        stream: false,
        options: { temperature: 0, num_predict: 40, num_ctx: 512 },
      }),
      signal: AbortSignal.timeout(30_000),
    });

    const elapsed = Date.now() - start;

    if (!res.ok) {
      const txt = await res.text().catch(() => '');
      return NextResponse.json({
        ok: false, elapsed,
        error: `HTTP ${res.status}: ${txt}`,
        url, model: settings.ollamaModel,
      });
    }

    const data = await res.json() as { response: string; done: boolean };
    const raw  = data.response ?? '';

    // Try to extract JSON
    let jsonOk = false;
    let parsed: unknown = null;
    try {
      const s = raw.indexOf('{');
      const e = raw.lastIndexOf('}');
      if (s !== -1 && e > s) {
        parsed = JSON.parse(raw.slice(s, e + 1));
        jsonOk = true;
      }
    } catch { /* */ }

    return NextResponse.json({
      ok:      true,
      elapsed,
      jsonOk,
      parsed,
      raw:     raw.slice(0, 400),
      url,
      model:   settings.ollamaModel,
    });
  } catch (err: unknown) {
    return NextResponse.json({
      ok:    false,
      elapsed: Date.now() - start,
      error: (err as Error).message,
      url,
      model: settings.ollamaModel,
    });
  }
}
