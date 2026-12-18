/**
 * GET /api/events
 * ───────────────
 * The cockpit socket. One SSE connection per browser tab carries every
 * cockpit signal there is:
 *
 *   snapshot → { active: ManagedRunSummary[] }  bootstrap frame on connect
 *   phase    → PhaseEvent      (status transitions incl. exit)
 *   finding  → FindingEvent    (live CRITICAL/HIGH findings, streaming)
 *   scan     → { scanJobId }   (mutation: refetch the list)
 *   analyze  → { phaseRunId }  (AiReview persisted)
 *
 * Heartbeat comment frames every 20 s keep intermediate proxies from timing
 * the connection out during quiet stretches.
 */

import type { NextRequest } from 'next/server';
import { subscribe } from '@/lib/event-bus';
import { listActive } from '@/lib/run-manager';
import { assertSession } from '@/lib/auth';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

const HEARTBEAT_MS = 20_000;

export async function GET(req: NextRequest) {
  const deny = await assertSession(req);
  if (deny) return deny;
  const encoder = new TextEncoder();

  let closed = false;
  let controller: ReadableStreamDefaultController<Uint8Array> | null = null;
  let off = (): void => { /* replaced on start */ };

  function enqueue(event: string, data?: unknown): void {
    if (closed) return;
    try {
      const frame = data !== undefined
        ? `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`
        : event; // raw comment frame (heartbeat)
      controller?.enqueue(encoder.encode(frame));
    } catch {
      closed = true;
    }
  }

  // One cleanup used by BOTH teardown paths: the request's abort signal
  // (consumer gone the normal way) and the stream cancel() hook (consumer
  // dropped with no signal — rare, but the subscription must not survive it).
  const heartbeat = { interval: null as ReturnType<typeof setInterval> | null };
  const cleanup = (): void => {
    if (closed) return;
    closed = true;
    if (heartbeat.interval) { clearInterval(heartbeat.interval); heartbeat.interval = null; }
    off();
    try { controller?.close(); } catch { /* already closed */ }
  };

  const stream = new ReadableStream<Uint8Array>({
    start(ctrl) {
      controller = ctrl;

      // Bootstrap: what is running *right now*. This is how a fresh tab
      // learns it can attach without polling — the snapshot is the single
      // source of "is anything executing?" the cockpit needs.
      enqueue('snapshot', { active: listActive() });

      off = subscribe((kind, payload) => enqueue(kind, payload));
      heartbeat.interval = setInterval(() => enqueue(': hb\n\n'), HEARTBEAT_MS);
      heartbeat.interval.unref?.();

      req.signal.addEventListener('abort', cleanup, { once: true });
    },

    cancel() {
      cleanup();
    },
  });

  return new Response(stream, {
    headers: {
      'Content-Type':      'text/event-stream',
      'Cache-Control':     'no-cache, no-transform',
      'Connection':        'keep-alive',
      'X-Accel-Buffering': 'no',
    },
  });
}
