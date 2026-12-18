/**
 * run-stream.ts
 * ─────────────
 * Bridges a managed run (lib/run-manager.ts) into an SSE response for an
 * HTTP consumer. Used by both POST /api/execute (launcher/attacher) and
 * GET /api/phase-runs/[id]/stream (cockpit reattach after refresh).
 *
 * SSE event names (superset of the old execute contract):
 *   replay  → { text, truncated }        full buffer so reconnectors catch up
 *   pid     → { pid }
 *   stdout  → { text }
 *   stderr  → { text }
 *   finding → { finding: FindingEvent }  live CRITICAL/HIGH findings
 *   error   → { message }
 *   exit    → { exitCode, status }       terminal; stream closes after this
 *
 * Frames prefixed `event: attached` are sent by the routes themselves when
 * they attach to an already-running run, so the launcher can tell its own
 * connection apart from a fresh spawn.
 */

import type { NextRequest } from 'next/server';
import {
  addListener, removeListener, type RunEvent,
} from '@/lib/run-manager';
import type { ManagedRun } from '@/lib/run-manager';

const HEARTBEAT_MS = 15_000;

interface BridgeOptions {
  /** Replay the accumulated buffer first (reattach mode). */
  replay: boolean;
  /** First frame is `event: attached` rather than implying a fresh spawn. */
  attached?: boolean;
}

export function bridgeRunToResponse(
  request: NextRequest,
  m: ManagedRun,
  opts: BridgeOptions,
): Response {
  const encoder = new TextEncoder();

  interface BridgeState {
    closed: boolean;
    controller: ReadableStreamDefaultController<Uint8Array> | null;
    heartbeat: ReturnType<typeof setInterval> | null;
  }
  const state: BridgeState = { closed: false, controller: null, heartbeat: null };

  function enqueue(event: string, data?: unknown): void {
    if (state.closed) return;
    try {
      const frame = data !== undefined
        ? `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`
        : event; // heartbeat / comment by raw frame
      state.controller?.enqueue(encoder.encode(frame));
    } catch {
      // Consumer vanished between the last chunk and this one.
      state.closed = true;
    }
  }

  /** Listener wired into the managed run's broadcast group. */
  const onEvent = (ev: RunEvent): void => {
    switch (ev.kind) {
      case 'pid':     enqueue('pid', { pid: ev.pid }); break;
      case 'stdout':  enqueue('stdout', { text: ev.text }); break;
      case 'stderr':  enqueue('stderr', { text: ev.text }); break;
      case 'finding': enqueue('finding', { finding: ev.finding }); break;
      case 'error':   enqueue('error', { message: ev.message }); break;
      case 'exit': {
        enqueue('exit', { exitCode: ev.exitCode, status: ev.status });
        closeStream();
        break;
      }
    }
  };

  function closeStream(): void {
    if (state.closed) return;
    state.closed = true;
    if (state.heartbeat) { clearInterval(state.heartbeat); state.heartbeat = null; }
    removeListener(m, onEvent);
    try { state.controller?.close(); } catch { /* already closed */ }
  }

  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      state.controller = controller;

      if (opts.attached) enqueue('attached', { phaseRunId: m.phaseRunId });
      if (opts.replay && m.buffer) {
        enqueue('replay', { text: m.buffer, truncated: m.truncated });
      }
      if (m.pid !== null) enqueue('pid', { pid: m.pid });

      addListener(m, onEvent);

      // The idle-time keepalive. A run can sit minutes between tool steps;
      // without frames some intermediates time the response out.
      state.heartbeat = setInterval(() => enqueue(': hb\n\n'), HEARTBEAT_MS);
      state.heartbeat.unref?.();
    },

    // Fires when the consumer goes away without an abort signal.
    cancel() {
      closeStream();
    },
  });

  request.signal.addEventListener('abort', closeStream, { once: true });

  return new Response(stream, {
    headers: {
      'Content-Type':      'text/event-stream',
      'Cache-Control':     'no-cache, no-transform',
      'Connection':        'keep-alive',
      'X-Accel-Buffering': 'no',
    },
  });
}
