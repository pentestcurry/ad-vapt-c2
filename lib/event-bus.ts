/**
 * event-bus.ts
 * ────────────
 * Server-side pub/sub for the realtime cockpit.
 *
 * Every mutation a page could otherwise discover by polling is published
 * here: phase-run status changes, live findings surfaced by the streaming
 * parser, scan-job reorganisation, AI-analysis completion. GET /api/events
 * forwards the stream to the browser over one SSE socket.
 *
 * The bus lives on `globalThis` (same pattern as lib/prisma.ts) so Next's
 * dev-server module-graph reloads don't fragment publishers and subscribers
 * across module instances — they must join the same object.
 *
 * Listener isolation: Node's EventEmitter does NOT quarantine throwing
 * listeners — the exception propagates out of emit() back into the caller,
 * which here is the engine's stdout pump. Each listener is therefore wrapped
 * in a guard that catches, logs, and self-removes on its first throw.
 */

import { EventEmitter } from 'events';

// ─── Event contract (server → browser) ───────────────────────────────────────

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';

/** Fired whenever a PhaseRun row changes, including terminal transitions. */
export interface PhaseEvent {
  phaseRunId: string;
  phase:      string;
  status:     'PENDING' | 'RUNNING' | 'COMPLETED' | 'FAILED' | 'ABORTED';
  exitCode?:  number | null;
  startedAt?: string;
  scanJobId?: string;
}

/**
 * A finding surfaced by the incremental parser while an engine streams.
 * Shape matches `ParsedFinding` in lib/parse-output.ts so consumers can treat
 * live events and post-hoc parse results identically.
 */
export interface FindingEvent {
  phaseRunId:      string;
  phase:           string;
  title:           string;
  severity:        Severity;
  description:     string;
  evidence?:       string;
  recommendation?: string;
  source:          'parser';
  category:        string;
}

/** Carrier event: the consumer refetches; only the id is carried. */
export interface ScanEvent {
  scanJobId: string;
}

/** Fired when an AiReview row has been persisted for the given run. */
export interface AnalyzeEvent {
  phaseRunId: string;
}

export type BusEventMap = {
  phase:   PhaseEvent;
  finding: FindingEvent;
  scan:    ScanEvent;
  analyze: AnalyzeEvent;
};

export type BusKind = keyof BusEventMap;

export type BusListener = <K extends BusKind>(kind: K, payload: BusEventMap[K]) => void;

const ALL_KINDS: readonly BusKind[] = ['phase', 'finding', 'scan', 'analyze'];

// ─── Bus ─────────────────────────────────────────────────────────────────────

interface BusState {
  emitter: EventEmitter;
  /** Registry for introspection and listener count; value is unused. */
  registered: Map<BusListener, true>;
}

const globalForBus = globalThis as unknown as { __adVaptBus?: BusState };

function createBus(): BusState {
  const emitter = new EventEmitter();
  // Raising the cap is deliberate: one SSE consumer per browser tab plus the
  // attach-stream routes. The default of 10 was tuned for request fan-in, not
  // long-lived fan-out, and at 11+ listeners it prints a false-positive leak
  // warning on every subscription.
  emitter.setMaxListeners(200);
  return { emitter, registered: new Map() };
}

const bus: BusState = globalForBus.__adVaptBus ?? createBus();
if (process.env.NODE_ENV !== 'production') globalForBus.__adVaptBus = bus;

/**
 * Publish an event to all subscribers. Dispatch is guarded per-listener
 * (see subscribe), so this never throws for listener errors.
 */
export function publish<K extends BusKind>(kind: K, payload: BusEventMap[K]): void {
  bus.emitter.emit(kind, kind, payload);
}

/**
 * Subscribe to one or more kinds. Returns an idempotent unsubscribe.
 * A listener that throws during dispatch is logged and self-removed — under
 * the default of silent Node behaviour one bad consumer would kill the
 * stdout pump the first time it threw.
 */
export function subscribe(listener: BusListener, kinds?: readonly BusKind[]): () => void {
  const kinds_ = kinds && kinds.length ? [...new Set(kinds)] : [...ALL_KINDS];

  let attached = true;
  const off = () => {
    if (!attached) return;
    attached = false;
    for (const k of kinds_) bus.emitter.off(k, guarded);
    bus.registered.delete(listener);
  };

  const guarded = (kind: BusKind, payload: unknown) => {
    try {
      (listener as (k: BusKind, p: unknown) => void)(kind, payload);
    } catch (err) {
      console.error('[event-bus] listener threw; quarantining subscriber', err);
      off();
    }
  };

  for (const k of kinds_) bus.emitter.on(k, guarded);
  bus.registered.set(listener, true);
  return off;
}

/** How many listeners are registered across all kinds. */
export function listenerCount(): number {
  return bus.registered.size;
}
