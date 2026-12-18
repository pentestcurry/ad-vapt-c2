'use client';

/**
 * realtime-context.tsx
 * ────────────────────
 * ONE EventSource to GET /api/events for the whole app. This is the client
 * side of the realtime cockpit: pages subscribe to the events they care
 * about and refetch, instead of each page running its own setInterval.
 *
 * Fan-out contract:
 *   subscribe(kind, fn) → unsubscribe   kind: 'snapshot'|'phase'|'finding'|'scan'|'analyze'
 *   activePhaseRuns: PhaseEvent[]       runs currently RUNNING (map keyed by id)
 *   connection: 'live' | 'reconnecting'
 *
 * Handlers are stored in refs — subscribing never re-renders the tree —
 * but `connection` and `activePhaseRuns` are state because the drawer
 * renders from them (auto-attach button / status).
 *
 * Toast policy (kept in one place so pages don't each re-implement it):
 *   • phase exit for a run that ISN'T in the shell drawer → toasts; the
 *     drawer's own run already shows exit visibly and toasts itself.
 *   • CRITICAL finding on any streaming run → ⚡ toast. HIGH is deliberately
 *     not toasted: engine runs surface several per minute in bad neighbourhoods.
 */

import React, {
  createContext, useCallback, useContext, useEffect, useRef, useState,
} from 'react';
import { useShell } from '@/contexts/shell-context';
import { useUI } from '@/contexts/ui-context';

export type RealtimeKind = 'snapshot' | 'phase' | 'finding' | 'scan' | 'analyze';

export interface RealtimePhaseEvent {
  phaseRunId: string;
  phase:      string;
  status:     'PENDING' | 'RUNNING' | 'COMPLETED' | 'FAILED' | 'ABORTED';
  exitCode?:  number | null;
  startedAt?: string;
  scanJobId?: string;
}

export interface RealtimeFindingEvent {
  phaseRunId:      string;
  phase:           string;
  title:           string;
  severity:        string;
  description:     string;
  evidence?:       string;
  recommendation?: string;
  source:          'parser';
  category:        string;
}

/** Shape of the `snapshot` bootstrap + `activePhaseRuns` entries. */
export interface ActiveRun {
  phaseRunId: string;
  phase:      string;
  scanJobId:  string;
  pid:        number | null;
  startedAt:  string;
  listeners:  number;
  elapsedMs:  number;
}

export interface RealtimeSnapshotEvent {
  active: ActiveRun[];
}

type Handler = (payload: unknown) => void;

interface RealtimeContextValue {
  connection:      'live' | 'reconnecting';
  activePhaseRuns: ActiveRun[];
  subscribe:       (kind: RealtimeKind, fn: Handler) => () => void;
}

const RealtimeContext = createContext<RealtimeContextValue | null>(null);

export function RealtimeProvider({ children }: { children: React.ReactNode }) {
  const [connection,      setConnection]      = useState<'live' | 'reconnecting'>('reconnecting');
  const [activePhaseRuns, setActivePhaseRuns] = useState<ActiveRun[]>([]);

  const handlersRef = useRef(new Map<RealtimeKind, Set<Handler>>());

  const { addToast } = useUI();
  const { phaseRunId: ownPhaseRunId } = useShell();
  // Ref mirrors the drawer's own run at event time — the provider renders
  // long before/out after the value changes; stale closures read the ref.
  const ownRef = useRef(ownPhaseRunId);
  useEffect(() => { ownRef.current = ownPhaseRunId; }, [ownPhaseRunId]);

  const dispatch = useCallback((kind: RealtimeKind, payload: unknown) => {
    const set = handlersRef.current.get(kind);
    if (!set) return;
    for (const fn of [...set]) {
      try { fn(payload); } catch (err) {
        console.error(`[realtime] handler for ${kind} threw`, err);
      }
    }
  }, []);

  // ── Toast policy ──────────────────────────────────────────────────────────
  const toastRef = useRef({ addToast });
  useEffect(() => { toastRef.current.addToast = addToast; }, [addToast]);

  const onPhase = useCallback((payload: RealtimePhaseEvent) => {
    const { addToast: toast } = toastRef.current;

    // Track active runs for the drawer's auto-attach.
    setActivePhaseRuns(prev => {
      if (payload.status !== 'RUNNING') return prev.filter(r => r.phaseRunId !== payload.phaseRunId);
      const incoming: ActiveRun = {
        phaseRunId: payload.phaseRunId,
        phase:      payload.phase,
        scanJobId:  payload.scanJobId ?? '',
        pid:        null,
        startedAt:  payload.startedAt ?? new Date().toISOString(),
        listeners:  0,
        elapsedMs:  0,
      };
      const idx = prev.findIndex(r => r.phaseRunId === payload.phaseRunId);
      if (idx === -1) return [...prev, incoming];
      const next = [...prev];
      next[idx] = { ...next[idx], ...incoming };
      return next;
    });

    if (payload.status !== 'COMPLETED' && payload.status !== 'FAILED' && payload.status !== 'ABORTED') return;
    if (ownRef.current === payload.phaseRunId) return; // drawer surfaces its own exit
    toast({
      title:
        payload.status === 'COMPLETED' ? `${payload.phase} completed`
        : payload.status === 'FAILED'  ? `${payload.phase} failed`
        : `${payload.phase} aborted`,
      description: payload.exitCode !== null && payload.exitCode !== undefined
        ? `exit(${payload.exitCode})`
        : undefined,
      variant:     payload.status === 'COMPLETED' ? 'success' : 'destructive',
    });
  }, []);

  const onFinding = useCallback((payload: RealtimeFindingEvent) => {
    if (payload.severity !== 'CRITICAL') return;
    toastRef.current.addToast({
      title: `⚡ CRITICAL finding — ${payload.phase}`,
      description: payload.title,
      variant: 'destructive',
      duration: 8000,
    });
  }, []);

  const onSnapshot = useCallback((payload: RealtimeSnapshotEvent) => {
    setActivePhaseRuns(payload.active ?? []);
  }, []);

  // ── The one socket ────────────────────────────────────────────────────────
  useEffect(() => {
    // Native browser retry-on-drop; we only surface connection state.
    const es = new EventSource('/api/events');

    const wire = <K extends RealtimeKind>(kind: K, fn: (payload: KindPayload[K]) => void) => {
      es.addEventListener(kind, (ev: MessageEvent<string>) => {
        try { fn(JSON.parse(ev.data)); } catch { /* malformed frame — server bug, skip */ }
      });
    };

    wire('snapshot', onSnapshot);
    wire('phase',    onPhase);
    wire('finding',  onFinding);
    wire('scan',     p => dispatch('scan', p));
    wire('analyze',  p => dispatch('analyze', p));

    es.onopen = () => setConnection('live');
    es.onerror = () => setConnection('reconnecting'); // browser retries silently

    return () => es.close();
  }, [onSnapshot, onPhase, onFinding, dispatch]);

  const subscribe = useCallback((kind: RealtimeKind, fn: Handler) => {
    let map = handlersRef.current.get(kind);
    if (!map) { map = new Set(); handlersRef.current.set(kind, map); }
    map.add(fn);
    return () => { map.delete(fn); };
  }, []);

  return (
    <RealtimeContext.Provider value={{ connection, activePhaseRuns, subscribe }}>
      {children}
    </RealtimeContext.Provider>
  );
}

export function useRealtime(): RealtimeContextValue {
  const ctx = useContext(RealtimeContext);
  if (!ctx) throw new Error('useRealtime must be used inside <RealtimeProvider>');
  return ctx;
}

// ─── Typed subscription hook ─────────────────────────────────────────────────

export interface KindPayload {
  snapshot: RealtimeSnapshotEvent;
  phase:    RealtimePhaseEvent;
  finding:  RealtimeFindingEvent;
  scan:     { scanJobId: string };
  analyze:  { phaseRunId: string };
}

/**
 * Subscribe to one event kind with payload typing. The handler is held in a
 * ref so re-subscribing never re-renders; pass deps ONLY when the handler
 * itself captures what changed (usual React closure rules apply).
 */
export function useRealtimeSubscribe<K extends RealtimeKind>(
  kind: K,
  handler: (payload: KindPayload[K]) => void,
  deps: readonly unknown[] = [],
): void {
  const { subscribe } = useRealtime();
  const ref = useRef(handler);
  useEffect(() => { ref.current = handler; /* eslint-disable-line react-hooks/exhaustive-deps */ }, [handler, ...deps]);
  useEffect(() => {
    return subscribe(kind, (payload: unknown) => ref.current(payload as KindPayload[K]));
  }, [kind, subscribe]);
}
