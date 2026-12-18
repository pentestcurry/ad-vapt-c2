'use client';

/**
 * ShellContext — SSE execution state only.
 * Toast, theme → UIContext.  Engagement selection → EngagementContext.
 *
 * Wave 2 additions:
 *   • findINDINGS: live CRITICAL/HIGH findings streamed by the server-side
 *     parser, surfaced in the drawer as chips during a run.
 *   • attachToRun(): reattach to an engine that is already running server-side
 *     (after a page refresh or from a second tab). The engine lives in the
 *     server's RunManager now, so attaching replays its buffer and continues
 *     live-tailing without spawning anything.
 */

import React, {
  createContext, useCallback, useContext, useEffect, useMemo, useRef, useState,
} from 'react';
import { useUI } from '@/contexts/ui-context';

// ─── Types ────────────────────────────────────────────────────────────────────

export type StreamStatus = 'idle' | 'connecting' | 'streaming' | 'completed' | 'failed' | 'aborted';

export interface TerminalLine {
  id:   number;
  type: 'stdout' | 'stderr' | 'system' | 'error';
  text: string;
  ts:   number;
}

export interface ShellFinding {
  id: number;
  phaseRunId: string;
  title:      string;
  severity:   'CRITICAL' | 'HIGH';
  ts:         number;
}

export interface ExecutionParams {
  phaseRunId:  string;
  scriptPath:  string;
  cliArgs:     string[];
  pythonBin?:  string;
  label?:      string;
}

// ─── Context Shape ────────────────────────────────────────────────────────────

interface ShellContextValue {
  status:       StreamStatus;
  findings:     ShellFinding[];
  currentLabel: string;
  exitCode:     number | null;
  pid:          number | null;
  phaseRunId:   string | null;

  startExecution: (params: ExecutionParams) => void;
  attachToRun:    (phaseRunId: string, label?: string) => void;
  abortExecution: () => void;
  clearLines:     () => void;
}

/**
 * Terminal lines live in their own context so a high-rate stdout stream only
 * re-renders the terminal view (ShellDrawer). Everyone else — nav, phase
 * pages, the realtime provider — subscribes to the stable context above.
 */
interface ShellLinesValue {
  lines: TerminalLine[];
}

const ShellContext      = createContext<ShellContextValue | null>(null);
const ShellLinesContext = createContext<ShellLinesValue | null>(null);

const MAX_LINES = 5000;

/**
 * Stdout/stderr chunks arrive at whatever rate the engine emits them
 * (nmap bursts, hashcat…). Each chunk used to be one setState; coalescing
 * them into ~10 fps flushes keeps React reconciliations bounded. Terminal
 * events (exit/error) force an immediate flush so the final frame is never
 * delayed by the timer.
 */
const STREAM_FLUSH_MS = 100;

export function ShellProvider({ children }: { children: React.ReactNode }) {
  const [status,       setStatus]       = useState<StreamStatus>('idle');
  const [lines,        setLines]        = useState<TerminalLine[]>([]);
  const [findings,     setFindings]     = useState<ShellFinding[]>([]);
  const [currentLabel, setCurrentLabel] = useState<string>('Shell');
  const [exitCode,     setExitCode]     = useState<number | null>(null);
  const [pid,          setPid]          = useState<number | null>(null);
  const [phaseRunId,   setPhaseRunId]   = useState<string | null>(null);

  const lineCounter    = useRef(0);
  const finishCounter  = useRef(0);
  const abortRef       = useRef<AbortController | null>(null);
  // The run the active stream is *bound to*, so stale events from a previous
  // stream (double-click on Run) can't overwrite the current one's state.
  const streamIdRef    = useRef<string | null>(null);

  const { addToast } = useUI();

  // Pending lines await the next flush tick; the timer is per-batch, not
  // per-line, so a 50-chunk/s stream causes at most ~10 renders/s.
  const pendingRef    = useRef<TerminalLine[]>([]);
  const flushTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const flushLines = useCallback(() => {
    if (flushTimerRef.current !== null) {
      clearTimeout(flushTimerRef.current);
      flushTimerRef.current = null;
    }
    const pending = pendingRef.current;
    if (pending.length === 0) return;
    pendingRef.current = [];
    setLines((prev) => {
      const next = [...prev, ...pending];
      return next.length >= MAX_LINES ? next.slice(-MAX_LINES) : next;
    });
  }, []);

  const scheduleFlush = useCallback(() => {
    if (flushTimerRef.current !== null) return;
    flushTimerRef.current = setTimeout(() => {
      flushTimerRef.current = null;
      flushLines();
    }, STREAM_FLUSH_MS);
  }, [flushLines]);

  /** Drop queued chunks and clear the terminal (new run / manual clear). */
  const resetLines = useCallback(() => {
    if (flushTimerRef.current !== null) {
      clearTimeout(flushTimerRef.current);
      flushTimerRef.current = null;
    }
    pendingRef.current = [];
    setLines([]);
  }, []);

  const pushLine = useCallback((type: TerminalLine['type'], text: string) => {
    pendingRef.current.push({ id: ++lineCounter.current, type, text, ts: Date.now() });
    scheduleFlush();
  }, [scheduleFlush]);

  const pushReplay = useCallback((text: string) => {
    if (!text) return;
    for (const t of text.split('\n')) {
      pendingRef.current.push({ id: ++lineCounter.current, type: 'stdout', text: t, ts: Date.now() });
    }
    scheduleFlush();
  }, [scheduleFlush]);

  // Unmount safety: a pending flush timer must not fire into a dead tree.
  useEffect(() => () => {
    if (flushTimerRef.current !== null) clearTimeout(flushTimerRef.current);
  }, []);

  /**
   * Shared SSE reader for both entrypoints. `acceptedId` guards cross-stream
   * bleed: every branch that mutates status checks the stream it belongs to.
   */
  const consumeStream = useCallback(async (res: Response, label: string, acceptedId: string) => {
    if (!res.ok) {
      const err = await res.text();
      pushLine('error', `HTTP ${res.status}: ${err.slice(0, 400)}`);
      flushLines();
      setStatus('failed');
      return;
    }

    if (!res.body) {
      pushLine('error', 'Response body is null');
      flushLines();
      setStatus('failed');
      return;
    }

    setStatus('streaming');

    const reader  = res.body.getReader();
    const decoder = new TextDecoder();
    let   buffer  = '';
    let   sawTerminal = false;

    while (true) {
      const { done, value } = await reader.read();

      buffer += done
        ? decoder.decode()
        : decoder.decode(value, { stream: true });

      const messages = buffer.split('\n\n');
      buffer = done ? '' : (messages.pop() ?? '');

      if (done) break;

      for (const msg of messages) {
        if (!msg.trim()) continue;
        if (msg.startsWith(':')) continue; // heartbeat comment

        const sseLines = msg.split('\n');
        let event = 'message';
        let data  = '';
        for (const line of sseLines) {
          if (line.startsWith('event: ')) event = line.slice(7).trim();
          if (line.startsWith('data: '))  data  = line.slice(6);
        }

        if (!data) continue;

        let payload: Record<string, unknown>;
        try {
          payload = JSON.parse(data) as Record<string, unknown>;
        } catch {
          pushLine('stdout', data); // non-JSON on a data line — show it
          continue;
        }

        // A later startExecution/attachToRun supersedes this stream (e.g.
        // double-click on Run); drop every event bound to the old stream.
        if (streamIdRef.current !== acceptedId) continue;

        if (event === 'attached') {
          pushLine('system', `⚡ Attached to running engine (${label}) — replaying buffer…`);
        } else if (event === 'replay') {
          pushReplay((payload as { text?: string }).text ?? '');
        } else if (event === 'pid') {
          setPid(payload.pid as number);
          pushLine('system', `   PID: ${payload.pid}`);
        } else if (event === 'stdout') {
          pushLine('stdout', payload.text as string);
        } else if (event === 'stderr') {
          pushLine('stderr', payload.text as string);
        } else if (event === 'finding') {
          const f = payload.finding as { phaseRunId: string; title: string; severity: string } | undefined;
          if (f) {
            const sev = f.severity === 'CRITICAL' ? 'CRITICAL' : 'HIGH';
            const next = ++finishCounter.current;
            setFindings(prev => [...prev, { id: next, phaseRunId: f.phaseRunId, title: f.title, severity: sev, ts: Date.now() }]);
          }
        } else if (event === 'exit') {
          // Terminal frame: paint the buffered tail before the status flips.
          flushLines();
          const code   = payload.exitCode as number;
          const status = code === 0 ? 'completed' : 'failed';
          setExitCode(code);
          setStatus(status as StreamStatus);
          pushLine('system', `\n✓ Process exited with code ${code}`);
          flushLines(); // and the exit line itself
          setPid(null);
          sawTerminal = true;
          addToast({
            title:       status === 'completed' ? 'Scan Completed' : 'Scan Failed',
            description: `${label} exited (${code})`,
            variant:     status === 'completed' ? 'success' : 'destructive',
          });
        } else if (event === 'error') {
          pushLine('error', `Process error: ${payload.message}`);
          flushLines();
          setStatus('failed');
          sawTerminal = true;
          addToast({ title: 'Execution Error', description: payload.message as string, variant: 'destructive' });
        }
      }
    }

    if (!sawTerminal && streamIdRef.current === acceptedId && !abortRef.current?.signal.aborted) {
      // The engine can outlive its consumers; a dropped connection without an
      // exit frame is a detach, not a crash. Return to idle so the drawer can
      // reattach on the next snapshot instead of showing a phantom failure.
      setStatus('idle');
      pushLine('system', '… detached from stream — engine may still be running');
      flushLines();
    }
  }, [pushLine, pushReplay, flushLines, addToast]);

  const startExecution = useCallback((params: ExecutionParams) => {
    abortRef.current?.abort();

    const ac = new AbortController();
    abortRef.current = ac;
    streamIdRef.current = params.phaseRunId;
    const acceptedId = params.phaseRunId;

    setStatus('connecting');
    resetLines();
    setFindings([]);
    setExitCode(null);
    setPid(null);
    setPhaseRunId(params.phaseRunId);
    setCurrentLabel(params.label ?? 'Shell');

    pushLine('system', `▶  Starting: ${params.label ?? params.scriptPath}`);
    pushLine('system', `   Args: ${params.cliArgs.join(' ')}`);

    (async () => {
      try {
        const res = await fetch('/api/execute', {
          method:  'POST',
          headers: { 'Content-Type': 'application/json' },
          body:    JSON.stringify({
            phaseRunId:  params.phaseRunId,
            scriptPath:  params.scriptPath,
            cliArgs:     params.cliArgs,
            pythonBin:   params.pythonBin ?? 'python3',
          }),
          signal: ac.signal,
        });

        await consumeStream(res, params.label ?? params.scriptPath, acceptedId);
      } catch (err: unknown) {
        if ((err as Error).name === 'AbortError') {
          // Only surface the abort if THIS stream still owns the drawer.
          if (streamIdRef.current === acceptedId) {
            setStatus('aborted');
            pushLine('system', '⚡ Aborted locally — engine keeps running server-side; use Kill to end it');
          }
        } else if (streamIdRef.current === acceptedId) {
          pushLine('error', `Connection error: ${(err as Error).message}`);
          setStatus('failed');
        }
      }
    })();
  }, [pushLine, consumeStream]);

  /**
   * Attach to an engine that is already running server-side (refresh
   * recovery / second tab). 409 from the stream endpoint → not running:
   * reset to idle so any page's DB view takes over.
   */
  const attachToRun = useCallback((phaseRunId: string, label?: string) => {
    if (streamIdRef.current === phaseRunId) return; // already attached
    abortRef.current?.abort();

    const ac = new AbortController();
    abortRef.current = ac;
    streamIdRef.current = phaseRunId;
    const acceptedId = phaseRunId;

    const displayLabel = label ?? 'Engine';

    setStatus('connecting');
    resetLines();
    setFindings([]);
    setExitCode(null);
    setPid(null);
    setPhaseRunId(phaseRunId);
    setCurrentLabel(displayLabel);

    (async () => {
      try {
        const res = await fetch(`/api/phase-runs/${phaseRunId}/stream`, { signal: ac.signal });
        if (res.status === 409) {
          // Not running (or already exited) — clear the phantom attach.
          streamIdRef.current = null;
          setStatus('idle');
          return;
        }
        await consumeStream(res, displayLabel, acceptedId);
      } catch (err: unknown) {
        if ((err as Error).name === 'AbortError') return; // superseded by startExecution
        if (streamIdRef.current !== acceptedId) return;   // superseded concurrently
        pushLine('error', `Attach failed: ${(err as Error).message}`);
        setStatus('idle');         // retryable, not fatal
      }
    })();
  }, [pushLine, consumeStream]);

  const abortExecution = useCallback(() => {
    abortRef.current?.abort();
    setStatus('aborted');
    pushLine('system', '⚡ Aborting…');
  }, [pushLine]);

  const clearLines = useCallback(() => {
    resetLines();
    lineCounter.current = 0;
  }, [resetLines]);

  const value = useMemo<ShellContextValue>(() => ({
    status, findings, currentLabel, exitCode, pid, phaseRunId,
    startExecution, attachToRun, abortExecution, clearLines,
  }), [status, findings, currentLabel, exitCode, pid, phaseRunId,
      startExecution, attachToRun, abortExecution, clearLines]);

  const linesValue = useMemo<ShellLinesValue>(() => ({ lines }), [lines]);

  return (
    <ShellContext.Provider value={value}>
      <ShellLinesContext.Provider value={linesValue}>
        {children}
      </ShellLinesContext.Provider>
    </ShellContext.Provider>
  );
}

// ─── Hooks ────────────────────────────────────────────────────────────────────

export function useShell(): ShellContextValue {
  const ctx = useContext(ShellContext);
  if (!ctx) throw new Error('useShell must be used inside <ShellProvider>');
  return ctx;
}

export function useShellLines(): ShellLinesValue {
  const ctx = useContext(ShellLinesContext);
  if (!ctx) throw new Error('useShellLines must be used inside <ShellProvider>');
  return ctx;
}

// Re-export for backward compat with toaster.tsx
export { useToast } from '@/contexts/ui-context';
