'use client';
/* eslint-disable @typescript-eslint/no-explicit-any */

import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { ChevronDown, ChevronUp, Maximize2, Minimize2, Square, Trash2, Zap } from 'lucide-react';
import { cn, stripAnsi } from '@/lib/utils';
import { useShell, useShellLines, type TerminalLine, type StreamStatus } from '@/contexts/shell-context';
import { useRealtime, type ActiveRun } from '@/contexts/realtime-context';

function lineColour(type: TerminalLine['type']): string {
  switch (type) {
    case 'stdout': return 'text-ink';
    case 'stderr': return 'text-signal-yellow';
    case 'system': return 'text-arc-300';
    case 'error':  return 'text-signal-red';
    default:       return 'text-mist';
  }
}

/**
 * Memoised row: when a flush appends new lines, existing rows keep their
 * identity and skip re-render — re-stripping ANSI for every one of up to
 * 5000 lines on each tick was the drawer's biggest per-tick cost.
 */
const TerminalLineRow = React.memo(function TerminalLineRow({ line }: { line: TerminalLine }) {
  return (
    <div className={cn('whitespace-pre-wrap break-all', lineColour(line.type))}>
      {stripAnsi(line.text)}
    </div>
  );
});

function StatusPill({ status }: { status: StreamStatus }) {
  const map: Record<StreamStatus, { label: string; cls: string }> = {
    idle:       { label: 'IDLE',       cls: 'text-ghost border-ghost/30 bg-pit' },
    connecting: { label: 'CONNECTING', cls: 'text-signal-yellow border-signal-yellow/30 bg-signal-yellow/5 animate-pulse-slow' },
    streaming:  { label: '● LIVE',    cls: 'text-signal-green border-signal-green/30 bg-signal-green/5 animate-pulse-slow' },
    completed:  { label: 'DONE',       cls: 'text-arc-400 border-arc-700 bg-arc-900/20' },
    failed:     { label: 'FAILED',     cls: 'text-signal-red border-signal-red/30 bg-signal-red/5' },
    aborted:    { label: 'ABORTED',    cls: 'text-signal-orange border-signal-orange/30' },
  };
  const { label, cls } = map[status] ?? map.idle;
  return (
    <span className={cn('inline-flex items-center px-2 py-0.5 text-2xs font-mono border', cls)}>
      {label}
    </span>
  );
}

type Height = 'collapsed' | 'normal' | 'tall';

/**
 * Published as `--shell-h` so the page column can pad itself by exactly the
 * drawer's height. It used to reserve a fixed `pb-72`, which was wrong in both
 * directions: ~250px of dead space while collapsed, and the tall drawer
 * covering the last ~200px of every page because 18rem < 55vh.
 */
const HEIGHT_CSS: Record<Height, string> = {
  collapsed: '2.25rem',
  normal:    '16rem',
  tall:      '55vh',
};

/**
 * Refresh-proof cockpit: on mount (and whenever a run turns RUNNING while the
 * drawer is idle), reattach to the engine the server still owns. Guarded per
 * phaseRunId so a 409 (run ended between snapshot and attach) can't loop.
 */
const PHASE_LABELS: Record<string, string> = {
  RECON:   'Recon',
  PHASE2A: 'Phase 2A',
  PHASE2B: 'Phase 2B',
};

function phaseLabel(phase: string): string {
  return PHASE_LABELS[phase] ?? phase;
}

export function ShellDrawer() {
  const { status, findings, currentLabel, exitCode, pid, phaseRunId, attachToRun, abortExecution, clearLines } = useShell();
  const { lines } = useShellLines();
  const { activePhaseRuns } = useRealtime();
  const [height,     setHeight]     = useState<Height>('collapsed');
  const [autoScroll, setAutoScroll] = useState(true);
  const [query,      setQuery]      = useState('');
  const scrollRef     = useRef<HTMLDivElement>(null);
  const prevLen       = useRef(0);
  const attachingRef  = useRef<Set<string>>(new Set());

  useEffect(() => {
    if (status === 'connecting' || status === 'streaming') setHeight('normal');
  }, [status]);

  useEffect(() => {
    document.documentElement.style.setProperty('--shell-h', HEIGHT_CSS[height]);
  }, [height]);

  useEffect(() => {
    if (!autoScroll || lines.length === prevLen.current) return;
    prevLen.current = lines.length;
    scrollRef.current?.scrollTo({ top: scrollRef.current.scrollHeight });
  }, [lines, autoScroll]);

  const onScroll = useCallback(() => {
    const el = scrollRef.current;
    if (!el) return;
    setAutoScroll(el.scrollHeight - el.scrollTop - el.clientHeight < 40);
  }, []);

  // ── Refresh recovery / cockpit auto-attach ────────────────────────────────
  // Attaches when the drawer is idle AND not already bound to one of the live
  // runs (that binding check is what lets a chained run B auto-attach after
  // run A's exit). The most recent server-side run wins; failures are marked
  // attempted so a 409 (run ended between snapshot and attach) never spins.
  useEffect(() => {
    if (status === 'connecting' || status === 'streaming') return;
    const boundToActive = phaseRunId !== null
      && activePhaseRuns.some(r => r.phaseRunId === phaseRunId);
    if (boundToActive) return;
    const candidates = activePhaseRuns.filter(r => !attachingRef.current.has(r.phaseRunId));
    if (candidates.length === 0) return;
    const target = candidates[candidates.length - 1];
    attachingRef.current.add(target.phaseRunId);
    attachToRun(target.phaseRunId, phaseLabel(target.phase));
  }, [activePhaseRuns, phaseRunId, status, attachToRun]);

  // ── Kill (explicit, server-side) ──────────────────────────────────────────
  const [killing, setKilling] = useState(false);
  const killRun = useCallback(async () => {
    if (killing) return;
    if (!phaseRunId && activePhaseRuns.length === 0) return;
    const targetId = phaseRunId ?? activePhaseRuns[activePhaseRuns.length - 1].phaseRunId;
    setKilling(true);
    try {
      const res = await fetch(`/api/phase-runs/${targetId}/kill`, { method: 'POST' });
      if (!res.ok) {
        const msg = await res.text();
        console.error('[drawer] kill failed', msg);
        return;
      }
      // Success is silent here: the exit path (stream/broadcast) notifies.
    } finally {
      setKilling(false);
    }
  }, [killing, phaseRunId, activePhaseRuns]);

  const isActive = status === 'connecting' || status === 'streaming';
  const stopEnabled = isActive || activePhaseRuns.length > 0;

  const visibleLines = useMemo(() => {
    if (!query.trim()) return lines;
    const q = query.trim().toLowerCase();
    return lines.filter(l => l.text.toLowerCase().includes(q));
  }, [lines, query]);

  const criticalCount = findings.filter(f => f.severity === 'CRITICAL').length;

  return (
    <div
      className={cn(
        // Only `left` and `height` ever change here — they track --nav-w and
        // --shell-h. `transition-all` would also animate any future colour or
        // border change on this element and, more to the point, makes it
        // impossible to see which property is responsible when it jitters.
        'fixed bottom-0 right-0 z-50 bg-void border-t border-wire flex flex-col',
        'transition-[left,height] duration-200 ease-out motion-reduce:transition-none',
      )}
      style={{ left: 'var(--nav-w, 13rem)', height: 'var(--shell-h, 2.25rem)' }}
    >
      {/* ── Header ── */}
      <div className="flex items-center justify-between px-3 h-9 shrink-0 border-b border-wire">
        <div className="flex items-center gap-3 min-w-0">
          <button
            onClick={() => setHeight(h => h === 'collapsed' ? 'normal' : 'collapsed')}
            className="text-ghost hover:text-ink transition-colors"
          >
            {height === 'collapsed'
              ? <ChevronUp className="h-3.5 w-3.5" />
              : <ChevronDown className="h-3.5 w-3.5" />}
          </button>
          <span className="text-2xs font-mono text-arc-400 uppercase tracking-wider">
            {currentLabel || 'Shell'}
          </span>
          <StatusPill status={status} />
          {pid       && <span className="text-2xs font-mono text-ghost">pid:{pid}</span>}
          {exitCode !== null && (
            <span className={cn('text-2xs font-mono', exitCode === 0 ? 'text-signal-green' : 'text-signal-red')}>
              exit({exitCode})
            </span>
          )}
          {lines.length > 0 && (
            <span className="text-2xs font-mono text-ghost">{lines.length}L</span>
          )}
        </div>

        <div className="flex items-center gap-0.5">
          {/* Live findings chips — the reason operators watch this drawer */}
          {findings.length > 0 && (
            <span
              className={cn('inline-flex items-center gap-1 px-2 py-1 text-2xs font-mono border',
                criticalCount > 0
                  ? 'text-signal-red border-signal-red/30'
                  : 'text-signal-yellow border-signal-yellow/30')}
              title={findings.map(f => f.title).join('\n')}
            >
              <Zap className="h-3 w-3" />
              {criticalCount > 0
                ? `${criticalCount} CRIT`
                : `${findings.length} HIGH`}
            </span>
          )}
          {height !== 'collapsed' && (
            <input
              value={query}
              onChange={e => setQuery(e.target.value)}
              placeholder="filter…"
              spellCheck={false}
              className="h-7 w-40 px-2 text-2xs font-mono bg-input border border-wire text-ink placeholder:text-ghost focus:border-fence outline-none"
            />
          )}
          {height !== 'collapsed' && (
            <button
              onClick={() => setAutoScroll(a => !a)}
              className={cn('px-2 py-1 text-2xs font-mono transition-colors',
                autoScroll ? 'text-arc-400' : 'text-ghost hover:text-ink')}
            >↓</button>
          )}
          {stopEnabled && (
            <button
              onClick={killRun}
              disabled={killing}
              title="Kill run (SIGTERM → SIGKILL)"
              className={cn('px-2 py-1 transition-colors',
                killing
                  ? 'text-ghost cursor-wait'
                  : 'text-signal-red hover:bg-signal-red/10')}
            >
              <Square className="h-3 w-3" />
            </button>
          )}
          <button
            onClick={clearLines}
            className="px-2 py-1 text-ghost hover:text-ink transition-colors"
          >
            <Trash2 className="h-3 w-3" />
          </button>
          {height !== 'collapsed' && (
            <button
              onClick={() => setHeight(h => h === 'tall' ? 'normal' : 'tall')}
              className="px-2 py-1 text-ghost hover:text-ink transition-colors"
            >
              {height === 'tall' ? <Minimize2 className="h-3 w-3" /> : <Maximize2 className="h-3 w-3" />}
            </button>
          )}
        </div>
      </div>

      {/* ── Output ── */}
      {height !== 'collapsed' && (
        <div
          ref={scrollRef}
          onScroll={onScroll}
          className="flex-1 overflow-y-auto px-4 py-2 font-mono text-xs leading-5 relative scanlines"
        >
          {visibleLines.length === 0 ? (
            query.trim()
              ? <span className="text-ghost">No lines match “{query.trim()}”</span>
              : <span className="text-ghost">Waiting for output…</span>
          ) : (
            visibleLines.map((l) => (
              <TerminalLineRow key={l.id} line={l} />
            ))
          )}
          {isActive && <span className="cursor-blink" />}
        </div>
      )}
    </div>
  );
}
