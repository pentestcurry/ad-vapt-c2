'use client';

/**
 * engagement-timeline.tsx
 * ───────────────────────
 * The engagement's run history as a single live-updating timeline. The page
 * owns the data (it already loads runs and refreshes them on realtime events);
 * this component is a pure rendering of that feed, so a chain landing a
 * credential appears here the moment PhaseRun.status flips — no manual
 * refresh, no scrolling through the terminal history.
 *
 * Node colour rules follow the theme's discipline: colour means STATUS only.
 */

import React from 'react';
import { Clock, Play } from 'lucide-react';
import { cn } from '@/lib/utils';
import type { PhaseRunData } from '@/lib/types';

type PhaseRun = PhaseRunData;

const PHASE_META: Record<string, { label: string; color: string }> = {
  RECON:   { label: 'Recon',        color: 'text-arc-400' },
  PHASE2A: { label: 'Phase 2A',     color: 'text-signal-yellow' },
  PHASE2B: { label: 'Phase 2B',     color: 'text-signal-red' },
};

const STATUS_DOT: Record<string, string> = {
  RUNNING:   'bg-signal-green animate-pulse',
  COMPLETED: 'bg-signal-green',
  FAILED:    'bg-signal-red',
  ABORTED:   'bg-signal-orange',
  PENDING:   'bg-ghost/40',
};

function fmtTime(d: string | Date | null | undefined): string {
  if (!d) return '—';
  const date = typeof d === 'string' ? new Date(d) : d;
  if (Number.isNaN(date.getTime())) return '—';
  return date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

function fmtDuration(startedAt: string | Date, completedAt: string | Date | null | undefined): string {
  if (!completedAt) return '';
  const s  = typeof startedAt === 'string' ? new Date(startedAt) : startedAt;
  const e  = typeof completedAt === 'string' ? new Date(completedAt) : completedAt;
  const ms = e.getTime() - s.getTime();
  if (Number.isNaN(ms) || ms < 0) return '';
  const m  = Math.floor(ms / 60000);
  const rs = Math.floor((ms % 60000) / 1000);
  return m > 0 ? `${m}m ${rs}s` : `${rs}s`;
}

/** One-line CLI summary: recon-dir / chains / extra flags in order. */
function argsSummary(cliArgs: string[]): string {
  if (!cliArgs.length) return '';
  const text = cliArgs.join(' ');
  return text.length > 90 ? `${text.slice(0, 87)}…` : text;
}

export function EngagementTimeline({ runs }: { runs: PhaseRun[] }) {
  const items = [...runs]
    .sort((a, b) => new Date(a.startedAt).getTime() - new Date(b.startedAt).getTime());

  if (items.length === 0) {
    return (
      <div className="panel-flat px-4 py-6 text-center">
        <p className="text-xs text-ghost">No activity recorded yet — run a phase and it will appear here live.</p>
      </div>
    );
  }

  return (
    <div className="panel px-4 py-3">
      <div className="flex items-center gap-2 mb-3">
        <Clock className="h-3.5 w-3.5 text-ghost" />
        <p className="section-head">Engagement Timeline</p>
        <span className="text-2xs font-mono text-ghost">({items.length} run{items.length !== 1 ? 's' : ''})</span>
      </div>

      <ol className="relative ml-1.5 border-l border-wire space-y-2.5">
        {items.map(r => {
          const meta  = PHASE_META[r.phase] ?? { label: r.phase, color: 'text-ghost' };
          const dot   = STATUS_DOT[r.status] ?? 'bg-ghost/40';
          const live  = r.status === 'RUNNING';
          const dur   = fmtDuration(r.startedAt, r.completedAt);
          const args  = argsSummary(Array.isArray(r.cliArgs) ? r.cliArgs : []);

          return (
            <li key={r.id} className="relative pl-4">
              {/* Rail dot — colour = status, nothing else */}
              <span
                className={cn('absolute -left-[5px] top-1.5 h-2.5 w-2.5 rounded-full border border-void', dot)}
                aria-hidden
              />
              <div className="flex flex-wrap items-center gap-2 min-w-0">
                <span className={cn('text-2xs font-mono uppercase tracking-wider', meta.color)}>{meta.label}</span>
                <span className={cn('inline-flex items-center px-1.5 py-0.5 text-2xs font-mono uppercase border',
                  live
                    ? 'text-signal-green border-signal-green/30 bg-signal-green/5'
                    : r.status === 'COMPLETED'
                      ? 'text-signal-green border-signal-green/20'
                      : r.status === 'FAILED'
                        ? 'text-signal-red border-signal-red/30'
                        : r.status === 'ABORTED'
                          ? 'text-signal-orange border-signal-orange/30'
                          : 'text-ghost border-wire')}
                >
                  {live && <Play className="h-2.5 w-2.5 mr-1" />}
                  {r.status.toLowerCase()}
                </span>
                <span className="text-2xs font-mono text-ghost">{fmtTime(r.startedAt)}</span>
                {dur && <span className="text-2xs font-mono text-ghost">{dur}</span>}
                {typeof r.exitCode === 'number' && (
                  <span className={cn('text-2xs font-mono', r.exitCode === 0 ? 'text-signal-green' : 'text-signal-red')}>
                    exit({r.exitCode})
                  </span>
                )}
                <span className="text-2xs font-mono text-ghost opacity-60">#{r.id.slice(-6)}</span>
              </div>
              {args && (
                <p className="text-2xs font-mono text-ghost truncate mt-0.5" title={Array.isArray(r.cliArgs) ? r.cliArgs.join(' ') : ''}>
                  {args}
                </p>
              )}
            </li>
          );
        })}
      </ol>
    </div>
  );
}
