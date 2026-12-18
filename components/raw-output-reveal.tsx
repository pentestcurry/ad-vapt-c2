'use client';

import { useCallback, useState } from 'react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { TerminalOutput } from '@/components/terminal-output';
import { useUI } from '@/contexts/ui-context';

interface Props {
  /** The PhaseRun to reveal. Button hidden when null/absent. */
  phaseRunId: string | null | undefined;
  maxHeight?: string;
}

type RevealResponse =
  | { source: 'file'; raw: string }
  | { source: 'db'; raw: string; note?: string };

/**
 * Reveal button for a run's VERBATIM terminal output.
 *
 * PhaseRun.rawOutput in the DB is credential-redacted since Wave 1 (the DB
 * must never store what the engines' own log pipeline refuses to write). The
 * untouched bytes live in a 0600 file on the server; this component is the
 * explicit, user-triggered way to fetch them for forensics. Nothing is
 * fetched until the operator reveals.
 *
 * Distinct states are surfaced because the two stores differ in fidelity:
 *   • "verbatim"  — bytes as streamed from the engine.
 *   • "redacted" / DB fallback — pre-split rows (written before the redaction
 *     wave) or runs whose file write failed; content may still be plaintext.
 */
export function RawOutputReveal({ phaseRunId, maxHeight = '50vh' }: Props) {
  const [raw, setRaw]       = useState<string | null>(null);
  const [source, setSource] = useState<'file' | 'db' | null>(null);
  const [open, setOpen]     = useState(false);
  const [loading, setLoading] = useState(false);
  const { addToast } = useUI();

  const reveal = useCallback(async () => {
    if (!phaseRunId) return;
    setLoading(true);
    try {
      const res  = await fetch(`/api/phase-runs/${phaseRunId}/raw`);
      const body = await res.json() as RevealResponse | { error: string };
      if (!res.ok || !('raw' in body)) {
        throw new Error(('error' in body && body.error) || `HTTP ${res.status}`);
      }
      setRaw(body.raw);
      setSource(body.source);
      setOpen(true);
    } catch (err) {
      addToast({ title: 'Reveal failed', description: (err as Error).message, variant: 'destructive' });
    } finally {
      setLoading(false);
    }
  }, [phaseRunId, addToast]);

  if (!phaseRunId) return null;

  const label = source === 'db'
    ? 'DB copy · not verbatim'
    : 'verbatim · sensitive';

  return (
    <div className="space-y-2">
      <div className="flex items-center gap-2">
        <Button
          size="sm"
          variant="outline"
          disabled={loading}
          onClick={() => {
            if (raw !== null) setOpen(o => !o);
            else void reveal();
          }}
        >
          {loading ? 'Fetching…' : raw !== null ? (open ? 'Hide raw output' : 'Show raw output') : 'Reveal raw output'}
        </Button>
        {source && (open && raw !== null) && (
          <Badge variant={source === 'file' ? 'critical' : 'info'}>
            {label}
          </Badge>
        )}
        {source === 'db' && (open && raw !== null) && (
          <span className="text-xs text-gray-500">
            file copy missing — legacy or store-failed run, may be unredacted
          </span>
        )}
      </div>
      {open && raw !== null && <TerminalOutput output={raw} maxHeight={maxHeight} />}
    </div>
  );
}
