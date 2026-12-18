'use client';

import { useMemo } from 'react';
import { ansiToHtml } from '@/lib/utils';

interface Props {
  output: string;
  maxHeight?: string;
}

/**
 * Renders raw terminal output with ANSI colour codes converted to
 * coloured HTML spans. Safe — HTML entities are escaped before parsing.
 */
export function TerminalOutput({ output, maxHeight = '50vh' }: Props) {
  const html = useMemo(() => ansiToHtml(output), [output]);

  return (
    <div
      className="bg-abyss border border-wire overflow-y-auto px-4 py-3 font-mono text-xs leading-5"
      style={{ maxHeight, background: '#0d1117' }}
    >
      <pre
        className="whitespace-pre-wrap break-all"
        style={{ color: '#d4d4d4' }}
        // Safe: ansiToHtml escapes & < > before processing
        dangerouslySetInnerHTML={{ __html: html }}
      />
    </div>
  );
}
