/**
 * live-findings.ts
 * ────────────────
 * Streaming findings: runs the SAME extractors that power the post-hoc
 * analysis (lib/parse-output.ts) over a rolling window of the live output,
 * throttled so the stdout pump never pays the regex cost per chunk.
 *
 * Why re-parse the window instead of parsing only new text? The extractors
 * are multi-line — severity markers, evidence blocks, fingerprints — so a
 * chunk boundary can split a match. The window keeps everything resolvable;
 * `seen` keeps the output deltas bounded. Cost is bounded by WINDOW_CHARS,
 * and the throttle bounds how often that runs.
 *
 * Live publication is limited to CRITICAL/HIGH: those are the findings an
 * operator is watching for mid-run. MEDIUM/LOW/INFO keep flowing into the
 * post-hoc parse where they always appeared.
 */

import { parseRawOutput, type ParsedFinding } from '@/lib/parse-output';

/** How much recent output the extractors see (≈ last 2 full sections). */
const WINDOW_CHARS = 40_000;

/** Minimum time between parses, per run. */
const MIN_PARSE_INTERVAL_MS = 1_500;

/** …unless this much new text has arrived since the last parse. */
const MIN_PARSE_BYTES = 4_096;

const LIVE_SEVERITIES = new Set(['CRITICAL', 'HIGH']);

/** Canonical de-dup key. Exported so tests pin the exact contract. */
export function findingKey(f: { title: string; severity: string }): string {
  return `${f.severity}::${f.title.toLowerCase().replace(/[\s\u0000-\u001f]/g, '')}`;
}

/** Upper bound on the remembered keys — titles are bounded, this is just a belt. */
const MAX_SEEN = 500;

export class LiveFindingParser {
  private window = '';
  private bytesSinceParse = 0;
  private lastParseAt = 0;
  private seen = new Set<string>();

  /**
   * Feed a stdout chunk. Returns findings NOT seen before (across this run)
   * and of live-watch severity. Callers broadcast + publish them.
   */
  push(text: string): ParsedFinding[] {
    this.window += text;

    // Trim the window but keep generous slack so a chunk landing right after
    // a parse still carries the section header it belongs to.
    if (this.window.length > WINDOW_CHARS * 2) {
      this.window = this.window.slice(-WINDOW_CHARS);
    }

    this.bytesSinceParse += text.length;
    const due =
      Date.now() - this.lastParseAt >= MIN_PARSE_INTERVAL_MS ||
      this.bytesSinceParse >= MIN_PARSE_BYTES;
    if (!due) return [];
    this.lastParseAt = Date.now();
    this.bytesSinceParse = 0;

    // `phase` is unused by the extractor body; the window is what matters.
    const all = parseRawOutput(this.window, '');
    const fresh: ParsedFinding[] = [];
    for (const f of all) {
      if (!LIVE_SEVERITIES.has(f.severity)) continue;
      const key = findingKey(f);
      if (this.seen.has(key)) continue;
      this.seen.add(key);
      if (this.seen.size > MAX_SEEN) {
        // Reset rather than implementing an LRU: a full set means the run has
        // produced 500 unique critical/high findings — seeing them twice
        // after that point is harmless noise.
        this.seen = new Set([key]);
      }
      fresh.push(f);
      if (fresh.length >= 20) break; // a burst must not flood the bus / toasts
    }
    return fresh;
  }
}
