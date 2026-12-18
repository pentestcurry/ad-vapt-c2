/**
 * tests/realtime.test.ts
 * ─────────────────────
 * Wave 2 realtime cockpit contracts:
 *   • event-bus dispatch/isolation semantics (quarantine is load-bearing —
 *     a throwing consumer inside the engine stdout pump must not wedge it)
 *   • LiveFindingParser throttle + dedup + severity gating
 */

import { describe, it, expect } from 'vitest';
import { publish, subscribe, listenerCount, type BusListener, type BusKind } from '@/lib/event-bus';
import { LiveFindingParser, findingKey } from '@/lib/live-findings';

const KINDS: BusKind[] = ['phase', 'finding', 'scan', 'analyze'];

describe('event-bus', () => {
  it('dispatches to every subscriber registered for the kind', () => {
    const seen: string[] = [];
    const off1 = subscribe((kind, payload) => {
      void kind;
      seen.push(`one:${(payload as { status?: string }).status ?? ''}`);
    }, ['phase']);
    const off2 = subscribe(() => { seen.push('two'); }, ['phase']);

    publish('phase', { phaseRunId: 'r1', phase: 'RECON', status: 'RUNNING', scanJobId: 's1' });

    // Order follows registration order.
    expect(seen).toEqual(['one:RUNNING', 'two']);
    off1();
    off2();
  });

  it('kind filtering does not leak events across kinds', () => {
    const hits: BusKind[] = [];
    const off = subscribe(kind => hits.push(kind), ['scan']);
    publish('phase', { phaseRunId: 'r1', phase: 'RECON', status: 'FAILED' });
    expect(hits).toEqual([]);
    publish('scan', { scanJobId: 's1' });
    expect(hits).toEqual(['scan']);
    off();
  });

  it('off() unregisters — and is idempotent', () => {
    const hits: string[] = [];
    const fn: BusListener = (kind, payload) => {
      void kind;
      hits.push((payload as { scanJobId?: string }).scanJobId ?? '');
    };
    const off = subscribe(fn, ['scan']);
    publish('scan', { scanJobId: 'a' });
    off(); off(); off();
    publish('scan', { scanJobId: 'b' });
    expect(hits).toEqual(['a']);
  });

  it('quarantines a throwing listener without stopping the others', () => {
    const seen: string[] = [];
    const bomb = subscribe(() => {
      seen.push('bomb');
      throw new Error('listener exploded');
    }, ['phase']);
    const offOk = subscribe(() => seen.push('ok'), ['phase']);

    publish('phase', { phaseRunId: 'r1', phase: 'RECON', status: 'RUNNING' });
    publish('phase', { phaseRunId: 'r2', phase: 'RECON', status: 'COMPLETED' });

    // The bomb fired EXACTLY once (first error removed it); the healthy
    // listener keeps receiving.
    expect(seen.filter(s => s === 'bomb')).toHaveLength(1);
    expect(seen.filter(s => s === 'ok')).toHaveLength(2);

    bomb();
    offOk();
  });

  it('listener registry tracks subscribe/off', () => {
    const before = listenerCount();
    const off = subscribe(() => { /* noop */ }, KINDS);
    expect(listenerCount()).toBe(before + 1);
    off();
    expect(listenerCount()).toBe(before);
  });
});

// ─── live-findings ────────────────────────────────────────────────────────────

describe('findingKey', () => {
  it('normalizes whitespace/escapes into a stable key', () => {
    const a = findingKey({ title: 'NTLM  Hash(es) Dumped — krbtgt', severity: 'CRITICAL' });
    const b = findingKey({ title: 'NTLM\tHash(es) Dumped — krbtgt', severity: 'CRITICAL' });
    expect(a).toBe(b);
    expect(a.startsWith('CRITICAL::')).toBe(true);
  });
});

describe('LiveFindingParser', () => {
  it('emits a CRITICAL marker exactly once (dedup by title)', () => {
    const p = new LiveFindingParser();
    const feed = '[CRITICAL] █████ Test critical marker\nplain evidence line\n';
    const first  = p.push(feed);
    const second = p.push(feed);

    expect(first.length).toBeGreaterThanOrEqual(1);
    expect(first[0].severity).toBe('CRITICAL');
    expect(second).toHaveLength(0); // throttled AND deduped
  });

  it('suppresses MEDIUM/LOW/INFO during streaming (they are post-hoc only)', () => {
    const p = new LiveFindingParser();
    const out = p.push('[MEDIUM] ██ Some medium severity marker line\nmore\n');
    expect(out).toHaveLength(0);
  });

  it('throttles re-parses on rapid small chunks but re-parses on byte pressure', () => {
    const p = new LiveFindingParser();
    const one  = p.push('[CRITICAL] █████ First critical marker\n');
    expect(one).toHaveLength(1);

    // Small chunks inside the throttle window emit nothing (dedup would even
    // if parsed, but nothing new is parsed BEFORE the window closes).
    const burst = p.push('[CRITICAL] █████ Second critical marker\n'.repeat(1));
    expect(burst).toHaveLength(0);

    // Byte threshold (4 KiB) forces a parse even within the time window.
    const big = '[HIGH] ████ Bulk high finding line\n' + 'x'.repeat(4096);
    const out = p.push(big);
    expect(out.some(f => f.severity === 'HIGH')).toBe(true);
  });

  it('caps a finding burst at 20 per push', () => {
    const p = new LiveFindingParser();
    const lines = Array.from({ length: 30 }, (_, i) =>
      `[CRITICAL] █████ Unique critical finding number ${i}\n`).join('');
    const out = p.push(lines);
    expect(out.length).toBeLessThanOrEqual(20);
  });
});
