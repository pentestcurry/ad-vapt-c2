/**
 * run-manager.ts
 * ──────────────
 * Detached engine lifecycle for the realtime cockpit.
 *
 * HISTORY THIS REPLACES: the engine process used to live inside the
 * POST /api/execute route's response stream. Closing that request (tab
 * refresh, second tab, navigation hiccup) killed the engine mid-run —
 * PhaseRun.status landed on ABORTED through no fault of the script.
 *
 * THIS MODULE OWNS the spawned ChildProcess instead. Consumers (the execute
 * route and GET /api/phase-runs/[id]/stream) attach as listeners; the run is
 * only reaped when no listener has been attached for GRACE_MS. A quick
 * refresh now transparently resumes; a genuinely abandoned run is still
 * terminated and marked ABORTED, matching the original "reap it explicitly"
 * intent within a bounded window.
 *
 * Output is buffered in memory (bounded) so an attaching consumer can replay
 * the full stream after reconnect. Terminal state is persisted exactly as
 * the old finish() did, plus a `phase` event on the bus for the cockpit.
 *
 * Since Wave 1, the terminal write splits persistence in two (lib/raw-output.ts):
 * the verbatim buffer goes to a 0600 file in the raw store — the operator's
 * forensic copy, exposed only by the reveal route — and the DB keeps a
 * credential-redacted copy (lib/redact.ts), because SQLite at rest must not
 * contain what the engines' own log pipeline carefully refuses to write.
 * ANSI codes are stripped before redaction so an escape sequence can never
 * split a flag from its value and defeat the patterns.
 */

import { spawn, type ChildProcess } from 'child_process';
import prisma from '@/lib/prisma';
import { publish, type FindingEvent } from '@/lib/event-bus';
import { LiveFindingParser } from '@/lib/live-findings';
import { redactText, stripAnsi } from '@/lib/redact';
import { persistRaw } from '@/lib/raw-output';

// ─── Types ───────────────────────────────────────────────────────────────────

/** Events bridged from the managed process to every attached SSE consumer. */
export type RunEvent =
  | { kind: 'pid';     pid: number }
  | { kind: 'stdout';  text: string }
  | { kind: 'stderr';  text: string }
  | { kind: 'finding'; finding: FindingEvent }
  | { kind: 'error';   message: string }
  | { kind: 'exit';    exitCode: number | null; status: TerminalStatus };

export type TerminalStatus = 'COMPLETED' | 'FAILED' | 'ABORTED';

export type RunListener = (ev: RunEvent) => void;

export interface ManagedRun {
  phaseRunId: string;
  scanJobId:  string;
  phase:      string;
  scriptPath: string;
  cliArgs:    string[];

  proc:       ChildProcess;
  pid:        number | null;
  startedAt:  number;

  buffer:      string;
  bufferBytes: number;
  truncated:   boolean;

  listeners: Map<RunListener, true>;
  finder:    LiveFindingParser;

  /** A listener was present at most GRACE_MS ago. */
  lastListenerAt: number;

  /** Set by kill() — close() then settles as ABORTED regardless of code. */
  killRequested: boolean;
  terminatedBy:  'sigterm' | 'sigkill' | null;

  settled: boolean;
}

interface StartParams {
  phaseRunId: string;
  scanJobId:  string;
  phase:      string;
  scriptPath: string;
  cliArgs:    string[];
  pythonBin:  string;
}

// ─── Tunables ────────────────────────────────────────────────────────────────

/** Terminal-status writes wait this long for a listener before reaping. */
export const ZERO_LISTENER_GRACE_MS = 120_000;

/** SIGTERM grace before escalating to SIGKILL. */
export const KILL_ESCALATION_MS = 5_000;

/**
 * In-memory replay ceiling. Beyond this the head of the stream is trimmed;
 * the tail is what an operator is reading anyway. Chosen well above the
 * largest engine dump seen (~search dumps land in the low MBs).
 */
export const MAX_BUFFER_BYTES = 8 * 1024 * 1024;

// ─── Singleton store (hot-reload safe, same pattern as lib/prisma.ts) ───────

const globalForRuns = globalThis as unknown as { __adVaptRuns?: Map<string, ManagedRun> };

const runs: Map<string, ManagedRun> = globalForRuns.__adVaptRuns ?? new Map<string, ManagedRun>();
if (process.env.NODE_ENV !== 'production') globalForRuns.__adVaptRuns = runs;

/** Snapshot for the /api/events bootstrap and cockpit auto-attach. */

// ─── Shared DB status rollup (used by execute + kill + PATCH routes) ────────

export async function refreshScanJobStatus(scanJobId: string): Promise<void> {
  const runsList = await prisma.phaseRun.findMany({
    where:   { scanJobId },
    orderBy: { startedAt: 'desc' },
    select:  { phase: true, status: true },
  });

  // First record wins per phase — runs are ordered newest first.
  const latestByPhase = new Map<string, { phase: string; status: string }>();
  for (const run of runsList) {
    if (!latestByPhase.has(run.phase)) latestByPhase.set(run.phase, run);
  }

  const latestRuns = [...latestByPhase.values()];
  let status = 'PENDING';

  if (latestRuns.length === 0) {
    status = 'PENDING';
  } else if (latestRuns.some(run => run.status === 'RUNNING')) {
    status = 'RUNNING';
  } else if (latestRuns.some(run => run.status === 'PENDING')) {
    status = 'PENDING';
  } else if (latestRuns.some(run => run.status === 'FAILED')) {
    status = 'FAILED';
  } else if (latestRuns.some(run => run.status === 'ABORTED')) {
    status = 'ABORTED';
  } else if (latestRuns.every(run => run.status === 'COMPLETED')) {
    status = 'COMPLETED';
  }

  await prisma.scanJob.update({
    where: { id: scanJobId },
    data:  { status },
  });
}

// ─── Introspection ───────────────────────────────────────────────────────────

export function isActive(phaseRunId: string): boolean {
  return runs.has(phaseRunId);
}

export function get(phaseRunId: string): ManagedRun | undefined {
  return runs.get(phaseRunId);
}

/** Snapshot for the /api/events bootstrap and cockpit auto-attach. */
export function listActive(): Array<{
  phaseRunId: string;
  phase:      string;
  scanJobId:  string;
  pid:        number | null;
  startedAt:  string;
  listeners:  number;
  elapsedMs:  number;
}> {
  return [...runs.values()]
    .sort((a, b) => a.startedAt - b.startedAt)
    .map(m => ({
      phaseRunId: m.phaseRunId,
      phase:      m.phase,
      scanJobId:  m.scanJobId,
      pid:        m.pid,
      startedAt:  new Date(m.startedAt).toISOString(),
      listeners:  m.listeners.size,
      elapsedMs:  Date.now() - m.startedAt,
    }));
}

// ─── Listener bookkeeping ───────────────────────────────────────────────────

const graceTimers = new Map<string, NodeJS.Timeout>();

export function addListener(m: ManagedRun, fn: RunListener): void {
  m.listeners.set(fn, true);
  m.lastListenerAt = Date.now();
  const t = graceTimers.get(m.phaseRunId);
  if (t) { clearTimeout(t); graceTimers.delete(m.phaseRunId); }
}

export function removeListener(m: ManagedRun, fn: RunListener): void {
  m.listeners.delete(fn);
  if (m.listeners.size === 0 && !m.settled) scheduleReap(m);
}

/**
 * When the last consumer detaches (tab closed, page navigated away from the
 * launcher), wait ZERO_LISTENER_GRACE_MS before killing the engine. This is
 * what makes refresh/navigation not destroy a long recon: a fresh tab
 * attaches again via GET /api/phase-runs/[id]/stream, which cancels the reap.
 */
function scheduleReap(m: ManagedRun): void {
  if (graceTimers.has(m.phaseRunId)) return;
  const t = setTimeout(() => {
    graceTimers.delete(m.phaseRunId);
    if (m.settled) return;
    if (m.listeners.size > 0 || Date.now() - m.lastListenerAt < ZERO_LISTENER_GRACE_MS - 500) return;
    console.warn(`[run ${m.phaseRunId}] no listeners for ${ZERO_LISTENER_GRACE_MS / 1000}s — reaping`);
    m.killRequested = true;
    terminate(m, 'sigterm');
  }, ZERO_LISTENER_GRACE_MS);
  t.unref?.();
}

// ─── Broadcast ───────────────────────────────────────────────────────────────

function broadcast(m: ManagedRun, ev: RunEvent): void {
  for (const fn of [...m.listeners.keys()]) {
    try { fn(ev); } catch { /* consumer enclosure removed itself */ }
  }
}

// ─── Start ───────────────────────────────────────────────────────────────────

/**
 * Spawn the engine and adopt it. The caller has already validated the script
 * against the engine allowlist and confirmed the PhaseRun row exists.
 */
export async function start(params: StartParams): Promise<ManagedRun> {
  // Mark run as RUNNING + make the cockpit aware.
  await prisma.phaseRun.update({
    where: { id: params.phaseRunId },
    data:  { status: 'RUNNING', startedAt: new Date() },
  });
  await refreshScanJobStatus(params.scanJobId);

  // PYTHONUNBUFFERED=1 is critical — without it Python buffers stdout and the
  // live stream shows nothing until the process exits.
  const proc = spawn(params.pythonBin, [params.scriptPath, ...params.cliArgs], {
    env:   { ...process.env, PYTHONUNBUFFERED: '1' } as NodeJS.ProcessEnv,
    stdio: ['ignore', 'pipe', 'pipe'], // engines never read stdin
  });

  const m: ManagedRun = {
    phaseRunId: params.phaseRunId,
    scanJobId:  params.scanJobId,
    phase:      params.phase,
    scriptPath: params.scriptPath,
    cliArgs:    params.cliArgs,
    proc,
    pid:         proc.pid ?? null,
    startedAt:   Date.now(),
    buffer:      '',
    bufferBytes: 0,
    truncated:   false,
    listeners:   new Map(),
    finder:      new LiveFindingParser(),
    lastListenerAt: Date.now(),
    killRequested:  false,
    terminatedBy:   null,
    settled:        false,
  };
  runs.set(m.phaseRunId, m);

  await prisma.phaseRun.update({
    where: { id: m.phaseRunId },
    data:  { pid: m.pid },
  });

  // The bus event (not the broadcast below) is how the cockpit learns a run
  // started. The `pid` RunEvent is NOT broadcast here at spawn: no consumer is
  // attached yet — bridge routes read `m.pid` directly when they create their
  // stream, which is reliable regardless of spawn timing.
  publish('phase', {
    phaseRunId: m.phaseRunId,
    phase:      m.phase,
    status:     'RUNNING',
    startedAt:  new Date(m.startedAt).toISOString(),
    scanJobId:  m.scanJobId,
  });

  // ── stdout ──────────────────────────────────────────────────────────────
  m.proc.stdout?.on('data', (chunk: Buffer) => {
    const text = chunk.toString('utf-8');
    append(m, text, 'stdout');
  });

  // ── stderr ──────────────────────────────────────────────────────────────
  m.proc.stderr?.on('data', (chunk: Buffer) => {
    const text = chunk.toString('utf-8');
    append(m, text, 'stderr');
  });

  // ── process error (e.g. binary not found) ───────────────────────────────
  m.proc.on('error', (err: Error) => {
    append(m, `\n[spawn error] ${err.message}\n`, 'stdout');
    broadcast(m, { kind: 'error', message: err.message });
    void finish(m, 'FAILED', null);
  });

  // ── process exit ────────────────────────────────────────────────────────
  m.proc.on('close', (exitCode: number | null) => {
    const status: TerminalStatus = m.killRequested
      ? 'ABORTED'
      : exitCode === 0 ? 'COMPLETED' : 'FAILED';
    void finish(m, status, exitCode);
  });

  return m;
}

// ─── Output handling ────────────────────────────────────────────────────────

function append(m: ManagedRun, text: string, stream: 'stdout' | 'stderr'): void {
  m.buffer += text;
  m.bufferBytes += Buffer.byteLength(text, 'utf8');

  const ev: RunEvent =
    stream === 'stdout'
      ? { kind: 'stdout', text }
      : { kind: 'stderr', text };
  broadcast(m, ev);

  // Streaming findings: throttled, deduped, CRITICAL/HIGH only.
  try {
    for (const finding of m.finder.push(text)) {
      const evb: FindingEvent = {
        phaseRunId:     m.phaseRunId,
        phase:          m.phase,
        ...finding,
      };
      broadcast(m, { kind: 'finding', finding: evb });
      publish('finding', evb);
    }
  } catch (err) {
    // The parser must never take the stdout pump down with it.
    console.error(`[run ${m.phaseRunId}] live parser error`, err);
  }

  // Trim from the front once over the ceiling.
  if (m.bufferBytes > MAX_BUFFER_BYTES) {
    m.buffer = m.buffer.slice(-Math.floor(MAX_BUFFER_BYTES / 2));
    m.bufferBytes = Buffer.byteLength(m.buffer, 'utf8');
    m.truncated = true;
  }
}

// ─── Terminate / finish ─────────────────────────────────────────────────────

/**
 * Kill an in-flight run now. SIGTERM, escalation to SIGKILL after
 * KILL_ESCALATION_MS. The close handler settles the run as ABORTED.
 */
export function terminate(m: ManagedRun, mode: 'sigterm' | 'sigkill'): void {
  if (m.settled) return;
  m.terminatedBy = mode;
  try {
    if (mode === 'sigterm') m.proc.kill('SIGTERM');
    else                    m.proc.kill('SIGKILL');
  } catch { /* already gone */ }
  if (mode === 'sigterm') {
    const t = setTimeout(() => {
      try { m.proc.kill('SIGKILL'); } catch { /* already gone */ }
    }, KILL_ESCALATION_MS);
    t.unref?.();
  }
}

/** Public kill entrypoint used by the kill route. */
export function kill(phaseRunId: string): ManagedRun | undefined {
  const m = runs.get(phaseRunId);
  if (!m) return undefined;
  if (m.settled) return m;
  m.killRequested = true;
  terminate(m, 'sigterm');
  return m;
}

/**
 * The single terminal path for a managed run: persist DB state, broadcast
 * exit to attached consumers, publish to the bus, and drop the run from the
 * active map. Idempotent — 'error' and 'close' both arrive on spawn failure,
 * and listeners may have already been removed by a restarting module graph.
 */
async function finish(m: ManagedRun, status: TerminalStatus, exitCode: number | null): Promise<void> {
  if (m.settled) return;
  m.settled = true;

  const t = graceTimers.get(m.phaseRunId);
  if (t) { clearTimeout(t); graceTimers.delete(m.phaseRunId); }

  runs.delete(m.phaseRunId);

  try {
    // Wave 1 split persistence: verbatim buffer → 0600 file (reveal copy),
    // redacted text → DB. persistRaw is fail-open (null on failure); when it
    // can't take the bytes, the DB still gets its redacted copy — the reveal
    // route then falls back to it for this run.
    const rawFile = await persistRaw(m.phaseRunId, m.buffer);
    if (rawFile) {
      console.log(`[run ${m.phaseRunId}] verbatim output stored at ${rawFile}`);
    } else if (m.buffer.length > 0) {
      console.warn(`[run ${m.phaseRunId}] raw store unavailable — DB copy redacted, no verbatim file`);
    }
    await prisma.phaseRun.update({
      where: { id: m.phaseRunId },
      data:  {
        status,
        exitCode,
        completedAt: new Date(),
        rawOutput:   redactText(stripAnsi(m.buffer)),
        // List-payload metadata (GET /api/phase-runs is metadata-only): size
        // of the verbatim capture, so cards can render "Nkb output" without
        // the client ever receiving the body.
        outputBytes: m.bufferBytes,
        pid:         null,
      },
    });
    await refreshScanJobStatus(m.scanJobId);
  } catch (err) {
    console.error(`[run ${m.phaseRunId}] failed to persist terminal state`, err);
  }

  broadcast(m, { kind: 'exit', exitCode: exitCode ?? -1, status });
  publish('phase', {
    phaseRunId: m.phaseRunId,
    phase:      m.phase,
    status,
    exitCode,
    scanJobId:  m.scanJobId,
  });
}
