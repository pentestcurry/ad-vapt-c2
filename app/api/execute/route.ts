/**
 * POST /api/execute
 * ─────────────────
 * Python Execution Bridge via Server-Sent Events.
 *
 * Accepts:  { phaseRunId, scriptPath, cliArgs[] }
 *           `pythonBin` is still accepted from the client for compatibility but
 *           is IGNORED — the interpreter always comes from Settings.pythonBin.
 * Returns:  SSE stream of stdout/stderr/finding/system events
 *
 * SSE event types:
 *   incoming → { phaseRunId }  …the call attached to an already-running run
 *   replay   → { text, truncated }
 *   pid      → { pid: number }
 *   stdout   → { text: string }
 *   stderr   → { text: string }
 *   finding  → { finding: FindingEvent }   live CRITICAL/HIGH findings
 *   exit     → { exitCode: number, status: 'COMPLETED'|'FAILED'|'ABORTED' }
 *   error    → { message: string }
 *
 * LIFECYCLE (changed in Wave 2): the engine is owned by lib/run-manager.ts,
 * not by this response. Closing this request no longer kills the process —
 * it detaches, and the run is only reaped if nothing attaches for the grace
 * window. Refreshing the mid-run page therefore resuming transparently via
 * GET /api/phase-runs/[id]/stream, and DASHBOARD-KILL is explicit: POST
 * /api/phase-runs/[id]/kill.
 *
 * Side effects: updates PhaseRun.status, .startedAt, .pid, .exitCode,
 * .completedAt, .rawOutput; derives ScanJob.status.
 */

import path from 'path';
import { NextRequest } from 'next/server';
import prisma from '@/lib/prisma';
import { getSettings } from '@/lib/settings';
import { bridgeRunToResponse } from '@/lib/run-stream';
import {
  get as getRun,
  start as startRun,
} from '@/lib/run-manager';
import { assertSession } from '@/lib/auth';

// Force Node.js runtime — child_process is unavailable in Edge Runtime
export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

/**
 * This route has no authentication by design (see README — Known Risks), so the
 * script to run is pinned to the three engines this dashboard exists to drive.
 * Anything else — `/bin/sh`, `../../`, an arbitrary absolute path — is rejected
 * before a process is ever created.
 */
const ALLOWED_ENGINES = new Set([
  'recon.py',
  'phase2a_initial_exploitation.py',
  'phase2b_post_exploitation.py',
]);

const MAX_CLI_ARGS     = 64;
const MAX_CLI_ARG_LEN  = 4096;

interface ExecuteBody {
  phaseRunId: string;
  scriptPath: string;
  cliArgs:    string[];
  pythonBin?: string;
}

export async function POST(req: NextRequest) {
  const deny = await assertSession(req);
  if (deny) return deny;
  let body: ExecuteBody;
  try {
    body = (await req.json()) as ExecuteBody;
  } catch {
    return new Response('Invalid JSON body', { status: 400 });
  }

  const { phaseRunId, scriptPath, cliArgs } = body;

  if (!phaseRunId || typeof phaseRunId !== 'string') {
    return new Response('phaseRunId is required', { status: 400 });
  }
  if (typeof scriptPath !== 'string' || !scriptPath) {
    return new Response('scriptPath is required', { status: 400 });
  }

  // ── Validate the target before touching settings or the database ──────────
  if (!Array.isArray(cliArgs) || cliArgs.length > MAX_CLI_ARGS
      || !cliArgs.every(a => typeof a === 'string' && a.length <= MAX_CLI_ARG_LEN)) {
    return new Response(
      `cliArgs must be an array of at most ${MAX_CLI_ARGS} strings, each under ${MAX_CLI_ARG_LEN} chars`,
      { status: 400 },
    );
  }

  let settings;
  try {
    settings = await getSettings();
  } catch (err) {
    console.error('[execute] failed to load settings', err);
    return new Response('Failed to load settings', { status: 500 });
  }

  const scriptsDir      = path.resolve(settings.scriptsDir);
  const resolvedScript  = path.resolve(scriptsDir, scriptPath);

  if (path.dirname(resolvedScript) !== scriptsDir || !ALLOWED_ENGINES.has(path.basename(resolvedScript))) {
    console.warn(`[execute] rejected scriptPath: ${scriptPath}`);
    return new Response(
      `scriptPath must be one of ${[...ALLOWED_ENGINES].join(', ')} inside ${scriptsDir}`,
      { status: 400 },
    );
  }

  // The interpreter comes from Settings, never from the request body — the
  // client only ever echoed it back from GET /api/phase-runs.
  const pythonBin = settings.pythonBin || 'python3';

  // Verify phaseRun exists before starting
  let phaseRun: { id: string; scanJobId: string; phase: string };
  try {
    phaseRun = await prisma.phaseRun.findUniqueOrThrow({
      where:  { id: phaseRunId },
      select: { id: true, scanJobId: true, phase: true },
    });
  } catch {
    return new Response(`PhaseRun ${phaseRunId} not found`, { status: 404 });
  }

  // ── Attach mode ────────────────────────────────────────────────────────────
  // A run managed server-side is already executing: relaunching would spawn a
  // second process writing the same output dir. Bridge the live process
  // instead (identical stream shape, plus `replay`). This also makes a POST
  // retry idempotent after a network blip.
  const existing = getRun(phaseRunId);
  if (existing && !existing.settled) {
    console.log(`[execute] ${phaseRunId} already running — attaching`);
    return bridgeRunToResponse(req, existing, { replay: true, attached: true });
  }

  // ── Launch mode ────────────────────────────────────────────────────────────
  // (If the run had settled, it is no longer in the manager's map — finish()
  // removes it — so reaching here always means a genuine (re)start.)
  try {
    const m = await startRun({
      phaseRunId,
      scanJobId:  phaseRun.scanJobId,
      phase:      phaseRun.phase,
      scriptPath,
      cliArgs,
      pythonBin,
    });
    // Replay unconditionally: bytes emitted between start() and this bridge
    // attach would otherwise vanish from the launcher's view. Empty buffer →
    // the frame is skipped; non-empty → nothing is lost.
    return bridgeRunToResponse(req, m, { replay: true });
  } catch (err) {
    console.error(`[execute ${phaseRunId}] spawn failed`, err);
    return new Response(`Failed to start engine: ${(err as Error).message}`, { status: 500 });
  }
}
