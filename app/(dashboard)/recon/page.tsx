'use client';

import React, { Suspense, useCallback, useEffect, useState } from 'react';
import { useSearchParams } from 'next/navigation';
import { Brain, Eye, Play, RefreshCw, Square } from 'lucide-react';
import { TerminalOutput } from '@/components/terminal-output';
import { AiReport } from '@/components/ai-report';
import { ParsedOutputView } from '@/components/parsed-output-view';
import { EngagementPicker } from '@/components/engagement-picker';
import { InterfacePicker } from '@/components/interface-picker';
import { useShell } from '@/contexts/shell-context';
import { useEngagement } from '@/contexts/engagement-context';
import { useUI } from '@/contexts/ui-context';
import { RawOutputReveal } from '@/components/raw-output-reveal';
import { useRealtimeSubscribe } from '@/contexts/realtime-context';
import type { AiReviewData, PhaseRunData } from '@/lib/types';
import { cn } from '@/lib/utils';

type PhaseRun = PhaseRunData;

const SKIP_OPTS = [
  { id: 'snmp',     label: 'SNMP' },
  { id: 'web',      label: 'Web' },
  { id: 'coercion', label: 'Coercion' },
  { id: 'kerberos', label: 'Kerberos' },
  { id: 'adcs',     label: 'ADCS' },
  { id: 'smb',      label: 'SMB' },
  { id: 'ipv6',     label: 'IPv6' },
] as const;

function ReconPage() {
  const params = useSearchParams();
  const { startExecution, status: shellStatus } = useShell();
  const { activeScanJobId, setActiveScanJobId, analysingPhaseRunId, setAnalysingPhaseRunId } = useEngagement();
  const { addToast } = useUI();

  const [scanJobId,  setScanJobId]  = useState(params.get('scanJobId') || activeScanJobId || '');
  const [subnet,     setSubnet]     = useState('');
  const [iface,      setIface]      = useState('');
  const [opsec,      setOpsec]      = useState<'noisy'|'normal'|'stealth'>('noisy');
  const [resumeDir,  setResumeDir]  = useState('');
  const [verbose,    setVerbose]    = useState(false);
  const [skipped,    setSkipped]    = useState<Set<string>>(new Set());
  const [recentRun,  setRecentRun]  = useState<PhaseRun | null>(null);
  // Raw output body for the run on screen — list payloads are metadata-only
  // (rawOutput can be MBs per run), so the body is fetched lazily below.
  const [recentRunBody, setRecentRunBody] = useState('');
  const [settings,   setSettings]   = useState<{ scriptsDir: string; pythonBin: string; outputBaseDir?: string | null } | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [tab,           setTab]           = useState<'config' | 'report' | 'history'>('config');
  const [outputView,    setOutputView]    = useState<'data' | 'terminal'>('data');
  const [reportFull,    setReportFull]    = useState(false);
  const [rawExpanded,   setRawExpanded]   = useState(false);
  const [outputPath,    setOutputPath]    = useState('');
  const [pathOutput,    setPathOutput]    = useState<string | null>(null);
  const [pathLoading,   setPathLoading]   = useState(false);
  const [reportSource,  setReportSource]  = useState<'engagement' | 'path'>('engagement');

  // analysing = true if this run is being analysed (persists across navigation)
  const analysing = !!(recentRun?.id && analysingPhaseRunId === recentRun.id);

  useEffect(() => { fetch('/api/settings').then(r => r.json()).then(setSettings); }, []);

  const loadRecentRun = useCallback(async () => {
    if (!scanJobId) return;
    const res  = await fetch(`/api/phase-runs?scanJobId=${scanJobId}`);
    const runs = (await res.json()) as PhaseRun[];
    const match = runs.filter(r => r.phase === 'RECON')[0] ?? null;
    setRecentRun(match);
    // If the review already landed while we were away, clear the analysing
    // flag here (the old 10 s poll used to be what cleared it).
    if (match?.aiReview && analysingPhaseRunId === match.id) setAnalysingPhaseRunId(null);
  }, [scanJobId, analysingPhaseRunId, setAnalysingPhaseRunId]);

  useEffect(() => { void loadRecentRun(); }, [loadRecentRun]);

  // Realtime cockpit: /api/analyze publishes when the AiReview row is
  // persisted, and run status changes arrive as they happen — no more 10 s
  // "analysis is slow" polling loop.
  useRealtimeSubscribe('analyze', (p) => {
    if (p.phaseRunId !== recentRun?.id) return;
    setAnalysingPhaseRunId(null);
    void loadRecentRun().then(() => {
      addToast({ title: 'AI analysis complete', variant: 'success' });
    });
  }, [recentRun?.id, loadRecentRun, addToast]);

  // Terminal status for this phase refreshes the history/report tab live.
  useRealtimeSubscribe('phase', (p) => {
    if (p.phase !== 'RECON') return;
    if (p.status === 'RUNNING' || p.status === 'PENDING') return;
    void loadRecentRun();
  }, [loadRecentRun]);

  // Lazy body fetch: the list endpoint is metadata-only now. Only once the
  // run reached a terminal state and actually captured output — while
  // RUNNING the drawer is the live view and the DB row is still empty.
  const runId     = recentRun?.id;
  const runStatus = recentRun?.status;
  const runBytes  = recentRun?.outputBytes ?? 0;

  useEffect(() => {
    if (!runId || runStatus === 'RUNNING' || runStatus === 'PENDING' || runBytes <= 0) {
      setRecentRunBody('');
      return;
    }
    let cancelled = false;
    (async () => {
      try {
        const res = await fetch(`/api/phase-runs/${runId}`);
        if (!res.ok) return;
        const full = await res.json() as PhaseRun;
        if (!cancelled) setRecentRunBody(full.rawOutput ?? '');
      } catch { /* keep empty — the section falls back to its no-output state */ }
    })();
    return () => { cancelled = true; };
  }, [runId, runStatus, runBytes]);

  function buildArgs() {
    const a: string[] = [];
    if (subnet.trim())   a.push(subnet.trim());
    if (opsec !== 'noisy') { a.push('--opsec'); a.push(opsec); }
    if (iface.trim())    { a.push('--iface'); a.push(iface.trim()); }
    if (resumeDir.trim()) { a.push('--resume'); a.push(resumeDir.trim()); }
    if (skipped.size)    { a.push('--skip'); a.push(...Array.from(skipped)); }
    if (verbose)          a.push('-v');
    // Point recon at the configured recon-output base (Settings page) instead
    // of the engine's own compiled-in default — filesystem browsing in Bloodhound
    // and the AI analyzer rely on results existing where the operator set them.
    const base = settings?.outputBaseDir?.trim();
    if (base) { a.push('--output-dir'); a.push(base); }
    // recon's two input() prompts (subnet select / manual entry) would block
    // forever here: the dashboard spawns it with piped stdin and nothing ever
    // writes to it, so the run hangs until the request times out. With this
    // flag it takes the auto-detected default and exits with a clear error if
    // there is nothing to fall back on.
    a.push('--non-interactive');
    return a;
  }

  async function handleRun(e: React.FormEvent) {
    e.preventDefault();
    if (!scanJobId) { addToast({ title: 'Select an engagement first', variant: 'destructive' }); return; }
    if (!settings)  { addToast({ title: 'Settings not loaded', variant: 'destructive' }); return; }
    if (submitting) return;
    setSubmitting(true);
    try {
      const cliArgs    = buildArgs();
      const scriptPath = `${settings.scriptsDir}/recon.py`;
      const prRes      = await fetch('/api/phase-runs', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scanJobId, phase: 'RECON', scriptPath, cliArgs }),
      });
      if (!prRes.ok) {
        const errBody = await prRes.text();
        let errMsg = errBody;
        try { errMsg = (JSON.parse(errBody) as { error?: string }).error ?? errBody; } catch { /* keep raw */ }
        throw new Error(errMsg);
      }
      const { run, pythonBin } = await prRes.json() as { run: PhaseRun; pythonBin: string };
      setRecentRun(run);
      startExecution({ phaseRunId: run.id, scriptPath, cliArgs, pythonBin, label: `Recon · ${subnet || 'auto'}` });
    } catch (err: unknown) {
      addToast({ title: 'Launch failed', description: (err as Error).message, variant: 'destructive' });
    } finally {
      setSubmitting(false);
    }
  }

  async function handleAnalyse() {
    if (!recentRun?.id) {
      addToast({ title: 'No phase run found', description: 'Run the Recon script first from the Config tab, then come back to analyse.', variant: 'destructive' });
      return;
    }
    setAnalysingPhaseRunId(recentRun.id);
    try {
      // If path mode, send the loaded raw output directly so AI uses that content
      const body: Record<string, string> = { phaseRunId: recentRun.id };
      if (reportSource === 'path' && pathOutput) {
        body.rawOutput = pathOutput;
        body.phase = 'RECON';
      }
      const res = await fetch('/api/analyze', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      const resData = await res.json();
      if (!res.ok) throw new Error(JSON.stringify(resData));
      setRecentRun(prev => prev ? { ...prev, aiReview: resData as AiReviewData } : prev);
      setAnalysingPhaseRunId(null);
      addToast({ title: 'Analysis complete', variant: 'success' });
    } catch (err: unknown) {
      setAnalysingPhaseRunId(null);
      const msg = (err as Error).message;
      console.error('[recon] analyse error:', msg);
      addToast({ title: 'Analysis failed', description: msg.slice(0, 200), variant: 'destructive' });
    }
  }

  const isRunning = shellStatus === 'streaming' || shellStatus === 'connecting';

  async function loadOutputFromPath() {
    if (!outputPath.trim()) return;
    setPathLoading(true);
    try {
      const res = await fetch('/api/filesystem', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ path: outputPath.trim() }),
      });
      if (!res.ok) throw new Error(await res.text());
      const data = await res.json() as { content: string };
      setPathOutput(data.content);
    } catch (err: unknown) {
      addToast({ title: 'Failed to load path', description: (err as Error).message, variant: 'destructive' });
    } finally {
      setPathLoading(false);
    }
  }

  // Active raw output: from engagement run (lazy-fetched body) or loaded from path
  const activeRawOutput = reportSource === 'path' ? (pathOutput ?? '') : recentRunBody;

  return (
    <div className="p-6">
      <div className="page-shell space-y-6">
      {/* ── Header ── */}
      <div className="flex items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <div className="h-8 w-8 border border-arc-700 bg-arc-900/20 flex items-center justify-center">
            <Eye className="h-4 w-4 text-arc-400" />
          </div>
          <div>
            <h1 className="text-base font-semibold text-ink">Phase 1 — Recon</h1>
            <p className="text-2xs font-mono text-ghost">recon.py v6.10 · host discovery · domain enum</p>
          </div>
        </div>
        {recentRun && (
          <span className={cn('chip', {
            COMPLETED: 'chip-green', RUNNING: 'chip-yellow animate-pulse-slow',
            FAILED: 'chip-red', PENDING: '',
          }[recentRun.status] ?? '')}>
            {recentRun.status}
          </span>
        )}
      </div>

      {/* ── Tabs ── */}
      <div className="flex gap-2">
        {(['config', 'report'] as const).map(t => (
          <button
            key={t}
            onClick={() => setTab(t as typeof tab)}
            className={cn(
              'tab-pill',
              tab === t ? 'tab-pill-active' : 'hover:text-mist',
            )}
          >
            {t}
          </button>
        ))}
      </div>

      {/* ── Config tab ── */}
      {tab === 'config' && (
        <form onSubmit={handleRun} className="space-y-5">
          {/* Engagement */}
          <EngagementPicker value={scanJobId} onChange={id => { setScanJobId(id); setActiveScanJobId(id); }} />

          {/* Target */}
          <div className="section-card space-y-4">
            <p className="section-head">Target</p>
            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1">
                <span className="text-2xs font-mono text-ghost">subnet (positional)</span>
                <div className="cmd-input-wrap">
                  <span className="cmd-prefix">$</span>
                  <input className="cmd-input" placeholder="192.168.1.0/24  (blank = auto-detect)"
                    value={subnet} onChange={e => setSubnet(e.target.value)} />
                </div>
              </div>
              <InterfacePicker value={iface} onChange={setIface} />
            </div>
          </div>

          {/* OpSec */}
          <div className="section-card space-y-3">
            <p className="section-head">OpSec Profile (--opsec)</p>
            <div className="flex gap-2">
              {(['noisy', 'normal', 'stealth'] as const).map(o => (
                <button
                  key={o}
                  type="button"
                  onClick={() => setOpsec(o)}
                  className={cn(
                    'px-4 py-1.5 text-xs font-mono border transition-colors',
                    opsec === o
                      ? 'border-arc-600 bg-arc-900/30 text-arc-300'
                      : 'border-wire text-ghost hover:border-fence hover:text-mist',
                  )}
                >
                  {o}
                </button>
              ))}
            </div>
          </div>

          {/* Skip */}
          <div className="section-card space-y-3">
            <p className="section-head">Skip Steps (--skip)</p>
            <div className="flex flex-wrap gap-2">
              {SKIP_OPTS.map(({ id, label }) => {
                const on = skipped.has(id);
                return (
                  <button
                    key={id}
                    type="button"
                    onClick={() => setSkipped(prev => { const n = new Set(prev); on ? n.delete(id) : n.add(id); return n; })}
                    className={cn(
                      'px-3 py-1 text-2xs font-mono border transition-colors',
                      on ? 'border-signal-yellow/50 bg-signal-yellow/5 text-signal-yellow'
                         : 'border-wire text-ghost hover:text-mist',
                    )}
                  >
                    {on ? '✕ ' : ''}{label}
                  </button>
                );
              })}
              <button
                type="button"
                onClick={() => setVerbose(v => !v)}
                className={cn(
                  'px-3 py-1 text-2xs font-mono border transition-colors',
                  verbose ? 'border-arc-700 bg-arc-900/20 text-arc-400' : 'border-wire text-ghost hover:text-mist',
                )}
              >
                {verbose ? '✓ ' : ''}-v verbose
              </button>
            </div>
          </div>

          {/* Resume */}
          <div className="section-card space-y-2">
            <span className="text-2xs font-mono text-ghost">--resume (optional)</span>
            <div className="cmd-input-wrap">
              <span className="cmd-prefix">dir</span>
              <input className="cmd-input" placeholder="./recon_output/prev_run/"
                value={resumeDir} onChange={e => setResumeDir(e.target.value)} />
            </div>
          </div>

          {/* Command preview */}
          <div className="section-card">
            <p className="text-2xs font-mono text-ghost mb-1">// command preview</p>
            <code className="text-xs font-mono text-arc-300 break-all">
              <span className="text-mist">$</span> python3 recon.py {buildArgs().join(' ') || '<auto>'}
            </code>
          </div>

          <button
            type="submit"
            disabled={submitting || isRunning}
            className={cn(
              'w-full disabled:opacity-50',
              isRunning
                ? 'soft-button cursor-not-allowed'
                : 'primary-button',
            )}
          >
            {isRunning
              ? <><Square className="h-4 w-4" /> Running — check shell below</>
              : <><Play className="h-4 w-4" /> Launch Recon</>}
          </button>
        </form>
      )}

      {/* ── Report tab — unified: metadata + raw + parsed + AI ── */}
      {tab === 'report' && (
        <div className={cn('space-y-0', reportFull && 'fixed inset-0 z-[60] bg-void overflow-y-auto')}>

          {/* Toolbar */}
          <div className="flex items-center justify-between gap-3 px-0 pb-4 flex-wrap">
            <div className="flex items-center gap-1 border border-wire">
              {(['engagement', 'path'] as const).map(src => (
                <button
                  key={src}
                  onClick={() => setReportSource(src)}
                  className={cn(
                    'px-3 py-1.5 text-2xs font-mono uppercase tracking-wider transition-colors',
                    reportSource === src
                      ? 'bg-arc-900/40 text-arc-300'
                      : 'text-ghost hover:text-mist',
                    'border-r border-wire last:border-r-0',
                  )}
                >
                  {src === 'engagement' ? '⊕ Engagement Run' : '⊞ Load from Path'}
                </button>
              ))}
            </div>
            <button
              onClick={() => setReportFull(v => !v)}
              className="flex items-center gap-1.5 px-3 py-1.5 text-2xs font-mono border border-wire text-ghost hover:text-ink transition-colors"
            >
              {reportFull ? '⊡ Exit Full Screen' : '⊞ Full Screen'}
            </button>
          </div>

          {/* ── Path input ── */}
          {reportSource === 'path' && (
            <div className="space-y-2 pb-4">
              <p className="section-head">Recon Output Path</p>
              <div className="flex gap-2">
                <div className="cmd-input-wrap flex-1">
                  <span className="cmd-prefix">dir</span>
                  <input
                    className="cmd-input"
                    placeholder="./recon_output/run_20260420/  or  /abs/path/output.txt"
                    value={outputPath}
                    onChange={e => setOutputPath(e.target.value)}
                    onKeyDown={e => e.key === 'Enter' && loadOutputFromPath()}
                  />
                </div>
                <button
                  onClick={loadOutputFromPath}
                  disabled={pathLoading || !outputPath.trim()}
                  className="px-4 py-1.5 text-xs font-mono border border-arc-700 text-arc-300 hover:bg-arc-400/10 transition-colors disabled:opacity-40"
                >
                  {pathLoading ? 'Loading…' : 'Load'}
                </button>
              </div>
              {pathOutput && (
                <p className="text-2xs font-mono text-signal-green">
                  ✓ Loaded {Math.round(pathOutput.length / 1024)}kb — ready to parse &amp; analyse
                </p>
              )}
            </div>
          )}

          {/* ── Run metadata (engagement mode only) ── */}
          {reportSource === 'engagement' && recentRun && (
            <div className="panel p-4 space-y-1 font-mono text-xs mb-4">
              <p className="text-2xs text-arc-400 uppercase tracking-wider mb-2">// Last Run</p>
              <div className="grid grid-cols-2 gap-x-6 gap-y-0.5">
                <p><span className="text-ghost w-24 inline-block">id:</span><span className="text-mist">{recentRun.id}</span></p>
                <p><span className="text-ghost w-24 inline-block">status:</span>
                  <span className={recentRun.status === 'COMPLETED' ? 'text-arc-400' : recentRun.status === 'FAILED' ? 'text-signal-red' : 'text-signal-yellow'}>
                    {recentRun.status}
                  </span>
                </p>
                <p><span className="text-ghost w-24 inline-block">started:</span><span className="text-mist">{new Date(recentRun.startedAt).toLocaleString()}</span></p>
                {recentRun.completedAt && (
                  <p><span className="text-ghost w-24 inline-block">completed:</span><span className="text-mist">{new Date(recentRun.completedAt).toLocaleString()}</span></p>
                )}
                {recentRun.exitCode !== null && (
                  <p><span className="text-ghost w-24 inline-block">exit code:</span>
                    <span className={recentRun.exitCode === 0 ? 'text-signal-green' : 'text-signal-red'}>{recentRun.exitCode}</span>
                  </p>
                )}
                <p><span className="text-ghost w-24 inline-block">args:</span><span className="text-arc-300">{recentRun.cliArgs.join(' ')}</span></p>
              </div>
              <button onClick={loadRecentRun} className="flex items-center gap-1.5 text-2xs text-ghost hover:text-arc-400 transition-colors mt-2">
                <RefreshCw className="h-3 w-3" /> Refresh
              </button>
            </div>
          )}

          {/* ── No data state ── */}
          {!activeRawOutput && (
            <div className="panel-flat py-10 text-center">
              <p className="text-xs text-ghost font-mono">
                {reportSource === 'engagement'
                  ? 'No output yet — run the Recon script first, then come back here.'
                  : 'Enter a recon_output path above and click Load.'}
              </p>
            </div>
          )}

          {activeRawOutput && (
            <div className="space-y-6">

              {/* ── Section 1: Raw Terminal Output ── */}
              <div className="space-y-2">
                <div className="flex items-center gap-3 border-b border-wire pb-2">
                  <span className="text-2xs font-mono uppercase tracking-wider text-arc-400">① Raw Terminal</span>
                  <span className="text-2xs font-mono text-ghost">DB copy is redacted · {Math.round(activeRawOutput.length / 1024)}kb captured</span>
                  <button
                    onClick={() => setRawExpanded(v => !v)}
                    className="ml-auto text-2xs font-mono text-ghost hover:text-mist transition-colors"
                  >
                    {rawExpanded ? '▲ Collapse' : '▼ Expand'}
                  </button>
                </div>
                <RawOutputReveal phaseRunId={recentRun?.id} maxHeight="60vh" />
                {rawExpanded && <TerminalOutput output={activeRawOutput} maxHeight="400px" />}
                {!rawExpanded && (
                  <div
                    className="bg-abyss border border-wire px-4 py-2 font-mono text-2xs text-ghost cursor-pointer hover:text-mist transition-colors"
                    onClick={() => setRawExpanded(true)}
                  >
                    {activeRawOutput.split('\n').slice(0, 3).map((l, i) => (
                      <div key={i} className="truncate">{l || ' '}</div>
                    ))}
                    <div className="text-ghost/50 mt-1">… click to expand full terminal output</div>
                  </div>
                )}
              </div>

              {/* ── Section 2: Parsed Intelligence ── */}
              <div className="space-y-2">
                <div className="flex items-center gap-3 border-b border-wire pb-2">
                  <span className="text-2xs font-mono uppercase tracking-wider text-arc-400">② Parsed Intelligence</span>
                  <span className="text-2xs font-mono text-ghost">extracted from raw output · no AI needed</span>
                </div>
                <ParsedOutputView rawOutput={activeRawOutput} phase="RECON" />
              </div>

              {/* ── Section 3: AI Analysis ── */}
              <div className="space-y-2">
                <div className="flex items-center gap-3 border-b border-wire pb-2">
                  <span className="text-2xs font-mono uppercase tracking-wider text-arc-400">③ AI Analysis</span>
                  <span className="text-2xs font-mono text-ghost">Ollama · uses raw output + parsed findings as context</span>
                </div>
                <AiReport
                  review={reportSource === 'engagement' ? (recentRun?.aiReview ?? null) : null}
                  phaseRunId={recentRun?.id ?? ''}
                  isAnalysing={analysing}
                  onRequestAnalysis={handleAnalyse}
                  phaseName="RECON"
                />
              </div>

            </div>
          )}
        </div>
      )}

      </div>
    </div>
  );
}

export default function ReconPageExport() {
  return <Suspense><ReconPage /></Suspense>;
}
