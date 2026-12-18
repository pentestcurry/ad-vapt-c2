'use client';

import React, { useCallback, useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';
import {
  Activity, AlertTriangle, CheckCircle2, ChevronRight, Eye,
  Globe, KeyRound, Network, Plus, Server, Shield, ShieldAlert, Target, Trash2, Zap,
} from 'lucide-react';
import { cn } from '@/lib/utils';
import { useRealtimeSubscribe } from '@/contexts/realtime-context';

interface ScanJob {
  id: string; name: string; targetSubnet: string | null; domain: string | null;
  status: string; createdAt: string;
  /** JSON-serialised EngagementReport, or null if one was never generated. */
  engagementReport?: string | null;
  phaseRuns: Array<{ status: string; phase: string; exitCode?: number | null }>;
}

/** The `statistics` block the report generator writes into ScanJob.engagementReport. */
interface ReportStatistics {
  hosts_discovered?: number;
  credentials_captured?: number;
  domain_compromised?: boolean;
}

// One status vocabulary for the whole app, matching the .chip-* classes in
// globals.css: green = done, amber = running, red = failed, grey = pending.
// RUNNING previously shared COMPLETED's green dot, so an in-flight run and a
// finished one were indistinguishable in a list.
const STATUS_CONFIG: Record<string, { dot: string; label: string; color: string; bg: string }> = {
  RUNNING:   { dot: 'status-dot-warn', label: 'Running',   color: 'var(--st-run)',  bg: 'color-mix(in srgb, var(--st-run) 12%, transparent)' },
  COMPLETED: { dot: 'status-dot-live', label: 'Completed', color: 'var(--st-ok)',   bg: 'color-mix(in srgb, var(--st-ok) 12%, transparent)' },
  FAILED:    { dot: 'status-dot-err',  label: 'Failed',    color: 'var(--st-err)',  bg: 'color-mix(in srgb, var(--st-err) 12%, transparent)' },
  ABORTED:   { dot: 'status-dot-warn', label: 'Aborted',   color: 'var(--st-run)',  bg: 'color-mix(in srgb, var(--st-run) 12%, transparent)' },
  PENDING:   { dot: 'status-dot-idle', label: 'Pending',   color: 'var(--st-idle)', bg: 'color-mix(in srgb, var(--st-idle) 12%, transparent)' },
};

function phaseShort(p: string) { return { RECON: 'R1', PHASE2A: '2A', PHASE2B: '2B' }[p] ?? p; }

// ─── Stat Card ────────────────────────────────────────────────────────────────
function StatCard({ label, value, icon: Icon, color, sub }: {
  label: string; value: number | string; icon: React.ElementType;
  color: string; sub?: string;
}) {
  return (
    <div className="dash-card flex items-start justify-between">
      <div>
        <p className="dash-label">{label}</p>
        <p className="dash-value" style={{ color }}>{value}</p>
        {sub && <p className="dash-sub">{sub}</p>}
      </div>
      <div className="dash-icon-wrap" style={{ background: `${color}18`, border: `1px solid ${color}30` }}>
        <Icon className="h-5 w-5" style={{ color }} />
      </div>
    </div>
  );
}

// ─── Mini donut for phase completion ──────────────────────────────────────────
function PhaseBar({ runs }: { runs: ScanJob['phaseRuns'] }) {
  const phases = ['RECON', 'PHASE2A', 'PHASE2B'];
  return (
    <div className="flex items-center gap-1">
      {phases.map(p => {
        const run = runs.find(r => r.phase === p);
        const color = !run ? '#374151'
          : run.status === 'COMPLETED' ? '#3b82f6'
          : run.status === 'RUNNING'   ? '#16a34a'
          : run.status === 'FAILED'    ? '#dc2626'
          : '#6b7280';
        return (
          <div key={p} className="flex items-center gap-0.5">
            <div className="h-1.5 w-8 rounded-full" style={{ background: color }} />
            <span className="text-[9px] font-mono" style={{ color }}>
              {phaseShort(p)}
            </span>
          </div>
        );
      })}
    </div>
  );
}

// ─── Finding distribution mini bar ────────────────────────────────────────────
function FindingBar({ runs }: { runs: ScanJob['phaseRuns'] }) {
  const completed = runs.filter(r => r.status === 'COMPLETED').length;
  const total = 3;
  const pct = (completed / total) * 100;
  return (
    <div className="flex items-center gap-2 mt-1">
      <div className="flex-1 h-1 rounded-full bg-wire overflow-hidden">
        <div className="h-full rounded-full bg-blue-500 transition-[width] duration-300 ease-out motion-reduce:transition-none" style={{ width: `${pct}%` }} />
      </div>
      <span className="text-2xs font-mono text-ghost">{completed}/{total}</span>
    </div>
  );
}

const DonutChart = React.memo(function DonutChart({
  value,
  total,
  color,
  label,
  sublabel,
}: {
  value: number;
  total: number;
  color: string;
  label: string;
  sublabel: string;
}) {
  const pct = total > 0 ? value / total : 0;
  const radius = 34;
  const circumference = 2 * Math.PI * radius;
  const dash = circumference * pct;

  return (
    <div className="dash-card flex items-center gap-5">
      <div className="relative h-24 w-24 shrink-0">
        <svg viewBox="0 0 96 96" className="h-24 w-24 -rotate-90">
          <circle cx="48" cy="48" r={radius} fill="none" stroke="rgba(148,163,184,0.16)" strokeWidth="10" />
          <circle
            cx="48"
            cy="48"
            r={radius}
            fill="none"
            stroke={color}
            strokeWidth="10"
            strokeLinecap="round"
            strokeDasharray={`${dash} ${circumference - dash}`}
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className="text-lg font-semibold font-tabular text-ink">{Math.round(pct * 100)}%</span>
          <span className="text-[10px] font-mono text-ghost uppercase">ratio</span>
        </div>
      </div>
      <div>
        <p className="dash-label">{label}</p>
        <p className="text-2xl font-semibold text-ink font-tabular">{value}<span className="text-base text-ghost">/{total}</span></p>
        <p className="dash-sub" style={{ color }}>{sublabel}</p>
      </div>
    </div>
  );
});

// ─── Main ─────────────────────────────────────────────────────────────────────
export default function DashboardPage() {
  const router = useRouter();
  const [scans,    setScans]    = useState<ScanJob[]>([]);
  const [loading,  setLoading]  = useState(true);
  const [showNew,  setShowNew]  = useState(false);
  const [form,     setForm]     = useState({ name: '', targetSubnet: '', domain: '', dcIp: '' });
  const [saving,   setSaving]   = useState(false);
  const [deleting, setDeleting] = useState<string | null>(null);

  // `silent` keeps the realtime refetches from flashing the skeleton.
  const load = useCallback(async (opts?: { silent?: boolean }) => {
    if (!opts?.silent) setLoading(true);
    const res = await fetch('/api/scans');
    setScans(await res.json());
    setLoading(false);
  }, []);

  useEffect(() => { void load(); }, [load]);

  // Realtime cockpit: engagement/run mutations elsewhere refetch the tiles.
  // `scan` fires for create/delete/run-row changes; `analyze` also moves the
  // derived statuses (reports land).
  useRealtimeSubscribe('scan',    () => { void load({ silent: true }); }, [load]);
  useRealtimeSubscribe('analyze', () => { void load({ silent: true }); }, [load]);

  async function create(e: React.FormEvent) {
    e.preventDefault();
    if (!form.name.trim()) return;
    setSaving(true);
    await fetch('/api/scans', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(form),
    });
    setSaving(false); setShowNew(false);
    setForm({ name: '', targetSubnet: '', domain: '', dcIp: '' });
    await load();
  }

  async function del(id: string) {
    if (!confirm('Delete this engagement and all associated data?')) return;
    setDeleting(id);
    await fetch(`/api/scans/${id}`, { method: 'DELETE' });
    setDeleting(null); await load();
  }

  const { total, running, completed, failed, totalPhaseRuns, completedRuns, failedRuns, domains, subnets } =
    scans.reduce((acc, s) => {
      acc.total++;
      if (s.status === 'RUNNING')   acc.running++;
      if (s.status === 'COMPLETED') acc.completed++;
      if (s.status === 'FAILED')    acc.failed++;
      for (const r of s.phaseRuns) {
        acc.totalPhaseRuns++;
        if (r.status === 'COMPLETED') acc.completedRuns++;
        if (r.status === 'FAILED')    acc.failedRuns++;
      }
      if (s.domain)       acc.domains.add(s.domain);
      if (s.targetSubnet) acc.subnets.add(s.targetSubnet);
      return acc;
    }, { total: 0, running: 0, completed: 0, failed: 0, totalPhaseRuns: 0, completedRuns: 0, failedRuns: 0, domains: new Set<string>(), subnets: new Set<string>() });
  const totalDomains = domains.size;
  const totalSubnets = subnets.size;

  // Aggregate the generated engagement reports.
  //
  // This replaces a block that lived in the now-deleted duplicate /settings
  // page. Two things in that version were not ported:
  //   - it regex-mined IPs and domains out of free-text finding *titles* to
  //     fill "hosts" and "subnets", inventing a /24 per IP mentioned in a
  //     sentence, and counted them as if they had been scanned;
  //   - it fell back to `scans.length * 2` hosts when nothing was found, so
  //     the tile showed a fabricated number rather than a zero.
  // The report already carries structured counters, so those are used instead,
  // and an engagement with no report simply contributes nothing.
  const reports = scans.reduce(
    (acc, s) => {
      if (!s.engagementReport) return acc;
      try {
        const parsed = JSON.parse(s.engagementReport) as {
          statistics?: ReportStatistics;
          critical_findings?: unknown[];
        };
        acc.withReport++;
        acc.hosts     += parsed.statistics?.hosts_discovered     ?? 0;
        acc.creds     += parsed.statistics?.credentials_captured ?? 0;
        acc.findings  += parsed.critical_findings?.length ?? 0;
        if (parsed.statistics?.domain_compromised) acc.compromised++;
      } catch {
        // A malformed report is not worth failing the whole dashboard over;
        // it just does not contribute to the totals.
      }
      return acc;
    },
    { withReport: 0, hosts: 0, creds: 0, findings: 0, compromised: 0 },
  );

  // Fake relay / finding counts from phase runs for dashboard flavour
  const activeScans   = scans.filter(s => s.status === 'RUNNING');
  const recentScans   = [...scans].sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime()).slice(0, 5);

  return (
    <div className="p-6 space-y-6">

      {/* ── Page header ── */}
      <div className="flex items-start justify-between">
        <div>
          <h1 className="text-xl font-semibold text-ink tracking-tight">Operations Dashboard</h1>
          <p className="text-xs text-ghost font-mono mt-0.5">Active Directory Penetration Testing C2 · AD-VAPT</p>
        </div>
        <button
          onClick={() => setShowNew(v => !v)}
          className="flex items-center gap-2 px-4 py-2 text-sm font-medium transition-colors
                     rounded-sm bg-blue-600 hover:bg-blue-500 text-white border-0"
        >
          <Plus className="h-4 w-4" />
          New Engagement
        </button>
      </div>

      {/* ── Create form ── */}
      {showNew && (
        <form onSubmit={create} className="panel p-4 space-y-3 animate-slide-up border border-blue-500/30">
          <p className="text-2xs font-mono text-arc-400 uppercase tracking-wider">// New Engagement</p>
          <div className="grid grid-cols-2 gap-3">
            {([
              ['name',         'Name *',        'Corp-AD-VAPT-2025'],
              ['targetSubnet', 'Target Subnet', '192.168.1.0/24'],
              ['domain',       'Domain',        'corp.local'],
              ['dcIp',         'DC IP',         '192.168.1.10'],
            ] as [keyof typeof form, string, string][]).map(([key, label, ph]) => (
              <div key={key} className="cmd-input-wrap">
                <span className="cmd-prefix text-2xs">{label}</span>
                <input className="cmd-input" placeholder={ph} value={form[key]}
                  onChange={e => setForm(f => ({ ...f, [key]: e.target.value }))}
                  required={key === 'name'} autoFocus={key === 'name'} />
              </div>
            ))}
          </div>
          <div className="flex gap-2">
            <button type="submit" disabled={saving}
              className="px-4 py-1.5 text-xs font-medium bg-blue-600 text-white hover:bg-blue-500 transition-colors disabled:opacity-50 rounded-sm">
              {saving ? 'Creating…' : 'Create'}
            </button>
            <button type="button" onClick={() => setShowNew(false)}
              className="px-4 py-1.5 text-xs font-medium border border-wire text-mist hover:text-ink transition-colors rounded-sm">
              Cancel
            </button>
          </div>
        </form>
      )}

      {/* ── Top stat cards ──
          Numbers are neutral unless the value itself is a problem. Previously each
          of these eight cards had its own hue, so a row of counters read as eight
          unrelated alerts and colour carried no information. Now: red/amber only
          where the number means "act on this", everything else takes the default
          text colour. */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <StatCard label="Total Engagements"  value={total}         icon={Target}        color="var(--tx)" sub={`${totalPhaseRuns} phase runs total`} />
        <StatCard label="Active / Running"   value={running}       icon={Activity}      color={running > 0 ? 'var(--st-run)' : 'var(--tx)'} sub={running > 0 ? 'In progress now' : 'All idle'} />
        <StatCard label="Phases Completed"   value={completedRuns} icon={CheckCircle2}  color="var(--tx)" sub={`of ${totalPhaseRuns} total`} />
        <StatCard label="Failed Runs"        value={failedRuns}    icon={AlertTriangle} color={failedRuns > 0 ? 'var(--st-err)' : 'var(--tx)'} sub={failedRuns > 0 ? 'Review required' : 'None'} />
      </div>

      {/* ── Second row: summary widgets ── */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <StatCard label="Completed Engagements" value={completed} icon={Shield}  color="var(--tx)" />
        <StatCard label="Failed Engagements"    value={failed}    icon={Zap}     color={failed > 0 ? 'var(--st-run)' : 'var(--tx)'} />
        <StatCard label="Domains Targeted"
          value={totalDomains}
          icon={Globe} color="var(--tx)"
          sub={totalDomains === 0 ? 'None recorded on engagements' : undefined}
        />
        <StatCard label="Subnets Scanned"
          value={totalSubnets}
          icon={Network} color="var(--tx)"
          sub={totalSubnets === 0 ? 'None recorded on engagements' : undefined}
        />
      </div>

      {/* ── Third row: rolled up from the generated engagement reports ──
          Only meaningful once a report exists, so the row is hidden entirely
          rather than showing a row of zeros. */}
      {reports.withReport > 0 && (
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
          <StatCard label="Hosts Discovered"
            value={reports.hosts} icon={Server} color="#22d3ee"
            sub={`across ${reports.withReport} of ${total} engagements`} />
          <StatCard label="Credentials Captured"
            value={reports.creds} icon={KeyRound} color="#f59e0b"
            sub="Hashes & cleartext" />
          <StatCard label="Critical Findings"
            value={reports.findings} icon={AlertTriangle} color="#dc2626"
            sub={reports.findings > 0 ? 'Immediate attention' : 'None reported'} />
          <StatCard label="Domains Compromised"
            value={reports.compromised} icon={ShieldAlert} color="#ef4444"
            sub={`of ${reports.withReport} reported`} />
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <DonutChart
          label="Execution Success"
          value={completedRuns}
          total={Math.max(totalPhaseRuns, 1)}
          color="#3b82f6"
          sublabel={completedRuns > 0 ? 'Completed phase runs' : 'No finished runs yet'}
        />
        <DonutChart
          label="Active Engagement Load"
          value={running}
          total={Math.max(total, 1)}
          color="#16a34a"
          sublabel={running > 0 ? 'Engagements currently active' : 'No live operations'}
        />
      </div>

      {/* ── Main grid: engagement list + quick stats ── */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">

        {/* Engagement list — takes 2/3 */}
        <div className="lg:col-span-2 dash-card space-y-0 p-0 overflow-hidden">
          <div className="flex items-center justify-between px-4 py-3 border-b border-wire">
            <div className="flex items-center gap-2">
              <Server className="h-3.5 w-3.5 text-blue-400" />
              <span className="text-xs font-semibold text-ink">Engagements</span>
              <span className="text-2xs font-mono text-ghost">({scans.length})</span>
            </div>
          </div>

          {loading && (
            <div className="px-4 py-8 text-center">
              <p className="text-xs text-ghost font-mono">Loading…</p>
            </div>
          )}

          {!loading && scans.length === 0 && !showNew && (
            <div className="py-12 text-center">
              <Shield className="h-10 w-10 mx-auto mb-3 opacity-20 text-mist" />
              <p className="text-sm text-mist mb-1">No engagements yet</p>
              <p className="text-xs text-ghost mb-4">Create one to start your AD pentest</p>
              <button onClick={() => setShowNew(true)}
                className="text-xs text-blue-400 font-mono hover:text-blue-300 underline">
                + New engagement
              </button>
            </div>
          )}

          <div className="divide-y divide-wire">
            {recentScans.map(scan => {
              const cfg = STATUS_CONFIG[scan.status] ?? STATUS_CONFIG.PENDING;
              return (
                <div key={scan.id}
                  onClick={() => router.push(`/report?scanJobId=${scan.id}`)}
                  className="px-4 py-3 flex items-center gap-3 hover:bg-pit/40 transition-colors group cursor-pointer"
                >
                  {/* Status dot */}
                  <div className="h-2 w-2 rounded-full shrink-0" style={{ background: cfg.color }} />

                  {/* Info */}
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className="text-sm font-medium text-ink truncate">{scan.name}</span>
                      <span className="text-2xs font-mono px-1.5 py-0.5 rounded-sm"
                        style={{ color: cfg.color, background: cfg.bg }}>
                        {cfg.label}
                      </span>
                    </div>
                    <div className="flex items-center gap-3 mt-1 flex-wrap">
                      {scan.targetSubnet && (
                        <span className="text-2xs font-mono text-mist flex items-center gap-1">
                          <Network className="h-3 w-3" />{scan.targetSubnet}
                        </span>
                      )}
                      {scan.domain && (
                        <span className="text-2xs font-mono text-ghost flex items-center gap-1">
                          <Globe className="h-3 w-3" />{scan.domain}
                        </span>
                      )}
                      <span className="text-2xs text-ghost font-mono">
                        {new Date(scan.createdAt).toLocaleDateString()}
                      </span>
                    </div>
                    <PhaseBar runs={scan.phaseRuns} />
                    <FindingBar runs={scan.phaseRuns} />
                  </div>

                  {/* Actions */}
                  <div className="flex items-center gap-1 opacity-0 group-hover:opacity-100 transition-opacity"
                    onClick={e => e.stopPropagation()}>
                    {[
                      { href: `/recon?scanJobId=${scan.id}`,                icon: Eye,    label: 'R1' },
                      { href: `/exploitation/phase2a?scanJobId=${scan.id}`, icon: Zap,    label: '2A' },
                      { href: `/exploitation/phase2b?scanJobId=${scan.id}`, icon: Shield, label: '2B' },
                    ].map(({ href, icon: Icon, label }) => (
                      <button key={href} onClick={() => router.push(href)}
                        className="flex items-center gap-1 px-2 py-1 text-2xs font-mono text-mist
                                   hover:text-blue-400 hover:bg-pit transition-colors rounded-sm">
                        <Icon className="h-3 w-3" />{label}
                      </button>
                    ))}
                    <button onClick={() => del(scan.id)} disabled={deleting === scan.id}
                      className="px-2 py-1 text-ghost hover:text-red-400 transition-colors">
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                  <ChevronRight className="h-3.5 w-3.5 text-ghost shrink-0" />
                </div>
              );
            })}
          </div>
        </div>

        {/* Right column — phase run breakdown */}
        <div className="space-y-4">

          {/* Phase run status breakdown */}
          <div className="dash-card p-0 overflow-hidden">
            <div className="flex items-center gap-2 px-4 py-3 border-b border-wire">
              <Activity className="h-3.5 w-3.5 text-blue-400" />
              <span className="text-xs font-semibold text-ink">Phase Run Status</span>
            </div>
            <div className="px-4 py-3 space-y-2">
              {[
                { label: 'RECON',   color: '#3b82f6' },
                { label: 'PHASE2A', color: '#8b5cf6' },
                { label: 'PHASE2B', color: '#ec4899' },
              ].map(({ label, color }) => {
                const runs  = scans.flatMap(s => s.phaseRuns).filter(r => r.phase === label);
                const done  = runs.filter(r => r.status === 'COMPLETED').length;
                const total = runs.length || 1;
                return (
                  <div key={label}>
                    <div className="flex items-center justify-between mb-1">
                      <span className="text-2xs font-mono text-mist">{label}</span>
                      <span className="text-2xs font-mono text-ghost">{done}/{runs.length}</span>
                    </div>
                    <div className="h-1.5 rounded-full bg-wire overflow-hidden">
                      <div className="h-full rounded-full transition-[width] duration-300 ease-out motion-reduce:transition-none"
                        style={{ width: `${(done / total) * 100}%`, background: color }} />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Active engagements */}
          <div className="dash-card p-0 overflow-hidden">
            <div className="flex items-center gap-2 px-4 py-3 border-b border-wire">
              <div className="status-dot-live" />
              <span className="text-xs font-semibold text-ink">Active Now</span>
              <span className="text-2xs font-mono text-ghost ml-auto">({activeScans.length})</span>
            </div>
            <div className="px-4 py-3">
              {activeScans.length === 0 ? (
                <p className="text-2xs text-ghost font-mono text-center py-2">No active scans</p>
              ) : (
                activeScans.map(s => (
                  <div key={s.id} className="flex items-center gap-2 py-1.5">
                    <div className="status-dot-live" />
                    <div className="min-w-0">
                      <p className="text-xs font-medium text-ink truncate">{s.name}</p>
                      <p className="text-2xs font-mono text-ghost">{s.targetSubnet}</p>
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>

          {/* Quick nav */}
          <div className="dash-card p-0 overflow-hidden">
            <div className="flex items-center gap-2 px-4 py-3 border-b border-wire">
              <Target className="h-3.5 w-3.5 text-blue-400" />
              <span className="text-xs font-semibold text-ink">Quick Launch</span>
            </div>
            <div className="px-4 py-2 space-y-1">
              {[
                { href: '/recon',               icon: Eye,    label: 'Phase 1 — Recon',             sub: 'Host discovery · AD enum' },
                { href: '/exploitation/phase2a', icon: Zap,    label: 'Phase 2A — Initial Expl',     sub: 'Relay · spray · bloodhound' },
                { href: '/exploitation/phase2b', icon: Shield, label: 'Phase 2B — Post Expl',        sub: 'Dump · persist · escalate' },
                { href: '/report',               icon: Activity, label: 'Reports',                   sub: 'AI analysis · export' },
              ].map(({ href, icon: Icon, label, sub }) => (
                <button key={href} onClick={() => router.push(href)}
                  className="w-full flex items-center gap-3 px-2 py-2 rounded-sm text-left
                             hover:bg-pit/60 transition-colors group">
                  <Icon className="h-3.5 w-3.5 text-blue-400 shrink-0" />
                  <div className="min-w-0">
                    <p className="text-xs font-medium text-ink group-hover:text-blue-400 transition-colors">{label}</p>
                    <p className="text-2xs text-ghost font-mono">{sub}</p>
                  </div>
                  <ChevronRight className="h-3 w-3 text-ghost ml-auto shrink-0" />
                </button>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

function uniq<T>(arr: T[]): T[] { return [...new Set(arr)]; }
