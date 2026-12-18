'use client';

import React, { useEffect, useRef, useState } from 'react';
import {
  AlertTriangle, Brain, ChevronDown, ChevronUp,
  ClipboardList, Download, Lightbulb, RefreshCw, Terminal,
} from 'lucide-react';
import { cn } from '@/lib/utils';
import type { AiReviewData, CriticalFinding, Severity } from '@/lib/types';
import { Button } from '@/components/ui/button';

interface AiReportProps {
  review:            AiReviewData | null;
  phaseRunId:        string;
  isAnalysing?:      boolean;
  onRequestAnalysis: () => void;
  phaseName?:        string;
}

const SEV_STYLE: Record<string, string> = {
  CRITICAL: 'bg-red-900/30 border-red-600/50 text-red-300',
  HIGH:     'bg-orange-900/20 border-orange-600/40 text-orange-300',
  MEDIUM:   'bg-yellow-900/20 border-yellow-600/40 text-yellow-300',
  LOW:      'bg-blue-900/20 border-blue-600/30 text-blue-300',
  INFO:     'bg-gray-800/40 border-gray-600/30 text-gray-400',
};

const SEV_BADGE: Record<string, string> = {
  CRITICAL: 'bg-red-600 text-white',
  HIGH:     'bg-orange-500 text-white',
  MEDIUM:   'bg-yellow-500 text-black',
  LOW:      'bg-blue-500 text-white',
  INFO:     'bg-gray-600 text-white',
};

const SEVERITY_ORDER: Record<string, number> = {
  CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4,
};

function normalizeSeverity(raw: string): Severity {
  const s = (raw ?? '').toUpperCase().trim();
  if (s.includes('CRITICAL'))            return 'CRITICAL';
  if (s === 'HIGH' || s.includes('HIGH')) return 'HIGH';
  if (s === 'MEDIUM')                    return 'MEDIUM';
  if (s === 'LOW')                       return 'LOW';
  return 'INFO';
}

function sortedFindings(findings: CriticalFinding[]): CriticalFinding[] {
  return [...findings]
    .map(f => ({ ...f, severity: normalizeSeverity(f.severity) }))
    .sort((a, b) => (SEVERITY_ORDER[a.severity] ?? 99) - (SEVERITY_ORDER[b.severity] ?? 99));
}

// ─── Individual Finding Card ──────────────────────────────────────────────────

function FindingCard({ finding, index, autoExpand }: {
  finding: CriticalFinding; index: number; autoExpand: boolean;
}) {
  const [expanded, setExpanded] = useState(autoExpand);
  const style = SEV_STYLE[finding.severity] ?? SEV_STYLE.INFO;
  const badge = SEV_BADGE[finding.severity] ?? SEV_BADGE.INFO;

  return (
    <div className={cn('border rounded-none', style)}>
      {/* Header row */}
      <button
        onClick={() => setExpanded(v => !v)}
        className="w-full flex items-center gap-3 px-4 py-3 text-left hover:brightness-110 transition-all"
      >
        <span className={cn('text-xs font-bold px-2 py-0.5 shrink-0 font-mono', badge)}>
          {finding.severity}
        </span>
        <span className="flex-1 text-sm font-semibold text-gray-100">{finding.title}</span>
        {(finding as unknown as Record<string, unknown>).source === 'parser' ? (
          <span className="text-2xs font-mono px-1.5 py-0.5 shrink-0 bg-gray-700/60 text-gray-400 border border-gray-600/40">PARSER</span>
        ) : (
          <span className="text-2xs font-mono px-1.5 py-0.5 shrink-0 bg-emerald-900/40 text-emerald-400 border border-emerald-700/40">AI</span>
        )}
        <span className="text-xs text-gray-500 font-mono shrink-0">#{index + 1}</span>
        {expanded
          ? <ChevronUp className="h-4 w-4 shrink-0 text-gray-400" />
          : <ChevronDown className="h-4 w-4 shrink-0 text-gray-400" />}
      </button>

      {expanded && (
        <div className="px-4 pb-4 space-y-3 border-t border-white/10">
          {/* Description */}
          <div className="pt-3">
            <p className="text-xs font-semibold text-gray-400 uppercase tracking-wider mb-1.5">
              Description &amp; Impact
            </p>
            <p className="text-sm text-gray-200 leading-relaxed whitespace-pre-wrap">
              {finding.description}
            </p>
          </div>

          {/* Evidence */}
          {finding.evidence && (
            <div>
              <p className="text-xs font-semibold text-gray-400 uppercase tracking-wider mb-1.5">
                Evidence
              </p>
              <pre className="bg-black/50 border border-gray-700/50 text-green-400 text-xs font-mono
                              p-3 overflow-x-auto whitespace-pre-wrap break-all leading-relaxed rounded-none">
                {finding.evidence}
              </pre>
            </div>
          )}

          {/* Recommendation */}
          {finding.recommendation && (
            <div>
              <p className="text-xs font-semibold text-gray-400 uppercase tracking-wider mb-1.5">
                Remediation / Next Exploit
              </p>
              <div className="bg-black/40 border border-gray-700/40 px-3 py-2">
                <p className="text-sm text-emerald-300 font-mono whitespace-pre-wrap">
                  {finding.recommendation}
                </p>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

// ─── Export Helpers ───────────────────────────────────────────────────────────

function exportMarkdown(review: AiReviewData, phase: string): void {
  const findings = sortedFindings(review.criticalFindings ?? []);
  const lines: string[] = [
    `# ${phase} Phase — AI Security Analysis Report`,
    `**Model:** ${review.model}  `,
    `**Generated:** ${new Date(review.createdAt).toLocaleString()}`,
    '',
    '---',
    '',
    '## Executive Summary',
    '',
    review.executiveSummary,
    '',
    '---',
    '',
    `## Critical Findings (${findings.length})`,
    '',
  ];

  findings.forEach((f, i) => {
    lines.push(`### ${i + 1}. [${f.severity}] ${f.title}`);
    lines.push('');
    lines.push(`**Severity:** ${f.severity}`);
    lines.push('');
    lines.push('**Description:**');
    lines.push(f.description);
    lines.push('');
    if (f.evidence) {
      lines.push('**Evidence:**');
      lines.push('```');
      lines.push(f.evidence);
      lines.push('```');
      lines.push('');
    }
    if (f.recommendation) {
      lines.push('**Recommendation:**');
      lines.push('```');
      lines.push(f.recommendation);
      lines.push('```');
      lines.push('');
    }
    lines.push('---');
    lines.push('');
  });

  if (review.nextSteps?.length > 0) {
    lines.push('## Recommended Next Steps');
    lines.push('');
    review.nextSteps.forEach((s, i) => {
      const text = typeof s === 'string' ? s : JSON.stringify(s);
      lines.push(`${i + 1}. \`${text}\``);
    });
    lines.push('');
  }

  const blob = new Blob([lines.join('\n')], { type: 'text/markdown' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = `${phase.toLowerCase()}_report.md`;
  a.click();
  URL.revokeObjectURL(a.href);
}

function exportJSON(review: AiReviewData, phase: string): void {
  const data = {
    phase,
    model:            review.model,
    generatedAt:      review.createdAt,
    executiveSummary: review.executiveSummary,
    criticalFindings: review.criticalFindings,
    nextSteps:        review.nextSteps,
  };
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = `${phase.toLowerCase()}_report.json`;
  a.click();
  URL.revokeObjectURL(a.href);
}

// ─── Main Component ───────────────────────────────────────────────────────────

export function AiReport({
  review, phaseRunId, isAnalysing, onRequestAnalysis, phaseName = 'PHASE',
}: AiReportProps) {
  const [elapsed, setElapsed] = useState(0);
  const timerRef = useRef<ReturnType<typeof setInterval> | null>(null);

  useEffect(() => {
    if (isAnalysing) {
      setElapsed(0);
      timerRef.current = setInterval(() => setElapsed(s => s + 1), 1000);
    } else {
      if (timerRef.current) clearInterval(timerRef.current);
    }
    return () => { if (timerRef.current) clearInterval(timerRef.current); };
  }, [isAnalysing]);

  const fmtElapsed = (s: number) => s < 60 ? `${s}s` : `${Math.floor(s / 60)}m ${s % 60}s`;

  if (isAnalysing) {
    return (
      <div className="flex flex-col items-center justify-center py-12 gap-3 border border-dashed border-gray-700">
        <RefreshCw className="h-8 w-8 text-emerald-400 animate-spin" />
        <p className="text-gray-300 text-sm font-medium">
          Ollama is generating a detailed report…
          <span className="ml-2 text-emerald-400 font-mono">{fmtElapsed(elapsed)}</span>
        </p>
        <p className="text-gray-500 text-xs font-mono text-center max-w-sm">
          Writing comprehensive findings — this takes 3–6 minutes for a full report.
          <br />Do not close this tab.
        </p>
        <div className="w-48 h-1 bg-gray-800 rounded-full overflow-hidden mt-1">
          <div
            className="h-full bg-emerald-500 transition-[width] duration-1000 ease-linear motion-reduce:transition-none"
            style={{ width: `${Math.min((elapsed / 360) * 100, 95)}%` }}
          />
        </div>
      </div>
    );
  }

  if (!review) {
    return (
      <div className="flex flex-col items-center justify-center py-12 gap-3 border border-dashed border-gray-700">
        <Brain className="h-10 w-10 text-gray-600" />
        <p className="text-gray-400 text-sm text-center">
          No AI analysis yet.<br />
          Run the phase script, then click Analyse to generate the full report.
        </p>
        <Button onClick={onRequestAnalysis} variant="outline" size="sm" className="mt-1">
          <Brain className="h-4 w-4 mr-2" />
          Analyse with Ollama
        </Button>
      </div>
    );
  }

  const findings  = sortedFindings(review.criticalFindings ?? []);
  const critCount = findings.filter(f => ['CRITICAL', 'HIGH'].includes(f.severity)).length;

  return (
    <div className="space-y-5">

      {/* ── Header bar ── */}
      <div className="flex items-center justify-between flex-wrap gap-2">
        <div className="flex items-center gap-2 flex-wrap">
          <Brain className="h-5 w-5 text-emerald-400" />
          <span className="text-sm font-semibold text-gray-100">AI Analysis</span>
          <span className="text-xs font-mono bg-gray-800 text-emerald-400 px-2 py-0.5 border border-gray-700">
            {review.model}
          </span>
          {critCount > 0 && (
            <span className="text-xs font-bold bg-red-600/20 border border-red-600/50 text-red-300 px-2 py-0.5">
              {critCount} CRIT/HIGH
            </span>
          )}
          <span className="text-xs text-gray-500 font-mono">
            {findings.length} findings
          </span>
        </div>

        {/* Export + Re-analyse buttons */}
        <div className="flex items-center gap-2">
          <button
            onClick={() => exportMarkdown(review, phaseName)}
            className="flex items-center gap-1.5 text-xs font-mono text-gray-400 hover:text-gray-100
                       border border-gray-700 hover:border-gray-500 px-3 py-1.5 transition-colors"
            title="Download Markdown report"
          >
            <Download className="h-3.5 w-3.5" />
            .md
          </button>
          <button
            onClick={() => exportJSON(review, phaseName)}
            className="flex items-center gap-1.5 text-xs font-mono text-gray-400 hover:text-gray-100
                       border border-gray-700 hover:border-gray-500 px-3 py-1.5 transition-colors"
            title="Download JSON report"
          >
            <Download className="h-3.5 w-3.5" />
            .json
          </button>
          <button
            onClick={onRequestAnalysis}
            className="flex items-center gap-1.5 text-xs font-mono text-gray-400 hover:text-gray-100
                       border border-gray-700 hover:border-gray-500 px-3 py-1.5 transition-colors"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Re-analyse
          </button>
        </div>
      </div>

      {/* ── Executive Summary ── */}
      <div className="bg-gray-900/60 border border-gray-700 p-4">
        <div className="flex items-center gap-2 mb-3">
          <ClipboardList className="h-4 w-4 text-emerald-400" />
          <p className="text-sm font-semibold text-gray-100">Executive Summary</p>
        </div>
        <p className="text-sm text-gray-200 leading-relaxed whitespace-pre-wrap">
          {review.executiveSummary}
        </p>
      </div>

      {/* ── Findings ── */}
      <div>
        <div className="flex items-center gap-2 mb-3">
          <AlertTriangle className="h-4 w-4 text-orange-400" />
          <p className="text-sm font-semibold text-gray-100">
            Critical Findings
            <span className="ml-2 text-gray-500 font-normal">({findings.length})</span>
          </p>
        </div>

        {findings.length === 0 ? (
          <p className="text-sm text-gray-500 py-4 text-center border border-dashed border-gray-700">
            No findings. Target may be hardened or scan incomplete.
          </p>
        ) : (
          <div className="space-y-2">
            {findings.map((f, i) => (
              <FindingCard
                key={i}
                finding={f}
                index={i}
                autoExpand={['CRITICAL', 'HIGH'].includes(f.severity)}
              />
            ))}
          </div>
        )}
      </div>

      {/* ── Next Steps ── */}
      {review.nextSteps?.length > 0 && (
        <div className="bg-gray-900/60 border border-gray-700 p-4">
          <div className="flex items-center gap-2 mb-3">
            <Terminal className="h-4 w-4 text-yellow-400" />
            <p className="text-sm font-semibold text-gray-100">
              Recommended Next Steps
              <span className="ml-2 text-gray-500 font-normal">({review.nextSteps.length})</span>
            </p>
          </div>
          <ol className="space-y-2">
            {review.nextSteps.map((step, i) => {
              const text = typeof step === 'string'
                ? step
                : (step as Record<string, unknown>).description
                  ?? (step as Record<string, unknown>).text
                  ?? JSON.stringify(step);
              return (
                <li key={i} className="flex gap-3 items-start">
                  <span className="text-yellow-600 font-mono text-xs pt-1 shrink-0 w-5 text-right">
                    {i + 1}.
                  </span>
                  <code className="text-xs text-emerald-300 font-mono bg-black/40 border border-gray-700/40
                                   px-2 py-1.5 block flex-1 whitespace-pre-wrap break-all leading-relaxed">
                    {String(text)}
                  </code>
                </li>
              );
            })}
          </ol>
        </div>
      )}

      {/* ── Footer ── */}
      <div className="flex items-center justify-between text-xs text-gray-600 font-mono">
        <span>Generated {new Date(review.createdAt).toLocaleString()}</span>
        <div className="flex items-center gap-2">
          <Lightbulb className="h-3 w-3" />
          <span>CRITICAL/HIGH auto-expanded · click any finding to toggle</span>
        </div>
      </div>
    </div>
  );
}
