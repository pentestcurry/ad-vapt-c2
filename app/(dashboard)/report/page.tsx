'use client';

/**
 * Report Page
 * ───────────
 * Two sections:
 *  1. ENGAGEMENT REPORT — one unified AI report across all phases (new)
 *  2. PER-PHASE REPORTS — individual Ollama analysis per run (existing)
 */

import React, { Suspense, useCallback, useEffect, useState } from 'react';
import { useSearchParams } from 'next/navigation';
import { TerminalOutput } from '@/components/terminal-output';
import {
  AlertTriangle, Brain, CheckCircle, ChevronDown, ChevronRight,
  Download, Eye, FileText, Printer, RefreshCw, Shield, Target, Terminal, Wifi, WifiOff, Zap,
} from 'lucide-react';
import { AiReport } from '@/components/ai-report';
import { EngagementPicker } from '@/components/engagement-picker';
import { EngagementTimeline } from '@/components/engagement-timeline';
import { useEngagement } from '@/contexts/engagement-context';
import { useUI } from '@/contexts/ui-context';
import { RawOutputReveal } from '@/components/raw-output-reveal';
import { useRealtimeSubscribe } from '@/contexts/realtime-context';
import type { AiReviewData, EngagementReport, PhaseRunData } from '@/lib/types';
import { cn } from '@/lib/utils';

type PhaseRun = PhaseRunData;

const PHASE_META: Record<string, { label: string; icon: React.ElementType; color: string }> = {
  RECON:   { label: 'Phase 1 — Recon',              icon: Eye,    color: 'text-arc-400'        },
  PHASE2A: { label: 'Phase 2A — Initial Expl',       icon: Zap,    color: 'text-signal-yellow'  },
  PHASE2B: { label: 'Phase 2B — Post Exploitation',  icon: Shield, color: 'text-signal-red'     },
};

const SEV_COLOR: Record<string, string> = {
  CRITICAL: 'text-signal-red border-signal-red/40 bg-signal-red/5',
  HIGH:     'text-signal-yellow border-signal-yellow/40 bg-signal-yellow/5',
  MEDIUM:   'text-arc-400 border-arc-400/40 bg-arc-400/5',
  LOW:      'text-mist border-wire bg-pit/40',
  INFO:     'text-ghost border-wire bg-pit/20',
};

const RISK_LABEL = (s: number) =>
  s >= 9 ? 'CRITICAL — Full Domain Compromise'
  : s >= 7 ? 'HIGH — Domain Admin Level Access'
  : s >= 5 ? 'MEDIUM — Significant Foothold'
  : s >= 3 ? 'LOW — Recon / Limited Access'
  : 'MINIMAL';

const RISK_COLOR = (s: number) =>
  s >= 9 ? 'text-signal-red' : s >= 7 ? 'text-signal-yellow' : s >= 5 ? 'text-arc-400' : 'text-ghost';

function formatRemediationPriority(item: EngagementReport['remediation_priorities'][number]): string {
  if (typeof item === 'string') return item;
  if (item && typeof item.description === 'string') {
    return item.priority ? `${item.priority}: ${item.description}` : item.description;
  }
  return '';
}

function normalizeEngagementReport(report: EngagementReport): EngagementReport {
  return {
    ...report,
    remediation_priorities: Array.isArray(report.remediation_priorities)
      ? report.remediation_priorities.map(formatRemediationPriority).filter(Boolean)
      : [],
  };
}

// ─── Ollama Status Banner ────────────────────────────────────────────────────

interface OllamaStatus {
  ok: boolean; url: string; model: string;
  modelInstalled: boolean; models: string[]; error?: string;
}

type OllamaStatusBannerProps = {
  status: OllamaStatus | null;
  onRefresh: () => void;
  checking: boolean;
};

function OllamaStatusBanner({ status, onRefresh, checking }: OllamaStatusBannerProps) {
  if (!status) return null;

  return (
    <div className={cn(
      'flex items-start gap-3 px-4 py-3 border text-xs font-mono',
      status.ok && status.modelInstalled
        ? 'border-signal-green/30 bg-signal-green/5 text-signal-green'
        : status.ok
        ? 'border-signal-yellow/30 bg-signal-yellow/5 text-signal-yellow'
        : 'border-signal-red/30 bg-signal-red/5 text-signal-red',
    )}>
      {status.ok ? <Wifi className="h-3.5 w-3.5 shrink-0 mt-0.5" /> : <WifiOff className="h-3.5 w-3.5 shrink-0 mt-0.5" />}
      <div className="flex-1 min-w-0">
        {status.ok && status.modelInstalled && (
          <span className="flex items-center gap-1.5">
            <CheckCircle className="h-3 w-3" />
            Ollama ready · {status.url} · model: <strong>{status.model}</strong>
          </span>
        )}
        {status.ok && !status.modelInstalled && (
          <div>
            <span className="flex items-center gap-1.5">
              <AlertTriangle className="h-3 w-3" />
              Ollama running but model <strong>{status.model}</strong> not installed.
            </span>
            <p className="mt-1 text-ghost">
              Fix: <span className="text-arc-400">ollama pull {status.model}</span>
              {status.models.length > 0 && ` · Available: ${status.models.slice(0, 3).join(', ')}`}
            </p>
          </div>
        )}
        {!status.ok && (
          <div>
            <span className="flex items-center gap-1.5">
              <WifiOff className="h-3 w-3" />
              Ollama not reachable at <strong>{status.url || 'http://localhost:11434'}</strong>
              {status.error ? ` · ${status.error}` : ''}
            </span>
            <p className="mt-1 text-ghost">
              Fix: <span className="text-arc-400">ollama serve</span> then{' '}
              <span className="text-arc-400">ollama pull llama3.1</span>
            </p>
          </div>
        )}
      </div>
      <button onClick={onRefresh} disabled={checking} className="text-ghost hover:text-mist transition-colors" title="Re-check">
        <RefreshCw className={cn('h-3.5 w-3.5', checking && 'animate-spin')} />
      </button>
    </div>
  );
}

// ─── Engagement Finding Card ─────────────────────────────────────────────────

function EngagementFindingCard({ finding, index }: { finding: import('@/lib/types').EngagementFinding; index: number }) {
  const [expanded, setExpanded] = useState(['CRITICAL', 'HIGH'].includes(finding.severity));
  const style = SEV_COLOR[finding.severity] ?? SEV_COLOR.INFO;
  const BADGE: Record<string, string> = {
    CRITICAL: 'bg-red-600 text-white',
    HIGH:     'bg-orange-500 text-white',
    MEDIUM:   'bg-yellow-500 text-black',
    LOW:      'bg-blue-500 text-white',
    INFO:     'bg-gray-600 text-white',
  };
  const badge = BADGE[finding.severity] ?? BADGE.INFO;
  return (
    <div className={cn('border', style)}>
      <button
        onClick={() => setExpanded(v => !v)}
        className="w-full flex items-center gap-3 px-4 py-3 text-left hover:brightness-110 transition-all"
      >
        <span className={cn('text-xs font-bold px-2 py-0.5 shrink-0 font-mono', badge)}>{finding.severity}</span>
        <span className="flex-1 text-sm font-semibold text-ink">{finding.title}</span>
        <span className="text-2xs font-mono text-ghost shrink-0">{finding.phase}</span>
        <span className="text-2xs font-mono text-ghost shrink-0">#{index + 1}</span>
        {expanded ? <ChevronDown className="h-4 w-4 text-ghost shrink-0" /> : <ChevronRight className="h-4 w-4 text-ghost shrink-0" />}
      </button>
      {expanded && (
        <div className="px-4 pb-4 space-y-3 border-t border-white/10">
          <p className="text-xs text-mist leading-relaxed pt-3">{finding.description}</p>
          {finding.evidence && (
            <div>
              <p className="text-2xs font-mono text-ghost uppercase tracking-wider mb-1">Evidence</p>
              <pre className="bg-black/50 border border-gray-700/40 text-emerald-400 text-2xs font-mono
                              p-3 overflow-x-auto whitespace-pre-wrap break-all leading-relaxed">
                {finding.evidence}
              </pre>
            </div>
          )}
          {finding.recommendation && (
            <div>
              <p className="text-2xs font-mono text-ghost uppercase tracking-wider mb-1">Recommendation</p>
              <p className="text-xs text-arc-400 font-mono bg-pit/60 border border-wire px-3 py-2 whitespace-pre-wrap">
                {finding.recommendation}
              </p>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

// ─── Engagement Report Panel ─────────────────────────────────────────────────

function exportEngagementMarkdown(report: EngagementReport, engagementName: string): void {
  const lines: string[] = [
    `# Active Directory Penetration Test — Engagement Report`,
    `**Engagement:** ${engagementName}`,
    `**Generated:** ${new Date(report.generatedAt).toLocaleString()}`,
    `**Model:** ${report.model}`,
    `**Phases:** ${report.phasesIncluded.join(', ')}`,
    '',
    '---',
    '',
    `## Risk Score: ${report.risk_score}/10`,
    '',
    `> ${report.risk_score >= 9 ? 'CRITICAL — Full Domain Compromise'
      : report.risk_score >= 7 ? 'HIGH — Domain Admin Level Access'
      : report.risk_score >= 5 ? 'MEDIUM — Significant Foothold'
      : 'LOW — Limited Access'}`,
    '',
    '## Executive Summary',
    '',
    report.overall_summary,
    '',
    '---',
    '',
    '## Statistics',
    '',
    `| Metric | Value |`,
    `|--------|-------|`,
    `| Hosts Discovered | ${report.statistics.hosts_discovered} |`,
    `| Credentials Captured | ${report.statistics.credentials_captured} |`,
    `| Domain Compromised | ${report.statistics.domain_compromised ? '**YES ⚠**' : 'No'} |`,
    '',
    '---',
    '',
    '## Attack Kill Chain',
    '',
    ...report.kill_chain.map((s, i) => `${i + 1}. ${s.replace(/^Step\s+\d+[:\-\s]+/i, '').trim()}`),
    '',
    '---',
    '',
    `## Findings (${report.critical_findings.length})`,
    '',
  ];

  report.critical_findings.forEach((f, i) => {
    lines.push(`### ${i + 1}. [${f.severity}] ${f.title}`);
    lines.push(`**Phase:** ${f.phase}  `);
    lines.push(`**Severity:** ${f.severity}`);
    lines.push('');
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
      lines.push(`**Recommendation:** ${f.recommendation}`);
      lines.push('');
    }
    lines.push('---');
    lines.push('');
  });

  if (report.remediation_priorities.length > 0) {
    lines.push('## Remediation Priorities');
    lines.push('');
    report.remediation_priorities.forEach((r, i) => lines.push(`${i + 1}. ${formatRemediationPriority(r)}`));
    lines.push('');
  }

  const blob = new Blob([lines.join('\n')], { type: 'text/markdown' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = `engagement_report_${new Date().toISOString().slice(0, 10)}.md`;
  a.click();
  URL.revokeObjectURL(a.href);
}

function exportEngagementJSON(report: EngagementReport): void {
  const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = `engagement_report_${new Date().toISOString().slice(0, 10)}.json`;
  a.click();
  URL.revokeObjectURL(a.href);
}

function exportEngagementText(report: EngagementReport, engagementName: string): void {
  const lines = [
    'ACTIVE DIRECTORY VAPT REPORT',
    `Engagement: ${engagementName}`,
    `Generated: ${new Date(report.generatedAt).toLocaleString()}`,
    `Model: ${report.model}`,
    `Phases: ${report.phasesIncluded.join(', ')}`,
    '',
    `Risk Score: ${report.risk_score}/10`,
    `Summary: ${report.overall_summary}`,
    report.methodology ? `Methodology: ${report.methodology}` : '',
    report.scope ? `Scope: ${report.scope}` : '',
    '',
    'Kill Chain:',
    ...report.kill_chain.map((step, i) => `${i + 1}. ${step.replace(/^Step\s+\d+[:\-\s]+/i, '').trim()}`),
    '',
    'Findings:',
    ...report.critical_findings.flatMap((f, i) => [
      `${i + 1}. [${f.severity}] ${f.title} (${f.phase})`,
      `Description: ${f.description}`,
      f.evidence ? `Evidence: ${f.evidence}` : '',
      f.recommendation ? `Recommendation: ${f.recommendation}` : '',
      '',
    ]),
    'Remediation Priorities:',
    ...report.remediation_priorities.map((item, i) => `${i + 1}. ${formatRemediationPriority(item)}`),
    '',
    report.conclusion ? `Conclusion: ${report.conclusion}` : '',
  ].filter(Boolean);

  const blob = new Blob([lines.join('\n')], { type: 'text/plain' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = `engagement_report_${new Date().toISOString().slice(0, 10)}.txt`;
  a.click();
  URL.revokeObjectURL(a.href);
}

function exportEngagementHTML(report: EngagementReport, engagementName: string): void {
  const escape = (value: string) =>
    value
      .replaceAll('&', '&amp;')
      .replaceAll('<', '&lt;')
      .replaceAll('>', '&gt;');

  const html = `<!doctype html>
<html>
<head>
  <meta charset="utf-8" />
  <title>AD VAPT Report</title>
  <style>
    body { font-family: Arial, sans-serif; margin: 32px; color: #111827; line-height: 1.5; }
    h1, h2, h3 { color: #0f172a; }
    .meta, .card { border: 1px solid #d1d5db; border-radius: 12px; padding: 16px; margin-bottom: 16px; }
    .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; background: #eef2ff; color: #3730a3; font-size: 12px; }
    pre { white-space: pre-wrap; background: #f8fafc; padding: 12px; border-radius: 8px; border: 1px solid #e5e7eb; }
  </style>
</head>
<body>
  <h1>Active Directory VAPT Report</h1>
  <div class="meta">
    <p><strong>Engagement:</strong> ${escape(engagementName)}</p>
    <p><strong>Generated:</strong> ${escape(new Date(report.generatedAt).toLocaleString())}</p>
    <p><strong>Model:</strong> ${escape(report.model)}</p>
    <p><strong>Phases:</strong> ${escape(report.phasesIncluded.join(', '))}</p>
    <p><strong>Risk Score:</strong> ${report.risk_score}/10</p>
  </div>
  <div class="card">
    <h2>Executive Summary</h2>
    <p>${escape(report.overall_summary)}</p>
  </div>
  ${report.methodology ? `<div class="card"><h2>Methodology</h2><p>${escape(report.methodology)}</p></div>` : ''}
  ${report.scope ? `<div class="card"><h2>Scope</h2><p>${escape(report.scope)}</p></div>` : ''}
  <div class="card">
    <h2>Attack Kill Chain</h2>
    <ol>${report.kill_chain.map(step => `<li>${escape(step)}</li>`).join('')}</ol>
  </div>
  <div class="card">
    <h2>Findings</h2>
    ${report.critical_findings.map(f => `
      <h3>${escape(f.title)} <span class="badge">${escape(f.severity)}</span></h3>
      <p><strong>Phase:</strong> ${escape(f.phase)}</p>
      <p>${escape(f.description)}</p>
      ${f.evidence ? `<pre>${escape(f.evidence)}</pre>` : ''}
      ${f.recommendation ? `<p><strong>Recommendation:</strong> ${escape(f.recommendation)}</p>` : ''}
    `).join('')}
  </div>
  <div class="card">
    <h2>Remediation Priorities</h2>
    <ol>${report.remediation_priorities.map(item => `<li>${escape(formatRemediationPriority(item))}</li>`).join('')}</ol>
  </div>
  ${report.conclusion ? `<div class="card"><h2>Conclusion</h2><p>${escape(report.conclusion)}</p></div>` : ''}
</body>
</html>`;

  const blob = new Blob([html], { type: 'text/html' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = `engagement_report_${new Date().toISOString().slice(0, 10)}.html`;
  a.click();
  URL.revokeObjectURL(a.href);
}

function exportEngagementCSV(report: EngagementReport): void {
  const headers = ['Severity', 'Title', 'Phase', 'Description', 'Recommendation'];
  const rows = report.critical_findings.map(f => [
    f.severity,
    `"${f.title.replace(/"/g, '""')}"`,
    f.phase,
    `"${f.description.replace(/"/g, '""')}"`,
    `"${(f.recommendation || '').replace(/"/g, '""')}"`
  ]);

  const csvContent = [
    headers.join(','),
    ...rows.map(row => row.join(','))
  ].join('\n');

  const blob = new Blob([csvContent], { type: 'text/csv' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = `engagement_findings_${new Date().toISOString().slice(0, 10)}.csv`;
  a.click();
  URL.revokeObjectURL(a.href);
}

async function exportEngagementPDF(report: EngagementReport, engagementName: string): Promise<void> {
  // jspdf + its autotable plugin are ~154 kB minified — more than the rest of this
  // route combined. They are needed only when someone clicks Download, so they are
  // imported here rather than at module scope: the report page otherwise paid for a
  // PDF library it would never use. The cost moves to the click, once.
  const [{ default: jsPDF }, { default: autoTable }] = await Promise.all([
    import('jspdf'),
    import('jspdf-autotable'),
  ]);

  const doc = new jsPDF();
  const pageWidth = doc.internal.pageSize.getWidth();
  const pageHeight = doc.internal.pageSize.getHeight();
  const margin = 20;
  const contentWidth = pageWidth - (margin * 2);
  let y = 30;

  // ─── Helpers ───────────────────────────────────────────────────────────────
  const sanitizePdfText = (value: string | undefined): string =>
    (value ?? '')
      .replace(/\u0000/g, '')
      .replace(/[^\x09\x0A\x0D\x20-\x7E]/g, ' ')
      .replace(/\s+\n/g, '\n')
      .replace(/\n{3,}/g, '\n\n')
      .trim();

  const looksLikeCommand = (line: string): boolean => {
    // Named tool invocations
    if (/^(?:sudo\s+)?(?:impacket-[\w-]+|nxc\b|crackmapexec\b|cme\b|ldapsearch\b|certipy\b|hashcat\b|john\b|python\d*\b|printerbug\.py|zerologon\S*\.py|bloodhound-python|enum4linux-ng|nmap\b|smbclient\b|smbget\b|mitm6\b|responder\b|ntlmrelayx(?:\.py)?\b|secretsdump(?:\.py)?\b|GetNPUsers(?:\.py)?\b|rpcclient\b|evil-winrm\b|wmiexec\b|psexec(?:\.py)?\b|ticketer(?:\.py)?\b|kerbrute\b|chisel\b|ligolo\b|nc\b|netcat\b|socat\b|msfconsole\b|msfvenom\b)/i.test(line)) return true;
    // Common pentest flags
    if (/(?:^|\s)(?:-u\s|-p\s|--dc-ip|--delegate-access|--no-pass|--continue-on-success|--wordlist|--hashes\s|-hashes\s|--target-file|-tf\s|--smb2support|-smb2support)\b/.test(line)) return true;
    // Any .py script invocation
    if (/^(?:sudo\s+)?(?:python\d*\s+)?\S+\.py(?:\s|$)/.test(line)) return true;
    return false;
  };

  const extractCommandLines = (finding: EngagementReport['critical_findings'][number]): string[] => {
    const candidates = [
      ...sanitizePdfText(finding.evidence).split('\n'),
      ...sanitizePdfText(finding.recommendation).split('\n'),
    ].map(line => line.trim()).filter(Boolean);

    return [...new Set(candidates.filter(looksLikeCommand))].slice(0, 6);
  };

  const extractOutputLines = (finding: EngagementReport['critical_findings'][number]): string[] => {
    const lines = sanitizePdfText(finding.evidence).split('\n').map(line => line.trim()).filter(Boolean);
    const filtered = lines.filter(line => !looksLikeCommand(line));
    return filtered.slice(0, 12);
  };

  const summarizePhase = (phase: string): string => {
    if (phase === 'RECON') return 'Reconnaissance and exposure validation';
    if (phase === 'PHASE2A') return 'Initial access and credential abuse';
    if (phase === 'PHASE2B') return 'Post-exploitation, privilege escalation, and domain actions';
    return phase;
  };

  const topFindings = report.critical_findings
    .filter(f => ['CRITICAL', 'HIGH'].includes(f.severity))
    .slice(0, 6)
    .map(f => `${f.severity}: ${sanitizePdfText(f.title)}`);

  const remediationSummary = [
    ...report.remediation_priorities.map(formatRemediationPriority).filter(Boolean),
    ...report.critical_findings.map(f => sanitizePdfText(f.recommendation)).filter(Boolean),
  ]
    .filter(Boolean)
    .filter(item => !looksLikeCommand(item))
    .filter(item => !/^\d+\.\s*$/.test(item));

  const uniqueRemediationSummary = [...new Set(remediationSummary)].slice(0, 12);
  let tocPage = 0;
  let introPage = 0;
  let attackPathPage = 0;
  let findingsPage = 0;
  let recommendationsPage = 0;

  const addFooter = () => {
    const pageCount = (doc as any).internal.getNumberOfPages();
    for (let i = 1; i <= pageCount; i++) {
      doc.setPage(i);
      doc.setFontSize(8);
      doc.setTextColor(148, 163, 184);
      doc.text(`AD-VAPT C2 | Confidential Security Report | ${engagementName}`, margin, pageHeight - 10);
      doc.text(`Page ${i} of ${pageCount}`, pageWidth - margin - 15, pageHeight - 10);
    }

    doc.setPage(tocPage);
    doc.setTextColor(15, 23, 42);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(14);
    doc.text('TABLE OF CONTENTS', margin, 30);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(10);
    doc.setTextColor(51, 65, 85);

    const tocEntries: Array<[string, number]> = [
      ['1. Introduction & Engagement Context', introPage],
      ['2. Attack Path / Compromise Narrative', attackPathPage],
      ['3. Detailed Findings & Proof of Concept', findingsPage],
      ['4. Recommendations & Remediation Priorities', recommendationsPage],
    ];

    let tocY = 44;
    tocEntries.forEach(([label, page]) => {
      doc.text(label, margin, tocY);
      doc.text(String(page), pageWidth - margin, tocY, { align: 'right' });
      doc.setDrawColor(226, 232, 240);
      doc.line(margin, tocY + 2, pageWidth - margin - 8, tocY + 2);
      tocY += 12;
    });
  };

  const checkPage = (needed: number) => {
    if (y + needed > pageHeight - 20) {
      doc.addPage();
      y = 20;
      return true;
    }
    return false;
  };

  const drawSectionHeader = (title: string) => {
    checkPage(20);
    doc.setFontSize(16);
    doc.setFont('helvetica', 'bold');
    doc.setTextColor(15, 23, 42);
    doc.text(title, margin, y);
    y += 4;
    doc.setDrawColor(226, 232, 240);
    doc.line(margin, y, pageWidth - margin, y);
    y += 12;
  };

  const drawParagraph = (text: string, fontSize = 10, lineHeight = 5.2, color: [number, number, number] = [51, 65, 85]) => {
    const safe = sanitizePdfText(text);
    if (!safe) return;
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(fontSize);
    doc.setTextColor(color[0], color[1], color[2]);
    const lines = doc.splitTextToSize(safe, contentWidth);
    checkPage(lines.length * lineHeight + 4);
    doc.text(lines, margin, y);
    y += (lines.length * lineHeight) + 4;
  };

  const drawBulletList = (items: string[], color: [number, number, number] = [51, 65, 85]) => {
    for (const item of items) {
      const safe = sanitizePdfText(item);
      if (!safe) continue;
      const lines = doc.splitTextToSize(safe, contentWidth - 8);
      checkPage(lines.length * 5 + 4);
      doc.setFont('helvetica', 'normal');
      doc.setFontSize(10);
      doc.setTextColor(color[0], color[1], color[2]);
      doc.text('-', margin, y);
      doc.text(lines, margin + 6, y);
      y += (lines.length * 5) + 2;
    }
    y += 2;
  };

  const drawCodeBlock = (title: string, lines: string[]) => {
    const cleanLines = lines.map(sanitizePdfText).filter(Boolean);
    if (cleanLines.length === 0) return;

    checkPage(18);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(10);
    doc.setTextColor(15, 23, 42);
    doc.text(title, margin, y);
    y += 6;

    const wrapped = cleanLines.flatMap(line => doc.splitTextToSize(line, contentWidth - 10));
    const boxHeight = Math.max(12, (wrapped.length * 4.4) + 8);
    checkPage(boxHeight + 4);
    doc.setFillColor(15, 23, 42);
    doc.rect(margin, y, contentWidth, boxHeight, 'F');
    doc.setFont('courier', 'normal');
    doc.setFontSize(8);
    doc.setTextColor(52, 211, 153);
    doc.text(wrapped, margin + 4, y + 6);
    y += boxHeight + 6;
  };

  // ─── PAGE 1: TITLE & SUMMARY ───────────────────────────────────────────────
  
  // Header Logo/Title
  doc.setFillColor(15, 23, 42);
  doc.rect(0, 0, pageWidth, 50, 'F');
  doc.setTextColor(255, 255, 255);
  doc.setFontSize(28);
  doc.setFont('helvetica', 'bold');
  doc.text('VAPT ENGAGEMENT REPORT', margin, 32);
  
  y = 70;
  doc.setTextColor(15, 23, 42);
  doc.setFontSize(12);
  doc.setFont('helvetica', 'bold');
  doc.text('ENGAGEMENT OVERVIEW', margin, y);
  y += 10;
  
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(10);
  doc.setTextColor(71, 85, 105);
  doc.text(`Target Engagement:   ${engagementName}`, margin, y); y += 6;
  doc.text(`Assessment Date:     ${new Date(report.generatedAt).toLocaleDateString()}`, margin, y); y += 6;
  doc.text(`AI Model Analyst:    ${report.model}`, margin, y); y += 6;
  doc.text(`Phases Analysed:     ${report.phasesIncluded.join(', ')}`, margin, y); y += 15;

  // Risk Dashboard
  const scoreColor = report.risk_score >= 9 ? [185, 28, 28] : report.risk_score >= 7 ? [194, 65, 12] : [30, 64, 175];
  doc.setFillColor(248, 250, 252);
  doc.roundedRect(margin, y, contentWidth, 35, 3, 3, 'F');
  
  doc.setFontSize(24);
  doc.setFont('helvetica', 'bold');
  doc.setTextColor(scoreColor[0], scoreColor[1], scoreColor[2]);
  doc.text(String(report.risk_score), margin + 15, y + 22);
  
  doc.setFontSize(14);
  doc.text(RISK_LABEL(report.risk_score).split(' — ')[0], margin + 40, y + 16);
  doc.setFontSize(10);
  doc.setFont('helvetica', 'normal');
  doc.setTextColor(100, 116, 139);
  doc.text('Overall Risk Rating', margin + 40, y + 24);
  
  y += 50;

  // Executive Summary
  doc.setFontSize(14);
  doc.setFont('helvetica', 'bold');
  doc.setTextColor(15, 23, 42);
  doc.text('EXECUTIVE SUMMARY', margin, y);
  y += 8;
  doc.setFontSize(11);
  doc.setFont('helvetica', 'normal');
  doc.setTextColor(51, 65, 85);
  const splitSummary = doc.splitTextToSize(report.overall_summary, contentWidth);
  doc.text(splitSummary, margin, y);
  y += (splitSummary.length * 6) + 20;

  // Statistics Table
  autoTable(doc, {
    startY: y,
    head: [['Assessment Metric', 'Result']],
    body: [
      ['Total Live Hosts Discovered', report.statistics.hosts_discovered],
      ['Compromised Credentials', report.statistics.credentials_captured],
      ['Domain Controller Compromised', report.statistics.domain_compromised ? 'YES (CRITICAL)' : 'NO'],
      ['Critical/High Findings', report.critical_findings.filter(f => ['CRITICAL', 'HIGH'].includes(f.severity)).length],
    ],
    theme: 'grid',
    headStyles: { fillColor: [15, 23, 42], fontSize: 10 },
    styles: { fontSize: 9, cellPadding: 4 },
    margin: { left: margin, right: margin },
  });

  // ─── TABLE OF CONTENTS (page after title, regardless of autoTable overflow) ─
  doc.addPage();
  tocPage = (doc as any).internal.getCurrentPageInfo().pageNumber;

  // ─── INTRODUCTION ──────────────────────────────────────────────────────────
  doc.addPage();
  introPage = (doc as any).internal.getCurrentPageInfo().pageNumber;
  y = 30;
  drawSectionHeader('INTRODUCTION');

  drawParagraph(
    `This report documents the Active Directory VAPT engagement for ${engagementName}. `
    + `It consolidates findings from ${report.phasesIncluded.join(', ')} and presents the observed attack path, `
    + `technical findings, proof of concept evidence, and recommended remediation actions.`
  );

  if (report.scope) {
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(10);
    doc.setTextColor(15, 23, 42);
    doc.text('ASSESSMENT SCOPE', margin, y);
    y += 6;
    drawParagraph(report.scope);
  }

  if (report.methodology) {
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(10);
    doc.setTextColor(15, 23, 42);
    doc.text('METHODOLOGY', margin, y);
    y += 6;
    drawParagraph(report.methodology);
  }

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(10);
  doc.setTextColor(15, 23, 42);
  doc.text('ASSESSMENT HIGHLIGHTS', margin, y);
  y += 6;
  drawBulletList([
    `Risk rating: ${RISK_LABEL(report.risk_score)} (${report.risk_score}/10).`,
    `Live hosts identified: ${report.statistics.hosts_discovered}.`,
    `Credential artifacts captured: ${report.statistics.credentials_captured}.`,
    `Domain compromised: ${report.statistics.domain_compromised ? 'Yes' : 'No'}.`,
    ...topFindings,
  ]);

  // ─── PAGE 4: ATTACK PATH & DC COMPROMISE ───────────────────────────────────
  doc.addPage();
  attackPathPage = (doc as any).internal.getCurrentPageInfo().pageNumber;
  y = 30;
  drawSectionHeader('ATTACK PATH ANALYSIS');

  if (report.statistics.domain_compromised) {
    doc.setFillColor(254, 242, 242);
    doc.setDrawColor(239, 68, 68);
    doc.roundedRect(margin, y, contentWidth, 24, 2, 2, 'FD');
    doc.setTextColor(153, 27, 27);
    doc.setFontSize(12);
    doc.setFont('helvetica', 'bold');
    doc.text('CRITICAL: DOMAIN COMPROMISE CONFIRMED', margin + 10, y + 11);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(9);
    doc.text('The assessment reached domain-level impact and should be treated as a full AD security incident.', margin + 10, y + 18);
    y += 34;
  }

  doc.setFontSize(11);
  doc.setFont('helvetica', 'bold');
  doc.setTextColor(15, 23, 42);
  doc.text('KILL CHAIN PROGRESSION:', margin, y);
  y += 10;
  
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(10);
  doc.setTextColor(51, 65, 85);
  
  report.kill_chain.forEach((step, i) => {
    const cleanStep = step.replace(/^Step\s+\d+[:\-\s]+/i, '').trim();
    const splitStep = doc.splitTextToSize(`STEP ${i + 1}: ${cleanStep}`, contentWidth - 10);
    checkPage(splitStep.length * 6 + 10);
    
    // Draw step circle
    doc.setFillColor(241, 245, 249);
    doc.circle(margin + 5, y + 2, 4, 'F');
    doc.setTextColor(71, 85, 105);
    doc.setFont('helvetica', 'bold');
    doc.text(String(i + 1), margin + 4, y + 3.5);
    
    doc.setFont('helvetica', 'normal');
    doc.setTextColor(51, 65, 85);
    doc.text(splitStep, margin + 15, y + 3);
    y += (splitStep.length * 6) + 8;
  });

  if (report.statistics.domain_compromised) {
    checkPage(40);
    y += 4;
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(11);
    doc.setTextColor(15, 23, 42);
    doc.text('HOW THE DOMAIN WAS COMPROMISED', margin, y);
    y += 8;
    drawBulletList([
      `Initial foothold and abuse path were established from the validated weaknesses captured in the phase outputs.`,
      `Privilege escalation and credential access expanded the operator's reach across the environment.`,
      `Domain-level indicators were observed in the findings set, including high-impact actions such as DCSync, krbtgt exposure, Golden Ticket material, or equivalent DC compromise activity.`,
      `As a result, the AD environment should be treated as fully compromised until credentials, trusts, tickets, and persistence paths are remediated.`,
    ]);
  }

  // ─── DETAILED FINDINGS & POC ────────────────────────────────────────────────
  doc.addPage();
  findingsPage = (doc as any).internal.getCurrentPageInfo().pageNumber;
  y = 30;
  drawSectionHeader('DETAILED FINDINGS & EVIDENCE (POC)');

  report.critical_findings.forEach((f, i) => {
    const commandLines = extractCommandLines(f);
    const outputLines = extractOutputLines(f);
    checkPage(60);
    
    // Finding Header
    doc.setFillColor(248, 250, 252);
    doc.rect(margin, y, contentWidth, 10, 'F');
    doc.setFontSize(11);
    doc.setFont('helvetica', 'bold');
    doc.setTextColor(15, 23, 42);
    doc.text(`${i + 1}. ${f.title}`, margin + 5, y + 7);
    y += 15;

    // Metadata
    const sevColor = f.severity === 'CRITICAL' ? [185, 28, 28] : f.severity === 'HIGH' ? [194, 65, 12] : [51, 65, 85];
    doc.setFontSize(9);
    doc.setTextColor(sevColor[0], sevColor[1], sevColor[2]);
    doc.text(`SEVERITY: ${f.severity}`, margin, y);
    doc.setTextColor(100, 116, 139);
    doc.text(`|  PHASE: ${f.phase}`, margin + 45, y);
    doc.text(`|  CONTEXT: ${sanitizePdfText(summarizePhase(f.phase))}`, margin + 82, y);
    y += 8;

    doc.setFont('helvetica', 'bold');
    doc.setFontSize(10);
    doc.setTextColor(15, 23, 42);
    doc.text('WHAT THIS FINDING MEANS', margin, y);
    y += 6;
    drawParagraph(f.description, 10, 5);

    if (commandLines.length > 0) {
      drawCodeBlock('COMMANDS / TECHNIQUES USED', commandLines);
    }

    if (outputLines.length > 0) {
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(10);
      doc.setTextColor(15, 23, 42);
      doc.text('OBSERVED OUTPUT / PROOF OF CONCEPT', margin, y);
      y += 6;
      drawParagraph(
        'The following output is the supporting evidence captured during execution. It reflects the result that validated this finding.',
        9,
        4.6,
        [71, 85, 105],
      );
      drawCodeBlock('CAPTURED OUTPUT', outputLines);
    }

    y += 10; // Spacer between findings
  });

  // ─── FINAL PAGE: RECOMMENDATIONS ───────────────────────────────────────────
  doc.addPage();
  recommendationsPage = (doc as any).internal.getCurrentPageInfo().pageNumber;
  y = 30;
  drawSectionHeader('RECOMMENDATIONS & REMEDIATION PRIORITIES');

  drawParagraph(
    'This section consolidates the highest-priority remediation actions based on the findings above. '
    + 'These actions should be tracked as incident response and hardening work items.'
  );

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(10);
  doc.setTextColor(15, 23, 42);
  doc.text('OVERALL REMEDIATION PRIORITIES', margin, y);
  y += 6;
  drawBulletList(uniqueRemediationSummary.slice(0, 6));

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(10);
  doc.setTextColor(15, 23, 42);
  doc.text('FINDING-BY-FINDING REMEDIATION', margin, y);
  y += 8;

  report.critical_findings.forEach((finding, index) => {
    const recommendation = sanitizePdfText(finding.recommendation);
    if (!recommendation) return;

    checkPage(24);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(10);
    doc.setTextColor(15, 23, 42);
    doc.text(`${index + 1}. ${sanitizePdfText(finding.title)}`, margin, y);
    y += 6;
    drawParagraph(recommendation, 9.5, 4.8, [51, 65, 85]);
    y += 2;
  });

  addFooter();
  doc.save(`AD_VAPT_Report_${engagementName}_${new Date().toISOString().slice(0, 10)}.pdf`);
}


function EngagementReportPanel({
  report, generating, onGenerate, hasRuns, engagementName,
}: {
  report: EngagementReport | null;
  generating: boolean;
  onGenerate: () => void;
  hasRuns: boolean;
  engagementName: string;
}) {
  return (
    <div className="panel space-y-4">
      {/* Header row */}
      <div className="flex items-center justify-between px-4 pt-4 flex-wrap gap-2">
        <div className="flex items-center gap-2 flex-wrap">
          <Target className="h-4 w-4 text-signal-red" />
          <p className="text-sm font-semibold text-ink">Full VAPT Report</p>
          {report && (
            <span className="text-2xs font-mono text-ghost">
              · {new Date(report.generatedAt).toLocaleString()} · {report.model}
            </span>
          )}
          <span className="text-2xs font-mono text-ghost">· uses latest RECON + PHASE2A + PHASE2B outputs</span>
        </div>
        <div className="flex items-center gap-2 flex-wrap">
          {report && (
            <>
              <button
                onClick={() => {
                  // Dynamic import can reject (chunk fetch failure). The function is
                  // now async, so an unhandled rejection here would surface as a
                  // console error and no download, with nothing on screen to
                  // explain it. Swallow it visibly instead.
                  exportEngagementPDF(report, engagementName).catch((err) => {
                    console.error('PDF export failed', err);
                    alert('Could not build the PDF. See the browser console for details.');
                  });
                }}
                className="flex items-center gap-1.5 text-xs font-mono text-signal-red hover:text-white
                           border border-signal-red/30 hover:bg-signal-red/10 px-3 py-1.5 transition-colors"
                title="Download PDF report"
              >
                <Download className="h-3.5 w-3.5" /> .pdf
              </button>
              <button
                onClick={() => exportEngagementMarkdown(report, engagementName)}
                className="flex items-center gap-1.5 text-xs font-mono text-ghost hover:text-mist
                           border border-wire hover:border-arc-700 px-3 py-1.5 transition-colors"
                title="Download Markdown report"
              >
                <Download className="h-3.5 w-3.5" /> .md
              </button>
              <button
                onClick={() => exportEngagementCSV(report)}
                className="flex items-center gap-1.5 text-xs font-mono text-ghost hover:text-mist
                           border border-wire hover:border-arc-700 px-3 py-1.5 transition-colors"
                title="Download CSV findings"
              >
                <Download className="h-3.5 w-3.5" /> .csv
              </button>
              <button
                onClick={() => exportEngagementJSON(report)}
                className="flex items-center gap-1.5 text-xs font-mono text-ghost hover:text-mist
                           border border-wire hover:border-arc-700 px-3 py-1.5 transition-colors"
                title="Download JSON report"
              >
                <Download className="h-3.5 w-3.5" /> .json
              </button>
              <button
                onClick={() => exportEngagementHTML(report, engagementName)}
                className="flex items-center gap-1.5 text-xs font-mono text-ghost hover:text-mist
                           border border-wire hover:border-arc-700 px-3 py-1.5 transition-colors"
                title="Download HTML report"
              >
                <Download className="h-3.5 w-3.5" /> .html
              </button>
              <button
                onClick={() => window.print()}
                className="flex items-center gap-1.5 text-xs font-mono text-ghost hover:text-mist
                           border border-wire hover:border-arc-700 px-3 py-1.5 transition-colors"
                title="Print / Save as PDF"
              >
                <Printer className="h-3.5 w-3.5" /> Print
              </button>
            </>
          )}
          <button
            onClick={onGenerate}
            disabled={generating || !hasRuns}
            className={cn(
              'flex items-center gap-2 px-4 py-2 text-xs font-medium border transition-colors',
              generating
                ? 'border-arc-700 text-ghost cursor-not-allowed'
                : !hasRuns
                ? 'border-wire text-ghost cursor-not-allowed opacity-40'
                : 'border-signal-red/60 bg-signal-red/5 text-signal-red hover:bg-signal-red/10',
            )}
          >
            {generating
              ? <><RefreshCw className="h-3.5 w-3.5 animate-spin" /> Building VAPT report…</>
              : <><Brain className="h-3.5 w-3.5" /> {report ? 'Re-generate VAPT Report' : 'Generate VAPT Report'}</>}
          </button>
        </div>
      </div>

      {generating && (
        <div className="px-4 pb-2">
          <div className="flex items-center gap-3 px-4 py-3 border border-arc-700/40 bg-arc-400/5">
            <RefreshCw className="h-4 w-4 text-arc-400 animate-spin shrink-0" />
            <div>
              <p className="text-xs text-arc-300">Ollama is synthesising all phase outputs…</p>
              <p className="text-2xs text-ghost font-mono mt-0.5">This combines RECON, Phase 2A, and Phase 2B into one review report</p>
            </div>
          </div>
        </div>
      )}

      {!report && !generating && (
        <div className="px-4 pb-4">
          <div className="py-10 text-center border border-dashed border-wire">
            <Brain className="h-10 w-10 text-wire mx-auto mb-3" />
            <p className="text-sm text-mist">No VAPT report yet</p>
            <p className="text-xs text-ghost mt-1">
              {hasRuns
                ? 'Click "Generate VAPT Report" to analyse the latest phase outputs together.'
                : 'Run the phases first, then generate the combined report.'}
            </p>
          </div>
        </div>
      )}

      {report && !generating && (
        <div className="px-4 pb-6 space-y-5">

          {/* ── Risk score + summary ── */}
          <div className={cn(
            'flex items-start gap-6 px-5 py-4 border',
            report.risk_score >= 9 ? 'border-red-700/50 bg-red-900/10'
            : report.risk_score >= 7 ? 'border-orange-700/40 bg-orange-900/10'
            : 'border-wire bg-pit/30',
          )}>
            <div className="text-center shrink-0">
              <p className={cn('text-5xl font-bold font-tabular', RISK_COLOR(report.risk_score))}>
                {report.risk_score}
              </p>
              <p className="text-2xs text-ghost font-mono">/10</p>
              <p className={cn('text-2xs font-bold mt-1', RISK_COLOR(report.risk_score))}>RISK</p>
            </div>
            <div className="flex-1">
              <p className={cn('text-sm font-bold mb-2', RISK_COLOR(report.risk_score))}>
                {RISK_LABEL(report.risk_score)}
              </p>
              <p className="text-xs text-mist leading-relaxed">{report.overall_summary}</p>
            </div>
          </div>

          {/* ── Scope + Methodology (two columns) ── */}
          {(report.scope || report.methodology) && (
            <div className="grid grid-cols-2 gap-3">
              {report.scope && (
                <div className="panel-flat px-4 py-3">
                  <p className="section-head mb-1.5">Scope</p>
                  <p className="text-xs text-mist">{report.scope}</p>
                </div>
              )}
              {report.methodology && (
                <div className="panel-flat px-4 py-3">
                  <p className="section-head mb-1.5">Methodology</p>
                  <p className="text-xs text-mist">{report.methodology}</p>
                </div>
              )}
            </div>
          )}

          {/* ── Stats ── */}
          <div className="grid grid-cols-4 gap-3">
            {[
              { label: 'Phases Completed',    val: report.phasesIncluded.join(', '), mono: true },
              { label: 'Hosts Discovered',     val: String(report.statistics.hosts_discovered) },
              { label: 'Credentials Captured', val: String(report.statistics.credentials_captured) },
              { label: 'Domain Compromised',   val: report.statistics.domain_compromised ? 'YES' : 'NO',
                danger: report.statistics.domain_compromised },
            ].map(({ label, val, danger, mono }) => (
              <div key={label} className="panel-flat px-3 py-3 text-center">
                <p className={cn(
                  'font-bold font-tabular',
                  danger ? 'text-signal-red text-xl' : 'text-arc-400 text-lg',
                  mono && 'text-xs font-mono text-mist',
                )}>{val}</p>
                <p className="text-2xs font-mono text-ghost mt-1">{label}</p>
              </div>
            ))}
          </div>

          {/* ── Affected Systems ── */}
          {report.affected_systems && report.affected_systems.length > 0 && (
            <div>
              <p className="section-head mb-2">Affected Systems</p>
              <div className="flex flex-wrap gap-2">
                {report.affected_systems.map((s, i) => (
                  <span key={i} className="px-2 py-1 text-2xs font-mono border border-signal-yellow/30
                                           bg-signal-yellow/5 text-signal-yellow">
                    {s}
                  </span>
                ))}
              </div>
            </div>
          )}

          {/* ── Kill Chain ── */}
          {report.kill_chain.length > 0 && (
            <div>
              <p className="section-head mb-2">Attack Kill Chain</p>
              <div className="relative pl-6 space-y-0">
                {report.kill_chain.map((step, i) => (
                  <div key={i} className="flex items-start gap-3 pb-3 relative">
                    <div className="absolute left-[-18px] top-0 flex flex-col items-center">
                      <div className={cn(
                        'h-5 w-5 rounded-full border-2 flex items-center justify-center text-2xs font-bold shrink-0',
                        i === 0 ? 'border-arc-400 bg-arc-400/10 text-arc-400'
                        : i === report.kill_chain.length - 1 ? 'border-signal-red bg-signal-red/10 text-signal-red'
                        : 'border-wire bg-pit text-ghost',
                      )}>{i + 1}</div>
                      {i < report.kill_chain.length - 1 && (
                        <div className="w-px flex-1 bg-wire mt-0.5" style={{ minHeight: '16px' }} />
                      )}
                    </div>
                    <p className="text-xs text-mist font-mono pt-0.5 leading-relaxed">{step}</p>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* ── Findings ── */}
          {report.critical_findings.length > 0 && (
            <div>
              <p className="section-head mb-2">
                Findings ({report.critical_findings.length})
                <span className="ml-2 text-signal-red font-normal">
                  {report.critical_findings.filter(f => ['CRITICAL','HIGH'].includes(f.severity)).length} CRIT/HIGH
                </span>
              </p>
              <div className="space-y-2">
                {[...report.critical_findings]
                  .sort((a, b) => {
                    const o: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
                    return (o[a.severity] ?? 9) - (o[b.severity] ?? 9);
                  })
                  .map((f, i) => (
                    <EngagementFindingCard key={i} finding={f} index={i} />
                  ))}
              </div>
            </div>
          )}

          {/* ── Remediation Priorities ── */}
          {report.remediation_priorities.length > 0 && (
            <div>
              <p className="section-head mb-2">Remediation Priorities</p>
              <div className="space-y-2">
                {report.remediation_priorities.map((r, i) => (
                  <div key={i} className="flex items-start gap-3 px-4 py-2.5 border border-wire bg-pit/20">
                    <span className={cn(
                      'text-2xs font-bold px-1.5 py-0.5 shrink-0 font-mono',
                      i === 0 ? 'bg-red-900/40 text-red-400 border border-red-700/40'
                      : i === 1 ? 'bg-orange-900/30 text-orange-400 border border-orange-700/30'
                      : i === 2 ? 'bg-yellow-900/20 text-yellow-400 border border-yellow-700/20'
                      : 'bg-pit text-ghost border border-wire',
                    )}>P{i + 1}</span>
                    <p className="text-xs text-mist">{formatRemediationPriority(r)}</p>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* ── Conclusion ── */}
          {report.conclusion && (
            <div className="border border-arc-700/40 bg-arc-400/5 px-4 py-3">
              <p className="section-head mb-1.5">Conclusion</p>
              <p className="text-xs text-mist leading-relaxed">{report.conclusion}</p>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

// ─── Per-Phase Run Card ───────────────────────────────────────────────────────

function RunCard({ run, onAnalyse, analysing }: {
  run: PhaseRun; onAnalyse: (id: string) => void; analysing: boolean;
}) {
  const [open,          setOpen]          = useState(!!run.aiReview);
  const [showRawOutput, setShowRawOutput] = useState(false);
  // Run-list payloads are metadata-only: the terminal body is fetched on
  // first expand and kept per card.
  const [rawBody,       setRawBody]       = useState<string | null>(null);
  const [rawError,      setRawError]      = useState(false);
  const meta = PHASE_META[run.phase] ?? { label: run.phase, icon: Brain, color: 'text-ghost' };
  const Icon = meta.icon;

  async function toggleRawOutput() {
    const next = !showRawOutput;
    setShowRawOutput(next);
    if (!next || rawBody !== null || rawError || !run.outputBytes) return;
    try {
      const res = await fetch(`/api/phase-runs/${run.id}`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const full = await res.json() as PhaseRun;
      setRawBody(full.rawOutput ?? '');
    } catch {
      setRawError(true);
    }
  }

  return (
    <div className="panel">
      <button
        onClick={() => setOpen(v => !v)}
        className="w-full flex items-center gap-3 px-4 py-3 hover:bg-pit/40 transition-colors text-left"
      >
        <Icon className={cn('h-4 w-4 shrink-0', meta.color)} />
        <div className="flex-1 min-w-0">
          <div className="flex items-center gap-2 flex-wrap">
            <span className="text-xs font-mono text-mist">{meta.label}</span>
            <span className={cn(
              'chip text-2xs',
              run.status === 'COMPLETED' ? 'chip-green'
                : run.status === 'FAILED' ? 'chip-red'
                : run.status === 'RUNNING' ? 'chip-yellow animate-pulse-slow'
                : 'chip-yellow',
            )}>{run.status}</span>
            {run.aiReview && (
              <span className="flex items-center gap-1 text-2xs font-mono text-arc-400">
                <Brain className="h-3 w-3" /> AI ready
              </span>
            )}
            {!!run.outputBytes && (
              <span className="flex items-center gap-1 text-2xs font-mono text-ghost">
                <Terminal className="h-3 w-3" />
                {Math.round(run.outputBytes / 1024)}kb output
              </span>
            )}
          </div>
          <p className="text-2xs text-ghost font-mono mt-0.5">
            {new Date(run.startedAt).toLocaleString()}
            {run.exitCode !== null ? ` · exit ${run.exitCode}` : ''}
          </p>
        </div>
        {open
          ? <ChevronDown className="h-4 w-4 text-ghost shrink-0" />
          : <ChevronRight className="h-4 w-4 text-ghost shrink-0" />}
      </button>

      {open && (
        <div className="px-4 pb-4 border-t border-wire space-y-4">
          {/* AI Analysis */}
          <div className="mt-3">
            <AiReport
              review={run.aiReview ?? null}
              phaseRunId={run.id}
              isAnalysing={analysing}
              onRequestAnalysis={() => onAnalyse(run.id)}
              phaseName={run.phase}
            />
          </div>

          {/* Raw Script Output */}
          {!!run.outputBytes && (
            <div>
              <button
                onClick={toggleRawOutput}
                className="flex items-center gap-2 text-xs font-mono text-ghost hover:text-mist transition-colors py-1"
              >
                <Terminal className="h-3.5 w-3.5" />
                {showRawOutput ? 'Hide' : 'Show'} script output
                <span className="text-ghost/60">(DB copy is redacted)</span>
                {showRawOutput
                  ? <ChevronDown className="h-3 w-3" />
                  : <ChevronRight className="h-3 w-3" />}
              </button>
              {showRawOutput && (
                <div className="mt-2 space-y-2">
                  {rawError
                    ? <p className="text-2xs font-mono text-signal-red">Failed to load the stored output.</p>
                    : rawBody === null
                    ? <p className="text-2xs font-mono text-ghost">Loading output…</p>
                    : <TerminalOutput output={rawBody} maxHeight="500px" />}
                  <RawOutputReveal phaseRunId={run.id} maxHeight="60vh" />
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

// ─── Main Page ────────────────────────────────────────────────────────────────

function ReportPage() {
  const { activeScanJobId, setActiveScanJobId, analysingPhaseRunId, setAnalysingPhaseRunId } = useEngagement();
  const { addToast } = useUI();
  const searchParams = useSearchParams();

  const [scanJobId,        setScanJobId]        = useState(searchParams.get('scanJobId') || activeScanJobId || '');
  const [scanJobName,      setScanJobName]      = useState('');
  const [runs,             setRuns]             = useState<PhaseRun[]>([]);
  const [loading,          setLoading]          = useState(false);
  const [engReport,        setEngReport]        = useState<EngagementReport | null>(null);
  const [generatingEng,    setGeneratingEng]    = useState(false);
  const [ollamaStatus,     setOllamaStatus]     = useState<OllamaStatus | null>(null);
  const [checkingOllama,   setCheckingOllama]   = useState(false);

  // ── Ollama status ────────────────────────────────────────────────────────
  const checkOllama = useCallback(async () => {
    setCheckingOllama(true);
    try {
      const res  = await fetch('/api/ollama-status');
      const data = await res.json() as OllamaStatus;
      setOllamaStatus(data);
    } catch {
      setOllamaStatus({ ok: false, url: '', model: '', modelInstalled: false, models: [], error: 'Network error' });
    } finally {
      setCheckingOllama(false);
    }
  }, []);

  useEffect(() => { void checkOllama(); }, [checkOllama]);

  // ── Load runs ────────────────────────────────────────────────────────────
  const loadRuns = useCallback(async () => {
    if (!scanJobId) { setRuns([]); setEngReport(null); return; }
    setLoading(true);
    try {
      // Load phase runs
      const res  = await fetch(`/api/phase-runs?scanJobId=${scanJobId}`);
      const data = await res.json() as PhaseRun[];
      setRuns(data);

      // Load existing engagement report from scan job
      const sjRes  = await fetch(`/api/scans/${scanJobId}`);
      if (sjRes.ok) {
        const sj = await sjRes.json() as { name?: string; engagementReport?: string };
        setScanJobName(sj.name ?? '');
        if (sj.engagementReport) {
          try { setEngReport(normalizeEngagementReport(JSON.parse(sj.engagementReport) as EngagementReport)); } catch { /* ignore */ }
        } else {
          setEngReport(null);
        }
      }
    } finally {
      setLoading(false);
    }
  }, [scanJobId]);

  useEffect(() => { void loadRuns(); }, [loadRuns]);

  // ── Realtime cockpit ────────────────────────────────────────────────────
  // The 6 s analysis poll is replaced by the `analyze` event; run status
  // changes (and engagement mutations elsewhere) trigger a full reload.
  useRealtimeSubscribe('analyze', (p) => {
    // Parity with the old poll: only react to the run we ourselves launched.
    if (!analysingPhaseRunId || p.phaseRunId !== analysingPhaseRunId) return;
    setAnalysingPhaseRunId(null);
    void loadRuns().then(() => {
      addToast({ title: 'AI analysis complete', variant: 'success' });
    });
  }, [analysingPhaseRunId, loadRuns, addToast]);

  useRealtimeSubscribe('phase', () => { void loadRuns(); }, [loadRuns]);
  useRealtimeSubscribe('scan', (p) => {
    if (!scanJobId || p.scanJobId === scanJobId) void loadRuns();
  }, [scanJobId, loadRuns]);

  // ── Analyse individual phase run ─────────────────────────────────────────
  async function handleAnalyse(phaseRunId: string) {
    setAnalysingPhaseRunId(phaseRunId);
    try {
      const res = await fetch('/api/analyze', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ phaseRunId }),
      });
      if (!res.ok) throw new Error(await res.text());
      const review = await res.json() as AiReviewData;
      setRuns(prev => prev.map(r => r.id === phaseRunId ? { ...r, aiReview: review } : r));
      setAnalysingPhaseRunId(null);
      addToast({ title: 'AI analysis complete', variant: 'success' });
    } catch (err: unknown) {
      setAnalysingPhaseRunId(null);
      addToast({ title: 'Analysis failed', description: (err as Error).message, variant: 'destructive' });
    }
  }

  // ── Generate full engagement report ─────────────────────────────────────
  async function handleGenerateEngagement() {
    if (!scanJobId) return;
    setGeneratingEng(true);
    try {
      const res = await fetch('/api/analyze/engagement', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scanJobId }),
      });
      if (!res.ok) {
        const e = await res.json() as { error?: string };
        throw new Error(e.error ?? `HTTP ${res.status}`);
      }
      const report = normalizeEngagementReport(await res.json() as EngagementReport);
      setEngReport(report);
      addToast({ title: 'Engagement report ready', variant: 'success' });
    } catch (err: unknown) {
      addToast({ title: 'Report generation failed', description: (err as Error).message, variant: 'destructive' });
    } finally {
      setGeneratingEng(false);
    }
  }

  // ── Group phase runs ─────────────────────────────────────────────────────
  const byPhase: Record<string, PhaseRun[]> = {};
  for (const r of runs) {
    if (!byPhase[r.phase]) byPhase[r.phase] = [];
    byPhase[r.phase].push(r);
  }
  const phaseOrder  = ['RECON', 'PHASE2A', 'PHASE2B'];
  const phases      = phaseOrder.filter(p => byPhase[p]?.length);
  const extraPhases = Object.keys(byPhase).filter(p => !phaseOrder.includes(p));

  const completedRuns = runs.filter(r => r.status === 'COMPLETED');
  const totalReports  = runs.filter(r => r.aiReview).length;

  return (
    <div className="p-6 space-y-5">

      {/* ── Header ── */}
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-3">
          <div className="h-8 w-8 border border-arc-700 bg-arc-400/5 flex items-center justify-center">
            <FileText className="h-4 w-4 text-arc-400" />
          </div>
          <div>
            <h1 className="text-base font-semibold text-ink">Engagement Report</h1>
            <p className="text-2xs font-mono text-ghost">
              Full engagement + per-phase AI analysis · {totalReports}/{runs.length} phases analysed
            </p>
          </div>
        </div>
        <button
          onClick={loadRuns} disabled={loading}
          className="flex items-center gap-1.5 text-xs text-ghost hover:text-arc-400 font-mono transition-colors"
        >
          <RefreshCw className={cn('h-3.5 w-3.5', loading && 'animate-spin')} />
          Refresh
        </button>
      </div>

      {/* ── Ollama status ── */}
      <OllamaStatusBanner status={ollamaStatus} onRefresh={checkOllama} checking={checkingOllama} />

      {/* ── Engagement picker ── */}
      <EngagementPicker
        value={scanJobId}
        onChange={id => { setScanJobId(id); setActiveScanJobId(id); }}
      />

      {scanJobId && (
        <EngagementTimeline runs={runs} />
      )}

      {!scanJobId && (
        <div className="panel-flat py-12 text-center">
          <FileText className="h-10 w-10 text-wire mx-auto mb-3" />
          <p className="text-sm text-mist">Select an engagement above</p>
          <p className="text-xs text-ghost mt-1">The full engagement report and per-phase analysis will appear here.</p>
        </div>
      )}

      {scanJobId && loading && (
        <div className="flex items-center gap-2 text-ghost text-xs font-mono py-4">
          <RefreshCw className="h-3.5 w-3.5 animate-spin" />Loading…
        </div>
      )}

      {scanJobId && !loading && (
        <>
          {/* ── SECTION 1: Full engagement report ── */}
          <EngagementReportPanel
            report={engReport}
            generating={generatingEng}
            onGenerate={handleGenerateEngagement}
            hasRuns={completedRuns.length > 0}
            engagementName={scanJobName}
          />

          {/* ── SECTION 2: Per-phase reports ── */}
          {runs.length > 0 && (
            <div className="space-y-4 pt-2">
              <p className="section-head">Per-Phase Analysis</p>

              {[...phases, ...extraPhases].map(phase => {
                const phaseRuns = byPhase[phase] ?? [];
                const meta = PHASE_META[phase] ?? { label: phase, icon: Brain, color: 'text-ghost' };
                const Icon = meta.icon;

                return (
                  <div key={phase} className="space-y-2">
                    <div className="flex items-center gap-2">
                      <Icon className={cn('h-4 w-4', meta.color)} />
                      <p className="section-head">{meta.label}</p>
                      <span className="text-2xs font-mono text-ghost">
                        ({phaseRuns.length} run{phaseRuns.length !== 1 ? 's' : ''})
                      </span>
                    </div>

                    <div className="space-y-2">
                      {phaseRuns.map(run => (
                        <RunCard
                          key={run.id}
                          run={run}
                          onAnalyse={handleAnalyse}
                          analysing={analysingPhaseRunId === run.id}
                        />
                      ))}
                    </div>
                  </div>
                );
              })}
            </div>
          )}

          {runs.length === 0 && (
            <div className="panel-flat py-12 text-center">
              <Brain className="h-10 w-10 text-wire mx-auto mb-3" />
              <p className="text-sm text-mist">No phase runs yet</p>
              <p className="text-xs text-ghost mt-1">Run Recon, Phase 2A or Phase 2B to generate data.</p>
            </div>
          )}
        </>
      )}
    </div>
  );
}

export default function ReportPageExport() {
  return <Suspense><ReportPage /></Suspense>;
}
