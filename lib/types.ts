/**
 * types.ts
 * ────────
 * Shared data contracts for the dashboard, the API routes, and the AI layer.
 *
 * This module is the single home for these shapes. Historically they lived here
 * until the file was accidentally overwritten with a copy of the report page;
 * it is now reconstructed from the three places that actually define them:
 *
 *   • prisma/schema.prisma          → PhaseRun, AiReview, ScanJob column sets
 *   • lib/ollama.ts                 → the Ollama JSON contract (critical_findings, …)
 *   • app/api/analyze/engagement/   → the engagementReport object literal
 *     route.ts                        built at line ~814
 *
 * If you change a contract, change it here and let `tsc` find the callers.
 */

// ─── Findings ─────────────────────────────────────────────────────────────────

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';

/**
 * A single finding. Produced either by the output parser (`source: 'parser'`,
 * see `ParsedFinding`) or by Ollama, so `title`/`severity` are the only fields
 * guaranteed to be present.
 */
export interface CriticalFinding {
  title: string;
  severity: Severity;
  description: string;
  evidence?: string;
  recommendation?: string;
}

/** A finding tagged with the phase that surfaced it, as merged into the engagement report. */
export interface EngagementFinding extends CriticalFinding {
  phase: string;
}

// ─── AI review ────────────────────────────────────────────────────────────────

/**
 * Row shape of the `AiReview` table after `hydrateReview()` has parsed the
 * JSON TEXT columns (`criticalFindings`, `nextSteps`) back into arrays.
 */
export interface AiReviewData {
  id?: string;
  phaseRunId?: string;
  executiveSummary: string;
  criticalFindings: CriticalFinding[];
  nextSteps: string[];
  rawResponse?: string | null;
  model: string;
  tokensUsed?: number | null;
  createdAt: string | Date;
}

// ─── Phase runs ───────────────────────────────────────────────────────────────

export type PhaseStatus = 'PENDING' | 'RUNNING' | 'COMPLETED' | 'FAILED' | 'ABORTED';

export type PhaseKind = 'RECON' | 'PHASE2A' | 'PHASE2B';

/**
 * Row shape of the `PhaseRun` table after `hydrateRun()` has parsed `cliArgs`
 * back into a string array. Dates arrive as `Date` from Prisma on the server and
 * as ISO strings once serialised, hence `string | Date`.
 */
export interface PhaseRunData {
  id: string;
  scanJobId: string;
  phase: PhaseKind | string;
  scriptPath: string;
  cliArgs: string[];
  rawOutput?: string | null;
  /**
   * Byte size of the verbatim capture at finish() time. List endpoints
   * (`GET /api/phase-runs`) are metadata-only and return this instead of the
   * multi-MB `rawOutput` body; the client lazy-fetches
   * `GET /api/phase-runs/[id]` when the text is actually on screen.
   */
  outputBytes?: number | null;
  exitCode?: number | null;
  pid?: number | null;
  startedAt: string | Date;
  completedAt?: string | Date | null;
  status: PhaseStatus | string;
  aiReview?: AiReviewData | null;
}

// ─── Engagement report ────────────────────────────────────────────────────────

export interface EngagementStatistics {
  hosts_discovered: number;
  credentials_captured: number;
  domain_compromised: boolean;
}

/**
 * The model occasionally returns a remediation priority as an object rather
 * than a string; `report/page.tsx#formatRemediationPriority` narrows both, so
 * the union is what the data actually is.
 */
export interface RemediationPriority {
  priority?: string;
  description?: string;
}

/** The object written into `ScanJob.engagementReport` by /api/analyze/engagement. */
export interface EngagementReport {
  risk_score: number;
  overall_summary: string;
  methodology?: string;
  scope?: string;
  affected_systems: string[];
  kill_chain: string[];
  critical_findings: EngagementFinding[];
  remediation_priorities: Array<string | RemediationPriority>;
  statistics: EngagementStatistics;
  conclusion: string;
  generatedAt: string;
  model: string;
  phasesIncluded: string[];
}
