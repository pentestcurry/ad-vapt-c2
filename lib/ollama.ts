/**
 * Ollama Analyst Service
 * ─────────────────────
 * Sends raw terminal output to a locally-running Ollama instance and
 * coerces the response into a strict JSON schema:
 *   { executive_summary, critical_findings[], next_steps[] }
 *
 * All calls use the /api/generate endpoint with format:"json" to force
 * structured output. No external AI SDK is used.
 */

import { getSettings } from '@/lib/settings';
import { stripAnsi } from '@/lib/utils';
import { parseRawOutput } from '@/lib/parse-output';
import prisma from '@/lib/prisma';
import { isIP } from 'net';
import type { CriticalFinding } from '@/lib/types';

// ─── Types ────────────────────────────────────────────────────────────────────

// CriticalFinding / Severity live in @/lib/types — single source of truth.
export interface AnalysisResult {
  executive_summary: string;
  critical_findings: CriticalFinding[];
  next_steps: string[];
}

export interface OllamaSettings {
  ollamaUrl: string;
  ollamaModel: string;
}

/**
 * A local model returns whatever shape it likes — the coercions below probe for
 * alternative key names (`findings`, `recommendations`, `hosts`, …) that are not
 * part of `AnalysisResult`. This keeps those probes in one place instead of
 * scattering `as unknown as Record<string, unknown>` through the file.
 */
const looseKeys = (o: object): Record<string, unknown> => o as Record<string, unknown>;

// ─── Ollama URL validation ────────────────────────────────────────────────────
//
// The stored ollamaUrl is fetched by /api/ollama-test and /api/analyze/*, so an
// unvalidated value is a live SSRF proxy. Protocol alone is not enough — the
// host must also be local or on a private network. An operator pointing at an
// Ollama box on their lab LAN still works; pointing at the public internet does not.

function isPrivateIPv4(host: string): boolean {
  const parts = host.split('.').map(Number);
  if (parts.length !== 4 || parts.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  const [a, b] = parts;
  if (a === 127) return true;                            // loopback
  if (a === 10) return true;                             // 10.0.0.0/8
  if (a === 172 && b >= 16 && b <= 31) return true;      // 172.16.0.0/12
  if (a === 192 && b === 168) return true;               // 192.168.0.0/16
  // Deliberately NOT allowed: 169.254.0.0/16 (link-local). That block is where
  // cloud metadata endpoints live — 169.254.169.254 on AWS/Azure/GCP — and it is
  // the single most common SSRF target. Loopback + RFC1918 only.
  return false;
}

function isPrivateIPv6(host: string): boolean {
  const h = host.toLowerCase();
  if (h === '::1') return true;                          // loopback
  if (h.startsWith('fc') || h.startsWith('fd')) return true; // unique-local fc00::/7
  // Link-local fe80::/10 excluded for the same reason as 169.254/16 above.
  return false;
}

export type UrlCheck = { ok: true; url: URL } | { ok: false; error: string };

export function validateOllamaUrl(raw: string): UrlCheck {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return { ok: false, error: 'ollamaUrl is not a valid URL' };
  }

  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    return { ok: false, error: 'ollamaUrl must use http or https' };
  }

  // `URL.hostname` keeps IPv6 in brackets; strip them before handing to isIP().
  const host = url.hostname.replace(/^\[/, '').replace(/\]$/, '').toLowerCase();

  if (host === 'localhost' || host.endsWith('.localhost')) return { ok: true, url };

  const family = isIP(host);
  if (family === 4) {
    return isPrivateIPv4(host)
      ? { ok: true, url }
      : { ok: false, error: 'ollamaUrl must point at localhost or a private (RFC1918) address' };
  }
  if (family === 6) {
    return isPrivateIPv6(host)
      ? { ok: true, url }
      : { ok: false, error: 'ollamaUrl must point at localhost or a private (ULA) address' };
  }

  // A hostname that is not an IP — could resolve anywhere. Reject.
  return { ok: false, error: 'ollamaUrl must use an IP address or localhost' };
}

// ─── System Prompt ────────────────────────────────────────────────────────────

const BASE_RULES = `
RESPOND WITH ONLY A SINGLE JSON OBJECT. NO markdown, NO explanation, NO text before or after.

Required JSON schema (every field mandatory):
{
  "executive_summary": "string — 5-8 sentences: what was found, attack surface, risk posture, business impact, recommended immediate actions",
  "critical_findings": [
    {
      "title": "string — descriptive finding name",
      "severity": "CRITICAL|HIGH|MEDIUM|LOW|INFO",
      "description": "string — 3-5 sentences: what the vulnerability is, why it matters in AD context, what an attacker can do with it, business impact",
      "evidence": "string — exact output lines, hashes, banners, or artifacts proving this finding",
      "recommendation": "string — specific remediation step AND exploit command if applicable"
    }
  ],
  "next_steps": ["Full command with flags and placeholders — e.g. hashcat -m 18200 hash.txt /usr/share/wordlists/rockyou.txt", "..."]
}

STRICT RULES:
- executive_summary MUST be a detailed paragraph (5-8 sentences), never null or an object
- critical_findings MUST be a JSON array — cover every host, service, misconfiguration, and credential found
- next_steps MUST contain 6-10 specific actionable commands with real flags
- severity must be exactly: CRITICAL, HIGH, MEDIUM, LOW, or INFO
- Be thorough: every discovered host, open port, service banner, hash, SPN, misconfiguration, and account = a separate finding
- Never rate a network-level finding as INFO — SMB open = LOW at minimum, null session = HIGH
- Include actual exploit commands in both description and recommendation fields
- description must explain the ATTACK IMPACT not just what was found`;

const PHASE_SYSTEM_PROMPTS: Record<string, string> = {
  RECON: `You are a senior Active Directory security analyst specialising in network reconnaissance and attack surface mapping.
Your role: analyse the output from an automated AD recon tool and produce a threat-intelligence-grade security report.

Focus areas for RECON phase:
- Live hosts and open ports (SMB 445, LDAP 389/636, Kerberos 88, RDP 3389, WinRM 5985, HTTP/S)
- Domain controller identification and domain name
- SMB signing status (disabled = relay attacks possible → HIGH)
- Null sessions / anonymous access (MEDIUM-HIGH)
- NetBIOS names, DNS names, FQDN enumeration
- AS-REP roastable accounts (no pre-auth required → HIGH)
- Kerberoastable SPNs → MEDIUM-HIGH
- LDAP anonymous bind
- Any credential or hash captured
- Certificate services (ADCS) presence
${BASE_RULES}`,

  PHASE2A: `You are a senior offensive security engineer specialising in Active Directory initial exploitation.
Your role: analyse output from an automated AD exploitation tool (credential attacks, relay, BloodHound, lateral movement) and produce an attacker-perspective findings report.

Focus areas for PHASE2A — Initial Exploitation:
- Credentials captured (plaintext, NTLM hashes, Kerberos tickets) → CRITICAL
- Successful NTLM relay attacks and what was relayed → CRITICAL
- AS-REP / Kerberoasting results — cracked or crackable hashes → HIGH-CRITICAL
- BloodHound shortest paths to Domain Admin
- ADCS vulnerable templates (ESC1-ESC8) → CRITICAL
- GPP passwords found in SYSVOL → HIGH
- Accounts compromised and their privilege level
- Lateral movement success (psexec, wmiexec, winrm)
- Any domain admin or high-privilege account access
${BASE_RULES}`,

  PHASE2B: `You are a senior red team operator specialising in Active Directory post-exploitation and domain dominance.
Your role: analyse output from a post-exploitation tool (credential dumping, privilege escalation, persistence, evasion) and produce a domain compromise impact assessment.

Focus areas for PHASE2B — Post-Exploitation:
- LSASS / SAM / NTDS.dit dump results — hashes and plaintext creds → CRITICAL
- Golden/Silver ticket creation or Pass-the-Ticket → CRITICAL
- Domain Admin or Enterprise Admin access achieved → CRITICAL
- DCSync attack results → CRITICAL
- Privilege escalation paths exploited (local admin → domain admin)
- ACL / delegation abuses (RBCD, unconstrained, constrained)
- Persistence mechanisms installed (scheduled tasks, registry, services)
- Defense evasion (AMSI bypassed, logs cleared, AV disabled)
- Full domain compromise indicators
${BASE_RULES}`,
};

// Fallback for unknown phases
const DEFAULT_SYSTEM_PROMPT = `You are an elite Active Directory penetration tester writing a structured JSON security report.
Analyse the raw terminal output and identify all security findings.
${BASE_RULES}`;

// Timeout for Ollama requests — increase if your model is slow to load
const OLLAMA_TIMEOUT_MS = 300_000; // 5 minutes

// ─── Core Fetch Wrapper ───────────────────────────────────────────────────────

async function ollamaGenerate(
  prompt: string,
  settings: OllamaSettings,
  phase = 'RECON',
): Promise<{ raw: string; parsed: AnalysisResult }> {
  const url = `${settings.ollamaUrl}/api/generate`;
  const systemPrompt = PHASE_SYSTEM_PROMPTS[phase] ?? DEFAULT_SYSTEM_PROMPT;

  const body = {
    model:  settings.ollamaModel,
    system: systemPrompt,
    prompt,
    stream: false,
    options: {
      temperature: 0.1,
      num_predict: 2048,   // 2k output tokens — enough for a full report, low RAM
      num_ctx:     4096,   // keep context small so Ollama doesn't OOM
    },
  };

  let res: Response;
  try {
    res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(OLLAMA_TIMEOUT_MS),
    });
  } catch (fetchErr) {
    throw new Error(`Cannot reach Ollama at ${url} — ${(fetchErr as Error).message}. Check: is Ollama running? (ollama serve)`);
  }

  if (!res.ok) {
    const text = await res.text().catch(() => 'unknown error');
    throw new Error(`Ollama HTTP ${res.status} at ${url}: ${text}`);
  }

  const data = await res.json() as { response: string; done: boolean };

  if (!data.response) {
    throw new Error('Ollama returned empty response field');
  }

  // Extract JSON robustly — model may wrap in markdown or add preamble text
  let jsonStr = data.response.trim();

  // 1. Try markdown code fence first: ```json ... ```
  const fence = jsonStr.match(/```(?:json)?\s*([\s\S]*?)```/);
  if (fence) jsonStr = fence[1].trim();
  else {
    // 2. Find first { and last } to extract the JSON object
    const start = jsonStr.indexOf('{');
    const end   = jsonStr.lastIndexOf('}');
    if (start !== -1 && end !== -1 && end > start) {
      jsonStr = jsonStr.slice(start, end + 1);
    }
  }

  console.log(`[ollama] raw_response_length=${data.response.length} extracted_json_length=${jsonStr.length}`);

  let parsed: AnalysisResult;
  try {
    parsed = JSON.parse(jsonStr) as AnalysisResult;
  } catch (e) {
    // Last resort: log and throw with context
    console.error(`[ollama] JSON parse failed. First 800 chars: ${jsonStr.slice(0, 800)}`);
    throw new Error(`Ollama returned invalid JSON. Check server logs. Raw snippet: ${jsonStr.slice(0, 200)}`);
  }

  console.log(`[ollama] response length=${data.response.length} exec_summary_type=${typeof parsed.executive_summary} findings=${Array.isArray(parsed.critical_findings) ? parsed.critical_findings.length : 'not-array'}`);

  // Validate & coerce schema — never silently drop content
  if (typeof parsed.executive_summary !== 'string' || !parsed.executive_summary) {
    parsed.executive_summary = typeof parsed.executive_summary === 'object' && parsed.executive_summary !== null
      ? JSON.stringify(parsed.executive_summary)
      : '';  // will be filled below if empty
  }
  if (!Array.isArray(parsed.critical_findings)) {
    // Sometimes model wraps findings in an object key
    const alt = looseKeys(parsed).findings
      ?? looseKeys(parsed).vulnerabilities;
    parsed.critical_findings = Array.isArray(alt) ? alt as CriticalFinding[] : [];
  }
  if (!Array.isArray(parsed.next_steps)) {
    const alt = looseKeys(parsed).recommendations
      ?? looseKeys(parsed).steps;
    parsed.next_steps = Array.isArray(alt)
      ? (alt as unknown[]).map(s => typeof s === 'string' ? s : JSON.stringify(s))
      : [];
  }

  // ── Wrong-schema coercion ─────────────────────────────────────────────────
  // Model returned {hosts, credentials, hashes, misconfigurations} instead of
  // {executive_summary, critical_findings, next_steps}. Detect and convert.
  const raw2 = looseKeys(parsed);
  const altHosts        = Array.isArray(raw2.hosts)            ? raw2.hosts            as Array<Record<string, unknown>> : [];
  const altCreds        = Array.isArray(raw2.credentials)      ? raw2.credentials      as Array<Record<string, unknown>> : [];
  const altHashes       = Array.isArray(raw2.hashes)           ? raw2.hashes           as Array<Record<string, unknown>> : [];
  const altMisconfigs   = Array.isArray(raw2.misconfigurations) ? raw2.misconfigurations as Array<Record<string, unknown>> : [];
  const altOpenPorts    = Array.isArray(raw2.open_ports)       ? raw2.open_ports       as Array<Record<string, unknown>> : [];

  if (parsed.critical_findings.length === 0 && (altHosts.length > 0 || altCreds.length > 0 || altHashes.length > 0)) {
    console.warn('[ollama] model returned wrong schema — converting hosts/credentials/hashes to critical_findings');
    const findings: CriticalFinding[] = [];

    // Hosts → findings
    for (const h of altHosts) {
      const ip       = String(h.ip ?? '');
      const name     = String(h.name || ip);
      const ports    = Array.isArray(h.ports)    ? (h.ports as unknown[]).map(String)    : [];
      const services = Array.isArray(h.services) ? (h.services as unknown[]).map(String) : [];
      const isDC     = ports.some(p => ['88', '389', '636'].includes(p));
      const hasSMB   = ports.includes('445') || ports.includes('139');
      findings.push({
        title:          isDC ? `Domain Controller Identified: ${name}` : `Live Host: ${name}`,
        severity:       isDC ? 'HIGH' : hasSMB ? 'MEDIUM' : 'LOW',
        description:    `Host ${ip} (${String(h.os || 'unknown OS')}) is reachable. Services: ${services.join(', ') || 'unknown'}.`,
        evidence:       `Open ports: ${ports.join(', ')}`,
        recommendation: isDC
          ? `Enumerate LDAP, test AS-REP roasting and Kerberoasting: impacket-GetNPUsers domain/ -no-pass -dc-ip ${ip}`
          : `Deep service scan: nmap -sV -sC -p ${ports.join(',')} ${ip}`,
      });
    }

    // SMB / LDAP open ports not already covered
    for (const p of altOpenPorts) {
      const port = String(p.port ?? '');
      const svc  = String(p.service ?? port);
      const ip   = String(p.ip ?? '');
      if (!altHosts.some(h => String(h.ip) === ip)) {
        findings.push({
          title:          `${svc} Open: ${ip}:${port}`,
          severity:       ['445', '139'].includes(port) ? 'MEDIUM' : 'LOW',
          description:    `${svc} service detected on ${ip} port ${port}.`,
          evidence:       `Port scan: ${ip}:${port}/${svc}`,
          recommendation: `Enumerate with enum4linux-ng ${ip} or smbclient -L \\\\${ip}`,
        });
      }
    }

    // Credentials → finding
    if (altCreds.length > 0) {
      const usernames = altCreds.map(c => String(c.username ?? c.user ?? '')).filter(Boolean);
      findings.push({
        title:          `${usernames.length} Domain Accounts Enumerated`,
        severity:       'MEDIUM',
        description:    `LDAP/Kerberos enumeration revealed ${usernames.length} domain user accounts.`,
        evidence:       `Accounts: ${usernames.join(', ')}`,
        recommendation: `AS-REP roast: impacket-GetNPUsers DOMAIN/ -usersfile users.txt -no-pass -dc-ip DC_IP\nPassword spray: kerbrute passwordspray --dc DC_IP -d DOMAIN users.txt passwords.txt`,
      });
    }

    // Hashes → findings
    for (const h of altHashes) {
      const type = String(h.type ?? 'Hash');
      const val  = String(h.value ?? h.hash ?? 'see raw output');
      findings.push({
        title:          `${type} Hash Captured`,
        severity:       type.toUpperCase().includes('AS-REP') ? 'HIGH' : 'CRITICAL',
        description:    `${type} hash obtained — crackable offline with hashcat/john.`,
        evidence:       val,
        recommendation: type.toUpperCase().includes('AS-REP')
          ? 'hashcat -m 18200 hash.txt /usr/share/wordlists/rockyou.txt'
          : 'hashcat -m 1000 hash.txt /usr/share/wordlists/rockyou.txt',
      });
    }

    // Misconfigurations → findings
    for (const m of altMisconfigs) {
      const desc = String(m.description ?? m.name ?? '');
      if (!desc) continue;
      const sev: CriticalFinding['severity'] = desc.toLowerCase().includes('inconclusive') ? 'INFO'
        : desc.toLowerCase().includes('critical') ? 'CRITICAL'
        : desc.toLowerCase().includes('high')     ? 'HIGH'
        : 'MEDIUM';
      findings.push({
        title:          desc.split(' — ')[0]?.slice(0, 60) ?? desc.slice(0, 60),
        severity:       sev,
        description:    desc,
        evidence:       desc,
        recommendation: 'Review advisory and apply vendor patch or compensating control.',
      });
    }

    parsed.critical_findings = findings;

    // Build executive_summary from harvested data
    const dcHost = altHosts.find(h => Array.isArray(h.ports) && (h.ports as string[]).some(p => ['88', '389'].includes(String(p))));
    parsed.executive_summary = [
      `Recon identified ${altHosts.length} live host(s) across the target subnet.`,
      dcHost ? `Domain controller detected at ${String(dcHost.ip)} (${String(dcHost.name || 'no NetBIOS name')}).` : '',
      altCreds.length > 0 ? `${altCreds.length} domain user accounts enumerated via LDAP/Kerberos.` : '',
      altHashes.length > 0 ? `${altHashes.length} crackable hash(es) captured — immediate offline cracking recommended.` : '',
      'Prioritise AS-REP roasting, SMB signing check, and BloodHound data collection.',
    ].filter(Boolean).join(' ');

    // Build next_steps
    if (parsed.next_steps.length === 0) {
      const dcIp = dcHost ? String(dcHost.ip) : 'DC_IP';
      parsed.next_steps = [
        `impacket-GetNPUsers DOMAIN/ -no-pass -usersfile users.txt -dc-ip ${dcIp}`,
        `impacket-GetUserSPNs DOMAIN/user:pass -dc-ip ${dcIp} -request`,
        `bloodhound-python -u USER -p PASS -d DOMAIN -ns ${dcIp} -c all`,
        `nmap --script smb-vuln-* -p 445 ${dcIp}`,
        `enum4linux-ng -A ${dcIp}`,
      ];
    }
  }

  // Final fallback for executive_summary if still empty
  if (!parsed.executive_summary) {
    parsed.executive_summary = `Analysis complete. ${parsed.critical_findings.length} finding(s) identified. Review below.`;
  }

  // Normalise severity casing
  parsed.critical_findings = parsed.critical_findings.map((f) => ({
    ...f,
    severity: (String(f.severity || 'INFO').toUpperCase()) as CriticalFinding['severity'],
  }));

  return { raw: data.response, parsed };
}

// ─── Public API ───────────────────────────────────────────────────────────────

/**
 * Analyse a PhaseRun's raw output and persist the result as an AiReview row.
 * Returns the created AiReview record.
 */
export async function analysePhaseRun(phaseRunId: string, rawOutputOverride?: string, phaseOverride?: string) {
  // 1. Load the phaseRun with its rawOutput
  const phaseRun = await prisma.phaseRun.findUniqueOrThrow({
    where: { id: phaseRunId },
    include: { aiReview: true },
  });

  // Use override (path mode) if provided, else fall back to DB value
  const rawForAnalysis = rawOutputOverride ?? phaseRun.rawOutput ?? '';
  const effectivePhase = phaseOverride ?? phaseRun.phase;

  // 2. Load global settings for Ollama endpoint + model
  const settings = await getSettings();

  const ollamaSettings: OllamaSettings = {
    ollamaUrl: settings.ollamaUrl,
    ollamaModel: settings.ollamaModel,
  };

  // 3. Build the prompt — strip ANSI, hard-cap at 6000 chars to stay within num_ctx:4096
  const MAX_OUTPUT_CHARS = 6_000;
  const cleanOutput = stripAnsi(rawForAnalysis);
  const outputSnippet =
    cleanOutput.length > MAX_OUTPUT_CHARS
      ? cleanOutput.slice(0, MAX_OUTPUT_CHARS) + '\n[truncated]'
      : cleanOutput;

  console.log(`[ollama] phase=${effectivePhase} snippet=${outputSnippet.length}chars model=${ollamaSettings.ollamaModel} url=${ollamaSettings.ollamaUrl}`);

  // 4. Run direct parser FIRST — always runs regardless of Ollama result
  const directFindings = parseRawOutput(rawForAnalysis, effectivePhase);
  console.log(`[parser] phase=${effectivePhase} direct_findings=${directFindings.length}`);

  // Build structured context from parser to give AI better signal
  const parsedContext = directFindings.length > 0
    ? '\n\nPRE-PARSED STRUCTURED FINDINGS (' + directFindings.length + ' items — use as ground truth, expand on each):\n' +
      directFindings.map((f, i) =>
        '[' + (i + 1) + '] ' + f.severity + ' — ' + f.title + '\n' +
        '  Evidence: ' + (f.evidence ?? 'n/a') + '\n' +
        '  Desc: ' + f.description.slice(0, 200)
      ).join('\n')
    : '';

  const prompt = `Phase: ${effectivePhase}. Analyse this pentest output and return ONLY JSON.

OUTPUT:
${outputSnippet}${parsedContext}

Return this exact JSON (no other text):
{"executive_summary":"...","critical_findings":[{"title":"...","severity":"CRITICAL|HIGH|MEDIUM|LOW|INFO","description":"...","evidence":"...","recommendation":"..."}],"next_steps":["command1","command2"]}`;

  // 5. Call Ollama — but if it fails, fall back to parser-only results
  let raw = '';
  let parsed: AnalysisResult = {
    executive_summary: '',
    critical_findings: [],
    next_steps: [],
  };
  let ollamaError: string | null = null;

  try {
    const result = await ollamaGenerate(prompt, ollamaSettings, effectivePhase);
    raw    = result.raw;
    parsed = result.parsed;
  } catch (err) {
    ollamaError = (err as Error).message;
    console.error(`[ollama] analysis failed — using parser-only results. Error: ${ollamaError}`);
  }

  // 6. Merge: direct parser findings always come first
  //    AI findings added only if Ollama succeeded and they're not duplicates
  const parsedTitles = new Set(directFindings.map(f => f.title.toLowerCase().slice(0, 35)));
  const aiOnlyFindings = parsed.critical_findings.filter(
    f => !parsedTitles.has(f.title.toLowerCase().slice(0, 35)),
  );
  parsed.critical_findings = [...directFindings, ...aiOnlyFindings];

  // If Ollama failed or returned no summary, build one from parser data
  if (!parsed.executive_summary) {
    const crit = parsed.critical_findings.filter(f => ['CRITICAL', 'HIGH'].includes(String(f.severity).toUpperCase())).length;
    parsed.executive_summary = ollamaError
      ? `Automated parser extracted ${parsed.critical_findings.length} finding(s) from ${effectivePhase} output (${crit} CRITICAL/HIGH). AI narrative unavailable — Ollama error: ${ollamaError.slice(0, 120)}`
      : `Analysis complete. ${parsed.critical_findings.length} finding(s) identified across ${effectivePhase} output, with ${crit} high-severity issues requiring immediate attention.`;
  }

  // 7. Upsert AiReview (one review per phaseRun)
  // SQLite stores JSON columns as text — serialise before write, parse on read.
  const aiReview = await prisma.aiReview.upsert({
    where: { phaseRunId },
    create: {
      phaseRunId,
      executiveSummary: parsed.executive_summary,
      criticalFindings: JSON.stringify(parsed.critical_findings),
      nextSteps:        JSON.stringify(parsed.next_steps),
      rawResponse:      raw,
      model:            ollamaSettings.ollamaModel,
    },
    update: {
      executiveSummary: parsed.executive_summary,
      criticalFindings: JSON.stringify(parsed.critical_findings),
      nextSteps:        JSON.stringify(parsed.next_steps),
      rawResponse:      raw,
      model:            ollamaSettings.ollamaModel,
    },
  });

  const { hydrateReview } = await import('@/lib/hydrate');
  const hydratedReview = hydrateReview(aiReview as unknown as Record<string, unknown>) as typeof aiReview & {
    criticalFindings: CriticalFinding[];
    nextSteps: string[];
  };

  return { aiReview: hydratedReview, parsed, ollamaFailed: ollamaError !== null, ollamaError };
}

/**
 * Lightweight connectivity check — just asks Ollama to list models.
 * Returns true if reachable.
 */
export async function pingOllama(baseUrl: string): Promise<{ ok: boolean; models?: string[]; error?: string }> {
  try {
    const res = await fetch(`${baseUrl}/api/tags`, {
      signal: AbortSignal.timeout(5_000),
    });
    if (!res.ok) return { ok: false, error: `HTTP ${res.status}` };
    const data = await res.json() as { models?: Array<{ name: string }> };
    const models = (data.models ?? []).map((m) => m.name);
    return { ok: true, models };
  } catch (err) {
    return { ok: false, error: (err as Error).message };
  }
}
