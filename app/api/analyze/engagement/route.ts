/**
 * POST /api/analyze/engagement
 * Body: { scanJobId: string }
 *
 * Combines raw output from the latest RECON + PHASE2A + PHASE2B runs
 * for one engagement and generates a single unified VAPT review report via Ollama.
 * Result is saved to ScanJob.engagementReport and returned.
 */

import { NextRequest, NextResponse } from 'next/server';
import prisma from '@/lib/prisma';
import { publish } from '@/lib/event-bus';
import { stripAnsi } from '@/lib/utils';
import { parseRawOutput } from '@/lib/parse-output';
import type { EngagementFinding } from '@/lib/types';
import { assertSession } from '@/lib/auth';

export const runtime = 'nodejs';

type ParsedPhaseFinding = ReturnType<typeof parseRawOutput>[number] & { phase: string };

const ENGAGEMENT_SYSTEM_PROMPT = `You are a senior penetration tester writing a professional Active Directory VAPT report for review. Respond with ONLY a JSON object, no other text.

Schema:
{"risk_score":5,"overall_summary":"...","methodology":"...","scope":"...","kill_chain":["Step 1 — Recon: ...","Step 2 — ..."],"critical_findings":[{"title":"...","severity":"CRITICAL|HIGH|MEDIUM|LOW|INFO","phase":"RECON|PHASE2A|PHASE2B","description":"...","evidence":"...","recommendation":"..."}],"remediation_priorities":["1. IMMEDIATE: ...","2. SHORT-TERM: ..."],"statistics":{"hosts_discovered":0,"credentials_captured":0,"domain_compromised":false},"conclusion":"..."}

Rules: use all three phases together when present, write like a client-facing VAPT review, keep findings specific and actionable, risk_score 9-10=full domain compromise, 5-8=local admin/significant foothold, 1-4=recon only. Return valid JSON only.`;

function firstMatchCount(value: string, patterns: RegExp[]): number {
  for (const pattern of patterns) {
    const match = value.match(pattern);
    if (match?.[1]) return parseInt(match[1], 10);
  }
  return 0;
}

function normalizeTitle(value: string): string {
  return value.toLowerCase().replace(/\s+/g, ' ').trim();
}

function uniqueStrings(values: string[]): string[] {
  return [...new Set(values)];
}

function normalizeFindingKey(title: string): string {
  return normalizeTitle(title).replace(/[^a-z0-9]/g, '').slice(0, 80);
}

function isLikelyCommandText(value: string): boolean {
  const text = value.trim();
  if (!text) return false;
  if (/^(?:sudo\s+)?(?:impacket-|nxc\b|crackmapexec\b|ldapsearch\b|certipy\b|hashcat\b|john\b|python\d*\b|nmap\b|smbclient\b|smbget\b|mitm6\b|responder\b|ntlmrelayx\b|rpcclient\b|evil-winrm\b|wmiexec\b|psexec\b|ticketer\b)/i.test(text)) {
    return true;
  }
  return /\s(?:-u|-p|--dc-ip|--delegate-access|--no-pass|--continue-on-success|--hashes|--wordlist)\b/.test(text);
}

function firstMeaningfulLine(value: string | undefined): string {
  const lines = (value ?? '').split('\n').map(v => v.trim()).filter(Boolean);
  return lines[0] ?? '';
}

function isLowSignalFinding(finding: EngagementFinding): boolean {
  const title = finding.title.trim();
  const description = (finding.description ?? '').trim();
  const evidence = (finding.evidence ?? '').trim();
  const recommendation = (finding.recommendation ?? '').trim();

  if (!title) return true;
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(title)) return true;
  if (!/[a-z]/i.test(title)) return true;
  if (title.length < 6) return true;

  // Raw hash titles — value is the finding itself, not a useful finding title
  if (/^krbtgt\s*(?:hash)?:\s*[a-f0-9:$]+/i.test(title)) return true;
  if (/^(?:aes(?:128|256)[_-]?cts|ntlm|lm)\s*:\s*[a-f0-9]{16,}/i.test(title)) return true;
  if (/^[a-f0-9]{32}:[a-f0-9]{32}$/.test(title)) return true;

  // File path-only titles
  if (/^attack_output\//i.test(title)) return true;
  if (/\.sh$|\.py$|\.ps1$/.test(title) && title.includes('/')) return true;

  // Script/artifact names that aren't findings
  const noisyTitle = /(script generated!?|golden ticket saved!?|golden ticket: available|parsed \d+ hashes|da hash:|da credentials:|^da:|^tgt for .+ via oth|share:|sensitive file:|new cred found:|new cred:|enable_wdigest\.sh|backdoor_account\.sh)/i;
  if (noisyTitle.test(title)) return true;

  // Description is just a repeat of title with no additional info
  if (description && normalizeFindingKey(description) === normalizeFindingKey(title) && !evidence && !recommendation) {
    return true;
  }
  return false;
}

function recommendationFromFinding(finding: EngagementFinding): string {
  const title = finding.title.toLowerCase();
  if (/as-rep|kerberoast|kerberos hash|plaintext credential|valid credential|base64 decoded/.test(title)) {
    return 'Immediately rotate all exposed credentials. Enable Kerberos pre-authentication on all accounts, enforce a minimum 15-character password policy, and deploy a PAM solution for privileged account management. Monitor Kerberos event logs (4768/4769/4771) for anomalies.';
  }
  if (/dcsync|ntds|golden ticket|skeleton key|dcshadow/.test(title)) {
    return 'Treat as full domain compromise. Reset the krbtgt account password TWICE (48 hours apart), rotate ALL privileged credentials, revoke active Kerberos tickets, and engage incident response. Audit DCSync rights on the domain and restrict replication permissions to Domain Controllers only.';
  }
  if (/krbtgt/.test(title)) {
    return 'The krbtgt hash enables unlimited Golden Ticket forgery. Reset krbtgt TWICE (48 hours apart) to invalidate all existing tickets, then verify no persistence mechanisms remain.';
  }
  if (/ldap signing|channel binding|ldap anonymous|ntlm relay/.test(title)) {
    return 'Enable LDAP signing and channel binding via Group Policy (Domain Controller: LDAP server signing requirements = Require signing). Disable NTLM authentication where possible and block inbound SMB/LDAP from workstations to servers.';
  }
  if (/smb signing|smbv1|printbug|print spooler|spooler|ms-rprn/.test(title)) {
    return 'Disable the Print Spooler service on all Domain Controllers (Set-Service Spooler -StartupType Disabled). Enforce SMB signing via GPO, disable SMBv1 via PowerShell (Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol), and block outbound port 445 at the perimeter.';
  }
  if (/seimpersonate|potato|token impersonat/.test(title)) {
    return 'Remove SeImpersonatePrivilege from all non-system service accounts. Audit local administrator group membership, restrict IIS/SQL service account privileges, and deploy Windows Defender Credential Guard.';
  }
  if (/lsass|comsvcs|minidump/.test(title)) {
    return 'Enable Windows Defender Credential Guard and Protected Users security group for privileged accounts. Configure Attack Surface Reduction rule "Block credential stealing from LSASS" (GUID: 9e6c4e1f...). Enable LSA protection (RunAsPPL=1) via registry.';
  }
  if (/admin confirmed|pwn3d|local admin/.test(title)) {
    return 'Remove local administrator rights from standard accounts. Deploy LAPS (Local Administrator Password Solution) to randomise local admin passwords per host. Implement a Privileged Access Workstation (PAW) model for administrative tasks.';
  }
  if (/dcsync as|ntlm hash.*dumped|hash dumped|secrets dump/.test(title)) {
    return 'Remove DCSync rights from non-DC accounts (GenericAll/WriteDacl/Replicating Directory Changes). Rotate all harvested credentials and reset krbtgt twice. Enable "Audit Directory Service Access" and alert on EventID 4662 with replication GUIDs.';
  }
  if (/adcs|esc[1-9]|certificate/.test(title)) {
    return 'Run Certify/Certipy to audit all certificate templates. Disable the ENROLLEE_SUPPLIES_SUBJECT flag on vulnerable templates, restrict enrollment rights to authorised groups only, and enable Manager Approval for sensitive templates. Patch or remove any ESC1–ESC8 vulnerable templates immediately.';
  }
  if (/wdigest/.test(title)) {
    return 'Ensure WDigest authentication is disabled (HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest — UseLogonCredential = 0). Deploy Credential Guard to prevent cleartext credential caching in LSASS memory.';
  }
  if (/rdp|remote desktop/.test(title)) {
    return 'Restrict RDP access to authorised jump hosts only via Windows Firewall GPO. Enable Network Level Authentication (NLA), disable RDP for privileged accounts, and enforce MFA for all remote access. Review and rotate credentials used to obtain RDP access.';
  }
  if (/backdoor|persistence|scheduled task.*persist/.test(title)) {
    return 'Perform a full persistence audit: review scheduled tasks, services, registry run keys, WMI subscriptions, and GPO startup scripts across all compromised hosts. Remove identified persistence and rotate all credentials that had access to affected systems.';
  }
  if (/sam hash|sam database|sam dump/.test(title)) {
    return 'Local SAM database was read, exposing local account hashes. Deploy LAPS to randomise local admin passwords. Rotate all local administrator credentials immediately and monitor for Pass-the-Hash lateral movement attempts.';
  }
  if (/zerologon|cve-2020-1472/.test(title)) {
    return 'Apply Microsoft patch MS-NRPC (CVE-2020-1472) immediately if not already done. Enforce secure channel enforcement via GPO (FullSecureChannelProtection=1). Verify the DC machine account password has not been altered.';
  }
  if (/ipv6|mitm6|dhcpv6/.test(title)) {
    return 'Disable IPv6 on all hosts that do not require it via GPO (Disable IPv6 = 0xFFFFFFFF). If IPv6 is required, deploy DHCPv6 Guard and RA Guard on network switches to prevent poisoning attacks.';
  }
  if (/anonymous.*bind|ldap.*anonymous/.test(title)) {
    return 'Disable anonymous LDAP binds on all Domain Controllers (dsHeuristics attribute, bit 7 = 0). Audit what information is exposed without credentials and restrict access to AD objects for authenticated users only.';
  }
  if (/domain users enumerated|user.*enumerat|high-value username/.test(title)) {
    return 'Disable null session access. Restrict LDAP enumeration to authenticated users. Consider enabling account enumeration protection and deploying a honeypot account to detect spray attempts. Implement account lockout policies.';
  }
  if (/ad domain identified/.test(title)) {
    return 'Ensure DNS zones are not publicly accessible. Restrict zone transfers to authorised secondary DNS servers only. Review firewall rules to prevent external LDAP/RPC reconnaissance against the domain.';
  }
  if (/host|live host/.test(title)) {
    return 'Reduce attack surface by disabling unnecessary services and closing unused ports. Implement network segmentation to limit lateral movement paths. Ensure all hosts are patched and covered by EDR.';
  }
  if (/openssh/.test(title)) {
    return 'Update OpenSSH to the latest patched version. Disable password authentication (PasswordAuthentication no), enforce key-based auth only, and restrict SSH access to authorised management hosts via firewall rules.';
  }
  if (/iis|web server|http/.test(title)) {
    return 'Remove or replace default IIS pages to prevent information disclosure. Harden IIS configuration, disable unnecessary HTTP methods, and ensure the web server is not running under a privileged domain account.';
  }
  if (/rpc|ms-rpc|ms-lsarpc|ms-samr|ms-tsch/.test(title)) {
    return 'Restrict RPC endpoint access via Windows Firewall to authorised management subnets only. Disable null session access and audit which RPC services are exposed externally.';
  }
  if (/smbv1/.test(title)) {
    return 'Disable SMBv1 immediately via PowerShell (Set-SmbServerConfiguration -EnableSMB1Protocol $false) and via GPO. SMBv1 is exploitable by EternalBlue (MS17-010) and has no modern security features.';
  }
  if (/domain sid/.test(title)) {
    return 'Domain SID exposure via null session enables SID-based attacks. Disable null session access, restrict RPC access, and ensure the domain SID is not resolvable without authentication.';
  }
  return 'Validate exposure, contain affected assets, apply least-privilege controls, and implement monitoring and alerting on the affected system until permanent remediation is completed.';
}

function sanitizeFinding(finding: EngagementFinding): EngagementFinding | null {
  const title = finding.title.trim();
  const description = (finding.description ?? '').trim() || title;
  const rawEvidence = (finding.evidence ?? '').trim() || undefined;
  const rawRecommendation = (finding.recommendation ?? '').trim();

  const commandsInRec = rawRecommendation && isLikelyCommandText(firstMeaningfulLine(rawRecommendation));

  const recommendation = rawRecommendation && !commandsInRec
    ? rawRecommendation
    : recommendationFromFinding({ ...finding, title, description, evidence: rawEvidence, recommendation: rawRecommendation });

  // Preserve attack commands (from parser) in evidence so the PDF POC block can render them
  const evidence = commandsInRec && rawRecommendation
    ? ((rawEvidence ? rawEvidence + '\n' : '') + rawRecommendation).trim()
    : rawEvidence;

  const cleaned: EngagementFinding = {
    ...finding,
    title,
    description,
    evidence: evidence || undefined,
    recommendation,
  };

  return isLowSignalFinding(cleaned) ? null : cleaned;
}

function findingScore(finding: EngagementFinding): number {
  const severityScore: Record<string, number> = { CRITICAL: 50, HIGH: 40, MEDIUM: 30, LOW: 20, INFO: 10 };
  let score = severityScore[finding.severity] ?? 0;
  score += Math.min((finding.evidence ?? '').length, 300) / 30;
  score += Math.min((finding.description ?? '').length, 300) / 50;
  if (finding.phase === 'PHASE2B') score += 2;
  if (finding.phase === 'PHASE2A') score += 1;
  return score;
}

function hasFindingInTitle(findings: ParsedPhaseFinding[], pattern: RegExp): boolean {
  return findings.some(f => pattern.test(f.title));
}

function hasFinding(findings: ParsedPhaseFinding[], pattern: RegExp): boolean {
  return findings.some(f => pattern.test(f.title) || pattern.test(f.description) || pattern.test(f.evidence ?? ''));
}

function findFinding(findings: ParsedPhaseFinding[], patterns: RegExp[]): ParsedPhaseFinding | undefined {
  return findings.find((f) => patterns.some((pattern) =>
    pattern.test(f.title) || pattern.test(f.description) || pattern.test(f.evidence ?? '')
  ));
}

function findFindingByTitle(findings: ParsedPhaseFinding[], patterns: RegExp[]): ParsedPhaseFinding | undefined {
  return findings.find((f) => patterns.some((pattern) => pattern.test(f.title)));
}

/**
 * Groups similar findings that differ only by target host into a single consolidated finding.
 * e.g. 5× "OpenSSH 8.2 on 10.x.x.x" → 1× "OpenSSH 8.2 — Multiple Hosts (5)"
 */
function groupSimilarFindings(findings: EngagementFinding[]): EngagementFinding[] {
  type Group = { canonical: EngagementFinding; hosts: string[]; count: number };
  const groups = new Map<string, Group>();

  // Patterns that produce repeated per-host findings
  const groupPatterns: Array<{ re: RegExp; key: (title: string) => string; label: (title: string) => string }> = [
    {
      re:    /^(OpenSSH[\s\d.]+)\s+on\s+(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})/i,
      key:   t => t.replace(/\s+on\s+[\d.]+.*/i, '').toLowerCase().trim(),
      label: t => t.replace(/\s+on\s+[\d.]+.*/i, '').trim(),
    },
    {
      re:    /^Host:\s+[\d.]+\s+\([\d.]+\)\s+[—-]\s+(LINUX|WINDOWS|UNKNOWN)/i,
      key:   _t => 'host-enumeration',
      label: _t => 'Host Enumeration — Multiple Hosts',
    },
    {
      re:    /^RPC:\s+(MS-\w+)/i,
      key:   t => t.replace(/\s+on\s+[\d.]+.*/i, '').toLowerCase().trim(),
      label: t => t.replace(/\s+on\s+[\d.]+.*/i, '').trim(),
    },
  ];

  const result: EngagementFinding[] = [];

  for (const finding of findings) {
    let grouped = false;
    for (const gp of groupPatterns) {
      const m = finding.title.match(gp.re);
      if (!m) continue;

      const ip = finding.title.match(/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/)?.[0] ?? '';
      const groupKey = gp.key(finding.title);
      const existing = groups.get(groupKey);
      if (existing) {
        if (ip && !existing.hosts.includes(ip)) existing.hosts.push(ip);
        existing.count++;
        // Keep the best severity
        const order: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
        if ((order[finding.severity] ?? 9) < (order[existing.canonical.severity] ?? 9)) {
          existing.canonical = { ...existing.canonical, severity: finding.severity };
        }
        // Accumulate evidence
        if (finding.evidence && !existing.canonical.evidence?.includes(ip)) {
          existing.canonical.evidence = ((existing.canonical.evidence ?? '') + '\n' + finding.evidence).trim();
        }
      } else {
        groups.set(groupKey, {
          canonical: { ...finding, title: gp.label(finding.title) },
          hosts: ip ? [ip] : [],
          count: 1,
        });
      }
      grouped = true;
      break;
    }
    if (!grouped) result.push(finding);
  }

  // Flush groups
  for (const [, group] of groups) {
    const { canonical, hosts, count } = group;
    if (count > 1) {
      canonical.title = `${canonical.title} (${count} hosts)`;
      if (hosts.length > 0) {
        canonical.description = `${canonical.description ?? canonical.title}\n\nAffected hosts: ${hosts.join(', ')}`;
      }
    }
    result.push(canonical);
  }

  return result;
}

/**
 * Removes findings that are superseded by a higher-signal finding in the same set.
 * e.g. bare "krbtgt hash" entries are redundant when DCSync / NTDS finding is present.
 */
function deduplicateSuperseded(findings: EngagementFinding[]): EngagementFinding[] {
  const hasDCSync = findings.some(f => /dcsync|ntds\.dit/i.test(f.title));
  const hasGoldenTicket = findings.some(f => /golden ticket/i.test(f.title));

  return findings.filter(f => {
    // krbtgt bare hash findings are fully covered by DCSync/Golden Ticket
    if (hasDCSync && /^krbtgt[\s:]/i.test(f.title)) return false;
    if (hasGoldenTicket && /^krbtgt[\s:]/i.test(f.title)) return false;
    // "DCSync as X: N hashes" is redundant with the main DCSync finding
    if (hasDCSync && /^dcsync as /i.test(f.title)) return false;
    return true;
  });
}

function mergeCriticalFindings(
  aiFindings: unknown[],
  parsedFindings: ParsedPhaseFinding[],
): EngagementFinding[] {
  const merged = new Map<string, EngagementFinding>();

  for (const finding of parsedFindings) {
    const key = normalizeFindingKey(finding.title);
    const base: EngagementFinding = {
      title: finding.title,
      severity: finding.severity,
      phase: finding.phase,
      description: finding.description,
      evidence: finding.evidence,
      recommendation: finding.recommendation,
    };
    const sanitized = sanitizeFinding(base);
    if (!sanitized) continue;

    const existing = merged.get(key);
    if (!existing || findingScore(sanitized) > findingScore(existing)) {
      merged.set(key, sanitized);
    }
  }

  for (const finding of aiFindings) {
    if (!finding || typeof finding !== 'object') continue;

    const candidate = finding as Partial<EngagementFinding>;
    if (typeof candidate.title !== 'string' || !candidate.title.trim()) continue;

    const phase = typeof candidate.phase === 'string' && candidate.phase.trim()
      ? candidate.phase.trim()
      : 'UNKNOWN';
    const key = normalizeFindingKey(candidate.title);
    const existing = merged.get(key);

    if (existing) {
      const hydrated = sanitizeFinding({
        ...existing,
        severity: existing.severity ?? candidate.severity ?? 'INFO',
        description: existing.description || candidate.description || candidate.title,
        evidence: existing.evidence || candidate.evidence,
        recommendation: existing.recommendation || candidate.recommendation,
      });
      if (hydrated) merged.set(key, hydrated);
      continue;
    }

    const created = sanitizeFinding({
      title: candidate.title.trim(),
      severity: candidate.severity ?? 'INFO',
      phase,
      description: typeof candidate.description === 'string' && candidate.description.trim()
        ? candidate.description.trim()
        : candidate.title.trim(),
      evidence: typeof candidate.evidence === 'string' && candidate.evidence.trim()
        ? candidate.evidence.trim()
        : undefined,
      recommendation: typeof candidate.recommendation === 'string' && candidate.recommendation.trim()
        ? candidate.recommendation.trim()
        : undefined,
    });
    if (created) merged.set(key, created);
  }

  return deduplicateSuperseded(groupSimilarFindings([...merged.values()])).slice(0, 30);
}

function deriveHostsDiscovered(reconOutput: string, findings: ParsedPhaseFinding[]): number {
  const reconHosts = findings
    .filter(f => f.phase === 'RECON')
    .map(f => firstMatchCount(f.title, [/(\d+)\s+Live Host\(s\) Discovered/i]))
    .find(Boolean);

  return reconHosts
    ?? firstMatchCount(reconOutput, [/Found\s+(\d+)\s+live hosts?/i, /(\d+)\s+live hosts?/i])
    ?? 0;
}

function collectCredentialPrincipals(rawOutputs: string[]): Set<string> {
  const principals = new Set<string>();
  const principalPatterns = [
    /\[\+\]\s+[\w.-]+\\([\w.$-]+):\S+/g,
    /(?:cleartext|plaintext)[:\s]+([\w.$-]+):\S+/gi,
    /\[\+\]\s+([\w.-]+\\[\w.$-]+):\S+/g,
    /([^:\s\\]+(?:\\[^:\s]+)?):\d+:[a-fA-F0-9]{32}:[a-fA-F0-9]{32}:::/g,
  ];

  for (const output of rawOutputs) {
    for (const pattern of principalPatterns) {
      for (const match of output.matchAll(pattern)) {
        const value = match[1]?.trim();
        // Ignore noise like "DC", "Domain", or hex strings that aren't account names
        if (value && value.length > 2 && !/^[a-f0-9]{32}$/i.test(value) && !/^%%%%/.test(value)) {
          principals.add(value.toLowerCase());
        }
      }
    }
    // Generic user:pass or user:hash pattern (careful not to catch timestamps or headers)
    const genericMatches = output.matchAll(/^([a-z0-9._$-]+):[^\s]{8,}/gim);
    for (const m of genericMatches) {
      if (!/^(http|https|ftp|ssh|smb|ldap|snmp|target|task|step|phase|found|recon|fingerprint)/i.test(m[1])) {
        principals.add(m[1].toLowerCase());
      }
    }
  }
  return principals;
}

function deriveCredentialsCaptured(rawOutputs: string[], findings: ParsedPhaseFinding[]): number {
  const principals = collectCredentialPrincipals(rawOutputs);
  if (principals.size > 0) return principals.size;

  const countPatterns = [
    /(\d+)\s+Plaintext Credential\(s\) Captured/i,
    /(\d+)\s+Valid Credential\(s\) Confirmed/i,
    /AS-REP Hash\(es\) Captured\s+[—-]\s+(\d+)/i,
    /Kerberoast TGS Hash\(es\)\s+[—-]\s+(\d+)/i,
    /(\d+)\s+NTLM Hash\(es\) Dumped/i,
  ];

  return findings.reduce((max, finding) => Math.max(max, firstMatchCount(finding.title, countPatterns)), 0);
}

function deriveDomainCompromised(rawOutputs: string[], findings: ParsedPhaseFinding[]): boolean {
  if (hasFindingInTitle(findings, /Full Domain Compromise|DCSync|NTDS\.dit|krbtgt|Golden Ticket|ZeroLogon.*VULNERABLE/i)) {
    return true;
  }

  return rawOutputs.some(output =>
    /full compromise achieved|full domain compromise|dcsync|ntds\.dit|secretsdump|krbtgt|golden ticket|zerologon.*vulnerable/i.test(output)
  );
}

function summarizeReconStep(
  scanJob: { domain: string | null; targetSubnet: string | null },
  reconOutput: string,
  findings: ParsedPhaseFinding[],
  hostsDiscovered: number,
): string {
  const domainFinding = findFinding(findings, [/AD Domain Identified:/i]);
  const domain =
    domainFinding?.title.match(/AD Domain Identified:\s+(.+)/i)?.[1]?.trim()
    ?? scanJob.domain
    ?? 'the target domain';

  const dcFinding = findFinding(findings, [/GC\/DC|Domain Controller/i]);
  const dcIp = dcFinding?.title.match(/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/)?.[0];
  const dcText = dcIp ? ` Domain Controller identified at ${dcIp}.` : '';

  const reconHighlights = [
    findFinding(findings, [/SMB Signing Disabled/i, /LDAP Signing NOT Required/i]),
    findFinding(findings, [/Anonymous SMB Read/i, /LDAP Anonymous Bind/i]),
    findFinding(findings, [/ZeroLogon/i, /PrintBug/i, /ADCS/i]),
  ].filter(Boolean) as ParsedPhaseFinding[];

  const highlightText = reconHighlights.length > 0
    ? ` Key exposures identified: ${reconHighlights.map(f => f.title).slice(0, 3).join('; ')}.`
    : '';

  const userFinding = findFinding(findings, [/Domain Users Enumerated/i]);
  const userText = userFinding
    ? ` ${userFinding.title.match(/\d+/)?.[0] ?? 'Multiple'} domain user accounts were enumerated without authentication.`
    : '';

  const subnetText = scanJob.targetSubnet ? ` across ${scanJob.targetSubnet}` : '';
  const hostText = hostsDiscovered > 0 ? `${hostsDiscovered} live host(s)` : 'multiple live hosts';

  return `Reconnaissance identified ${hostText}${subnetText} within ${domain}.${dcText}${userText}${highlightText}`.trim();
}

function buildRemediationPriorities(findings: EngagementFinding[], domainCompromised: boolean): string[] {
  const priorities: string[] = [];

  if (domainCompromised || findings.some(f => /dcsync|ntds|krbtgt|golden ticket/i.test(f.title))) {
    priorities.push('1. IMMEDIATE (0–24h): Initiate AD incident response — reset krbtgt password TWICE, rotate all privileged credentials, revoke active Kerberos tickets, and isolate compromised hosts.');
  }

  if (findings.some(f => /as-rep|kerberoast|plaintext credential|valid credential/i.test(f.title))) {
    priorities.push(`${priorities.length + 1}. IMMEDIATE (0–48h): Reset all captured/cracked account passwords. Enable Kerberos pre-authentication on all accounts. Enforce minimum 15-character password policy for privileged accounts.`);
  }

  if (findings.some(f => /backdoor|persistence|scheduled task/i.test(f.title))) {
    priorities.push(`${priorities.length + 1}. IMMEDIATE: Audit and remove all identified persistence mechanisms (scheduled tasks, services, registry run keys, WMI subscriptions) across all compromised systems.`);
  }

  if (findings.some(f => /ldap signing|channel binding|ntlm relay/i.test(f.title))) {
    priorities.push(`${priorities.length + 1}. SHORT-TERM (1–2 weeks): Enable LDAP signing and channel binding on all Domain Controllers via GPO. Evaluate disabling NTLM authentication in the environment.`);
  }

  if (findings.some(f => /print spooler|printbug|ms-rprn/i.test(f.title))) {
    priorities.push(`${priorities.length + 1}. SHORT-TERM: Disable the Print Spooler service on all Domain Controllers. Enforce SMB signing domain-wide.`);
  }

  if (findings.some(f => /adcs|esc[1-9]/i.test(f.title))) {
    priorities.push(`${priorities.length + 1}. SHORT-TERM: Audit ADCS certificate templates with Certipy. Disable ENROLLEE_SUPPLIES_SUBJECT on vulnerable templates and restrict enrollment rights.`);
  }

  if (findings.some(f => /seimpersonate|lsass|wdigest/i.test(f.title))) {
    priorities.push(`${priorities.length + 1}. SHORT-TERM: Enable Windows Defender Credential Guard and LSA Protection (RunAsPPL). Remove SeImpersonatePrivilege from non-system accounts.`);
  }

  if (findings.some(f => /ipv6|mitm6/i.test(f.title))) {
    priorities.push(`${priorities.length + 1}. MEDIUM-TERM (1 month): Disable IPv6 on hosts that do not require it. Deploy DHCPv6 Guard and RA Guard on managed switches.`);
  }

  if (findings.some(f => /openssh/i.test(f.title))) {
    priorities.push(`${priorities.length + 1}. MEDIUM-TERM: Update all OpenSSH instances to the latest patched version and enforce key-based authentication only.`);
  }

  priorities.push(`${priorities.length + 1}. STRATEGIC: Implement a Tiered Administration model (Tier 0 for DCs, Tier 1 for servers, Tier 2 for workstations) with Privileged Access Workstations (PAWs) for all administrative activity.`);
  priorities.push(`${priorities.length + 1}. STRATEGIC: Deploy an EDR solution across all endpoints, centralise logging to a SIEM, and establish 24/7 monitoring for Kerberos anomalies, lateral movement indicators, and DCSync events.`);

  return priorities;
}

function buildFallbackSummary(params: {
  scanJob: { name: string; domain: string | null };
  phasesIncluded: string[];
  hostsDiscovered: number;
  credentialsCaptured: number;
  domainCompromised: boolean;
  findings: ParsedPhaseFinding[];
  riskScore: number;
  criticalCount?: number;
  highCount?: number;
}): string {
  const { scanJob, phasesIncluded, hostsDiscovered, credentialsCaptured, domainCompromised, findings, riskScore } = params;
  const domain = scanJob.domain ?? 'the target domain';
  const name = scanJob.name;

  const riskLabel =
    riskScore >= 9 ? 'Critical — Full Domain Compromise' :
    riskScore >= 7 ? 'High — Domain Administrator Access Achieved' :
    riskScore >= 5 ? 'Medium — Significant Foothold Established' :
    'Low — Limited Reconnaissance Access';

  const phases = phasesIncluded.join(', ');

  const credText = credentialsCaptured > 0
    ? `${credentialsCaptured} credential artifact${credentialsCaptured !== 1 ? 's were' : ' was'} captured`
    : 'no credentials were captured';

  const hostText = hostsDiscovered > 0
    ? `${hostsDiscovered} live host${hostsDiscovered !== 1 ? 's were' : ' was'} identified`
    : 'multiple hosts were identified';

  const dcText = domainCompromised
    ? ' The domain controller was fully compromised, providing complete control over all Active Directory objects, accounts, and trust relationships.'
    : '';

  const criticalCount = params.criticalCount ?? findings.filter(f => f.severity === 'CRITICAL').length;
  const highCount = params.highCount ?? findings.filter(f => f.severity === 'HIGH').length;
  const findingText = (criticalCount + highCount) > 0
    ? ` The assessment identified ${criticalCount} critical and ${highCount} high severity findings that represent immediate risk to the organisation.`
    : '';

  const hasSpooler   = hasFinding(findings, /print spooler|printbug|ms-rprn/i);
  const hasRelay     = hasFinding(findings, /ntlm relay|ldap signing not required/i);
  const hasKerberoast = hasFinding(findings, /as-rep|kerberoast/i);
  const techniqueList = [
    hasKerberoast && 'AS-REP Roasting',
    hasRelay && 'NTLM relay attacks',
    hasSpooler && 'Print Spooler coercion',
  ].filter(Boolean).join(', ');

  const techniqueText = techniqueList
    ? ` Primary attack techniques included ${techniqueList}.`
    : '';

  return `A ${phases} penetration test was conducted against ${name} (${domain}), achieving an overall risk rating of ${riskLabel}. During the assessment, ${hostText} and ${credText}.${dcText}${findingText}${techniqueText} Immediate remediation of critical findings is required to prevent further compromise.`;
}

function buildKillChain(params: {
  scanJob: { domain: string | null; targetSubnet: string | null };
  phasesIncluded: string[];
  reconOutput: string;
  rawOutputs: string[];
  findings: ParsedPhaseFinding[];
  hostsDiscovered: number;
  credentialsCaptured: number;
  domainCompromised: boolean;
}): string[] {
  const {
    scanJob, phasesIncluded, reconOutput, rawOutputs, findings,
    hostsDiscovered, credentialsCaptured, domainCompromised,
  } = params;

  const steps: string[] = [];

  if (phasesIncluded.includes('RECON')) {
    steps.push(summarizeReconStep(scanJob, reconOutput, findings, hostsDiscovered));
  }

  const initialAccess = findFinding(findings, [
    /AS-REP Hash\(es\) Captured/i,
    /Kerberoast TGS Hash\(es\)/i,
    /Plaintext Credential\(s\) Captured/i,
    /Valid Credential\(s\) Confirmed/i,
    /LDAP Signing NOT Required/i,
    /LDAP Channel Binding NOT Enforced/i,
    /Anonymous SMB Read/i,
    /ADCS/i,
  ]);

  if (phasesIncluded.includes('PHASE2A') || initialAccess) {
    if (initialAccess) {
      steps.push(`Initial access was established through ${initialAccess.title.toLowerCase()}.`);
    } else {
      steps.push('Initial exploitation leveraged identified weaknesses to obtain authenticated access in the target domain.');
    }
  }

  const adminAccess = findFinding(findings, [
    /Admin Confirmed on \d+ Host/i,
    /NTLM Hash\(es\) Dumped/i,
    /Domain Admin/i,
    /Pwn3d!/i,
  ]);

  if (phasesIncluded.includes('PHASE2B') || adminAccess || credentialsCaptured > 0) {
    if (adminAccess) {
      steps.push(`Privilege escalation and lateral movement succeeded via ${adminAccess.title.toLowerCase()}.`);
    } else if (credentialsCaptured > 0) {
      steps.push(`Credential access produced ${credentialsCaptured} reusable credential artifact(s) for follow-on authentication and lateral movement.`);
    } else {
      steps.push('Post-exploitation expanded access through credential reuse, host administration, and broader domain enumeration.');
    }
  }

  const compromiseFinding = findFindingByTitle(findings, [
    /DCSync/i,
    /NTDS\.dit/i,
    /krbtgt/i,
    /Golden Ticket/i,
    /ZeroLogon.*VULNERABLE/i,
  ]);

  if (domainCompromised) {
    if (compromiseFinding) {
      steps.push(`Domain compromise was achieved through ${compromiseFinding.title.toLowerCase()}.`);
    } else if (rawOutputs.some(output => /full compromise achieved/i.test(output))) {
      steps.push('Domain compromise was achieved and the environment should be treated as fully breached.');
    }
  }

  return steps.map((step, index) => `Step ${index + 1}: ${step}`);
}

export async function POST(req: NextRequest) {
  const deny = await assertSession(req);
  if (deny) return deny;
  let body: { scanJobId?: string };
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: 'Invalid JSON' }, { status: 400 });
  }

  const { scanJobId } = body;
  if (!scanJobId) {
    return NextResponse.json({ error: 'scanJobId is required' }, { status: 400 });
  }

  // Load phase runs for this engagement
  const scanJob = await prisma.scanJob.findUnique({
    where: { id: scanJobId },
    include: {
      phaseRuns: {
        where: { status: { in: ['COMPLETED', 'FAILED'] } },
        orderBy: { startedAt: 'asc' },
      },
    },
  });

  if (!scanJob) {
    return NextResponse.json({ error: 'Scan job not found' }, { status: 404 });
  }

  // Load settings
  const { getSettings } = await import('@/lib/settings');
  const settings = await getSettings();

  // Build combined prompt — keep very short to avoid Ollama OOM
  const MAX_PER_PHASE = 1_500; // 3 phases × 1.5k = ~4.5k chars total
  const PHASE_ORDER = ['RECON', 'PHASE2A', 'PHASE2B'];

  // Pick the latest run per phase, preferring completed runs
  const byPhase: Record<string, typeof scanJob.phaseRuns[0]> = {};
  for (const run of scanJob.phaseRuns) {
    if (!byPhase[run.phase] || run.startedAt > byPhase[run.phase].startedAt) {
      byPhase[run.phase] = run;
    }
  }
  const phasesIncluded = PHASE_ORDER.filter(phase => byPhase[phase]?.rawOutput);

  if (phasesIncluded.length === 0) {
    return NextResponse.json({ error: 'No raw output found in RECON, PHASE2A, or PHASE2B for this engagement' }, { status: 400 });
  }

  const sections: string[] = [];
  const rawOutputsByPhase: Record<string, string> = {};
  for (const phase of PHASE_ORDER) {
    const run = byPhase[phase];
    if (!run?.rawOutput) continue;
    const clean = stripAnsi(run.rawOutput);
    rawOutputsByPhase[phase] = clean;
    const trimmed = clean.length > MAX_PER_PHASE
      ? clean.slice(0, MAX_PER_PHASE) + '\n[... truncated ...]'
      : clean;
    sections.push(
      `=== ${phase} OUTPUT (exit ${run.exitCode ?? '?'}) ===\n${trimmed}\n=== END ${phase} ===`,
    );
  }

  const prompt = `Engagement: ${scanJob.name} | Domain: ${scanJob.domain ?? 'unknown'} | DC: ${scanJob.dcIp ?? 'unknown'}
Included phases: ${phasesIncluded.join(', ')}

${sections.join('\n\n')}

Generate the unified VAPT review report JSON now.`;

  // Call Ollama — with parser fallback if it fails or OOMs
  const url = `${settings.ollamaUrl}/api/generate`;
  let raw = '';
  let ollamaFailed = false;
  let ollamaError = '';

  try {
    let res: Response;
    try {
      res = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          model:  settings.ollamaModel,
          system: ENGAGEMENT_SYSTEM_PROMPT,
          prompt,
          stream: false,
          options: { temperature: 0.1, num_predict: 1024, num_ctx: 3072 },
        }),
        signal: AbortSignal.timeout(240_000), // 4 min max
      });
    } catch (fetchErr) {
      throw new Error(`Cannot reach Ollama at ${url} — ${(fetchErr as Error).message}`);
    }

    if (!res.ok) {
      const txt = await res.text().catch(() => 'unknown');
      throw new Error(`Ollama HTTP ${res.status}: ${txt}`);
    }

    const data = await res.json() as { response: string; done: boolean };
    raw = data.response ?? '';
  } catch (err: unknown) {
    ollamaFailed = true;
    ollamaError = (err as Error).message;
    console.error(`[engagement] Ollama failed — using parser-only: ${ollamaError}`);
  }

  // Extract JSON from Ollama response
  let parsed: Record<string, unknown> = {};
  if (!ollamaFailed && raw) {
    let jsonStr = raw.trim();
    const fence = jsonStr.match(/```(?:json)?\s*([\s\S]*?)```/);
    if (fence) {
      jsonStr = fence[1].trim();
    } else {
      const s = jsonStr.indexOf('{');
      const e = jsonStr.lastIndexOf('}');
      if (s !== -1 && e > s) jsonStr = jsonStr.slice(s, e + 1);
    }
    try {
      parsed = JSON.parse(jsonStr) as Record<string, unknown>;
    } catch {
      console.error(`[engagement] JSON parse failed. Snippet: ${jsonStr.slice(0, 300)}`);
      ollamaFailed = true;
      ollamaError = `Invalid JSON from Ollama: ${jsonStr.slice(0, 150)}`;
    }
  }

  // Merge direct parser findings from ALL phases
  const allParsed: ParsedPhaseFinding[] = [];
  for (const phase of PHASE_ORDER) {
    const run = byPhase[phase];
    if (run?.rawOutput) {
      allParsed.push(...parseRawOutput(run.rawOutput, phase).map(f => ({ ...f, phase })));
    }
  }

  // Coerce + defaults
  const report: {
    risk_score: number;
    overall_summary: string;
    methodology?: string;
    scope?: string;
    affected_systems: string[];
    kill_chain: string[];
    critical_findings: EngagementFinding[];
    remediation_priorities: string[];
    statistics: { hosts_discovered: number; credentials_captured: number; domain_compromised: boolean };
    conclusion: string;
    generatedAt: string;
    model: string;
    phasesIncluded: string[];
  } = {
    risk_score:              typeof parsed.risk_score === 'number' ? parsed.risk_score : 5,
    overall_summary:         typeof parsed.overall_summary === 'string' && parsed.overall_summary && parsed.overall_summary.length > 80
                               ? parsed.overall_summary
                               : '', // will be set below after stats are derived
    methodology:             typeof parsed.methodology === 'string' ? parsed.methodology : undefined,
    scope:                   typeof parsed.scope === 'string' ? parsed.scope : undefined,
    affected_systems:        Array.isArray(parsed.affected_systems) && parsed.affected_systems.length > 0
                               ? parsed.affected_systems as string[]
                               : uniqueStrings(allParsed
                                   .filter(f => /pwn3d|admin confirmed|administrator/i.test(f.title))
                                   .map(f => f.title.match(/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/)?.[0])
                                   .filter(Boolean) as string[]),
    kill_chain:              Array.isArray(parsed.kill_chain) ? parsed.kill_chain as string[] : [],
    critical_findings:       mergeCriticalFindings(
                               Array.isArray(parsed.critical_findings) ? parsed.critical_findings : [],
                               allParsed,
                             ),
    remediation_priorities:  Array.isArray(parsed.remediation_priorities) && parsed.remediation_priorities.length >= 3
                               ? parsed.remediation_priorities as string[]
                               : [], // built after stats derived below
    statistics:              (parsed.statistics && typeof parsed.statistics === 'object')
      ? parsed.statistics as { hosts_discovered: number; credentials_captured: number; domain_compromised: boolean }
      : { hosts_discovered: 0, credentials_captured: 0, domain_compromised: false },
    conclusion:              typeof parsed.conclusion === 'string' && parsed.conclusion
                               ? parsed.conclusion
                               : 'The assessment reveals significant exposures that require immediate remediation to secure the Active Directory environment.',
    generatedAt:             new Date().toISOString(),
    model:                   settings.ollamaModel,
    phasesIncluded,
  };
  report.critical_findings = [...report.critical_findings].sort((a, b) => {
    const order: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
    const severityDelta = (order[a.severity] ?? 9) - (order[b.severity] ?? 9);
    if (severityDelta !== 0) return severityDelta;
    return normalizeTitle(a.title).localeCompare(normalizeTitle(b.title));
  });

  const rawOutputs = Object.values(rawOutputsByPhase);
  const reconOutput = rawOutputsByPhase.RECON ?? '';
  const hostsDiscovered = deriveHostsDiscovered(reconOutput, allParsed);
  const credentialsCaptured = deriveCredentialsCaptured(rawOutputs, allParsed);
  const domainCompromised = deriveDomainCompromised(rawOutputs, allParsed);

  report.statistics = {
    hosts_discovered: hostsDiscovered,
    credentials_captured: credentialsCaptured,
    domain_compromised: domainCompromised,
  };

  // Finalize risk_score BEFORE building summary so they're consistent
  if (domainCompromised) {
    report.risk_score = Math.max(report.risk_score, 9);
  } else if (hasFinding(allParsed, /Admin Confirmed on \d+ Host|NTLM Hash\(es\) Dumped|Domain Admin/i)) {
    report.risk_score = Math.max(report.risk_score, 7);
  } else if (credentialsCaptured > 0) {
    report.risk_score = Math.max(report.risk_score, 5);
  }

  // Always rebuild summary using final risk_score and merged finding counts
  report.overall_summary = buildFallbackSummary({
    scanJob,
    phasesIncluded,
    hostsDiscovered,
    credentialsCaptured,
    domainCompromised,
    findings: allParsed,
    riskScore: report.risk_score,
    criticalCount: report.critical_findings.filter(f => f.severity === 'CRITICAL').length,
    highCount:     report.critical_findings.filter(f => f.severity === 'HIGH').length,
  });

  // Build remediation priorities if AI didn't provide enough
  if (report.remediation_priorities.length < 3) {
    report.remediation_priorities = buildRemediationPriorities(report.critical_findings, domainCompromised);
  }

  report.kill_chain = buildKillChain({
    scanJob,
    phasesIncluded,
    reconOutput,
    rawOutputs,
    findings: allParsed,
    hostsDiscovered,
    credentialsCaptured,
    domainCompromised,
  });

  // Persist to ScanJob
  await prisma.scanJob.update({
    where: { id: scanJobId },
    data: { engagementReport: JSON.stringify(report) },
  });

  // Cockpit: report tab refreshes (report page + timeline listen to `scan`).
  publish('scan', { scanJobId });

  return NextResponse.json(report);
}
