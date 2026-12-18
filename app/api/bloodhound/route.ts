/**
 * GET /api/bloodhound?dir=<path>
 * Scans a directory for BloodHound JSON files, parses them, and returns
 * a graph structure: { nodes[], edges[], stats }
 *
 * GET /api/bloodhound?list=1
 * Lists available attack output directories that may contain BH data.
 */

import { NextRequest, NextResponse } from 'next/server';
import { existsSync, readdirSync, readFileSync, statSync } from 'fs';
import { join, resolve } from 'path';
import { getSettings } from '@/lib/settings';
import { isWithinAny, outputBases } from '@/lib/safe-path';
import { assertSession } from '@/lib/auth';

export const runtime = 'nodejs';

// ─── Types ────────────────────────────────────────────────────────────────────

export type NodeType = 'User' | 'Computer' | 'Group' | 'Domain' | 'GPO' | 'OU';

export interface BHNode {
  id:         string;   // ObjectIdentifier / SID
  name:       string;
  type:       NodeType;
  domain:     string;
  enabled?:   boolean;
  adminCount?: boolean;
  os?:        string;
  highValue?: boolean;
}

export interface BHEdge {
  source: string;
  target: string;
  label:  string;       // MemberOf | AdminTo | CanRDP | DCSync | GenericAll | …
}

export interface BHStats {
  users:      number;
  computers:  number;
  groups:     number;
  domains:    number;
  domainAdmins: string[];
  highValue:  number;
  sessions:   number;
}

// ─── BH JSON Parsers ──────────────────────────────────────────────────────────

interface BHDataItem {
  ObjectIdentifier?: string;
  Properties?: Record<string, unknown>;
  Members?: Array<{ MemberId: string; MemberType: string }>;
  Aces?: Array<{ PrincipalSID: string; PrincipalType: string; RightName: string; IsInherited: boolean }>;
  Sessions?: Array<{ UserId: string; ComputerId: string }>;
  LocalAdmins?: { Results?: Array<{ ObjectIdentifier: string; ObjectType: string }> };
  CanRDP?: { Results?: Array<{ ObjectIdentifier: string; ObjectType: string }> };
  PrimaryGroupSid?: string;
}

interface BHFile {
  meta?: { type: string };
  data?: BHDataItem[];
}

function parseFile(filePath: string): { nodes: BHNode[]; edges: BHEdge[] } | null {
  try {
    const raw  = readFileSync(filePath, 'utf-8');
    const json = JSON.parse(raw) as BHFile;
    if (!json.data || !Array.isArray(json.data)) return null;

    const type = (json.meta?.type ?? '').toLowerCase();
    const nodeType: NodeType = type.includes('user')     ? 'User'
      : type.includes('computer')  ? 'Computer'
      : type.includes('group')     ? 'Group'
      : type.includes('domain')    ? 'Domain'
      : type.includes('gpo')       ? 'GPO'
      : type.includes('ou')        ? 'OU'
      : 'User';

    const nodes: BHNode[] = [];
    const edges: BHEdge[] = [];
    const seenEdges = new Set<string>();

    const addEdge = (source: string, target: string, label: string) => {
      const key = `${source}|${target}|${label}`;
      if (!seenEdges.has(key) && source && target && source !== target) {
        seenEdges.add(key);
        edges.push({ source, target, label });
      }
    };

    for (const item of json.data) {
      const sid  = item.ObjectIdentifier ?? '';
      if (!sid) continue;

      const props = item.Properties ?? {};
      const name  = String(props.name ?? sid);
      const domain = String(props.domain ?? '');

      nodes.push({
        id:         sid,
        name,
        type:       nodeType,
        domain,
        enabled:    props.enabled !== false,
        adminCount: Boolean(props.admincount),
        os:         String(props.operatingsystem ?? ''),
        highValue:  Boolean(props.highvalue) || Boolean(props.admincount),
      });

      // Group membership edges
      if (item.Members) {
        for (const m of item.Members) {
          if (m.MemberId) addEdge(m.MemberId, sid, 'MemberOf');
        }
      }

      // Primary group
      if (item.PrimaryGroupSid) {
        addEdge(sid, item.PrimaryGroupSid, 'MemberOf');
      }

      // Sessions
      if (item.Sessions) {
        for (const s of item.Sessions) {
          if (s.UserId && s.ComputerId) addEdge(s.UserId, s.ComputerId, 'HasSession');
        }
      }

      // Local admin
      const laResults = item.LocalAdmins?.Results ?? [];
      for (const la of laResults) {
        if (la.ObjectIdentifier) addEdge(la.ObjectIdentifier, sid, 'AdminTo');
      }

      // Can RDP
      const rdpResults = item.CanRDP?.Results ?? [];
      for (const r of rdpResults) {
        if (r.ObjectIdentifier) addEdge(r.ObjectIdentifier, sid, 'CanRDP');
      }

      // Important ACEs only (skip generic inherited ACEs to reduce noise)
      if (item.Aces) {
        for (const ace of item.Aces) {
          if (!ace.PrincipalSID || ace.IsInherited) continue;
          const right = ace.RightName ?? '';
          if (['GenericAll', 'GenericWrite', 'WriteOwner', 'WriteDacl', 'DCSync', 'AllExtendedRights', 'ForceChangePassword'].includes(right)) {
            addEdge(ace.PrincipalSID, sid, right);
          }
        }
      }
    }

    return { nodes, edges };
  } catch {
    return null;
  }
}

function scanDir(dir: string): { nodes: BHNode[]; edges: BHEdge[] } {
  const allNodes: BHNode[] = [];
  const allEdges: BHEdge[] = [];
  const seen = new Set<string>();

  if (!existsSync(dir)) return { nodes: [], edges: [] };

  // Walk up to 3 levels deep for BH JSON files
  function walk(d: string, depth: number) {
    if (depth > 3) return;
    let entries: string[] = [];
    try { entries = readdirSync(d); } catch { return; }

    for (const entry of entries) {
      const full = join(d, entry);
      try {
        const stat = statSync(full);
        if (stat.isDirectory()) {
          walk(full, depth + 1);
        } else if (
          entry.endsWith('.json') &&
          (entry.toLowerCase().includes('bloodhound') ||
           entry.match(/_users\.json$|_computers\.json$|_groups\.json$|_domains\.json$|_gpos\.json$|_ous\.json$/) )
        ) {
          const result = parseFile(full);
          if (result) {
            for (const n of result.nodes) {
              if (!seen.has(n.id)) { seen.add(n.id); allNodes.push(n); }
            }
            allEdges.push(...result.edges);
          }
        }
      } catch { /* skip */ }
    }
  }

  walk(dir, 0);
  return { nodes: allNodes, edges: allEdges };
}

function buildStats(nodes: BHNode[], edges: BHEdge[]): BHStats {
  const daGroup = nodes.find(n =>
    n.type === 'Group' && n.name.toUpperCase().includes('DOMAIN ADMINS')
  );
  const domainAdmins: string[] = [];
  if (daGroup) {
    for (const e of edges) {
      if (e.target === daGroup.id && e.label === 'MemberOf') {
        const member = nodes.find(n => n.id === e.source);
        if (member) domainAdmins.push(member.name);
      }
    }
  }

  return {
    users:     nodes.filter(n => n.type === 'User').length,
    computers: nodes.filter(n => n.type === 'Computer').length,
    groups:    nodes.filter(n => n.type === 'Group').length,
    domains:   nodes.filter(n => n.type === 'Domain').length,
    domainAdmins,
    highValue: nodes.filter(n => n.highValue).length,
    sessions:  edges.filter(e => e.label === 'HasSession').length,
  };
}

function listDirs(base: string): string[] {
  if (!existsSync(base)) return [];
  try {
    return readdirSync(base)
      .filter(e => { try { return statSync(join(base, e)).isDirectory(); } catch { return false; } })
      .map(e => join(base, e))
      .sort().reverse();
  } catch { return []; }
}

// ─── Route Handler ────────────────────────────────────────────────────────────

export async function GET(req: NextRequest) {
  const deny = await assertSession(req);
  if (deny) return deny;
  const { searchParams } = req.nextUrl;

  const settings = await getSettings();

  const { outputBase, attackBase } = outputBases(settings.outputBaseDir);

  // List available directories
  if (searchParams.get('list') === '1') {
    const dirs = [
      ...listDirs(attackBase),
      ...listDirs(outputBase),
    ];
    return NextResponse.json({ dirs, attackBase, outputBase });
  }

  // Scan a specific directory
  const dir = searchParams.get('dir');
  if (!dir) {
    return NextResponse.json({ error: 'dir or list param required' }, { status: 400 });
  }

  // Safety: only allow paths within the configured output base dirs.
  // Note the separator-aware containment check — a bare prefix test would let a
  // sibling such as `…/output_evil` through.
  const resolved = resolve(dir);
  if (!isWithinAny(resolved, [outputBase, attackBase])) {
    return NextResponse.json({ error: 'Path not within allowed output directories' }, { status: 403 });
  }

  const { nodes, edges } = scanDir(resolved);
  const stats = buildStats(nodes, edges);

  // Deduplicate edges
  const edgeSet = new Set<string>();
  const uniqueEdges = edges.filter(e => {
    const k = `${e.source}|${e.target}|${e.label}`;
    if (edgeSet.has(k)) return false;
    edgeSet.add(k);
    return true;
  });

  return NextResponse.json({ nodes, edges: uniqueEdges, stats, dir: resolved });
}
