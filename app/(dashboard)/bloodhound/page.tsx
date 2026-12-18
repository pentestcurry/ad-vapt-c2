'use client';

/**
 * BloodHound Viewer
 * ─────────────────
 * Reads BloodHound JSON collection files from attack output directories
 * and renders an interactive force-directed graph + stats panel.
 *
 * No external graph libraries — pure React SVG + requestAnimationFrame.
 */

import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  AlertTriangle, ChevronDown, ChevronRight, ExternalLink, FolderOpen,
  GitBranch, Monitor, RefreshCw, Search, Shield, Users, X,
} from 'lucide-react';
import { cn } from '@/lib/utils';

// ─── Types ─────────────────────────────────────────────────────────────────────

type NodeType = 'User' | 'Computer' | 'Group' | 'Domain' | 'GPO' | 'OU';

interface BHNode {
  id: string; name: string; type: NodeType; domain: string;
  enabled?: boolean; adminCount?: boolean; os?: string; highValue?: boolean;
}
interface BHEdge { source: string; target: string; label: string; }
interface BHStats {
  users: number; computers: number; groups: number; domains: number;
  domainAdmins: string[]; highValue: number; sessions: number;
}
interface GraphData { nodes: BHNode[]; edges: BHEdge[]; stats: BHStats; dir: string; }
interface AttackPathItem {
  id: string; severity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  title: string; step: string; source: string; target: string; edgeLabel: string;
}

// ─── Constants ────────────────────────────────────────────────────────────────

const NODE_COLORS: Record<NodeType, string> = {
  User:     '#22d3ee',   // cyan
  Computer: '#4ade80',   // green
  Group:    '#fb923c',   // orange
  Domain:   '#f87171',   // red
  GPO:      '#c084fc',   // purple
  OU:       '#facc15',   // yellow
};

const NODE_RADIUS: Record<NodeType, number> = {
  User: 7, Computer: 9, Group: 10, Domain: 14, GPO: 7, OU: 7,
};

const EDGE_COLORS: Record<string, string> = {
  MemberOf:          '#4b5563',
  AdminTo:           '#ef4444',
  CanRDP:            '#3b82f6',
  HasSession:        '#10b981',
  GenericAll:        '#f59e0b',
  GenericWrite:      '#f59e0b',
  WriteOwner:        '#f59e0b',
  WriteDacl:         '#f59e0b',
  DCSync:            '#dc2626',
  AllExtendedRights: '#f59e0b',
  ForceChangePassword: '#f87171',
};

const MAX_GRAPH_NODES = 60;

// Edges worth showing in "attack paths" mode
const ATTACK_EDGE_LABELS = new Set([
  'AdminTo', 'DCSync', 'GenericAll', 'GenericWrite',
  'WriteOwner', 'WriteDacl', 'AllExtendedRights', 'ForceChangePassword', 'CanRDP',
]);

const ATTACK_SEVERITY: Record<string, AttackPathItem['severity']> = {
  DCSync: 'CRITICAL',
  GenericAll: 'CRITICAL',
  WriteDacl: 'HIGH',
  WriteOwner: 'HIGH',
  ForceChangePassword: 'HIGH',
  AllExtendedRights: 'HIGH',
  AdminTo: 'HIGH',
  GenericWrite: 'MEDIUM',
  CanRDP: 'MEDIUM',
};

const ATTACK_BADGE = {
  CRITICAL: 'border-red-500/40 bg-red-500/10 text-red-300',
  HIGH: 'border-orange-400/40 bg-orange-400/10 text-orange-200',
  MEDIUM: 'border-yellow-400/40 bg-yellow-400/10 text-yellow-200',
} as const;

function shortNodeName(name: string) {
  return name.split('@')[0].split('.')[0];
}

function buildAttackPaths(data: GraphData | null): AttackPathItem[] {
  if (!data) return [];
  const nodeMap = new Map(data.nodes.map(node => [node.id, node]));
  return data.edges
    .filter(edge => ATTACK_EDGE_LABELS.has(edge.label))
    .map((edge, index) => {
      const source = nodeMap.get(edge.source);
      const target = nodeMap.get(edge.target);
      const sourceName = shortNodeName(source?.name ?? edge.source);
      const targetName = shortNodeName(target?.name ?? edge.target);
      return {
        id: `${edge.source}-${edge.target}-${edge.label}-${index}`,
        severity: ATTACK_SEVERITY[edge.label] ?? 'MEDIUM',
        title: `${sourceName} -> ${targetName}`,
        step: edge.label,
        source: sourceName,
        target: targetName,
        edgeLabel: edge.label,
      };
    })
    .sort((a, b) => {
      const order = { CRITICAL: 0, HIGH: 1, MEDIUM: 2 };
      return order[a.severity] - order[b.severity];
    })
    .slice(0, 7);
}

// ─── Force Graph (Canvas) ────────────────────────────────────────────────────

interface SimNode extends BHNode {
  x: number; y: number; vx: number; vy: number; pinned: boolean;
}

function ForceGraph({
  nodes, edges, onSelect,
}: {
  nodes: BHNode[];
  edges: BHEdge[];
  onSelect: (n: BHNode | null) => void;
}) {
  const canvasRef  = useRef<HTMLCanvasElement>(null);
  const simNodes   = useRef<SimNode[]>([]);
  const rafRef     = useRef<number>(0);
  const dragRef    = useRef<{ node: SimNode; ox: number; oy: number } | null>(null);
  const hovRef     = useRef<SimNode | null>(null);
  const iterRef    = useRef(0);

  const resize = useCallback(() => {
    const c = canvasRef.current;
    if (!c) return;
    c.width  = c.offsetWidth;
    c.height = c.offsetHeight;
  }, []);

  // Init simulation
  useEffect(() => {
    const c = canvasRef.current;
    if (!c) return;
    resize();

    const W = c.width || 800;
    const H = c.height || 600;

    // Limit + prioritise high-value nodes
    const sorted = [...nodes].sort((a, b) => {
      const score = (n: BHNode) =>
        (n.type === 'Domain' ? 100 : 0) +
        (n.adminCount ? 50 : 0) +
        (n.highValue ? 30 : 0) +
        (n.type === 'Group' ? 15 : 0) +
        (n.type === 'Computer' ? 5 : 0);
      return score(b) - score(a);
    });
    const limited = sorted.slice(0, MAX_GRAPH_NODES);

    // Place nodes in concentric rings by type — less crossings, easier to read
    // Domain → center, Groups → inner, Computers → middle, Users/others → outer
    const TYPE_RING: Record<NodeType, number> = {
      Domain: 0, Group: 1, Computer: 2, User: 3, GPO: 3, OU: 3,
    };
    const ringCounts = [0, 0, 0, 0];
    const ringTotals = [0, 0, 0, 0];
    for (const n of limited) ringTotals[TYPE_RING[n.type]]++;
    const ringAngles  = [0, 0, 0, 0];
    const ringRadius  = [0, Math.min(W, H) * 0.12, Math.min(W, H) * 0.25, Math.min(W, H) * 0.38];

    simNodes.current = limited.map(n => {
      const ring  = TYPE_RING[n.type];
      const total = ringTotals[ring] || 1;
      const idx   = ringCounts[ring]++;
      void ringAngles;
      const angle = (idx / total) * 2 * Math.PI;
      const r     = ring === 0 ? 0 : ringRadius[ring];
      return {
        ...n,
        x: W / 2 + r * Math.cos(angle) + (Math.random() - 0.5) * 20,
        y: H / 2 + r * Math.sin(angle) + (Math.random() - 0.5) * 20,
        vx: 0, vy: 0, pinned: false,
      };
    });

    iterRef.current = 0;
    return () => { cancelAnimationFrame(rafRef.current); };
  }, [nodes, resize]);

  // Simulation + render loop
  useEffect(() => {
    const c = canvasRef.current;
    if (!c) return;

    const ctx = c.getContext('2d');
    if (!ctx) return;

    const nodeMap = new Map<string, SimNode>(simNodes.current.map(n => [n.id, n]));
    const simEdges = edges.filter(e => nodeMap.has(e.source) && nodeMap.has(e.target));

    function tick() {
      const ns  = simNodes.current;
      const W   = c!.width;
      const H   = c!.height;
      const k   = Math.sqrt((W * H) / Math.max(ns.length, 1)) * 1.4;  // stronger repulsion
      const itr = iterRef.current;
      const cool = Math.max(0.02, 1 - itr / 400); // slower cooling for better layout

      if (itr < 500) {
        // Reset displacement
        for (const n of ns) { n.vx = 0; n.vy = 0; }

        // Repulsion (all pairs, O(n²) — capped at MAX_GRAPH_NODES)
        for (let i = 0; i < ns.length; i++) {
          for (let j = i + 1; j < ns.length; j++) {
            const dx = ns[j].x - ns[i].x || 0.01;
            const dy = ns[j].y - ns[i].y || 0.01;
            const d  = Math.sqrt(dx * dx + dy * dy);
            const f  = (k * k / d) * cool;
            const fx = (f * dx) / d;
            const fy = (f * dy) / d;
            ns[i].vx -= fx; ns[i].vy -= fy;
            ns[j].vx += fx; ns[j].vy += fy;
          }
        }

        // Attraction (spring along edges)
        for (const e of simEdges) {
          const src = nodeMap.get(e.source);
          const tgt = nodeMap.get(e.target);
          if (!src || !tgt) continue;
          const dx = tgt.x - src.x;
          const dy = tgt.y - src.y;
          const d  = Math.sqrt(dx * dx + dy * dy) || 1;
          const f  = (d * d / k) * cool * 0.5;
          const fx = (f * dx) / d;
          const fy = (f * dy) / d;
          if (!src.pinned) { src.vx += fx; src.vy += fy; }
          if (!tgt.pinned) { tgt.vx -= fx; tgt.vy -= fy; }
        }

        // Apply + clamp
        const maxDisp = k * cool;
        for (const n of ns) {
          if (n.pinned) continue;
          const d = Math.sqrt(n.vx * n.vx + n.vy * n.vy) || 1;
          n.x = Math.max(20, Math.min(W - 20, n.x + (n.vx / d) * Math.min(d, maxDisp)));
          n.y = Math.max(20, Math.min(H - 20, n.y + (n.vy / d) * Math.min(d, maxDisp)));
        }
        iterRef.current++;
      }

      // ── Draw ──────────────────────────────────────────────────────────────
      ctx!.clearRect(0, 0, W, H);

      // Edges
      for (const e of simEdges) {
        const src = nodeMap.get(e.source);
        const tgt = nodeMap.get(e.target);
        if (!src || !tgt) continue;
        const isAttack = ATTACK_EDGE_LABELS.has(e.label);
        ctx!.beginPath();
        ctx!.moveTo(src.x, src.y);
        ctx!.lineTo(tgt.x, tgt.y);
        ctx!.strokeStyle = EDGE_COLORS[e.label] ?? '#374151';
        ctx!.lineWidth   = isAttack ? 2 : 0.8;
        ctx!.globalAlpha = isAttack ? 0.75 : 0.25;
        ctx!.stroke();
        ctx!.globalAlpha = 1;

        // Arrow head on attack edges
        if (isAttack) {
          const dx = tgt.x - src.x;
          const dy = tgt.y - src.y;
          const len = Math.sqrt(dx * dx + dy * dy) || 1;
          const tgtR = (NODE_RADIUS[tgt.type] ?? 7) + 2;
          const ax = tgt.x - (dx / len) * tgtR;
          const ay = tgt.y - (dy / len) * tgtR;
          const angle = Math.atan2(dy, dx);
          ctx!.beginPath();
          ctx!.moveTo(ax, ay);
          ctx!.lineTo(ax - 8 * Math.cos(angle - 0.4), ay - 8 * Math.sin(angle - 0.4));
          ctx!.lineTo(ax - 8 * Math.cos(angle + 0.4), ay - 8 * Math.sin(angle + 0.4));
          ctx!.closePath();
          ctx!.fillStyle   = EDGE_COLORS[e.label] ?? '#374151';
          ctx!.globalAlpha = 0.8;
          ctx!.fill();
          ctx!.globalAlpha = 1;
        }
      }

      // Nodes
      for (const n of ns) {
        const r    = NODE_RADIUS[n.type] ?? 7;
        const col  = NODE_COLORS[n.type] ?? '#6b7280';
        const isHov = hovRef.current?.id === n.id;
        const isImportant = n.type === 'Domain' || n.adminCount || n.highValue;

        ctx!.beginPath();
        ctx!.arc(n.x, n.y, r + (isHov ? 3 : 0), 0, Math.PI * 2);
        ctx!.fillStyle = n.highValue ? '#fbbf24' : col;
        ctx!.globalAlpha = n.enabled === false ? 0.4 : 0.9;
        ctx!.fill();

        if (n.adminCount) {
          ctx!.beginPath();
          ctx!.arc(n.x, n.y, r + 3, 0, Math.PI * 2);
          ctx!.strokeStyle = '#ef4444';
          ctx!.lineWidth   = 1.5;
          ctx!.stroke();
        }
        if (n.type === 'Domain') {
          ctx!.beginPath();
          ctx!.arc(n.x, n.y, r + 4, 0, Math.PI * 2);
          ctx!.strokeStyle = '#f87171';
          ctx!.lineWidth   = 2;
          ctx!.stroke();
        }
        ctx!.globalAlpha = 1;

        // Always show label for Domain / adminCount / highValue nodes; hover for others
        if (isImportant || isHov) {
          const label = n.name.split('@')[0].split('.')[0].slice(0, 18);
          const fontSize = n.type === 'Domain' ? 12 : 10;
          ctx!.font         = `${isImportant ? 'bold ' : ''}${fontSize}px monospace`;
          ctx!.textAlign    = 'center';
          // Background pill for readability
          const tw = ctx!.measureText(label).width;
          ctx!.fillStyle    = 'rgba(10,12,16,0.75)';
          ctx!.fillRect(n.x - tw / 2 - 2, n.y - r - fontSize - 6, tw + 4, fontSize + 4);
          ctx!.fillStyle    = isImportant ? '#f3f4f6' : '#9ca3af';
          ctx!.fillText(label, n.x, n.y - r - 6);
        }
      }

      rafRef.current = requestAnimationFrame(tick);
    }

    rafRef.current = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(rafRef.current);
  }, [edges]);

  // Mouse events
  const getHit = (e: React.MouseEvent<HTMLCanvasElement>) => {
    const rect = canvasRef.current!.getBoundingClientRect();
    const mx = e.clientX - rect.left;
    const my = e.clientY - rect.top;
    for (const n of [...simNodes.current].reverse()) {
      const dx = n.x - mx;
      const dy = n.y - my;
      const r  = (NODE_RADIUS[n.type] ?? 7) + 4;
      if (dx * dx + dy * dy < r * r) return n;
    }
    return null;
  };

  const onMouseMove = (e: React.MouseEvent<HTMLCanvasElement>) => {
    if (dragRef.current) {
      const rect = canvasRef.current!.getBoundingClientRect();
      dragRef.current.node.x = e.clientX - rect.left;
      dragRef.current.node.y = e.clientY - rect.top;
      return;
    }
    hovRef.current = getHit(e);
    canvasRef.current!.style.cursor = hovRef.current ? 'pointer' : 'default';
  };

  const onMouseDown = (e: React.MouseEvent<HTMLCanvasElement>) => {
    const hit = getHit(e);
    if (hit) {
      hit.pinned = true;
      const rect = canvasRef.current!.getBoundingClientRect();
      dragRef.current = { node: hit, ox: e.clientX - rect.left - hit.x, oy: e.clientY - rect.top - hit.y };
    }
  };

  const onMouseUp = () => {
    if (dragRef.current) dragRef.current = null;
  };

  const onClick = (e: React.MouseEvent<HTMLCanvasElement>) => {
    onSelect(getHit(e));
  };

  useEffect(() => {
    window.addEventListener('resize', resize);
    return () => window.removeEventListener('resize', resize);
  }, [resize]);

  return (
    <canvas
      ref={canvasRef}
      className="w-full h-full bg-abyss"
      onMouseMove={onMouseMove}
      onMouseDown={onMouseDown}
      onMouseUp={onMouseUp}
      onClick={onClick}
    />
  );
}

// ─── Main Page ────────────────────────────────────────────────────────────────

export default function BloodHoundPage() {
  const [dirs,      setDirs]      = useState<string[]>([]);
  const [dir,       setDir]       = useState('');
  const [dirInput,  setDirInput]  = useState('');
  const [data,      setData]      = useState<GraphData | null>(null);
  const [loading,   setLoading]   = useState(false);
  const [error,     setError]     = useState('');
  const [view,         setView]         = useState<'graph' | 'table'>('graph');
  const [search,       setSearch]       = useState('');
  const [typeFilter,   setTypeFilter]   = useState<NodeType | 'all'>('all');
  const [selected,     setSelected]     = useState<BHNode | null>(null);
  const [showDirs,     setShowDirs]     = useState(false);
  const [attackPaths,  setAttackPaths]  = useState(false);
  const [bases,        setBases]        = useState<{ outputBase: string; attackBase: string } | null>(null);

  useEffect(() => {
    fetch('/api/bloodhound?list=1')
      .then(r => r.json())
      .then((d: { dirs?: string[]; outputBase?: string; attackBase?: string }) => {
        setDirs(d.dirs ?? []);
        if (d.outputBase && d.attackBase) {
          setBases({ outputBase: d.outputBase, attackBase: d.attackBase });
        }
      })
      .catch(() => {});
  }, []);

  const loadDir = useCallback(async (path: string) => {
    if (!path.trim()) return;
    setLoading(true);
    setError('');
    setData(null);
    setSelected(null);
    try {
      const res = await fetch(`/api/bloodhound?dir=${encodeURIComponent(path.trim())}`);
      if (!res.ok) {
        const e = await res.json() as { error?: string };
        throw new Error(e.error ?? `HTTP ${res.status}`);
      }
      const d = await res.json() as GraphData;
      setData(d);
      if (d.nodes.length === 0) setError('No BloodHound JSON files found in this directory.');
    } catch (e: unknown) {
      setError((e as Error).message);
    } finally {
      setLoading(false);
    }
  }, []);

  const filteredNodes = data?.nodes.filter(n => {
    if (typeFilter !== 'all' && n.type !== typeFilter) return false;
    if (search && !n.name.toLowerCase().includes(search.toLowerCase())) return false;
    return true;
  }) ?? [];

  const tooLargeForGraph = (data?.nodes.length ?? 0) > MAX_GRAPH_NODES;
  const graphEdges = attackPaths
    ? (data?.edges ?? []).filter(e => ATTACK_EDGE_LABELS.has(e.label))
    : (data?.edges ?? []);
  const attackPathItems = buildAttackPaths(data);

  return (
    <div className="flex flex-col h-full min-h-0 p-8 space-y-6">

      {/* ── Header ── */}
      <div className="flex items-center justify-between gap-4 flex-wrap">
        <div className="flex items-center gap-4">
          <div className="h-12 w-12 rounded border border-arc-700 bg-arc-400/5 flex items-center justify-center">
            <GitBranch className="h-5 w-5 text-arc-400" />
          </div>
          <div>
            <h1 className="text-2xl font-semibold text-ink tracking-tight">BloodHound Viewer</h1>
            <p className="text-xs font-mono text-ghost">AD graph visualisation · larger tactical map · attack path rail</p>
          </div>
        </div>
        <div className="flex items-center gap-2 flex-wrap">
          {/* Legend for the attack-path rail. It was three unlabelled pills that
              read as a severity filter but were inert spans, so it only shows
              once there are actually paths to colour. */}
          {data && attackPathItems.length > 0 && (
            <>
              <span className="text-2xs font-mono uppercase tracking-wider text-ghost">severity</span>
              {(['CRITICAL', 'HIGH', 'MEDIUM'] as const).map(level => (
                <span key={level} className={cn('chip', ATTACK_BADGE[level])}>
                  {level} {attackPathItems.filter(i => i.severity === level).length}
                </span>
              ))}
            </>
          )}
          {dir && (
            <button
              onClick={() => window.open(`/bloodhound-full?dir=${encodeURIComponent(dir)}`, '_blank')}
              className="flex items-center gap-2 rounded-full px-5 py-3 text-sm font-medium border border-arc-700
                         bg-arc-400/5 text-arc-400 hover:bg-arc-400/15 transition-colors"
              title="Open graph fullscreen in a new tab"
            >
              <ExternalLink className="h-4 w-4" />
              Open Full Screen
            </button>
          )}
        </div>
      </div>

      <div className="rounded border border-wire bg-[var(--bg-side)] p-5 shadow-[0_24px_60px_rgba(0,0,0,0.28)] space-y-4">
        <div className="flex items-center justify-between gap-3 flex-wrap">
          <p className="section-head">BloodHound Output Directory</p>
          {data && (
            <div className="flex items-center gap-2 flex-wrap">
              <span className="chip chip-arc">{data.nodes.length} nodes</span>
              <span className="chip chip-yellow">{data.edges.length} edges</span>
              <span className="chip chip-red">{attackPathItems.length} attack paths</span>
            </div>
          )}
        </div>

        {dirs.length > 0 ? (
          <div>
            <button
              onClick={() => setShowDirs(v => !v)}
              className="flex items-center gap-1.5 text-sm text-ghost hover:text-arc-400 font-mono transition-colors"
            >
              {showDirs ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
              {showDirs ? 'Hide' : 'Show'} detected output dirs ({dirs.length})
            </button>

            {showDirs && (
              <div className="mt-3 grid gap-2 md:grid-cols-2 xl:grid-cols-3">
                {dirs.map(d => (
                  <button
                    key={d}
                    onClick={() => { setDir(d); setDirInput(d); setShowDirs(false); loadDir(d); }}
                    className="w-full text-left rounded px-4 py-3 text-sm font-mono text-mist hover:text-arc-400
                               hover:bg-[var(--bg-panel)] border border-wire hover:border-fence transition-colors truncate"
                  >
                    <FolderOpen className="mr-2 inline h-4 w-4 text-ghost" />
                    {/* Split on both separators — the engine paths are POSIX
                        but the dashboard also runs from a Windows checkout. */}
                    {d.split(/[\\/]/).slice(-2).join('/')}
                  </button>
                ))}
              </div>
            )}
          </div>
        ) : (
          /* Nothing detected. Without this the page is a bare text box with a
             Linux placeholder and no explanation of why the picker is absent. */
          <p className="text-xs font-mono text-ghost leading-relaxed">
            No engagement directories detected under{' '}
            <span className="text-mist">{bases?.attackBase ?? 'the configured output base'}</span>.
            Point <a href="/config-settings" className="text-arc-400 hover:text-arc-300 underline">Settings → Recon Output Base</a>{' '}
            at the <code>attack_output/</code> directory on the machine running the engines, or type a path above.
          </p>
        )}

        <div className="flex gap-3">
          <div className="cmd-input-wrap flex-1">
            <span className="cmd-prefix">dir</span>
            <input
              className="cmd-input"
              placeholder="/opt/ad-vapt/attack_output/engagement_dir/"
              value={dirInput}
              onChange={e => setDirInput(e.target.value)}
              onKeyDown={e => { if (e.key === 'Enter') loadDir(dirInput); }}
            />
          </div>
          <button
            onClick={() => loadDir(dirInput)}
            disabled={loading}
            className="px-5 py-3 text-sm font-medium rounded-full border border-arc-700 bg-arc-400/10 text-arc-300
                       hover:bg-arc-400/20 transition-colors disabled:opacity-50 flex items-center gap-2"
          >
            {loading ? <RefreshCw className="h-4 w-4 animate-spin" /> : <FolderOpen className="h-4 w-4" />}
            {loading ? 'Scanning…' : 'Load'}
          </button>
        </div>

        {error && (
          <p className="text-sm text-signal-red font-mono flex items-center gap-2">
            <AlertTriangle className="h-4 w-4" />{error}
          </p>
        )}
      </div>

      {data && (
        <>
          {/* ── Stats bar ── */}
          <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
            {[
              { icon: Users,   label: 'Users',     n: data.stats.users,     col: 'text-arc-400'     },
              { icon: Monitor, label: 'Computers',  n: data.stats.computers, col: 'text-signal-green' },
              { icon: Shield,  label: 'Groups',     n: data.stats.groups,    col: 'text-signal-yellow'},
              { icon: AlertTriangle, label: 'High-Value', n: data.stats.highValue, col: 'text-signal-red' },
            ].map(({ icon: Icon, label, n, col }) => (
              <div key={label} className="panel-flat px-5 py-4 flex items-center justify-between">
                <div>
                  <p className="text-xs font-mono text-ghost uppercase">{label}</p>
                  <p className={cn('text-4xl font-semibold font-tabular mt-1', col)}>{n}</p>
                </div>
                <Icon className={cn('h-8 w-8 opacity-20', col)} />
              </div>
            ))}
          </div>

          {/* Domain Admins */}
          {data.stats.domainAdmins.length > 0 && (
            <div className="rounded border border-red-500/20 bg-[var(--bg-panel)] p-4">
              <p className="text-xs font-mono text-signal-red uppercase tracking-wider mb-3">
                // Domain Admins ({data.stats.domainAdmins.length})
              </p>
              <div className="flex flex-wrap gap-2">
                {data.stats.domainAdmins.map(da => (
                  <span key={da} className="rounded-full px-3 py-1 text-xs font-mono bg-signal-red/10 border border-signal-red/30 text-signal-red">
                    {da.split('@')[0]}
                  </span>
                ))}
              </div>
            </div>
          )}

          {/* ── View toggle ── */}
          <div className="flex items-center justify-between flex-wrap gap-3">
            <div className="flex gap-1 rounded-full border border-wire bg-[var(--bg-side)] p-1">
              {(['table', 'graph'] as const).map(v => (
                <button
                  key={v}
                  onClick={() => setView(v)}
                  className={cn(
                    'rounded-full px-5 py-2.5 text-xs font-mono uppercase tracking-wider transition-colors',
                    view === v
                      ? 'bg-arc-400/10 text-arc-300 shadow-[inset_0_0_0_1px_rgba(59,130,246,0.2)]'
                      : 'text-ghost hover:text-mist',
                  )}
                >
                  {v === 'graph' ? `Graph${tooLargeForGraph ? ` (top ${MAX_GRAPH_NODES})` : ''}` : `Table (${data.nodes.length})`}
                </button>
              ))}
            </div>

            <div className="flex items-center gap-3 flex-wrap">
              {/* Attack paths filter (graph only) */}
              {view === 'graph' && (
                <button
                  onClick={() => setAttackPaths(v => !v)}
                  className={cn(
                    'rounded-full px-4 py-2 text-xs font-mono border transition-colors',
                    attackPaths
                      ? 'border-signal-red/60 bg-signal-red/10 text-signal-red'
                      : 'border-wire text-ghost hover:text-mist',
                  )}
                >
                  {attackPaths ? '⚡ Attack paths only' : '⚡ Show attack paths'}
                </button>
              )}

              {/* Node type legend / filter (table only) */}
              {view === 'table' && (Object.entries(NODE_COLORS) as [NodeType, string][]).map(([type, col]) => (
                <button
                  key={type}
                  onClick={() => setTypeFilter(typeFilter === type ? 'all' : type)}
                  className={cn(
                    'flex items-center gap-1.5 rounded-full border border-wire px-3 py-1.5 text-xs font-mono transition-opacity bg-[var(--bg-side)]',
                    typeFilter !== 'all' && typeFilter !== type ? 'opacity-30' : '',
                  )}
                >
                  <span className="h-2.5 w-2.5 rounded-full inline-block" style={{ backgroundColor: col }} />
                  {type}
                </button>
              ))}
            </div>
          </div>

          {/* ── Table view ── */}
          {view === 'table' && (
            <div className="space-y-2">
              {/* Search */}
              <div className="cmd-input-wrap">
                <Search className="h-3.5 w-3.5 text-ghost ml-3" />
                <input
                  className="cmd-input"
                  placeholder="Search nodes…"
                  value={search}
                  onChange={e => setSearch(e.target.value)}
                />
                {search && (
                  <button onClick={() => setSearch('')} className="mr-3 text-ghost hover:text-mist">
                    <X className="h-3.5 w-3.5" />
                  </button>
                )}
              </div>

              <div className="bg-[var(--bg-input)] border border-wire rounded overflow-auto max-h-[58vh]">
                <table className="w-full text-sm font-mono">
                  <thead className="sticky top-0 bg-pit border-b border-wire">
                    <tr>
                      {['Type', 'Name', 'Domain', 'OS', 'AdminCount', 'Enabled'].map(h => (
                        <th key={h} className="px-3 py-2 text-left text-ghost uppercase text-2xs tracking-wider whitespace-nowrap">{h}</th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {filteredNodes.map(n => (
                      <tr
                        key={n.id}
                        onClick={() => setSelected(selected?.id === n.id ? null : n)}
                        className={cn(
                          'border-b border-wire/50 cursor-pointer transition-colors',
                          selected?.id === n.id ? 'bg-arc-900/20' : 'hover:bg-pit/60',
                        )}
                      >
                        <td className="px-3 py-1.5">
                          <span
                            className="px-2 py-1 text-xs rounded-full font-bold"
                            style={{ backgroundColor: NODE_COLORS[n.type] + '20', color: NODE_COLORS[n.type] }}
                          >
                            {n.type}
                          </span>
                        </td>
                        <td className="px-3 py-1.5 text-mist max-w-xs truncate">{n.name}</td>
                        <td className="px-3 py-1.5 text-ghost">{n.domain || '—'}</td>
                        <td className="px-3 py-1.5 text-ghost truncate max-w-[120px]">{n.os || '—'}</td>
                        <td className="px-3 py-1.5">
                          {n.adminCount
                            ? <span className="text-signal-red font-bold">YES</span>
                            : <span className="text-ghost">—</span>}
                        </td>
                        <td className="px-3 py-1.5">
                          <span className={n.enabled === false ? 'text-ghost' : 'text-signal-green'}>
                            {n.enabled === false ? 'no' : 'yes'}
                          </span>
                        </td>
                      </tr>
                    ))}
                    {filteredNodes.length === 0 && (
                      <tr>
                        <td colSpan={6} className="px-3 py-8 text-center text-ghost">
                          No nodes match the current filter.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* ── Graph view ── */}
          {view === 'graph' && (
            <div className="grid gap-4 xl:grid-cols-[340px_minmax(0,1fr)]">
              <div className="rounded border border-wire bg-[var(--bg-panel)] p-4 space-y-4 shadow-[0_22px_56px_rgba(0,0,0,0.32)]">
                <div className="flex items-center justify-between">
                  <p className="section-head">Attack Paths</p>
                  <span className="chip chip-red">{attackPathItems.length}</span>
                </div>
                <div className="space-y-2 max-h-[72vh] overflow-auto pr-1">
                  {attackPathItems.map(item => (
                    <button
                      key={item.id}
                      onClick={() => {
                        const node = data.nodes.find(node => shortNodeName(node.name) === item.target) ?? null;
                        setSelected(node);
                      }}
                      className="w-full rounded border border-wire bg-[var(--bg-panel)] p-4 text-left transition-colors hover:border-fence hover:bg-[#182338]"
                    >
                      <div className="mb-3 flex items-center justify-between gap-2">
                        <span className={cn('chip', ATTACK_BADGE[item.severity])}>{item.severity}</span>
                        <span className="text-xs font-mono text-ghost">{item.step}</span>
                      </div>
                      <p className="text-sm font-semibold text-ink">{item.title}</p>
                      <p className="mt-2 text-xs font-mono text-ghost">{item.source} -&gt; {item.edgeLabel} -&gt; {item.target}</p>
                    </button>
                  ))}
                  {attackPathItems.length === 0 && (
                    <div className="rounded border border-dashed border-wire px-4 py-8 text-center text-sm text-ghost">
                      No attack-path edges in this dataset.
                    </div>
                  )}
                </div>
                {selected && (
                    <div className="rounded border border-wire bg-[var(--bg-panel)] p-4">
                    <div className="mb-3 flex items-center justify-between">
                      <p className="section-head">Selected Node</p>
                      <button onClick={() => setSelected(null)} className="text-ghost hover:text-mist">
                        <X className="h-4 w-4" />
                      </button>
                    </div>
                    <div className="space-y-2 text-sm font-mono">
                      <p><span className="text-ghost">name:</span> <span className="text-mist break-all">{selected.name}</span></p>
                      <p><span className="text-ghost">type:</span> <span className="text-mist">{selected.type}</span></p>
                      <p><span className="text-ghost">domain:</span> <span className="text-mist">{selected.domain || '—'}</span></p>
                      <p><span className="text-ghost">adminCount:</span> <span className="text-mist">{String(Boolean(selected.adminCount))}</span></p>
                    </div>
                  </div>
                )}
              </div>

              <div className="relative overflow-hidden rounded-[30px] border border-wire bg-[#05070d] shadow-[0_26px_70px_rgba(0,0,0,0.38)]" style={{ height: '72vh' }}>
                {tooLargeForGraph && (
                  <div className="absolute top-3 left-3 z-10 rounded-full px-4 py-2 bg-[#05070d]/90 border border-wire text-xs font-mono text-ghost">
                    Showing top {MAX_GRAPH_NODES} of {data.nodes.length} nodes
                  </div>
                )}
                <ForceGraph
                  nodes={data.nodes}
                  edges={graphEdges}
                  onSelect={setSelected}
                />
                <div className="absolute inset-x-0 top-0 z-10 flex items-center justify-between gap-3 bg-gradient-to-b from-[#070a11]/95 via-[#070a11]/75 to-transparent px-4 py-4">
                  <div className="flex items-center gap-2 flex-wrap">
                    {Object.entries(EDGE_COLORS)
                      .filter(([label]) => !attackPaths || ATTACK_EDGE_LABELS.has(label))
                      .slice(0, 5)
                      .map(([label, col]) => (
                        <span key={label} className="inline-flex items-center gap-2 rounded-full border border-wire bg-black/30 px-3 py-1 text-xs font-mono text-ghost">
                          <span className="h-2 w-2 rounded-full" style={{ backgroundColor: col }} />
                          {label}
                        </span>
                    ))}
                  </div>
                  <p className="text-xs font-mono text-ghost">drag nodes · click for details</p>
                </div>
                <div className="pointer-events-none absolute inset-0 bg-[radial-gradient(circle_at_center,transparent_0%,transparent_58%,rgba(5,7,13,0.45)_100%)]" />
              </div>
            </div>
          )}
        </>
      )}

      {!data && !loading && !error && (
        <div className="panel-flat py-16 text-center">
          <GitBranch className="h-12 w-12 text-wire mx-auto mb-3" />
          <p className="text-sm text-mist mb-1">No data loaded</p>
          <p className="text-xs text-ghost">
            Select an attack output directory above.<br />
            BloodHound data is collected by Phase 2A Chain D or Phase 2B Chain R.
          </p>
        </div>
      )}
    </div>
  );
}
