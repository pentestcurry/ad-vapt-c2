'use client';

/**
 * /bloodhound-full — Fullscreen BloodHound graph viewer
 * No nav, no sidebar. Opens via "Open Full Screen" button on the BloodHound page.
 * Receives ?dir=<path> from the URL query parameter.
 */

import React, { Suspense, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useSearchParams } from 'next/navigation';
import { AlertTriangle, ChevronLeft, ChevronRight, Minimize2, Plus, RefreshCw, RotateCcw, Search, X } from 'lucide-react';

// ─── Types ────────────────────────────────────────────────────────────────────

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
interface SimNode extends BHNode { x: number; y: number; vx: number; vy: number; pinned: boolean; }
interface NarrativeItem {
  id: string;
  severity: 'Critical' | 'High' | 'Medium';
  title: string;
  description: string;
  impact: string;
  sourceId: string;
  targetId: string;
  edgeLabel: string;
}

// ─── Constants ────────────────────────────────────────────────────────────────

const NODE_COLORS: Record<NodeType, string> = {
  User: '#22d3ee', Computer: '#4ade80', Group: '#fb923c',
  Domain: '#f87171', GPO: '#c084fc', OU: '#facc15',
};
const NODE_RADIUS: Record<NodeType, number> = {
  User: 7, Computer: 9, Group: 10, Domain: 14, GPO: 7, OU: 7,
};
const EDGE_COLORS: Record<string, string> = {
  MemberOf: '#4b5563', AdminTo: '#ef4444', CanRDP: '#3b82f6',
  HasSession: '#10b981', GenericAll: '#f59e0b', GenericWrite: '#f59e0b',
  WriteOwner: '#f59e0b', WriteDacl: '#f59e0b', DCSync: '#dc2626',
  AllExtendedRights: '#f59e0b', ForceChangePassword: '#f87171',
};
const ATTACK_EDGE_LABELS = new Set([
  'AdminTo', 'DCSync', 'GenericAll', 'GenericWrite',
  'WriteOwner', 'WriteDacl', 'AllExtendedRights', 'ForceChangePassword', 'CanRDP',
]);
const MAX_NODES = 90;

function shortNodeName(name: string) {
  return name.split('@')[0].split('.')[0];
}

function edgeAction(label: string) {
  const actions: Record<string, string> = {
    MemberOf: 'is a member of',
    AdminTo: 'can administer',
    CanRDP: 'can remotely log into',
    HasSession: 'has an active session on',
    GenericAll: 'has full control over',
    GenericWrite: 'can modify',
    WriteOwner: 'can take ownership of',
    WriteDacl: 'can change permissions on',
    DCSync: 'can extract directory secrets from',
    AllExtendedRights: 'has extended rights on',
    ForceChangePassword: 'can reset the password for',
  };
  return actions[label] ?? 'is connected to';
}

function edgeSeverity(label: string): NarrativeItem['severity'] {
  if (['DCSync', 'GenericAll'].includes(label)) return 'Critical';
  if (['AdminTo', 'WriteDacl', 'WriteOwner', 'ForceChangePassword', 'AllExtendedRights'].includes(label)) return 'High';
  return 'Medium';
}

function buildNarrative(data: GraphData | null): NarrativeItem[] {
  if (!data) return [];
  const nodeMap = new Map(data.nodes.map(node => [node.id, node]));
  return data.edges
    .filter(edge => ATTACK_EDGE_LABELS.has(edge.label))
    .map((edge, index) => {
      const source = nodeMap.get(edge.source);
      const target = nodeMap.get(edge.target);
      const sourceName = shortNodeName(source?.name ?? edge.source);
      const targetName = shortNodeName(target?.name ?? edge.target);
      const action = edgeAction(edge.label);
      const severity = edgeSeverity(edge.label);
      return {
        id: `${edge.source}-${edge.target}-${edge.label}-${index}`,
        severity,
        title: `${sourceName} ${action} ${targetName}`,
        description: `${sourceName} ${action} ${targetName}. This is one of the relationships an attacker could use to move deeper into the environment.`,
        impact:
          severity === 'Critical'
            ? 'This could directly lead to domain-wide compromise or credential theft.'
            : severity === 'High'
              ? 'This provides a strong privilege escalation or control path.'
              : 'This is a meaningful step that can support lateral movement or follow-on abuse.',
        sourceId: edge.source,
        targetId: edge.target,
        edgeLabel: edge.label,
      };
    })
    .sort((a, b) => {
      const order = { Critical: 0, High: 1, Medium: 2 };
      return order[a.severity] - order[b.severity];
    })
    .slice(0, 8);
}

function buildExecutiveGraph(data: GraphData | null, narrative: NarrativeItem[], selectedId: string | null) {
  if (!data) return { nodes: [] as BHNode[], edges: [] as BHEdge[] };

  const relevantStories = selectedId
    ? narrative.filter(item => item.id === selectedId)
    : narrative.slice(0, 5);

  const focusNodeIds = new Set<string>();
  const focusEdges = data.edges.filter(edge => {
    const hit = relevantStories.some(item =>
      item.sourceId === edge.source && item.targetId === edge.target && item.edgeLabel === edge.label
    );
    if (hit) {
      focusNodeIds.add(edge.source);
      focusNodeIds.add(edge.target);
    }
    return hit;
  });

  // Add direct attack-path neighbors for context around the selected story.
  const contextualEdges = data.edges.filter(edge =>
    ATTACK_EDGE_LABELS.has(edge.label) &&
    (focusNodeIds.has(edge.source) || focusNodeIds.has(edge.target))
  );
  for (const edge of contextualEdges) {
    focusNodeIds.add(edge.source);
    focusNodeIds.add(edge.target);
  }

  const allEdges = [...focusEdges];
  for (const edge of contextualEdges) {
    if (!allEdges.some(existing =>
      existing.source === edge.source && existing.target === edge.target && existing.label === edge.label
    )) {
      allEdges.push(edge);
    }
  }

  const nodes = data.nodes.filter(node => focusNodeIds.has(node.id));
  return { nodes, edges: allEdges };
}

function buildStableLayout(nodes: BHNode[], edges: BHEdge[], width: number, height: number): SimNode[] {
  const degree = new Map<string, number>();
  for (const node of nodes) degree.set(node.id, 0);
  for (const edge of edges) {
    degree.set(edge.source, (degree.get(edge.source) ?? 0) + 1);
    degree.set(edge.target, (degree.get(edge.target) ?? 0) + 1);
  }

  const sorted = [...nodes].sort((a, b) => (degree.get(b.id) ?? 0) - (degree.get(a.id) ?? 0));
  const center = sorted[0];
  const neighbors = new Set<string>();
  for (const edge of edges) {
    if (edge.source === center?.id) neighbors.add(edge.target);
    if (edge.target === center?.id) neighbors.add(edge.source);
  }

  const centerX = width * 0.52;
  const centerY = height * 0.53;
  const ring1 = sorted.filter(n => neighbors.has(n.id) && n.id !== center?.id);
  const ring2 = sorted.filter(n => !neighbors.has(n.id) && n.id !== center?.id);

  const out: SimNode[] = [];
  if (center) {
    out.push({ ...center, x: centerX, y: centerY, vx: 0, vy: 0, pinned: true });
  }

  ring1.forEach((node, index) => {
    const angle = (-Math.PI / 2) + (index / Math.max(ring1.length, 1)) * Math.PI * 2;
    out.push({
      ...node,
      x: centerX + Math.cos(angle) * Math.min(width, height) * 0.24,
      y: centerY + Math.sin(angle) * Math.min(width, height) * 0.24,
      vx: 0, vy: 0, pinned: true,
    });
  });

  ring2.forEach((node, index) => {
    const angle = (-Math.PI / 2) + (index / Math.max(ring2.length, 1)) * Math.PI * 2;
    out.push({
      ...node,
      x: centerX + Math.cos(angle) * Math.min(width, height) * 0.41,
      y: centerY + Math.sin(angle) * Math.min(width, height) * 0.41,
      vx: 0, vy: 0, pinned: true,
    });
  });

  return out;
}

// ─── Canvas Graph ─────────────────────────────────────────────────────────────

function FullGraph({ nodes, edges, attackOnly }: {
  nodes: BHNode[]; edges: BHEdge[]; attackOnly: boolean;
}) {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const simNodes  = useRef<SimNode[]>([]);
  const rafRef    = useRef<number>(0);
  const dragRef   = useRef<{ node: SimNode } | null>(null);
  const panRef    = useRef<{ x: number; y: number; active: boolean; startX: number; startY: number }>({
    x: 0, y: 0, active: false, startX: 0, startY: 0,
  });
  const scaleRef  = useRef(1);
  const hovRef    = useRef<SimNode | null>(null);
  const iterRef   = useRef(0);
  const [selected, setSelected] = useState<BHNode | null>(null);
  const [, forceView] = useState(0);

  const resize = useCallback(() => {
    const c = canvasRef.current;
    if (!c) return;
    c.width = c.offsetWidth;
    c.height = c.offsetHeight;
  }, []);

  const resetView = useCallback(() => {
    scaleRef.current = 1;
    panRef.current.x = 0;
    panRef.current.y = 0;
    forceView(v => v + 1);
  }, []);

  useEffect(() => {
    const c = canvasRef.current;
    if (!c) return;
    resize();
    const W = c.width || window.innerWidth;
    const H = c.height || window.innerHeight;
    const visEdges = attackOnly ? edges.filter(e => ATTACK_EDGE_LABELS.has(e.label)) : edges;
    const sourceNodes = nodes;

    if (attackOnly) {
      simNodes.current = buildStableLayout(sourceNodes, visEdges, W, H);
      iterRef.current = 999;
      resetView();
      return () => cancelAnimationFrame(rafRef.current);
    }

    const TYPE_RING: Record<NodeType, number> = {
      Domain: 0, Group: 1, Computer: 2, User: 3, GPO: 3, OU: 3,
    };
    const sorted = [...sourceNodes].sort((a, b) => {
      const s = (n: BHNode) => (n.type === 'Domain' ? 100 : 0) + (n.adminCount ? 50 : 0) + (n.highValue ? 30 : 0);
      return s(b) - s(a);
    });
    const limited = sorted.slice(0, MAX_NODES);
    const ringTotals = [0, 0, 0, 0];
    for (const n of limited) ringTotals[TYPE_RING[n.type]]++;
    const ringCounts = [0, 0, 0, 0];
    const ringRadius = [0, Math.min(W, H) * 0.1, Math.min(W, H) * 0.22, Math.min(W, H) * 0.38];

    simNodes.current = limited.map(n => {
      const ring = TYPE_RING[n.type];
      const total = ringTotals[ring] || 1;
      const idx = ringCounts[ring]++;
      const angle = (idx / total) * 2 * Math.PI;
      const r = ring === 0 ? 0 : ringRadius[ring];
      return {
        ...n,
        x: W / 2 + r * Math.cos(angle) + (Math.random() - 0.5) * 30,
        y: H / 2 + r * Math.sin(angle) + (Math.random() - 0.5) * 30,
        vx: 0, vy: 0, pinned: false,
      };
    });
    iterRef.current = 0;
    resetView();
    return () => cancelAnimationFrame(rafRef.current);
  }, [nodes, edges, attackOnly, resize, resetView]);

  useEffect(() => {
    const c = canvasRef.current;
    if (!c) return;
    const ctx = c.getContext('2d');
    if (!ctx) return;

    const visEdges = attackOnly ? edges.filter(e => ATTACK_EDGE_LABELS.has(e.label)) : edges;
    const nodeMap = new Map<string, SimNode>(simNodes.current.map(n => [n.id, n]));
    const simEdges = visEdges.filter(e => nodeMap.has(e.source) && nodeMap.has(e.target));

    function tick() {
      const ns = simNodes.current;
      const W = c!.width; const H = c!.height;
      const k = Math.sqrt((W * H) / Math.max(ns.length, 1)) * 1.6;
      const itr = iterRef.current;
      const cool = Math.max(0.01, 1 - itr / 500);

      if (!attackOnly && itr < 600) {
        for (const n of ns) { n.vx = 0; n.vy = 0; }
        for (let i = 0; i < ns.length; i++) {
          for (let j = i + 1; j < ns.length; j++) {
            const dx = ns[j].x - ns[i].x || 0.01;
            const dy = ns[j].y - ns[i].y || 0.01;
            const d = Math.sqrt(dx * dx + dy * dy);
            const f = (k * k / d) * cool;
            const fx = (f * dx) / d; const fy = (f * dy) / d;
            ns[i].vx -= fx; ns[i].vy -= fy;
            ns[j].vx += fx; ns[j].vy += fy;
          }
        }
        for (const e of simEdges) {
          const src = nodeMap.get(e.source); const tgt = nodeMap.get(e.target);
          if (!src || !tgt) continue;
          const dx = tgt.x - src.x; const dy = tgt.y - src.y;
          const d = Math.sqrt(dx * dx + dy * dy) || 1;
          const f = (d * d / k) * cool * 0.5;
          const fx = (f * dx) / d; const fy = (f * dy) / d;
          if (!src.pinned) { src.vx += fx; src.vy += fy; }
          if (!tgt.pinned) { tgt.vx -= fx; tgt.vy -= fy; }
        }
        const maxDisp = k * cool;
        for (const n of ns) {
          if (n.pinned) continue;
          const d = Math.sqrt(n.vx * n.vx + n.vy * n.vy) || 1;
          n.x = Math.max(20, Math.min(W - 20, n.x + (n.vx / d) * Math.min(d, maxDisp)));
          n.y = Math.max(20, Math.min(H - 20, n.y + (n.vy / d) * Math.min(d, maxDisp)));
        }
        iterRef.current++;
      }

      ctx!.clearRect(0, 0, W, H);
      ctx!.fillStyle = '#050709';
      ctx!.fillRect(0, 0, W, H);
      ctx!.save();
      ctx!.translate(panRef.current.x, panRef.current.y);
      ctx!.scale(scaleRef.current, scaleRef.current);

      for (const e of simEdges) {
        const src = nodeMap.get(e.source); const tgt = nodeMap.get(e.target);
        if (!src || !tgt) continue;
        const isAtk = ATTACK_EDGE_LABELS.has(e.label);
        ctx!.beginPath();
        ctx!.moveTo(src.x, src.y);
        ctx!.lineTo(tgt.x, tgt.y);
        ctx!.strokeStyle = EDGE_COLORS[e.label] ?? '#374151';
        ctx!.lineWidth = isAtk ? 2.5 : 0.8;
        ctx!.globalAlpha = isAtk ? 0.85 : 0.2;
        ctx!.stroke();
        ctx!.globalAlpha = 1;
        if (isAtk) {
          const dx = tgt.x - src.x; const dy = tgt.y - src.y;
          const len = Math.sqrt(dx * dx + dy * dy) || 1;
          const tgtR = (NODE_RADIUS[tgt.type] ?? 7) + 2;
          const ax = tgt.x - (dx / len) * tgtR; const ay = tgt.y - (dy / len) * tgtR;
          const ang = Math.atan2(dy, dx);
          ctx!.beginPath();
          ctx!.moveTo(ax, ay);
          ctx!.lineTo(ax - 10 * Math.cos(ang - 0.4), ay - 10 * Math.sin(ang - 0.4));
          ctx!.lineTo(ax - 10 * Math.cos(ang + 0.4), ay - 10 * Math.sin(ang + 0.4));
          ctx!.closePath();
          ctx!.fillStyle = EDGE_COLORS[e.label] ?? '#374151';
          ctx!.globalAlpha = 0.9; ctx!.fill(); ctx!.globalAlpha = 1;
        }
      }

      for (const n of ns) {
        const r = NODE_RADIUS[n.type] ?? 7;
        const col = NODE_COLORS[n.type] ?? '#6b7280';
        const isHov = hovRef.current?.id === n.id;
        const isImp = n.type === 'Domain' || n.adminCount || n.highValue;

        ctx!.beginPath();
        ctx!.arc(n.x, n.y, r + (isHov ? 4 : 0), 0, Math.PI * 2);
        ctx!.fillStyle = n.highValue ? '#fbbf24' : col;
        ctx!.globalAlpha = n.enabled === false ? 0.35 : 0.9;
        ctx!.fill();
        if (n.adminCount) {
          ctx!.beginPath(); ctx!.arc(n.x, n.y, r + 4, 0, Math.PI * 2);
          ctx!.strokeStyle = '#ef4444'; ctx!.lineWidth = 2; ctx!.stroke();
        }
        if (n.type === 'Domain') {
          ctx!.beginPath(); ctx!.arc(n.x, n.y, r + 5, 0, Math.PI * 2);
          ctx!.strokeStyle = '#f87171'; ctx!.lineWidth = 2.5; ctx!.stroke();
        }
        ctx!.globalAlpha = 1;

        if (isImp || isHov) {
          const label = n.name.split('@')[0].split('.')[0].slice(0, 22);
          const fontSize = n.type === 'Domain' ? 13 : 11;
          ctx!.font = `${isImp ? 'bold ' : ''}${fontSize}px monospace`;
          ctx!.textAlign = 'center';
          const tw = ctx!.measureText(label).width;
          ctx!.fillStyle = 'rgba(5,7,9,0.85)';
          ctx!.fillRect(n.x - tw / 2 - 3, n.y - r - fontSize - 8, tw + 6, fontSize + 6);
          ctx!.fillStyle = isImp ? '#f3f4f6' : '#9ca3af';
          ctx!.fillText(label, n.x, n.y - r - 6);
        }
      }

      ctx!.restore();

      rafRef.current = requestAnimationFrame(tick);
    }

    rafRef.current = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(rafRef.current);
  }, [edges, attackOnly]);

  const getHit = (e: React.MouseEvent<HTMLCanvasElement>) => {
    const rect = canvasRef.current!.getBoundingClientRect();
    const mx = (e.clientX - rect.left - panRef.current.x) / scaleRef.current;
    const my = (e.clientY - rect.top - panRef.current.y) / scaleRef.current;
    for (const n of [...simNodes.current].reverse()) {
      const dx = n.x - mx; const dy = n.y - my;
      const r = (NODE_RADIUS[n.type] ?? 7) + 5;
      if (dx * dx + dy * dy < r * r) return n;
    }
    return null;
  };

  useEffect(() => {
    window.addEventListener('resize', resize);
    return () => window.removeEventListener('resize', resize);
  }, [resize]);

  return (
    <div className="relative w-full h-full">
      <canvas
        ref={canvasRef}
        className="w-full h-full"
        style={{ background: '#050709' }}
        onWheel={e => {
          e.preventDefault();
          const canvas = canvasRef.current;
          if (!canvas) return;
          const rect = canvas.getBoundingClientRect();
          const mouseX = e.clientX - rect.left;
          const mouseY = e.clientY - rect.top;
          const prevScale = scaleRef.current;
          const nextScale = Math.min(2.8, Math.max(0.55, prevScale * (e.deltaY > 0 ? 0.92 : 1.08)));
          if (nextScale === prevScale) return;
          const worldX = (mouseX - panRef.current.x) / prevScale;
          const worldY = (mouseY - panRef.current.y) / prevScale;
          scaleRef.current = nextScale;
          panRef.current.x = mouseX - worldX * nextScale;
          panRef.current.y = mouseY - worldY * nextScale;
          forceView(v => v + 1);
        }}
        onMouseMove={e => {
          if (panRef.current.active) {
            panRef.current.x = e.clientX - panRef.current.startX;
            panRef.current.y = e.clientY - panRef.current.startY;
            forceView(v => v + 1);
            return;
          }
          if (dragRef.current) {
            const rect = canvasRef.current!.getBoundingClientRect();
            dragRef.current.node.x = (e.clientX - rect.left - panRef.current.x) / scaleRef.current;
            dragRef.current.node.y = (e.clientY - rect.top - panRef.current.y) / scaleRef.current;
            return;
          }
          hovRef.current = getHit(e);
          canvasRef.current!.style.cursor = hovRef.current ? 'pointer' : 'default';
        }}
        onMouseDown={e => {
          const hit = getHit(e);
          if (!attackOnly && hit) {
            hit.pinned = true;
            dragRef.current = { node: hit };
            return;
          }
          panRef.current.active = true;
          panRef.current.startX = e.clientX - panRef.current.x;
          panRef.current.startY = e.clientY - panRef.current.y;
        }}
        onMouseUp={() => {
          dragRef.current = null;
          panRef.current.active = false;
        }}
        onMouseLeave={() => {
          dragRef.current = null;
          panRef.current.active = false;
        }}
        onClick={e => setSelected(getHit(e))}
      />

      <div className="absolute bottom-4 right-4 z-20 flex items-center gap-2 rounded-full border border-gray-700 bg-[var(--bg-side)]/90 px-2 py-2 backdrop-blur">
        <button
          onClick={() => {
            scaleRef.current = Math.min(2.8, scaleRef.current * 1.15);
            forceView(v => v + 1);
          }}
          className="rounded-full p-2 text-gray-300 transition-colors hover:bg-white/5 hover:text-white"
          title="Zoom in"
        >
          <Plus className="h-4 w-4" />
        </button>
        <button
          onClick={() => {
            scaleRef.current = Math.max(0.55, scaleRef.current * 0.87);
            forceView(v => v + 1);
          }}
          className="rounded-full p-2 text-gray-300 transition-colors hover:bg-white/5 hover:text-white"
          title="Zoom out"
        >
          <Minimize2 className="h-4 w-4" />
        </button>
        <button
          onClick={resetView}
          className="rounded-full p-2 text-gray-300 transition-colors hover:bg-white/5 hover:text-white"
          title="Reset view"
        >
          <RotateCcw className="h-4 w-4" />
        </button>
      </div>

      {/* Node detail card */}
      {selected && (
        <div className="absolute top-16 right-4 bg-gray-900/95 border border-gray-600 p-4 w-72 space-y-2 shadow-2xl">
          <div className="flex items-center justify-between">
            <span className="text-xs font-bold text-gray-300 font-mono">{selected.name.split('@')[0]}</span>
            <button onClick={() => setSelected(null)} className="text-gray-500 hover:text-gray-200">
              <X className="h-4 w-4" />
            </button>
          </div>
          <div className="text-xs font-mono space-y-1">
            {[
              ['Type', selected.type],
              ['Domain', selected.domain || '—'],
              ['OS', selected.os || '—'],
              ['Admin Count', selected.adminCount ? '⚠ YES' : 'No'],
              ['High Value', selected.highValue ? '⚠ YES' : 'No'],
              ['Enabled', selected.enabled === false ? 'No' : 'Yes'],
            ].map(([k, v]) => (
              <p key={k} className="flex gap-2">
                <span className="text-gray-500 w-24 shrink-0">{k}:</span>
                <span className={
                  v === '⚠ YES' ? 'text-red-400 font-bold'
                  : v === 'No' ? 'text-gray-500'
                  : 'text-gray-200'
                }>{v}</span>
              </p>
            ))}
          </div>
        </div>
      )}

      {/* Legend */}
      <div className="absolute bottom-4 left-4 bg-gray-950/90 border border-gray-700 px-3 py-2 space-y-1">
        {Object.entries(EDGE_COLORS).slice(0, 8).map(([label, col]) => (
          <div key={label} className="flex items-center gap-2">
            <span className="h-0.5 w-5 inline-block" style={{ background: col }} />
            <span className="text-xs font-mono text-gray-400">{label}</span>
          </div>
        ))}
      </div>

      {/* Node count */}
      <p className="absolute bottom-4 left-4 text-xs font-mono text-gray-500 bg-gray-950/80 px-2 py-1">
        wheel to zoom · drag to pan · click for details
      </p>
    </div>
  );
}

// ─── Fullscreen Page ──────────────────────────────────────────────────────────

function BloodHoundFullInner() {
  const searchParams = useSearchParams();
  const initDir = searchParams.get('dir') ?? '';

  const [dir,         setDir]         = useState(initDir);
  const [dirInput,    setDirInput]    = useState(initDir);
  const [data,        setData]        = useState<GraphData | null>(null);
  const [loading,     setLoading]     = useState(false);
  const [error,       setError]       = useState('');
  const [attackOnly,  setAttackOnly]  = useState(true);
  const [leftCollapsed, setLeftCollapsed] = useState(false);
  const [storyCollapsed, setStoryCollapsed] = useState(false);

  const loadDir = useCallback(async (path: string) => {
    if (!path.trim()) return;
    setLoading(true); setError(''); setData(null);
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

  // Auto-load if dir passed via URL
  useEffect(() => { if (initDir) loadDir(initDir); }, [initDir, loadDir]);

  const narrative = useMemo(() => buildNarrative(data), [data]);
  const [selectedNarrativeId, setSelectedNarrativeId] = useState<string | null>(null);

  useEffect(() => {
    setSelectedNarrativeId(narrative[0]?.id ?? null);
  }, [data, narrative]);

  const focusedGraph = useMemo(
    () => attackOnly ? buildExecutiveGraph(data, narrative, selectedNarrativeId) : { nodes: data?.nodes ?? [], edges: data?.edges ?? [] },
    [attackOnly, data, narrative, selectedNarrativeId],
  );
  const selectedNarrative = narrative.find(item => item.id === selectedNarrativeId) ?? narrative[0] ?? null;

  return (
    <div className="flex flex-col h-screen bg-[#05070d] font-mono overflow-hidden">

      {/* ── Toolbar ── */}
      <div className="flex items-center gap-3 px-5 py-3 border-b border-gray-800 bg-[var(--bg-side)] shrink-0">
        <span className="text-sm font-bold tracking-[0.2em] text-emerald-400 uppercase">BloodHound</span>
        <span className="text-xs text-gray-600">·</span>

        {/* Dir input */}
        <div className="flex-1 flex gap-2 max-w-xl">
          <input
            value={dirInput}
            onChange={e => setDirInput(e.target.value)}
            onKeyDown={e => { if (e.key === 'Enter') { setDir(dirInput); loadDir(dirInput); } }}
            placeholder="Paste BloodHound output directory path…"
            className="flex-1 rounded-full bg-gray-900 border border-gray-700 text-gray-200 text-sm px-4 py-2.5
                       outline-none focus:border-emerald-700 placeholder:text-gray-600"
          />
          <button
            onClick={() => { setDir(dirInput); loadDir(dirInput); }}
            disabled={loading}
            className="px-4 py-2.5 text-sm rounded-full border border-emerald-700 bg-emerald-400/10 text-emerald-400
                       hover:bg-emerald-400/20 transition-colors disabled:opacity-50"
          >
            {loading ? <RefreshCw className="h-3.5 w-3.5 animate-spin" /> : 'Load'}
          </button>
        </div>

        {/* Stats */}
        {data && (
          <div className="flex items-center gap-4 text-xs text-gray-400 ml-2">
            <span><span className="text-cyan-400 font-bold">{data.stats.users}</span> users</span>
            <span><span className="text-green-400 font-bold">{data.stats.computers}</span> computers</span>
            <span><span className="text-orange-400 font-bold">{data.stats.groups}</span> groups</span>
            {data.stats.domainAdmins.length > 0 && (
              <span className="text-red-400 font-bold">{data.stats.domainAdmins.length} DA</span>
            )}
          </div>
        )}

        {/* Attack paths toggle */}
        <button
          onClick={() => setAttackOnly(v => !v)}
          className={`px-4 py-2.5 text-sm rounded-full border transition-colors ml-auto ${
            attackOnly
              ? 'border-red-600/60 bg-red-600/10 text-red-400'
              : 'border-gray-700 text-gray-400 hover:text-gray-200'
          }`}
        >
          ⚡ Executive view {attackOnly ? 'ON' : 'OFF'}
        </button>

        {/* Close / return */}
        <button
          onClick={() => window.close()}
          className="text-gray-500 hover:text-gray-200 transition-colors ml-2"
          title="Close tab"
        >
          <X className="h-5 w-5" />
        </button>
      </div>

      {/* ── Error ── */}
      {error && (
        <div className="px-4 py-2 bg-red-900/20 border-b border-red-700/40 text-xs text-red-300 flex items-center gap-2 shrink-0">
          <AlertTriangle className="h-3.5 w-3.5" />{error}
        </div>
      )}

      {/* ── Canvas ── */}
      <div className="flex-1 min-h-0">
        {!data && !loading && !error && (
          <div className="flex items-center justify-center h-full text-gray-600 text-sm">
            Enter a BloodHound output directory above and click Load
          </div>
        )}
        {loading && (
          <div className="flex items-center justify-center h-full gap-3 text-gray-400 text-sm">
            <RefreshCw className="h-5 w-5 animate-spin" /> Scanning directory…
          </div>
        )}
        {data && data.nodes.length > 0 && (
          <div className={`grid h-full min-h-0 gap-4 p-4 ${leftCollapsed ? 'grid-cols-[minmax(0,1fr)]' : 'grid-cols-[360px_minmax(0,1fr)]'}`}>
            {!leftCollapsed && (
            <aside className="min-h-0 overflow-auto rounded border border-gray-800 bg-[var(--bg-side)] p-4">
              <div className="mb-3 flex items-center justify-between">
                <p className="text-[11px] uppercase tracking-[0.22em] text-gray-500">Review Panel</p>
                <button
                  onClick={() => setLeftCollapsed(true)}
                  className="rounded-full border border-gray-700 p-2 text-gray-400 transition-colors hover:text-gray-200"
                  title="Collapse side panel"
                >
                  <ChevronLeft className="h-4 w-4" />
                </button>
              </div>
              <div className="mb-4 rounded border border-emerald-500/20 bg-emerald-500/5 p-4">
                <p className="text-[11px] uppercase tracking-[0.22em] text-emerald-300">Executive Summary</p>
                <p className="mt-3 text-sm text-gray-200">
                  This view highlights the most important control relationships in the environment so a non-technical reviewer can quickly see who can control what.
                </p>
                <p className="mt-2 text-xs leading-relaxed text-gray-400">
                  Select a risk event below. The graph will then focus on that one story instead of showing everything at once.
                </p>
              </div>

              <div className="mb-4 grid grid-cols-2 gap-3">
                <div className="rounded border border-gray-800 bg-[var(--bg-panel)] p-4">
                  <p className="text-[11px] uppercase tracking-[0.18em] text-gray-500">Key People / Groups</p>
                  <p className="mt-2 text-2xl font-semibold text-cyan-300">{data.stats.users + data.stats.groups}</p>
                </div>
                <div className="rounded border border-gray-800 bg-[var(--bg-panel)] p-4">
                  <p className="text-[11px] uppercase tracking-[0.18em] text-gray-500">High Risk Links</p>
                  <p className="mt-2 text-2xl font-semibold text-red-300">{narrative.length}</p>
                </div>
              </div>

              <div className="mb-4 rounded border border-gray-800 bg-[var(--bg-panel)] p-4">
                <div className="flex items-center justify-between">
                  <p className="text-[11px] uppercase tracking-[0.22em] text-gray-500">Key Risk Events</p>
                  <span className="text-[11px] text-gray-500">{narrative.length}</span>
                </div>
                <div className="mt-3 space-y-3">
                  {narrative.map(item => (
                    <button
                      key={item.id}
                      onClick={() => setSelectedNarrativeId(item.id)}
                      className={`w-full rounded border p-3 text-left ${
                        selectedNarrativeId === item.id
                          ? 'border-emerald-500/30 bg-emerald-500/10'
                          : 'border-gray-800 bg-[#0d1422]'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className={`rounded-full px-2.5 py-1 text-[10px] uppercase tracking-wider ${
                          item.severity === 'Critical'
                            ? 'bg-red-500/10 text-red-300'
                            : item.severity === 'High'
                              ? 'bg-orange-500/10 text-orange-300'
                              : 'bg-yellow-500/10 text-yellow-300'
                        }`}>
                          {item.severity}
                        </span>
                        <ChevronRight className="h-3.5 w-3.5 text-gray-600" />
                      </div>
                      <p className="mt-3 text-sm font-semibold text-gray-100">{item.title}</p>
                      <p className="mt-2 text-xs leading-relaxed text-gray-400">{item.description}</p>
                      <p className="mt-2 text-xs leading-relaxed text-gray-500">{item.impact}</p>
                    </button>
                  ))}
                  {narrative.length === 0 && (
                    <p className="text-xs text-gray-500">No major attack events were extracted from this dataset.</p>
                  )}
                </div>
              </div>

              <div className="rounded border border-gray-800 bg-[var(--bg-panel)] p-4">
                <p className="text-[11px] uppercase tracking-[0.22em] text-gray-500">How To Read This</p>
                <div className="mt-3 space-y-2 text-xs leading-relaxed text-gray-400">
                  <p><span className="text-gray-200">Orange lines</span> show risky control paths between important accounts and groups.</p>
                  <p><span className="text-gray-200">Large labelled nodes</span> are the most influential or sensitive objects.</p>
                  <p><span className="text-gray-200">Executive view ON</span> hides less important noise and keeps the story understandable.</p>
                </div>
              </div>
            </aside>
            )}

            <div className="relative min-h-0 overflow-hidden rounded-[30px] border border-gray-800 bg-[#05070d] shadow-[0_26px_70px_rgba(0,0,0,0.38)]">
              {leftCollapsed && (
                <button
                  onClick={() => setLeftCollapsed(false)}
                  className="absolute left-4 top-4 z-30 rounded-full border border-gray-700 bg-[var(--bg-side)]/90 p-2 text-gray-300 backdrop-blur transition-colors hover:text-white"
                  title="Open side panel"
                >
                  <ChevronRight className="h-4 w-4" />
                </button>
              )}
              {attackOnly && selectedNarrative && !storyCollapsed && (
                <div className="absolute left-4 top-4 z-20 max-w-[520px] rounded border border-emerald-500/20 bg-[var(--bg-panel)] p-4 backdrop-blur">
                  <div className="mb-2 flex items-center justify-between gap-3">
                    <p className="text-[11px] uppercase tracking-[0.22em] text-emerald-300">Focused Story</p>
                    <button
                      onClick={() => setStoryCollapsed(true)}
                      className="rounded-full border border-gray-700 p-1.5 text-gray-400 transition-colors hover:text-gray-200"
                      title="Minimize focused story"
                    >
                      <Minimize2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                  <p className="mt-2 text-base font-semibold text-white">{selectedNarrative.title}</p>
                  <p className="mt-2 text-sm leading-relaxed text-gray-300">{selectedNarrative.description}</p>
                  <p className="mt-2 text-xs leading-relaxed text-gray-500">{selectedNarrative.impact}</p>
                </div>
              )}
              {attackOnly && selectedNarrative && storyCollapsed && (
                <button
                  onClick={() => setStoryCollapsed(false)}
                  className="absolute left-4 top-4 z-20 rounded-full border border-emerald-500/20 bg-[var(--bg-panel)] px-3 py-2 text-xs text-emerald-300 backdrop-blur transition-colors hover:text-emerald-100"
                >
                  Open focused story
                </button>
              )}
              <FullGraph nodes={focusedGraph.nodes} edges={focusedGraph.edges} attackOnly={attackOnly} />
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

/**
 * `useSearchParams()` opts a client component out of static prerendering, so
 * Next.js requires a Suspense boundary above it. The inner component stays as
 * it was; this wrapper is the only structural change.
 */
export default function BloodHoundFullPage() {
  return (
    <Suspense fallback={<div className="p-8 font-mono text-sm text-ghost">Loading graph…</div>}>
      <BloodHoundFullInner />
    </Suspense>
  );
}
