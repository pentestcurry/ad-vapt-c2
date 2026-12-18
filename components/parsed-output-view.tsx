'use client';

import React, { useEffect, useMemo, useState } from 'react';
import { parseRawOutput, parseHosts } from '@/lib/parse-output';
import { AlertTriangle, ChevronDown, ChevronRight, Globe, Key, Lock, Monitor, Server, Shield, Wifi } from 'lucide-react';
import { cn } from '@/lib/utils';

interface Props {
  rawOutput: string;
  phase: string;
}

const CAT_COLOR: Record<string, string> = {
  CREDENTIALS: 'border-l-cyan-500 bg-cyan-950/20',
  'AD-ENUM':   'border-l-blue-500 bg-blue-950/20',
  EXPLOITS:    'border-l-purple-500 bg-purple-950/20',
  NETWORK:     'border-l-indigo-500 bg-indigo-950/20',
  SYSTEM:      'border-l-slate-500 bg-slate-800/20',
  OTHER:       'border-l-gray-500 bg-gray-800/20',
};

const CAT_BADGE: Record<string, string> = {
  CREDENTIALS: 'bg-cyan-600 text-white',
  'AD-ENUM':   'bg-blue-500 text-white',
  EXPLOITS:    'bg-purple-600 text-white',
  NETWORK:     'bg-indigo-500 text-white',
  SYSTEM:      'bg-slate-600 text-white',
  OTHER:       'bg-gray-600 text-white',
};

function portIcon(port: string) {
  if (['445', '139'].includes(port)) return <Server className="h-3 w-3" />;
  if (['389', '636', '3268', '3269'].includes(port)) return <Globe className="h-3 w-3" />;
  if (port === '88' || port === '464') return <Key className="h-3 w-3" />;
  if (port === '3389') return <Monitor className="h-3 w-3" />;
  if (['5985', '5986', '47001'].includes(port)) return <Wifi className="h-3 w-3" />;
  return <Lock className="h-3 w-3" />;
}

function portLabel(port: string): string {
  const m: Record<string, string> = {
    '21': 'FTP', '22': 'SSH', '23': 'Telnet', '25': 'SMTP', '53': 'DNS',
    '80': 'HTTP', '88': 'Kerberos', '110': 'POP3', '135': 'RPC', '139': 'NetBIOS',
    '389': 'LDAP', '443': 'HTTPS', '445': 'SMB', '464': 'Kpasswd', '593': 'RPC-HTTP',
    '636': 'LDAPS', '1433': 'MSSQL', '3268': 'GC', '3269': 'GC-SSL',
    '3389': 'RDP', '5985': 'WinRM', '5986': 'WinRM-S', '8080': 'HTTP-Alt',
    '8443': 'HTTPS-Alt', '9389': 'AD-WebSvc', '47001': 'WinRM-Alt',
  };
  return m[port] ?? `${port}`;
}

function roleColor(role?: string): string {
  if (!role) return 'text-gray-400';
  const r = role.toUpperCase();
  if (r.includes('DC') || r.includes('GC')) return 'text-arc-400';
  if (r.includes('WORKSTATION')) return 'text-signal-yellow';
  if (r.includes('SERVER')) return 'text-signal-orange';
  if (r.includes('LINUX')) return 'text-signal-green';
  return 'text-mist';
}

export function ParsedOutputView({ rawOutput, phase }: Props) {
  const findings = useMemo(() => parseRawOutput(rawOutput, phase), [rawOutput, phase]);
  const hosts = useMemo(() => parseHosts(rawOutput), [rawOutput]);

  const counts = useMemo(() => ({
    creds:    findings.filter(f => f.category === 'CREDENTIALS').length,
    enum:     findings.filter(f => f.category === 'AD-ENUM').length,
    exploits: findings.filter(f => f.category === 'EXPLOITS').length,
    hosts:    hosts.length,
  }), [findings, hosts]);

  const [collapsedAll, setCollapsedAll] = useState(false);
  const [collapsedMap, setCollapsedMap] = useState<Record<string, boolean>>({});

  useEffect(() => {
    setCollapsedAll(false);
    setCollapsedMap({});
  }, [rawOutput, phase]);

  const findingKey = (index: number, title: string) => `${index}-${title}`;

  const setAllCollapsed = (next: boolean) => {
    setCollapsedAll(next);
    setCollapsedMap(
      Object.fromEntries(findings.map((f, i) => [findingKey(i, f.title), next]))
    );
  };

  const toggleOne = (key: string) => {
    setCollapsedMap(prev => {
      const next = !prev[key];
      const updated = { ...prev, [key]: next };
      const allClosed = findings.length > 0 && findings.every((f, i) => updated[findingKey(i, f.title)]);
      setCollapsedAll(allClosed);
      return updated;
    });
  };

  if (!rawOutput) {
    return (
      <div className="panel-flat px-4 py-8 text-center">
        <p className="text-xs text-ghost font-mono">No output to parse yet. Run the phase first.</p>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {/* Summary Bar */}
      <div className="grid grid-cols-4 gap-2">
        {[
          { label: 'CREDENTIALS', count: counts.creds,    cls: 'border-cyan-500/50 bg-cyan-950/20 text-cyan-300' },
          { label: 'AD ENTITIES', count: counts.enum,     cls: 'border-blue-500/50 bg-blue-950/20 text-blue-300' },
          { label: 'EXPLOITS',    count: counts.exploits, cls: 'border-purple-500/50 bg-purple-950/20 text-purple-300' },
          { label: 'LIVE ASSETS', count: counts.hosts,    cls: 'border-indigo-500/30 bg-indigo-950/10 text-indigo-300' },
        ].map(({ label, count, cls }) => (
          <div key={label} className={cn('border rounded-none p-3 text-center', cls)}>
            <div className="text-2xl font-bold font-mono">{count}</div>
            <div className="text-2xs font-mono uppercase mt-0.5 opacity-70">{label}</div>
          </div>
        ))}
      </div>

      {/* Hosts Table */}
      {hosts.length > 0 && (
        <div className="panel overflow-hidden">
          <div className="flex items-center gap-2 px-4 py-2 border-b border-wire bg-abyss/40">
            <Server className="h-3.5 w-3.5 text-arc-400" />
            <span className="text-2xs font-mono uppercase tracking-wider text-arc-400">
              Discovered Hosts ({hosts.length})
            </span>
          </div>
          <div className="divide-y divide-wire">
            {hosts.map((host, i) => (
              <div key={i} className="flex items-start gap-4 px-4 py-2.5 hover:bg-arc-900/10 transition-colors">
                <div className="w-2 h-2 rounded-full bg-arc-400 shrink-0 mt-1.5" />
                <code className="text-xs font-mono text-arc-300 w-32 shrink-0">{host.ip}</code>
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2 flex-wrap">
                    {host.name && <span className="text-xs font-mono text-mist">{host.name}</span>}
                    {host.role && (
                      <span className={cn('text-2xs font-mono uppercase', roleColor(host.role))}>
                        [{host.role}]
                      </span>
                    )}
                    {host.os && <span className="text-2xs font-mono text-ghost truncate max-w-xs">{host.os}</span>}
                    {host.domain && <span className="text-2xs font-mono text-ghost/60">{host.domain}</span>}
                  </div>
                  {host.ports.length > 0 && (
                    <div className="flex flex-wrap gap-1 mt-1.5">
                      {host.ports.slice(0, 12).map(port => (
                        <span
                          key={port}
                          className="flex items-center gap-1 text-2xs font-mono px-1.5 py-0.5 bg-gray-800/60 border border-gray-700/50 text-gray-300"
                        >
                          {portIcon(port)}
                          {portLabel(port)}
                        </span>
                      ))}
                      {host.ports.length > 12 && (
                        <span className="text-2xs font-mono text-ghost">+{host.ports.length - 12}</span>
                      )}
                    </div>
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Findings List */}
      {findings.length > 0 ? (
        <div className="space-y-2">
          <div className="flex items-center gap-2">
            <AlertTriangle className="h-3.5 w-3.5 text-orange-400" />
            <span className="text-2xs font-mono uppercase tracking-wider text-ghost">
              Extracted Findings ({findings.length})
            </span>
            <button
              type="button"
              onClick={() => setAllCollapsed(!collapsedAll)}
              className="ml-auto inline-flex items-center gap-1 text-2xs font-mono text-ghost hover:text-mist transition-colors"
            >
              {collapsedAll ? <ChevronRight className="h-3 w-3" /> : <ChevronDown className="h-3 w-3" />}
              {collapsedAll ? 'Expand all' : 'Collapse all'}
            </button>
          </div>

          {findings.map((f, i) => {
            const key = findingKey(i, f.title);
            const collapsed = collapsedMap[key] ?? false;

            return (
              <div
                key={key}
                className={cn('border-l-2 border border-wire pl-3 pr-4 py-3 space-y-1.5', CAT_COLOR[f.category || 'OTHER'])}
              >
                <div className="flex items-start gap-2">
                  <span className={cn('text-2xs font-bold px-2 py-0.5 shrink-0 font-mono mt-0.5', CAT_BADGE[f.category || 'OTHER'])}>
                    {f.category}
                  </span>
                  <span className="text-sm font-semibold text-ink">{f.title}</span>
                  <button
                    type="button"
                    onClick={() => toggleOne(key)}
                    className="ml-auto inline-flex items-center gap-1 text-2xs font-mono text-ghost hover:text-mist transition-colors"
                  >
                    {collapsed ? <ChevronRight className="h-3 w-3" /> : <ChevronDown className="h-3 w-3" />}
                    {collapsed ? 'Expand' : 'Collapse'}
                  </button>
                  {f.source === 'parser' && (
                    <span className="text-2xs font-mono px-1.5 py-0.5 shrink-0 bg-gray-700/60 text-gray-400 border border-gray-600/40">
                      PARSER
                    </span>
                  )}
                </div>
                {!collapsed && f.description && f.description !== f.title && (
                  <p className="text-xs text-mist leading-relaxed pl-1">{f.description}</p>
                )}
                {!collapsed && f.evidence && (
                  <pre className="text-2xs font-mono text-green-400 bg-black/40 border border-gray-700/40 px-3 py-2 overflow-x-auto whitespace-pre-wrap break-all leading-relaxed">
                    {f.evidence}
                  </pre>
                )}
                {!collapsed && f.recommendation && (
                  <div className="bg-black/30 border border-gray-700/30 px-3 py-1.5">
                    <pre className="text-2xs font-mono text-emerald-300 whitespace-pre-wrap break-all">
                      {f.recommendation}
                    </pre>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      ) : (
        <div className="panel-flat px-4 py-6 text-center">
          <Shield className="h-8 w-8 text-gray-600 mx-auto mb-2" />
          <p className="text-xs text-ghost font-mono">No structured findings extracted.</p>
        </div>
      )}
    </div>
  );
}

