'use client';

import { useEffect, useState } from 'react';
import Link from 'next/link';
import { usePathname } from 'next/navigation';
import {
  Activity, ChevronLeft, ChevronRight, Database,
  Eye, FileText, GitBranch, Moon, Settings, Shield, Sun, Target, Zap,
} from 'lucide-react';
import { cn } from '@/lib/utils';
import { useShell } from '@/contexts/shell-context';
import { useUI } from '@/contexts/ui-context';

const NAV = [
  { href: '/',                     label: 'Dashboard',  sub: 'Operations',   icon: Activity  },
  { href: '/recon',                label: 'Phase 1',    sub: 'Recon',        icon: Eye       },
  { href: '/exploitation/phase2a', label: 'Phase 2A',   sub: 'Initial Expl', icon: Zap       },
  { href: '/exploitation/phase2b', label: 'Phase 2B',   sub: 'Post Expl',    icon: Shield    },
  { href: '/report',               label: 'Report',     sub: 'AI Analysis',  icon: FileText  },
  { href: '/bloodhound',           label: 'BloodHound', sub: 'AD Graph',     icon: GitBranch },
  { href: '/config-settings',     label: 'Settings',   sub: 'Config',       icon: Settings  },
];

export function Nav() {
  const pathname  = usePathname();
  const { status, currentLabel, pid } = useShell();
  const { theme, toggleTheme } = useUI();
  const [collapsed, setCollapsed] = useState(false);

  useEffect(() => {
    const saved = localStorage.getItem('nav-collapsed');
    const isCollapsed = saved === 'true';
    if (isCollapsed) setCollapsed(true);
    document.documentElement.style.setProperty('--nav-w', isCollapsed ? '3rem' : '13rem');
  }, []);

  function toggle() {
    setCollapsed(v => {
      const next = !v;
      localStorage.setItem('nav-collapsed', String(next));
      document.documentElement.style.setProperty('--nav-w', next ? '3rem' : '13rem');
      return next;
    });
  }

  const active = (href: string) =>
    href === '/' ? pathname === '/' : pathname.startsWith(href);

  const isLive = status === 'streaming' || status === 'connecting';

  return (
    <aside
      className={cn(
        // Named group so children can react to sidebar hover
        'group/sb flex flex-col h-screen sticky top-0 bg-side border-r border-wire shrink-0',
        // `width` is a layout-triggering property: animating it re-lays-out the
        // sidebar and every reflowing sibling each frame. It cannot be moved to the
        // compositor (`will-change: width` is not compositable and would only cost
        // memory), so the win is fewer frames — 150ms instead of 200ms. Everything
        // *inside* the sidebar fades on opacity alone, which is compositor-only.
        'transition-[width] duration-150 ease-out overflow-hidden motion-reduce:transition-none',
        collapsed ? 'w-12 hover:w-52' : 'w-52',
      )}
    >
      {/* ── Title bar ── */}
      <div
        className={cn(
          'flex items-center gap-2 px-3 py-2.5 border-b border-wire shrink-0',
        )}
        style={{ background: 'var(--title-bar)' }}
      >
        <div
          className="h-6 w-6 flex items-center justify-center shrink-0"
          style={{ background: 'var(--ac-dim)', border: '1px solid var(--ac-bd)' }}
        >
          <Target className="h-3.5 w-3.5" style={{ color: 'var(--ac)' }} />
        </div>

        {/* Label — hides when collapsed, fades in on sidebar hover.
            No max-width transition: the aside's own overflow-hidden clips the text
            at the current width, so only opacity needs to animate. `transition-all`
            is deliberately avoided — it would also transition width, padding and
            border on hover, all of which are layout-triggering. */}
        <p
          className={cn(
            'text-xs font-bold tracking-widest uppercase whitespace-nowrap',
            'transition-opacity duration-150',
            collapsed
              ? 'opacity-0 group-hover/sb:opacity-100'
              : 'opacity-100',
          )}
          style={{ color: 'var(--ac)' }}
        >
          AD·VAPT
        </p>

        {/* Collapse toggle — always visible */}
        <button
          onClick={toggle}
          title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
          className={cn(
            'ml-auto shrink-0 p-1 rounded transition-colors text-ghost hover:text-ink',
            collapsed && 'opacity-0 group-hover/sb:opacity-100',
          )}
        >
          {collapsed
            ? <ChevronRight className="h-3 w-3" />
            : <ChevronLeft  className="h-3 w-3" />}
        </button>
      </div>

      {/* ── EXPLORER label ── */}
      <div className="px-3 pt-3 pb-1 overflow-hidden">
        <p
          className={cn(
            'section-head whitespace-nowrap transition-opacity duration-150',
            collapsed && 'opacity-0 group-hover/sb:opacity-100',
          )}
        >
          Explorer
        </p>
      </div>

      {/* ── Nav items ── */}
      <nav className="flex-1 overflow-y-auto overflow-x-hidden">
        {NAV.map(({ href, label, sub, icon: Icon }) => {
          const on = active(href);
          return (
            <Link
              key={href}
              href={href}
              title={collapsed ? label : undefined}
              className={cn(
                'flex items-center py-1.5 transition-colors duration-100 whitespace-nowrap',
                collapsed ? 'px-3.5' : 'px-3',
                on ? 'text-ink' : 'text-mist hover:text-ink',
              )}
              style={{
                background:  on ? 'var(--bg-select)' : undefined,
                borderLeft:  on ? '2px solid var(--ac)' : '2px solid transparent',
              }}
            >
              <Icon
                className="h-4 w-4 shrink-0"
                style={{ color: on ? 'var(--ac)' : 'var(--tx2)' }}
              />

              {/* Text block — hidden when collapsed, show on hover.
                  Opacity only; the aside clips the overflow. See the title label
                  above for why there is no width/max-width transition here. */}
              <div
                className={cn(
                  'ml-2.5 min-w-0 transition-opacity duration-150',
                  collapsed
                    ? 'opacity-0 group-hover/sb:opacity-100'
                    : 'opacity-100',
                )}
              >
                <p className={cn('text-sm leading-none', on ? 'font-semibold' : 'font-normal')}>
                  {label}
                </p>
                <p className="text-[10px] font-mono mt-0.5 text-ghost">{sub}</p>
              </div>
            </Link>
          );
        })}
      </nav>

      {/* ── Live badge ── */}
      {isLive && (
        <div
          className={cn(
            'mx-2 mb-2 px-2 py-2 transition-opacity duration-150',
            collapsed && 'opacity-0 group-hover/sb:opacity-100',
          )}
          style={{ background: 'rgba(74,222,128,0.06)', border: '1px solid rgba(74,222,128,0.2)' }}
        >
          <div className="flex items-center gap-2 mb-1">
            <span className="status-dot-live" />
            <span className="text-[10px] font-mono text-signal-green whitespace-nowrap">LIVE</span>
          </div>
          <p className="text-[10px] font-mono truncate text-mist">{currentLabel}</p>
          {pid && <p className="text-[10px] font-mono text-ghost">PID {pid}</p>}
        </div>
      )}

      {/* ── Footer ── */}
      <div className="px-2 py-2 border-t border-wire space-y-0.5 overflow-hidden">
        {/* Theme toggle */}
        <button
          onClick={toggleTheme}
          title={theme === 'dark' ? 'Light Mode' : 'Dark Mode'}
          className="group/btn flex items-center gap-2 px-1.5 py-1.5 text-xs text-mist
                     hover:text-ink transition-colors w-full"
        >
          {theme === 'dark'
            ? <Sun  className="h-3.5 w-3.5 shrink-0 text-signal-yellow" />
            : <Moon className="h-3.5 w-3.5 shrink-0" style={{ color: 'var(--ac)' }} />}
          <span
            className={cn(
              'whitespace-nowrap transition-opacity duration-150',
              collapsed
                ? 'opacity-0 group-hover/sb:opacity-100'
                : 'opacity-0 group-hover/btn:opacity-100',
            )}
          >
            {theme === 'dark' ? 'Light Mode' : 'Dark Mode'}
          </span>
        </button>

        {/* DB info */}
        <div
          className={cn(
            'flex items-center gap-2 px-1.5 py-1 text-ghost transition-opacity duration-150',
            collapsed && 'opacity-0 group-hover/sb:opacity-100',
          )}
        >
          <Database className="h-3 w-3 shrink-0" />
          <span className="text-[10px] font-mono whitespace-nowrap">SQLite · Prisma</span>
        </div>
      </div>
    </aside>
  );
}

