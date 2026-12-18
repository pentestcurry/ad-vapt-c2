'use client';

/**
 * InterfacePicker
 * ───────────────
 * Auto-detects available network interfaces via /api/interfaces.
 * Shows a dropdown of real interfaces + a manual text override.
 * Refresh button re-queries the API.
 */

import React, { useCallback, useEffect, useState } from 'react';
import { RefreshCw, Wifi } from 'lucide-react';
import type { NetworkIface } from '@/app/api/interfaces/route';

interface Props {
  value:    string;
  onChange: (v: string) => void;
  label?:   string;
}

export function InterfacePicker({ value, onChange, label = '--iface' }: Props) {
  const [ifaces,  setIfaces]  = useState<NetworkIface[]>([]);
  const [loading, setLoading] = useState(false);
  const [manual,  setManual]  = useState(false);

  const fetch_ = useCallback(async () => {
    setLoading(true);
    try {
      const res  = await fetch('/api/interfaces');
      const data = await res.json() as NetworkIface[];
      setIfaces(data);
      // Auto-select first active interface (non-empty address, prefer tun0)
      if (!value) {
        const tun = data.find(i => i.name === 'tun0' && i.address);
        const first = data.find(i => i.address);
        const pick = tun ?? first;
        if (pick) onChange(pick.name);
      }
    } finally {
      setLoading(false);
    }
  }, [value, onChange]);

  useEffect(() => { void fetch_(); }, []);

  if (manual) {
    return (
      <div className="space-y-1">
        <div className="flex items-center justify-between">
          <span className="text-2xs font-mono text-ghost">{label}</span>
          <button
            type="button"
            onClick={() => setManual(false)}
            className="soft-button px-3 py-1.5 text-2xs font-mono"
          >
            ← picker
          </button>
        </div>
        <div className="cmd-input-wrap">
          <span className="cmd-prefix"><Wifi className="h-3.5 w-3.5" /></span>
          <input
            className="cmd-input text-xs"
            placeholder="tun0, eth0, wlan0…"
            value={value}
            onChange={e => onChange(e.target.value)}
          />
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-1">
      <div className="flex items-center justify-between">
        <span className="text-2xs font-mono text-ghost">{label}</span>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setManual(true)}
            className="soft-button px-3 py-1.5 text-2xs font-mono"
          >
            manual
          </button>
          <button
            type="button"
            onClick={fetch_}
            disabled={loading}
            className="soft-button px-3 py-1.5"
          >
            <RefreshCw className={`h-3 w-3 ${loading ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </div>
      <div className="cmd-input-wrap">
        <span className="cmd-prefix"><Wifi className="h-3.5 w-3.5" /></span>
        <select
          className="cmd-input bg-transparent text-xs appearance-none cursor-pointer"
          value={value}
          onChange={e => onChange(e.target.value)}
        >
          <option value="" disabled className="bg-abyss">Detect interface…</option>
          {ifaces.map(i => (
            <option key={i.name} value={i.name} className="bg-abyss">
              {i.label || i.name}
            </option>
          ))}
        </select>
      </div>
      {/* Show address of selected interface */}
      {value && (() => {
        const found = ifaces.find(i => i.name === value);
        return found?.address ? (
          <p className="text-2xs font-mono text-ghost pl-1">{found.address}</p>
        ) : null;
      })()}
    </div>
  );
}
