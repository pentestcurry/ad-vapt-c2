'use client';

/**
 * EngagementPicker
 * ────────────────
 * Dropdown to select an existing ScanJob.
 * Selection is stored in ShellContext so it persists across page navigation.
 * When the DB is empty, shows an inline mini-form to create one immediately.
 */

import React, { useEffect, useState } from 'react';
import { PlusCircle, Target } from 'lucide-react';
import { useEngagement } from '@/contexts/engagement-context';
import { useUI } from '@/contexts/ui-context';

interface Scan { id: string; name: string; targetSubnet: string | null; }

interface Props {
  value:    string;
  onChange: (id: string) => void;
}

export function EngagementPicker({ value, onChange }: Props) {
  const { activeScanJobId, setActiveScanJobId } = useEngagement();
  const { addToast } = useUI();
  const [scans,    setScans]    = useState<Scan[]>([]);
  const [loading,  setLoading]  = useState(true);
  const [creating, setCreating] = useState(false);
  const [form,     setForm]     = useState({ name: '', targetSubnet: '', domain: '', dcIp: '' });
  const [saving,   setSaving]   = useState(false);

  // Sync from global context into local prop on mount
  useEffect(() => {
    if (!value && activeScanJobId) onChange(activeScanJobId);
  }, []);

  async function load() {
    setLoading(true);
    try {
      const res  = await fetch('/api/scans');
      const data = await res.json() as Scan[];
      setScans(data);
      const validIds = new Set(data.map(s => s.id));
      // If saved ID no longer exists, clear it
      const savedId = activeScanJobId && validIds.has(activeScanJobId) ? activeScanJobId : '';
      if (activeScanJobId && !savedId) setActiveScanJobId('');
      const pick = savedId || (data.length > 0 ? data[0].id : '');
      if (!value && pick) {
        onChange(pick);
        setActiveScanJobId(pick);
      }
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => { void load(); }, []);

  function handleChange(id: string) {
    onChange(id);
    setActiveScanJobId(id); // persist globally
  }

  async function create() {
    if (!form.name.trim()) return;
    setSaving(true);
    try {
      const res = await fetch('/api/scans', {
        method:  'POST',
        headers: { 'Content-Type': 'application/json' },
        body:    JSON.stringify(form),
      });
      if (!res.ok) throw new Error(await res.text());
      const scan = await res.json() as Scan;
      setCreating(false);
      setForm({ name: '', targetSubnet: '', domain: '', dcIp: '' });
      await load();
      handleChange(scan.id);
      addToast({ title: 'Engagement created', variant: 'success' });
    } catch (err: unknown) {
      addToast({ title: 'Failed', description: (err as Error).message, variant: 'destructive' });
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="section-card space-y-3">
      <div className="flex items-center justify-between">
        <label className="section-head text-2xs">Engagement</label>
        <button
          type="button"
          onClick={() => setCreating(c => !c)}
          className="soft-button px-3 py-2 text-xs font-mono"
        >
          <PlusCircle className="h-3 w-3" />
          {creating ? 'Cancel' : 'New'}
        </button>
      </div>

      {/* Inline create panel */}
      {creating && (
        <div className="rounded border border-wire bg-black/5 p-4 space-y-3 animate-slide-up">
          <p className="text-2xs font-mono text-arc-400 uppercase tracking-wider">// New Engagement</p>
          <div className="grid grid-cols-2 gap-2">
            {([
              ['name',         'Engagement Name *', 'Corp-VAPT-2025'],
              ['targetSubnet', 'Target Subnet',     '192.168.1.0/24'],
              ['domain',       'Domain',            'corp.local'],
              ['dcIp',         'DC IP',             '192.168.1.10'],
            ] as [keyof typeof form, string, string][]).map(([key, label, ph]) => (
              <div key={key} className="cmd-input-wrap">
                <span className="cmd-prefix text-2xs">{label}</span>
                <input
                  className="cmd-input text-xs"
                  placeholder={ph}
                  value={form[key]}
                  onChange={e => setForm(f => ({ ...f, [key]: e.target.value }))}
                  onKeyDown={e => e.key === 'Enter' && create()}
                />
              </div>
            ))}
          </div>
          <button
            type="button"
            onClick={create}
            disabled={saving}
            className="primary-button w-full text-xs font-mono disabled:opacity-50"
          >
            {saving ? 'Creating…' : '+ Create Engagement'}
          </button>
        </div>
      )}

      {/* Selector */}
      {loading ? (
        <div className="cmd-input-wrap opacity-50">
          <span className="cmd-prefix"><Target className="h-3.5 w-3.5" /></span>
          <span className="cmd-input text-ghost text-xs">Loading…</span>
        </div>
      ) : scans.length === 0 && !creating ? (
        <div className="rounded border border-dashed border-wire px-4 py-5 text-center">
          <Target className="h-6 w-6 text-ghost mx-auto mb-1.5" />
          <p className="text-xs text-mist mb-2">No engagements yet.</p>
          <button
            type="button"
            onClick={() => setCreating(true)}
            className="text-xs text-arc-400 hover:text-arc-300 font-mono"
          >
            Create your first engagement →
          </button>
        </div>
      ) : (
        <div className="cmd-input-wrap">
          <span className="cmd-prefix"><Target className="h-3.5 w-3.5" /></span>
          <select
            className="cmd-input bg-transparent text-xs appearance-none cursor-pointer"
            value={value}
            onChange={e => handleChange(e.target.value)}
          >
            <option value="" disabled>Select engagement…</option>
            {scans.map(s => (
              <option key={s.id} value={s.id} className="bg-abyss">
                {s.name}{s.targetSubnet ? ` · ${s.targetSubnet}` : ''}
              </option>
            ))}
          </select>
        </div>
      )}
    </div>
  );
}
