'use client';

import React, { useCallback, useEffect, useState } from 'react';
import { AlertTriangle, CheckCircle2, Database, RefreshCw, Save, Settings, Terminal, XCircle, Zap } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Separator } from '@/components/ui/separator';
import { useUI } from '@/contexts/ui-context';

interface SettingsData {
  ollamaUrl:     string;
  ollamaModel:   string;
  scriptsDir:    string;
  outputBaseDir: string;
  pythonBin:     string;
  updatedAt:     string;
}

interface OllamaStatus {
  ok:      boolean;
  models?: string[];
  error?:  string;
  testing: boolean;
}

interface AiTestResult {
  ok:      boolean;
  elapsed: number;
  jsonOk?: boolean;
  parsed?: unknown;
  raw?:    string;
  error?:  string;
  model:   string;
}

interface PathProbe { path: string; ok: boolean; problem?: string }
interface PathCheck {
  scriptsDir:      PathProbe;
  outputBaseDir:   PathProbe;
  engines:         { name: string; present: boolean }[];
  missingEngines:  string[];
  ok:              boolean;
}

export default function SettingsPage() {
  const { addToast } = useUI();

  const [form,       setForm]       = useState<SettingsData | null>(null);
  const [saving,     setSaving]     = useState(false);
  const [ollama,     setOllama]     = useState<OllamaStatus>({ ok: false, testing: false });
  const [aiTest,     setAiTest]     = useState<AiTestResult | null>(null);
  const [testingAi,  setTestingAi]  = useState(false);
  const [pathCheck,  setPathCheck]  = useState<PathCheck | null>(null);
  const [checkingPaths, setCheckingPaths] = useState(false);

  /**
   * Re-runs whenever a path field settles. Without this the only feedback on a
   * bad scriptsDir/outputBaseDir is a run that silently produces nothing.
   */
  const runPathCheck = useCallback(() => {
    setCheckingPaths(true);
    fetch('/api/settings/check')
      .then((r) => r.json())
      .then((d: PathCheck) => setPathCheck(d))
      .catch(() => setPathCheck(null))
      .finally(() => setCheckingPaths(false));
  }, []);

  // Load settings on mount
  useEffect(() => {
    fetch('/api/settings')
      .then((r) => r.json())
      .then((s: SettingsData) => setForm(s));
  }, []);

  // Check the saved paths once loaded, and again after every save.
  useEffect(() => { if (form) runPathCheck(); }, [form?.updatedAt, runPathCheck]);

  function update(key: keyof SettingsData, value: string) {
    setForm((prev) => prev ? { ...prev, [key]: value } : prev);
  }

  async function handleSave(e: React.FormEvent) {
    e.preventDefault();
    if (!form) return;
    setSaving(true);
    try {
      const res = await fetch('/api/settings', {
        method:  'PUT',
        headers: { 'Content-Type': 'application/json' },
        body:    JSON.stringify(form),
      });
      if (!res.ok) throw new Error(await res.text());
      const updated = await res.json() as SettingsData;
      setForm(updated);
      addToast({ title: 'Settings saved', variant: 'success' });
    } catch (err: unknown) {
      addToast({ title: 'Save failed', description: (err as Error).message, variant: 'destructive' });
    } finally {
      setSaving(false);
    }
  }

  async function runAiTest() {
    setTestingAi(true);
    setAiTest(null);
    try {
      const res  = await fetch('/api/ollama-test', { method: 'POST' });
      const data = await res.json() as AiTestResult;
      setAiTest(data);
    } catch (err: unknown) {
      setAiTest({ ok: false, elapsed: 0, error: (err as Error).message, model: form?.ollamaModel ?? '' });
    } finally {
      setTestingAi(false);
    }
  }

  async function testOllama() {
    if (!form) return;
    setOllama({ ok: false, testing: true });
    try {
      const res = await fetch('/api/settings', {
        method:  'POST',
        headers: { 'Content-Type': 'application/json' },
        body:    JSON.stringify({ ollamaUrl: form.ollamaUrl }),
      });
      const data = await res.json() as { ok: boolean; models?: string[]; error?: string };
      setOllama({ ...data, testing: false });
      if (data.ok) {
        addToast({ title: 'Ollama reachable', description: `${data.models?.length ?? 0} models found`, variant: 'success' });
      } else {
        addToast({ title: 'Ollama unreachable', description: data.error, variant: 'destructive' });
      }
    } catch (err: unknown) {
      setOllama({ ok: false, error: (err as Error).message, testing: false });
    }
  }

  if (!form) {
    return (
      <div className="p-6 flex items-center gap-2 text-gray-500">
        <RefreshCw className="h-4 w-4 animate-spin" />
        Loading settings…
      </div>
    );
  }

  return (
    <div className="p-6 space-y-6 max-w-2xl">
      <div className="flex items-center gap-3">
        <Settings className="h-5 w-5 text-gray-400" />
        <div>
          <h1 className="text-lg font-semibold text-gray-100">Settings</h1>
          <p className="text-xs text-gray-500">
            Last updated: {new Date(form.updatedAt).toLocaleString()}
          </p>
        </div>
      </div>

      <form onSubmit={handleSave} className="space-y-5">

        {/* Ollama */}
        <Card>
          <CardHeader>
            <CardTitle className="text-sm flex items-center gap-2">
              <Zap className="h-4 w-4 text-terminal-400" />
              Ollama AI Analyst
            </CardTitle>
            <CardDescription className="text-xs">
              Local LLM used for terminal output analysis. No data leaves your machine.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="space-y-1">
              <Label htmlFor="ollamaUrl">Ollama Base URL</Label>
              <div className="flex gap-2">
                <Input
                  id="ollamaUrl"
                  value={form.ollamaUrl}
                  onChange={(e) => update('ollamaUrl', e.target.value)}
                  placeholder="http://192.168.174.1:11434"
                />
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={testOllama}
                  disabled={ollama.testing}
                  className="flex-shrink-0"
                >
                  {ollama.testing ? (
                    <RefreshCw className="h-4 w-4 animate-spin" />
                  ) : ollama.ok ? (
                    <CheckCircle2 className="h-4 w-4 text-terminal-400" />
                  ) : (
                    <XCircle className="h-4 w-4 text-gray-500" />
                  )}
                  <span className="ml-2">Test</span>
                </Button>
              </div>

              {/* Connection status */}
              {!ollama.testing && ollama.ok && ollama.models && (
                <div className="flex flex-wrap gap-1.5 mt-2">
                  {ollama.models.map((m) => (
                    <Badge key={m} variant="success" className="text-xs font-mono">{m}</Badge>
                  ))}
                </div>
              )}
              {!ollama.testing && !ollama.ok && ollama.error && (
                <p className="text-xs text-red-400 mt-1">{ollama.error}</p>
              )}
            </div>

            <div className="space-y-1">
              <Label htmlFor="ollamaModel">Model Tag</Label>
              {ollama.ok && ollama.models && ollama.models.length > 0 ? (
                <select
                  id="ollamaModel"
                  value={form.ollamaModel}
                  onChange={(e) => update('ollamaModel', e.target.value)}
                  className="w-full bg-surface-900 border border-surface-700 text-gray-200 text-sm
                             px-3 py-2 font-mono rounded-none focus:outline-none focus:border-terminal-700"
                >
                  {ollama.models.map((m) => (
                    <option key={m} value={m} className="bg-surface-900">{m}</option>
                  ))}
                </select>
              ) : (
                <Input
                  id="ollamaModel"
                  value={form.ollamaModel}
                  onChange={(e) => update('ollamaModel', e.target.value)}
                  placeholder="llama3.1, mistral, codellama…"
                />
              )}
              <p className="text-xs text-gray-600">
                Must be pulled in Ollama first: <code className="text-terminal-400">ollama pull llama3.1:latest</code>
                {ollama.ok && ' · Select from connected models above.'}
              </p>
            </div>
          </CardContent>
        </Card>

        {/* AI end-to-end test */}
        <Card>
          <CardHeader>
            <CardTitle className="text-sm flex items-center gap-2">
              <Zap className="h-4 w-4 text-terminal-400" />
              Test AI Report Generation
            </CardTitle>
            <CardDescription className="text-xs">
              Sends a tiny test prompt to Ollama and checks JSON parsing works end-to-end.
              Run this to verify reports will work before analysing real phase data.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <button
              type="button"
              onClick={runAiTest}
              disabled={testingAi}
              className="flex items-center gap-2 px-4 py-2 text-xs font-mono border border-terminal-700
                         bg-terminal-400/5 text-terminal-400 hover:bg-terminal-400/10 transition-colors
                         disabled:opacity-50 disabled:cursor-not-allowed"
            >
              {testingAi
                ? <><RefreshCw className="h-3.5 w-3.5 animate-spin" /> Testing…</>
                : <><Zap className="h-3.5 w-3.5" /> Run AI Test</>}
            </button>

            {aiTest && (
              <div className={`border px-4 py-3 space-y-2 text-xs font-mono ${
                aiTest.ok && aiTest.jsonOk
                  ? 'border-green-700/40 bg-green-900/10 text-green-400'
                  : 'border-red-700/40 bg-red-900/10 text-red-400'
              }`}>
                {/* Status line */}
                <div className="flex items-center gap-2">
                  {aiTest.ok && aiTest.jsonOk
                    ? <CheckCircle2 className="h-4 w-4 text-green-400" />
                    : <AlertTriangle className="h-4 w-4 text-red-400" />}
                  <span className="font-semibold">
                    {aiTest.ok && aiTest.jsonOk
                      ? `AI working — response in ${aiTest.elapsed}ms`
                      : aiTest.ok && !aiTest.jsonOk
                      ? `Ollama responded but JSON parse failed (${aiTest.elapsed}ms)`
                      : `Failed — ${aiTest.error ?? 'unknown error'}`}
                  </span>
                </div>

                {/* Details */}
                {aiTest.ok && (
                  <>
                    <div className="text-gray-400">
                      Model: <span className="text-gray-200">{aiTest.model}</span>
                      {' · '}Response time: <span className={aiTest.elapsed < 5000 ? 'text-green-400' : aiTest.elapsed < 15000 ? 'text-yellow-400' : 'text-red-400'}>
                        {(aiTest.elapsed / 1000).toFixed(1)}s
                      </span>
                      {' · '}JSON: <span className={aiTest.jsonOk ? 'text-green-400' : 'text-red-400'}>
                        {aiTest.jsonOk ? '✓ valid' : '✗ invalid'}
                      </span>
                    </div>
                    <div className="text-gray-500">
                      Raw response:
                      <pre className="mt-1 text-gray-300 whitespace-pre-wrap break-all text-2xs bg-black/30 px-2 py-1">
                        {aiTest.raw}
                      </pre>
                    </div>
                    {!aiTest.jsonOk && (
                      <p className="text-yellow-400">
                        ⚠ Ollama is running but not returning valid JSON.
                        Try a different model or check your Ollama version.
                      </p>
                    )}
                  </>
                )}

                {!aiTest.ok && aiTest.elapsed > 0 && (
                  <p className="text-gray-400">
                    Check that Ollama is running: <span className="text-gray-200">ollama serve</span>
                    {' '}and the model is installed:{' '}
                    <span className="text-gray-200">ollama pull llama3.1:latest</span>
                  </p>
                )}
              </div>
            )}

            <p className="text-xs text-gray-600">
              A good result: response time under 10s, JSON valid.
              If it takes 30s+ per token, try a smaller model like{' '}
              <code className="text-terminal-400">llama3.2:3b</code> or{' '}
              <code className="text-terminal-400">mistral:7b</code>.
            </p>
          </CardContent>
        </Card>

        {/* Python Scripts */}
        <Card>
          <CardHeader>
            <CardTitle className="text-sm flex items-center gap-2">
              <Terminal className="h-4 w-4 text-gray-400" />
              Python Script Engine
            </CardTitle>
            <CardDescription className="text-xs">
              Paths used by the execution bridge to locate and run your pentest scripts.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="space-y-1">
              <Label htmlFor="scriptsDir">Scripts Directory</Label>
              <Input
                id="scriptsDir"
                value={form.scriptsDir}
                onChange={(e) => update('scriptsDir', e.target.value)}
                placeholder="/opt/ad-vapt"
              />
              <p className="text-xs text-gray-600">
                Must contain recon.py, phase2a_initial_exploitation.py, phase2b_post_exploitation.py
              </p>
            </div>

            <div className="space-y-1">
              <Label htmlFor="pythonBin">Python Binary</Label>
              <Input
                id="pythonBin"
                value={form.pythonBin}
                onChange={(e) => update('pythonBin', e.target.value)}
                placeholder="python3"
              />
              <p className="text-xs text-gray-600">
                Full path or alias: python3, /usr/bin/python3, /home/user/.venv/bin/python
              </p>
            </div>

            {/* ── Path status ──
                Reports on the *saved* paths. The dashboard and the engines run
                on different machines in the normal setup, so a path that is
                correct for the operator is expected to be missing here — this
                says which, instead of leaving a run to fail silently. */}
            <div className="rounded-lg border border-gray-800 bg-gray-950/60 p-3 space-y-2">
              <div className="flex items-center justify-between">
                <p className="text-xs font-mono text-gray-400">// path check</p>
                <Button
                  type="button"
                  size="sm"
                  variant="ghost"
                  onClick={runPathCheck}
                  disabled={checkingPaths}
                  className="h-6 px-2 text-xs"
                >
                  <RefreshCw className={checkingPaths ? 'h-3 w-3 animate-spin' : 'h-3 w-3'} />
                  Re-check
                </Button>
              </div>

              {!pathCheck ? (
                <p className="text-xs text-gray-600">Not checked yet.</p>
              ) : (
                <>
                  {[
                    { label: 'Scripts Directory',  probe: pathCheck.scriptsDir },
                    { label: 'Recon Output Base',  probe: pathCheck.outputBaseDir },
                  ].map(({ label, probe }) => (
                    <div key={label} className="flex items-start gap-2 text-xs">
                      {probe.ok
                        ? <CheckCircle2 className="h-3.5 w-3.5 mt-px shrink-0 text-green-500" />
                        : <XCircle     className="h-3.5 w-3.5 mt-px shrink-0 text-red-500" />}
                      <span className="min-w-0">
                        <span className="text-gray-300">{label}</span>{' '}
                        <span className="font-mono text-gray-600 break-all">{probe.path || '(unset)'}</span>
                        {probe.problem && <span className="block text-red-400">{probe.problem}</span>}
                      </span>
                    </div>
                  ))}

                  {pathCheck.engines.length > 0 && (
                    <div className="flex flex-wrap gap-x-3 gap-y-1 pt-1">
                      {pathCheck.engines.map(e => (
                        <span
                          key={e.name}
                          className={`inline-flex items-center gap-1 text-[11px] font-mono ${
                            e.present ? 'text-gray-500' : 'text-red-400'
                          }`}
                        >
                          {e.present
                            ? <CheckCircle2 className="h-3 w-3 text-green-600" />
                            : <XCircle     className="h-3 w-3" />}
                          {e.name}
                        </span>
                      ))}
                    </div>
                  )}

                  {!pathCheck.ok && (
                    <p className="text-[11px] text-gray-500 leading-relaxed pt-1 border-t border-gray-800">
                      A phase run will fail to start, or write its artifacts somewhere the
                      BloodHound and filesystem views are not permitted to read.
                    </p>
                  )}
                </>
              )}
            </div>
          </CardContent>
        </Card>

        {/* Output Dirs */}
        <Card>
          <CardHeader>
            <CardTitle className="text-sm flex items-center gap-2">
              <Database className="h-4 w-4 text-gray-400" />
              Output Directories
            </CardTitle>
            <CardDescription className="text-xs">
              Where the dashboard looks for engagement artifacts.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="space-y-1">
              <Label htmlFor="outputBaseDir">Recon Output Base</Label>
              <Input
                id="outputBaseDir"
                value={form.outputBaseDir}
                onChange={(e) => update('outputBaseDir', e.target.value)}
                placeholder="/opt/ad-vapt/recon_output"
              />
              {/* This field is a *read* boundary, not a write target. The old
                  copy said "recon.py writes to {value}/recon_output/…", which
                  was wrong twice over: recon.py hardcodes OUTPUT_DIR =
                  "./recon_output" and is never told this value, and the hint
                  then doubled the segment when the value already ended in
                  recon_output. */}
              <p className="text-xs text-gray-600 leading-relaxed">
                This is the directory itself, not its parent. The BloodHound and
                filesystem views will only read from it and its{' '}
                <code className="text-terminal-400">attack_output/</code> sibling.
              </p>
              <p className="text-xs text-gray-600 leading-relaxed">
                It does <em>not</em> choose where the engines write —{' '}
                <code className="text-terminal-400">recon.py</code> hardcodes{' '}
                <code className="text-terminal-400">./recon_output</code> relative to the
                working directory it is launched from, so point this at that same{' '}
                <code className="text-terminal-400">recon_output/</code> folder or the
                artifacts a run produces will be invisible here.
              </p>
            </div>
          </CardContent>
        </Card>

        <Separator />

        <Button type="submit" disabled={saving}>
          {saving ? <RefreshCw className="h-4 w-4 mr-2 animate-spin" /> : <Save className="h-4 w-4 mr-2" />}
          {saving ? 'Saving…' : 'Save Settings'}
        </Button>
      </form>
    </div>
  );
}

