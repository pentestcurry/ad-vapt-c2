'use client';

import { useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';
import { Button } from '@/components/ui/button';
import { useUI } from '@/contexts/ui-context';

type Status = { authEnabled: boolean; authenticated: boolean; tokenPath?: string };

/**
 * Login gate for the single-operator token. Lives OUTSIDE the (dashboard)
 * group so the server-layout redirect can send unauthenticated visitors here
 * without a loop. Root layout still wraps this page (providers/toaster), so
 * `useUI` toasts work normally.
 */
export default function LoginPage() {
  const router   = useRouter();
  const { addToast } = useUI();
  const [status, setStatus]     = useState<Status | null>(null);
  const [token, setToken]       = useState('');
  const [submitting, setSubmit] = useState(false);

  // Auth state fetch: if no session is required, or it's already held, send the
  // operator straight through. tokenPath is exposed only while unauthenticated.
  useEffect(() => {
    fetch('/api/auth/session')
      .then(r => r.json() as Promise<Status>)
      .then(s => {
        setStatus(s);
        if (!s.authEnabled || s.authenticated) router.replace('/');
      })
      .catch(() => addToast({ title: 'Cannot reach auth endpoint', variant: 'destructive' }));
  }, []);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (!token.trim() || submitting) return;
    setSubmit(true);
    try {
      const res  = await fetch('/api/auth/session', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token: token.trim() }),
      });
      const body = await res.json() as { error?: string };
      if (!res.ok) throw new Error(body.error ?? `HTTP ${res.status}`);
      router.replace('/');
      router.refresh();
    } catch (err) {
      addToast({ title: 'Login failed', description: (err as Error).message, variant: 'destructive' });
    } finally {
      setSubmit(false);
    }
  }

  return (
    <div className="flex h-screen items-center justify-center bg-void">
      <form onSubmit={submit} className="w-full max-w-sm space-y-4 border border-wire bg-surface-800/60 p-6">
        <div>
          <p className="font-mono text-sm uppercase tracking-wider text-terminal-300">AD-VAPT Command Center</p>
          <p className="mt-1 text-2xs font-mono text-ghost">operator session required</p>
        </div>

        <input
          type="password"
          autoFocus
          value={token}
          onChange={e => setToken(e.target.value)}
          placeholder="session token"
          className="h-9 w-full border border-surface-600 bg-abyss px-3 font-mono text-sm text-gray-200 outline-none focus:border-terminal-700"
        />

        <Button type="submit" className="w-full" disabled={submitting || !token.trim()}>
          {submitting ? 'Authenticating…' : 'Unlock console'}
        </Button>

        <p className="text-2xs font-mono text-ghost">
          Token:{' '}
          {status?.tokenPath
            ? <>on this machine at <code className="text-arc-400">{status.tokenPath}</code></>
            : <code className="text-arc-400">AD_VAPT_SESSION_TOKEN</code>}
          {status?.tokenPath && ' (read once with cat)'}
        </p>
      </form>
    </div>
  );
}
