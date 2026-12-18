import { cookies } from 'next/headers';
import { redirect } from 'next/navigation';
import { Nav } from '@/components/nav';
import { ShellDrawer } from '@/components/shell-drawer';
import { SESSION_COOKIE, ensureSessionToken, isAuthDisabled, timingSafeEqual } from '@/lib/auth';

/**
 * Server-side gate: Wave 1 auth. No Edge middleware — the session token lives
 * in the Node filesystem, and middleware can only see the cookie. The cookie
 * is checkable here (async server layout) and in every API route via
 * lib/auth.checkSession; a tampered/missing cookie redirects to /login.
 */
export default async function DashboardLayout({ children }: { children: React.ReactNode }) {
  if (!isAuthDisabled()) {
    const token     = await ensureSessionToken();
    const cookieVal = (await cookies()).get(SESSION_COOKIE)?.value;
    // Bearer-header users get no pages at all — API-only callers never fetch
    // pages, and page fetches should be cookie-based or redirected to login.
    if (!(cookieVal && timingSafeEqual(cookieVal, token))) redirect('/login');
  }

  return (
    <div className="flex h-screen overflow-hidden bg-void">
      <Nav />
      {/* Pads by the drawer's live height (--shell-h, set by ShellDrawer) so the
          last row of a page is never hidden behind it. */}
      <main
        className="flex-1 overflow-y-auto"
        style={{ paddingBottom: 'calc(var(--shell-h, 2.25rem) + 1rem)' }}
      >
        {children}
      </main>
      <ShellDrawer />
    </div>
  );
}
