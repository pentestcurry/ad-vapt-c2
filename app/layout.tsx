import React from 'react';
import type { Metadata } from 'next';
import '@/app/globals.css';
import { UIProvider } from '@/contexts/ui-context';
import { EngagementProvider } from '@/contexts/engagement-context';
import { ShellProvider } from '@/contexts/shell-context';
import { RealtimeProvider } from '@/contexts/realtime-context';
import { Toaster } from '@/components/ui/toaster';

export const metadata: Metadata = {
  title: 'AD-VAPT Command Center',
  description: 'Autonomous Active Directory Penetration Testing C2',
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className="dark" style={{ '--nav-w': '13rem' } as React.CSSProperties}>
      <body className="bg-[#1e1e1e] text-[#d4d4d4] antialiased">
        <UIProvider>
          <EngagementProvider>
            <ShellProvider>
              <RealtimeProvider>
                {children}
                <Toaster />
              </RealtimeProvider>
            </ShellProvider>
          </EngagementProvider>
        </UIProvider>
      </body>
    </html>
  );
}
