'use client';

import React, { createContext, useContext, useState } from 'react';

interface EngagementContextValue {
  activeScanJobId:        string;
  setActiveScanJobId:     (id: string) => void;
  analysingPhaseRunId:    string | null;
  setAnalysingPhaseRunId: (id: string | null) => void;
}

const EngagementContext = createContext<EngagementContextValue | null>(null);

export function EngagementProvider({ children }: { children: React.ReactNode }) {
  const [activeScanJobId,      setActiveScanJobId]      = useState('');
  const [analysingPhaseRunId, setAnalysingPhaseRunId] = useState<string | null>(null);

  return (
    <EngagementContext.Provider value={{ activeScanJobId, setActiveScanJobId, analysingPhaseRunId, setAnalysingPhaseRunId }}>
      {children}
    </EngagementContext.Provider>
  );
}

export function useEngagement(): EngagementContextValue {
  const ctx = useContext(EngagementContext);
  if (!ctx) throw new Error('useEngagement must be used inside <EngagementProvider>');
  return ctx;
}
