'use client';

import React, { createContext, useCallback, useContext, useState } from 'react';

export interface ToastMessage {
  id:           string;
  title?:       string;
  description?: string;
  variant?:     'default' | 'destructive' | 'success';
  duration?:    number;
}

interface UIContextValue {
  toasts:      ToastMessage[];
  addToast:    (msg: Omit<ToastMessage, 'id'>) => void;
  removeToast: (id: string) => void;
  theme:       'dark' | 'light';
  toggleTheme: () => void;
}

const UIContext = createContext<UIContextValue | null>(null);

export function UIProvider({ children }: { children: React.ReactNode }) {
  const [toasts, setToasts] = useState<ToastMessage[]>([]);
  const [theme,  setTheme]  = useState<'dark' | 'light'>('dark');

  const addToast = useCallback((msg: Omit<ToastMessage, 'id'>) => {
    const id       = Math.random().toString(36).slice(2);
    const duration = msg.duration ?? 4000;
    setToasts((prev) => [...prev, { ...msg, id }]);
    setTimeout(() => setToasts((prev) => prev.filter((t) => t.id !== id)), duration);
  }, []);

  const removeToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const toggleTheme = useCallback(() => {
    setTheme((t) => {
      const next = t === 'dark' ? 'light' : 'dark';
      document.documentElement.classList.toggle('dark',  next === 'dark');
      document.documentElement.classList.toggle('light', next === 'light');
      return next;
    });
  }, []);

  return (
    <UIContext.Provider value={{ toasts, addToast, removeToast, theme, toggleTheme }}>
      {children}
    </UIContext.Provider>
  );
}

export function useUI(): UIContextValue {
  const ctx = useContext(UIContext);
  if (!ctx) throw new Error('useUI must be used inside <UIProvider>');
  return ctx;
}

/** Drop-in compatible with Toaster's expectations */
export function useToast() {
  const { toasts, addToast, removeToast } = useUI();
  return { toasts, addToast, removeToast };
}
