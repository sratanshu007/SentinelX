'use client';

import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { apiFetch, clearAuthTokens, getAccessToken, setAuthTokens } from './api';
import type { AuthResponse, UserPublic } from './types';

interface AuthContextValue {
  user: UserPublic | null;
  loading: boolean;
  timeRangeHours: number;
  setTimeRangeHours: (h: number) => void;
  login: (email: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
  hasPermission: (perm: string) => boolean;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function SentinelProviders({ children }: { children: React.ReactNode }) {
  const [queryClient] = useState(
    () =>
      new QueryClient({
        defaultOptions: {
          queries: {
            staleTime: 10_000,
            retry: 1,
            refetchOnWindowFocus: false,
          },
        },
      }),
  );
  const [user, setUser] = useState<UserPublic | null>(null);
  const [loading, setLoading] = useState(true);
  const [timeRangeHours, setTimeRangeHours] = useState(24);

  const loadMe = useCallback(async () => {
    try {
      if (!getAccessToken()) {
        // Attempt cookie-backed refresh
        try {
          const me = await apiFetch<UserPublic>('/auth/me');
          setUser(me);
          return;
        } catch {
          setUser(null);
          return;
        }
      }
      const me = await apiFetch<UserPublic>('/auth/me');
      setUser(me);
    } catch {
      clearAuthTokens();
      setUser(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadMe();
  }, [loadMe]);

  const login = useCallback(async (email: string, password: string) => {
    const res = await apiFetch<AuthResponse>('/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    });
    setAuthTokens(res.access_token, res.csrf_token);
    setUser(res.user);
    queryClient.clear();
  }, [queryClient]);

  const logout = useCallback(async () => {
    try {
      await apiFetch('/auth/logout', { method: 'POST' });
    } catch {
      /* ignore */
    }
    clearAuthTokens();
    setUser(null);
    queryClient.clear();
  }, [queryClient]);

  const hasPermission = useCallback(
    (perm: string) => {
      if (!user) return false;
      return user.role === 'super_admin' || user.permissions.includes(perm);
    },
    [user],
  );

  return (
    <QueryClientProvider client={queryClient}>
      <AuthContext.Provider value={{ user, loading, timeRangeHours, setTimeRangeHours, login, logout, hasPermission }}>
        {children}
      </AuthContext.Provider>
    </QueryClientProvider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside SentinelProviders');
  return ctx;
}
