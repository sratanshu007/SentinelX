const API_BASE = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000/api/v1';

const ACCESS_STORAGE_KEY = 'sentinelx.access_token';
const CSRF_STORAGE_KEY = 'sentinelx.csrf_token';

function readCookie(name: string): string | null {
  if (typeof document === 'undefined') return null;
  const match = document.cookie.match(new RegExp(`(?:^|; )${name}=([^;]*)`));
  return match ? decodeURIComponent(match[1]) : null;
}

export function getAccessToken(): string | null {
  if (typeof window === 'undefined') return null;
  return sessionStorage.getItem(ACCESS_STORAGE_KEY);
}

export function setAuthTokens(accessToken: string, csrfToken: string): void {
  if (typeof window === 'undefined') return;
  sessionStorage.setItem(ACCESS_STORAGE_KEY, accessToken);
  sessionStorage.setItem(CSRF_STORAGE_KEY, csrfToken);
}

export function clearAuthTokens(): void {
  if (typeof window === 'undefined') return;
  sessionStorage.removeItem(ACCESS_STORAGE_KEY);
  sessionStorage.removeItem(CSRF_STORAGE_KEY);
}

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}

export async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const method = (init.method || 'GET').toUpperCase();
  const headers = new Headers(init.headers);
  if (init.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  const token = getAccessToken();
  if (token && !headers.has('Authorization')) {
    headers.set('Authorization', `Bearer ${token}`);
  }
  if (!['GET', 'HEAD', 'OPTIONS'].includes(method)) {
    const csrf = readCookie('sx_csrf_token') || (typeof window !== 'undefined' ? sessionStorage.getItem(CSRF_STORAGE_KEY) : null);
    if (csrf) headers.set('X-CSRF-Token', csrf);
  }

  let res = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers,
    credentials: 'include',
  });

  if (res.status === 401 && path !== '/auth/login' && path !== '/auth/refresh') {
    const refreshed = await fetch(`${API_BASE}/auth/refresh`, { method: 'POST', credentials: 'include' });
    if (refreshed.ok) {
      const data = await refreshed.json();
      setAuthTokens(data.access_token, data.csrf_token);
      headers.set('Authorization', `Bearer ${data.access_token}`);
      res = await fetch(`${API_BASE}${path}`, { ...init, headers, credentials: 'include' });
    }
  }

  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try {
      const j = await res.json();
      detail = j.detail || j.message || detail;
    } catch {
      /* ignore */
    }
    throw new ApiError(res.status, detail);
  }

  const ct = res.headers.get('content-type') || '';
  if (ct.includes('application/json')) return res.json() as Promise<T>;
  return res.text() as unknown as T;
}

export function getWsUrl(): string {
  const base = process.env.NEXT_PUBLIC_WS_URL || 'ws://localhost:8000/api/v1/ws/events';
  const token = getAccessToken();
  return token ? `${base}?token=${encodeURIComponent(token)}` : base;
}

export { API_BASE };
