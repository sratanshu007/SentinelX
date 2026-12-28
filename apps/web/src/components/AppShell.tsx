'use client';

import React, { useEffect, useMemo, useState } from 'react';
import Link from 'next/link';
import { usePathname, useRouter } from 'next/navigation';
import { useQuery } from '@tanstack/react-query';
import {
  Activity,
  Bell,
  Bot,
  BrainCircuit,
  ChevronRight,
  Clock,
  FileBarChart2,
  GitBranch,
  LayoutDashboard,
  ListChecks,
  LogOut,
  Menu,
  PanelLeftClose,
  PanelLeftOpen,
  Plug,
  Radar,
  ScrollText,
  Search,
  Server,
  Settings,
  Shield,
  ShieldAlert,
  Users,
  Workflow,
  X,
} from 'lucide-react';
import { apiFetch } from '@/lib/api';
import { useAuth } from '@/lib/auth';
import { Button, ConfirmDialog, cn } from './ui';

export const NAV_ITEMS = [
  { href: '/overview', label: 'Overview', icon: LayoutDashboard },
  { href: '/monitoring', label: 'Live Monitoring', icon: Activity },
  { href: '/events', label: 'Security Events', icon: ScrollText },
  { href: '/detections', label: 'Threat Detection', icon: Radar },
  { href: '/incidents', label: 'Incidents', icon: ShieldAlert },
  { href: '/investigation', label: 'Investigation', icon: ListChecks },
  { href: '/attack-graph', label: 'Attack Graph', icon: GitBranch },
  { href: '/threat-intel', label: 'Threat Intelligence', icon: Shield },
  { href: '/assets', label: 'Assets & Endpoints', icon: Server },
  { href: '/ml-models', label: 'ML Models', icon: BrainCircuit },
  { href: '/ai-copilot', label: 'AI Copilot', icon: Bot },
  { href: '/playbooks', label: 'Automation & Playbooks', icon: Workflow },
  { href: '/reports', label: 'Reports', icon: FileBarChart2 },
  { href: '/integrations', label: 'Integrations', icon: Plug },
  { href: '/audit-logs', label: 'Audit Logs', icon: Clock },
  { href: '/administration', label: 'Administration', icon: Users },
  { href: '/settings', label: 'Settings', icon: Settings },
];

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const { user, loading, logout, timeRangeHours, setTimeRangeHours } = useAuth();
  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [cmdOpen, setCmdOpen] = useState(false);
  const [cmdQuery, setCmdQuery] = useState('');
  const [notifOpen, setNotifOpen] = useState(false);
  const [logoutConfirm, setLogoutConfirm] = useState(false);

  const { data: notifData, refetch: refetchNotifs } = useQuery({
    queryKey: ['notifications'],
    queryFn: () => apiFetch<{ items: { id: string; severity: string; title: string; message: string; link_path: string; is_read: boolean; created_at: string }[] }>('/notifications'),
    enabled: !!user,
    refetchInterval: 20_000,
  });

  const { data: dashData } = useQuery({
    queryKey: ['shell-demo-flag'],
    queryFn: () => apiFetch<{ demo_mode: boolean }>('/dashboard/summary?hours=24'),
    enabled: !!user,
  });

  useEffect(() => {
    if (!loading && !user) router.replace('/login');
  }, [loading, user, router]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setCmdOpen((v) => !v);
      } else if (e.key === 'Escape') {
        setCmdOpen(false);
        setNotifOpen(false);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  const filteredNav = useMemo(() => {
    const q = cmdQuery.trim().toLowerCase();
    if (!q) return NAV_ITEMS;
    return NAV_ITEMS.filter((n) => n.label.toLowerCase().includes(q) || n.href.toLowerCase().includes(q));
  }, [cmdQuery]);

  if (loading || !user) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-bg text-sm text-muted">
        Initializing SentinelX SOC session…
      </div>
    );
  }

  const currentNav = NAV_ITEMS.find((n) => pathname.startsWith(n.href)) || NAV_ITEMS[0];
  const notifications = notifData?.items || [];
  const unreadCount = notifications.filter((n) => !n.is_read).length;

  return (
    <div className="flex min-h-screen bg-bg text-ink">
      {/* Desktop Sidebar */}
      <aside
        className={cn(
          'sticky top-0 hidden h-screen shrink-0 flex-col border-r border-border bg-sidebar transition-all duration-200 lg:flex',
          collapsed ? 'w-[72px]' : 'w-64',
        )}
      >
        <div className="flex h-14 items-center justify-between border-b border-border px-3.5">
          <Link href="/overview" className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-accent/15 text-accent ring-1 ring-accent/40">
              <Shield className="h-4 w-4" />
            </div>
            {!collapsed && (
              <div>
                <span className="block text-sm font-bold tracking-tight text-ink">SentinelX</span>
                <span className="block text-[10px] uppercase tracking-widest text-muted">Autonomous SOC</span>
              </div>
            )}
          </Link>
          <button
            type="button"
            aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            onClick={() => setCollapsed((v) => !v)}
            className="rounded-md p-1.5 text-muted hover:bg-surface hover:text-ink"
          >
            {collapsed ? <PanelLeftOpen className="h-4 w-4" /> : <PanelLeftClose className="h-4 w-4" />}
          </button>
        </div>

        <nav aria-label="Primary SOC navigation" className="flex-1 space-y-0.5 overflow-y-auto px-2 py-3">
          {NAV_ITEMS.map((item) => {
            const active = pathname.startsWith(item.href);
            const Icon = item.icon;
            return (
              <Link
                key={item.href}
                href={item.href}
                title={collapsed ? item.label : undefined}
                className={cn(
                  'flex items-center gap-2.5 rounded-lg px-2.5 py-2 text-[13px] font-medium transition-colors',
                  active
                    ? 'bg-accent/15 text-accent ring-1 ring-accent/30'
                    : 'text-muted hover:bg-surface/70 hover:text-ink',
                )}
              >
                <Icon className="h-4 w-4 shrink-0" />
                {!collapsed && <span className="truncate">{item.label}</span>}
              </Link>
            );
          })}
        </nav>

        {!collapsed && (
          <div className="border-t border-border p-3 text-[11px] text-muted">
            <div className="font-medium text-ink">{user.organization_name}</div>
            <div className="mt-0.5 capitalize">{user.role.replace(/_/g, ' ')}</div>
          </div>
        )}
      </aside>

      {/* Mobile Drawer Sidebar */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div className="fixed inset-0 bg-black/70" onClick={() => setMobileOpen(false)} />
          <aside className="relative z-10 flex w-64 flex-col border-r border-border bg-sidebar p-3">
            <div className="mb-3 flex items-center justify-between">
              <span className="text-sm font-bold text-ink">SentinelX SOC</span>
              <button type="button" onClick={() => setMobileOpen(false)} aria-label="Close navigation">
                <X className="h-4 w-4 text-muted" />
              </button>
            </div>
            <nav className="flex-1 space-y-1 overflow-y-auto">
              {NAV_ITEMS.map((item) => {
                const Icon = item.icon;
                const active = pathname.startsWith(item.href);
                return (
                  <Link
                    key={item.href}
                    href={item.href}
                    onClick={() => setMobileOpen(false)}
                    className={cn(
                      'flex items-center gap-2.5 rounded-lg px-2.5 py-2 text-xs font-medium',
                      active ? 'bg-accent/15 text-accent' : 'text-muted hover:bg-surface hover:text-ink',
                    )}
                  >
                    <Icon className="h-4 w-4" />
                    <span>{item.label}</span>
                  </Link>
                );
              })}
            </nav>
          </aside>
        </div>
      )}

      {/* Main Content Column */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex h-14 items-center justify-between gap-3 border-b border-border bg-sidebar/90 px-4 backdrop-blur-md lg:px-6">
          <div className="flex items-center gap-3">
            <button type="button" aria-label="Open menu" onClick={() => setMobileOpen(true)} className="rounded-md p-1.5 text-muted hover:bg-surface lg:hidden">
              <Menu className="h-5 w-5" />
            </button>
            <nav aria-label="Breadcrumb" className="flex items-center gap-1.5 text-xs">
              <span className="text-muted">SentinelX</span>
              <ChevronRight className="h-3.5 w-3.5 text-muted" />
              <span className="font-semibold text-ink">{currentNav.label}</span>
            </nav>
            {dashData?.demo_mode && (
              <span className="hidden rounded border border-warning/40 bg-warning/10 px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider text-warning sm:inline-block">
                DEMO DATA
              </span>
            )}
          </div>

          <div className="flex items-center gap-2">
            {/* Global Search / Command Palette Trigger */}
            <button
              type="button"
              onClick={() => setCmdOpen(true)}
              className="hidden items-center gap-2 rounded-lg border border-border bg-card px-3 py-1.5 text-xs text-muted hover:border-accent/50 hover:text-ink md:flex"
            >
              <Search className="h-3.5 w-3.5" />
              <span>Search or jump…</span>
              <kbd className="rounded bg-surface px-1.5 py-0.5 font-mono text-[10px]">⌘K</kbd>
            </button>

            {/* Time Window Filter */}
            <select
              aria-label="Global time window"
              value={timeRangeHours}
              onChange={(e) => setTimeRangeHours(Number(e.target.value))}
              className="rounded-lg border border-border bg-card px-2.5 py-1.5 text-xs text-ink focus:border-accent focus:outline-none"
            >
              <option value={1}>Last 1h</option>
              <option value={24}>Last 24h</option>
              <option value={168}>Last 7d</option>
              <option value={720}>Last 30d</option>
            </select>

            {/* Notifications */}
            <div className="relative">
              <button
                type="button"
                aria-label="Notifications"
                onClick={() => setNotifOpen((v) => !v)}
                className="relative rounded-lg border border-border bg-card p-1.5 text-muted hover:text-ink"
              >
                <Bell className="h-4 w-4" />
                {unreadCount > 0 && (
                  <span className="absolute -right-1 -top-1 flex h-4 min-w-4 items-center justify-center rounded-full bg-critical px-1 text-[10px] font-bold text-white">
                    {unreadCount}
                  </span>
                )}
              </button>
              {notifOpen && (
                <div className="absolute right-0 mt-2 w-80 rounded-xl border border-border bg-card p-3 shadow-2xl">
                  <div className="mb-2 flex items-center justify-between text-xs font-semibold text-ink">
                    <span>Notifications</span>
                    <span className="text-muted">{unreadCount} unread</span>
                  </div>
                  <div className="max-h-72 space-y-2 overflow-y-auto">
                    {notifications.length === 0 ? (
                      <p className="py-4 text-center text-xs text-muted">No notifications</p>
                    ) : (
                      notifications.map((n) => (
                        <button
                          key={n.id}
                          type="button"
                          onClick={async () => {
                            await apiFetch(`/notifications/${n.id}/read`, { method: 'POST' });
                            void refetchNotifs();
                            setNotifOpen(false);
                            router.push(n.link_path || '/incidents');
                          }}
                          className={cn(
                            'w-full rounded-lg border p-2 text-left text-xs transition-colors',
                            n.is_read ? 'border-border bg-sidebar/60 text-muted' : 'border-accent/40 bg-surface text-ink',
                          )}
                        >
                          <div className="font-semibold">{n.title}</div>
                          <div className="mt-0.5 line-clamp-2 text-[11px] text-muted">{n.message}</div>
                        </button>
                      ))
                    )}
                  </div>
                </div>
              )}
            </div>

            {/* Profile & Logout */}
            <div className="flex items-center gap-2 rounded-lg border border-border bg-card px-2.5 py-1">
              <div className="hidden text-right sm:block">
                <div className="text-xs font-semibold text-ink">{user.full_name}</div>
                <div className="text-[10px] text-muted">{user.email}</div>
              </div>
              <button
                type="button"
                aria-label="Sign out"
                onClick={() => setLogoutConfirm(true)}
                className="rounded p-1 text-muted hover:bg-surface hover:text-critical"
              >
                <LogOut className="h-4 w-4" />
              </button>
            </div>
          </div>
        </header>

        <main className="mx-auto w-full max-w-[1600px] flex-1 p-4 lg:p-6">{children}</main>
      </div>

      {/* Command Palette */}
      {cmdOpen && (
        <div className="fixed inset-0 z-50 flex items-start justify-center bg-black/70 pt-24 backdrop-blur-xs" onClick={() => setCmdOpen(false)}>
          <div className="w-full max-w-lg rounded-xl border border-border bg-card p-3 shadow-2xl" onClick={(e) => e.stopPropagation()}>
            <div className="flex items-center gap-2 border-b border-border px-2 pb-2.5">
              <Search className="h-4 w-4 text-accent" />
              <input
                autoFocus
                value={cmdQuery}
                onChange={(e) => setCmdQuery(e.target.value)}
                placeholder="Type a module name to navigate (e.g. Attack Graph, ML Models)…"
                className="w-full bg-transparent text-sm text-ink placeholder:text-muted focus:outline-none"
              />
            </div>
            <div className="mt-2 max-h-80 space-y-1 overflow-y-auto">
              {filteredNav.map((item) => {
                const Icon = item.icon;
                return (
                  <button
                    key={item.href}
                    type="button"
                    onClick={() => {
                      router.push(item.href);
                      setCmdOpen(false);
                      setCmdQuery('');
                    }}
                    className="flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-left text-xs text-ink hover:bg-surface"
                  >
                    <Icon className="h-4 w-4 text-accent" />
                    <span>{item.label}</span>
                    <span className="ml-auto font-mono text-[10px] text-muted">{item.href}</span>
                  </button>
                );
              })}
            </div>
          </div>
        </div>
      )}

      <ConfirmDialog
        open={logoutConfirm}
        title="Sign out of SentinelX?"
        description="Your active session and refresh cookie will be revoked."
        confirmLabel="Sign out"
        onCancel={() => setLogoutConfirm(false)}
        onConfirm={async () => {
          setLogoutConfirm(false);
          await logout();
          router.replace('/login');
        }}
      />
    </div>
  );
}
