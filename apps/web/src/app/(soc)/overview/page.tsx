'use client';

import { useMemo, useState } from 'react';
import Link from 'next/link';
import { useQuery } from '@tanstack/react-query';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { Activity, AlertOctagon, BrainCircuit, Clock, Cpu, Globe, Server, ShieldAlert } from 'lucide-react';
import { apiFetch } from '@/lib/api';
import { useAuth } from '@/lib/auth';
import type { DashboardSummary } from '@/lib/types';
import { Card, EmptyState, EpistemicBadge, ErrorState, PageSkeleton, SeverityBadge, StatCard, StatusBadge } from '@/components/ui';

const SEV_COLORS: Record<string, string> = {
  critical: '#EF4444',
  high: '#F97316',
  medium: '#F59E0B',
  low: '#38BDF8',
  informational: '#64748B',
};

export default function OverviewPage() {
  const { timeRangeHours } = useAuth();
  const [sevFilter, setSevFilter] = useState('all');
  const [sortAsc, setSortAsc] = useState(false);

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['dashboard-summary', timeRangeHours],
    queryFn: () => apiFetch<DashboardSummary>(`/dashboard/summary?hours=${timeRangeHours}`),
    refetchInterval: 25_000,
  });

  const { data: trendData } = useQuery({
    queryKey: ['dashboard-trends'],
    queryFn: () => apiFetch<{ incident_trend: { date: string; incidents: number; critical: number; resolved: number }[] }>('/dashboard/trends?days=7'),
  });

  const incidents = useMemo(() => {
    const base = data?.recent_incidents || [];
    const filtered = sevFilter === 'all' ? base : base.filter((i) => i.severity === sevFilter);
    return [...filtered].sort((a, b) => (sortAsc ? a.risk_score - b.risk_score : b.risk_score - a.risk_score));
  }, [data, sevFilter, sortAsc]);

  if (isLoading) return <PageSkeleton />;
  if (error || !data) return <ErrorState message={error instanceof Error ? error.message : 'Unable to load dashboard'} onRetry={() => void refetch()} />;

  const k = data.kpis;
  const c = data.charts;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold tracking-tight text-ink">SOC Operations Overview</h1>
          <p className="text-xs text-muted">
            Window: Last {data.window_hours}h · Distinguishes Observed Facts, ML Predictions, AI Hypotheses & Analyst Conclusions
          </p>
        </div>
        {data.demo_notice && (
          <div className="rounded-lg border border-warning/40 bg-warning/10 px-3 py-1.5 text-xs font-medium text-warning">
            {data.demo_notice}
          </div>
        )}
      </div>

      {/* KPI Cards */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-5">
        <StatCard label="Total Events" value={k.total_events} hint={`${k.events_per_second} eps`} icon={<Activity className="h-4 w-4" />} tone="accent" />
        <StatCard label="Active Incidents" value={k.active_incidents} hint={`${k.critical_incidents} critical`} icon={<ShieldAlert className="h-4 w-4" />} tone={k.critical_incidents > 0 ? 'critical' : 'default'} />
        <StatCard label="High-Risk Assets" value={k.high_risk_assets} hint="Risk score >= 60" icon={<Server className="h-4 w-4" />} tone={k.high_risk_assets > 0 ? 'warning' : 'default'} />
        <StatCard
          label="Model F1 / ROC-AUC"
          value={k.detection_accuracy_f1 != null ? `${(Number(k.detection_accuracy_f1) * 100).toFixed(1)}%` : 'Unvalidated'}
          hint={`Health: ${k.model_health}${k.model_roc_auc ? ` · AUC ${k.model_roc_auc}` : ''}`}
          icon={<BrainCircuit className="h-4 w-4" />}
          tone="success"
        />
        <StatCard
          label="MTTD / MTTR"
          value={k.mttd_seconds != null ? `${k.mttd_seconds}s` : '—'}
          hint={`MTTR: ${k.mttr_seconds != null ? `${k.mttr_seconds}s` : 'Pending resolution'}`}
          icon={<Clock className="h-4 w-4" />}
        />
      </div>

      {/* Primary Charts Row */}
      <div className="grid gap-4 lg:grid-cols-3">
        <Card title="Event Volume Over Time" subtitle="Total vs Critical/High telemetry" className="lg:col-span-2">
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={c.event_volume}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E2D45" />
                <XAxis dataKey="bucket" stroke="#94A3B8" fontSize={11} />
                <YAxis stroke="#94A3B8" fontSize={11} />
                <Tooltip contentStyle={{ backgroundColor: '#111B2D', borderColor: '#1E2D45', fontSize: 12 }} />
                <Area type="monotone" dataKey="total" stroke="#38BDF8" fill="#38BDF8" fillOpacity={0.2} name="All Events" />
                <Area type="monotone" dataKey="critical_high" stroke="#EF4444" fill="#EF4444" fillOpacity={0.25} name="Critical/High" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </Card>

        <Card title="Severity Distribution" subtitle="Normalized event severity breakdown">
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie data={c.severity_distribution} dataKey="count" nameKey="severity" innerRadius={48} outerRadius={80} paddingAngle={2}>
                  {c.severity_distribution.map((entry) => (
                    <Cell key={entry.severity} fill={SEV_COLORS[entry.severity] || '#64748B'} />
                  ))}
                </Pie>
                <Tooltip contentStyle={{ backgroundColor: '#111B2D', borderColor: '#1E2D45', fontSize: 12 }} />
              </PieChart>
            </ResponsiveContainer>
          </div>
          <div className="mt-2 flex flex-wrap gap-2 text-[11px]">
            {c.severity_distribution.map((s) => (
              <span key={s.severity} className="inline-flex items-center gap-1.5 text-muted">
                <span className="h-2 w-2 rounded-full" style={{ backgroundColor: SEV_COLORS[s.severity] }} />
                {s.severity}: <strong className="text-ink">{s.count}</strong>
              </span>
            ))}
          </div>
        </Card>
      </div>

      {/* Secondary Analytics Row */}
      <div className="grid gap-4 lg:grid-cols-3">
        <Card title="Incident Trend (7d)" subtitle="Daily incident creation vs resolution">
          <div className="h-52">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={trendData?.incident_trend || []}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E2D45" />
                <XAxis dataKey="date" stroke="#94A3B8" fontSize={11} />
                <YAxis stroke="#94A3B8" fontSize={11} />
                <Tooltip contentStyle={{ backgroundColor: '#111B2D', borderColor: '#1E2D45', fontSize: 12 }} />
                <Bar dataKey="incidents" fill="#818CF8" radius={[4, 4, 0, 0]} name="Created" />
                <Bar dataKey="resolved" fill="#22C55E" radius={[4, 4, 0, 0]} name="Resolved" />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Card>

        <Card title="Top Affected Assets & Geolocation" subtitle="Observed asset risk & geo telemetry">
          <div className="space-y-2.5">
            {c.top_affected_assets.map((a) => (
              <div key={a.id} className="flex items-center justify-between rounded-lg border border-border bg-sidebar/60 px-3 py-2 text-xs">
                <div>
                  <span className="font-mono font-semibold text-ink">{a.hostname}</span>
                  <span className="ml-2 font-mono text-[11px] text-muted">{a.ip_address}</span>
                </div>
                <div className="flex items-center gap-2">
                  <SeverityBadge severity={a.criticality} />
                  <span className="font-mono font-bold text-ink">{a.risk_score}</span>
                </div>
              </div>
            ))}
            {c.geo_distribution.length > 0 && (
              <div className="pt-2 text-[11px] text-muted">
                <Globe className="mr-1 inline h-3.5 w-3.5 text-accent" />
                Geo Telemetry: {c.geo_distribution.map((g) => `${g.country} (${g.count})`).join(' · ')}
              </div>
            )}
          </div>
        </Card>

        <Card title="Detection Sources & ML Health" subtitle="Held-out model evaluations & rule hits">
          <div className="space-y-2.5 text-xs">
            {c.model_performance.map((m) => (
              <div key={m.name} className="rounded-lg border border-border bg-sidebar/60 p-2.5">
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-ink">{m.name}</span>
                  <StatusBadge status={m.status} />
                </div>
                <div className="mt-1 flex flex-wrap gap-3 font-mono text-[11px] text-muted">
                  <span>ROC-AUC: {String(m.metrics.roc_auc ?? 'n/a')}</span>
                  <span>Precision: {String(m.metrics.precision ?? 'n/a')}</span>
                  <span>Drift: {m.drift_status}</span>
                </div>
              </div>
            ))}
            {c.top_detection_rules.length > 0 && (
              <div className="pt-1 text-[11px] text-muted">
                <Cpu className="mr-1 inline h-3.5 w-3.5 text-indigoAccent" />
                Top Rule: {c.top_detection_rules[0].rule} ({c.top_detection_rules[0].hits} hits)
              </div>
            )}
          </div>
        </Card>
      </div>

      {/* Recent Incidents Table */}
      <Card
        title="Recent Security Incidents"
        subtitle="Sortable & filterable incidents with epistemic classification"
        action={
          <div className="flex items-center gap-2">
            <select
              aria-label="Filter incident severity"
              value={sevFilter}
              onChange={(e) => setSevFilter(e.target.value)}
              className="rounded-lg border border-border bg-sidebar px-2.5 py-1 text-xs text-ink"
            >
              <option value="all">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
            <button
              type="button"
              onClick={() => setSortAsc((v) => !v)}
              className="rounded-lg border border-border bg-sidebar px-2.5 py-1 text-xs text-muted hover:text-ink"
            >
              Risk {sortAsc ? '↑' : '↓'}
            </button>
          </div>
        }
      >
        {incidents.length === 0 ? (
          <EmptyState title="No incidents match filter" description="Adjust severity filters or ingest security events." />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-border text-[11px] uppercase text-muted">
                  <th className="pb-2.5 pr-4">Incident</th>
                  <th className="pb-2.5 pr-4">Severity</th>
                  <th className="pb-2.5 pr-4">Status</th>
                  <th className="pb-2.5 pr-4">Risk Score</th>
                  <th className="pb-2.5 pr-4">Confidence</th>
                  <th className="pb-2.5 pr-4">Epistemic Level</th>
                  <th className="pb-2.5">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/70">
                {incidents.map((inc) => (
                  <tr key={inc.id} className="hover:bg-surface/40">
                    <td className="py-3 pr-4">
                      <div className="font-medium text-ink">{inc.title}</div>
                      <div className="text-[11px] text-muted">{inc.detection_source}</div>
                    </td>
                    <td className="py-3 pr-4"><SeverityBadge severity={inc.severity} /></td>
                    <td className="py-3 pr-4"><StatusBadge status={inc.status} /></td>
                    <td className="py-3 pr-4 font-mono font-bold text-ink">{inc.risk_score}</td>
                    <td className="py-3 pr-4 font-mono text-muted">{(inc.confidence * 100).toFixed(0)}%</td>
                    <td className="py-3 pr-4"><EpistemicBadge level={inc.epistemic_level} /></td>
                    <td className="py-3">
                      <div className="flex items-center gap-2">
                        <Link href={`/incidents?id=${inc.id}`} className="text-accent hover:underline">Triage</Link>
                        <Link href={`/attack-graph?incident=${inc.id}`} className="text-indigoAccent hover:underline">Graph</Link>
                        <Link href={`/ai-copilot?incident=${inc.id}`} className="text-warning hover:underline">Copilot</Link>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
}
