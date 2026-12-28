'use client';

import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { apiFetch } from '@/lib/api';
import { Card, PageSkeleton, StatusBadge } from '@/components/ui';

export default function AuditLogsPage() {
  const [search, setSearch] = useState('');
  const { data, isLoading } = useQuery({
    queryKey: ['audit-logs'],
    queryFn: () => apiFetch<{ items: { id: string; actor_email: string; action: string; resource_type: string; resource_id?: string; outcome: string; ip_address?: string; details: Record<string, unknown>; created_at: string }[] }>('/admin/audit-logs'),
  });

  if (isLoading) return <PageSkeleton />;

  const items = (data?.items || []).filter((a) => !search.trim() || JSON.stringify(a).toLowerCase().includes(search.toLowerCase()));

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-bold text-ink">Security Audit Trail</h1>
        <p className="text-xs text-muted">Immutable action history for authentication, RBAC changes, rules, AI copilot, reports, and approvals</p>
      </div>
      <Card>
        <input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Filter audit actions, actors, or outcomes…" className="mb-4 w-full max-w-md rounded-lg border border-border bg-sidebar px-3 py-1.5 text-xs text-ink" />
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-border text-[11px] uppercase text-muted">
                <th className="pb-2 pr-3">Timestamp</th>
                <th className="pb-2 pr-3">Actor</th>
                <th className="pb-2 pr-3">Action</th>
                <th className="pb-2 pr-3">Resource</th>
                <th className="pb-2 pr-3">Outcome</th>
                <th className="pb-2">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border/60 font-mono">
              {items.map((a) => (
                <tr key={a.id}>
                  <td className="py-2 pr-3 text-[11px] text-muted">{new Date(a.created_at).toLocaleString()}</td>
                  <td className="py-2 pr-3 text-ink">{a.actor_email}</td>
                  <td className="py-2 pr-3 text-accent">{a.action}</td>
                  <td className="py-2 pr-3 text-muted">{a.resource_type}</td>
                  <td className="py-2 pr-3"><StatusBadge status={a.outcome === 'success' ? 'configured' : 'failed'} /></td>
                  <td className="py-2 truncate max-w-xs text-[11px] text-muted">{JSON.stringify(a.details)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}
