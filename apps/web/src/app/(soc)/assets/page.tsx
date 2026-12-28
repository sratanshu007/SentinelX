'use client';

import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Plus } from 'lucide-react';
import { apiFetch } from '@/lib/api';
import { Button, Card, PageSkeleton, SeverityBadge, StatusBadge } from '@/components/ui';

export default function AssetsPage() {
  const [hostname, setHostname] = useState('');
  const [ip, setIp] = useState('');
  const [crit, setCrit] = useState<'critical' | 'high' | 'medium' | 'low'>('high');

  const { data, isLoading, refetch } = useQuery({
    queryKey: ['assets-list'],
    queryFn: () => apiFetch<{ items: { id: string; hostname: string; ip_address: string; operating_system: string; asset_type: string; business_owner: string; environment: string; criticality: string; monitoring_status: string; risk_score: number; last_seen_at: string; is_synthetic: boolean }[] }>('/assets'),
  });

  const addAsset = async () => {
    if (!hostname.trim() || !ip.trim()) return;
    await apiFetch('/assets', {
      method: 'POST',
      body: JSON.stringify({ hostname: hostname.trim(), ip_address: ip.trim(), criticality: crit }),
    });
    setHostname('');
    setIp('');
    void refetch();
  };

  if (isLoading) return <PageSkeleton />;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-ink">Assets & Endpoint Inventory</h1>
        <p className="text-xs text-muted">Monitored infrastructure hosts, criticality tiers, and dynamic telemetry risk scores</p>
      </div>

      <div className="grid gap-4 lg:grid-cols-4">
        <Card title="Monitored Assets" className="lg:col-span-3">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-border text-[11px] uppercase text-muted">
                  <th className="pb-2 pr-3">Hostname</th>
                  <th className="pb-2 pr-3">IP Address</th>
                  <th className="pb-2 pr-3">OS / Type</th>
                  <th className="pb-2 pr-3">Owner / Env</th>
                  <th className="pb-2 pr-3">Criticality</th>
                  <th className="pb-2 pr-3">Status</th>
                  <th className="pb-2">Risk</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/60">
                {(data?.items || []).map((a) => (
                  <tr key={a.id}>
                    <td className="py-2.5 pr-3 font-mono font-semibold text-ink">{a.hostname}</td>
                    <td className="py-2.5 pr-3 font-mono text-muted">{a.ip_address}</td>
                    <td className="py-2.5 pr-3 text-muted">{a.operating_system} ({a.asset_type})</td>
                    <td className="py-2.5 pr-3 text-muted">{a.business_owner} · {a.environment}</td>
                    <td className="py-2.5 pr-3"><SeverityBadge severity={a.criticality} /></td>
                    <td className="py-2.5 pr-3"><StatusBadge status={a.monitoring_status === 'active' ? 'configured' : a.monitoring_status} /></td>
                    <td className="py-2.5 font-mono font-bold text-ink">{a.risk_score}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>

        <Card title="Register Asset">
          <div className="space-y-3 text-xs">
            <input value={hostname} onChange={(e) => setHostname(e.target.value)} placeholder="k8s-worker-04" className="w-full rounded-lg border border-border bg-sidebar px-3 py-1.5 text-ink" />
            <input value={ip} onChange={(e) => setIp(e.target.value)} placeholder="10.20.12.84" className="w-full rounded-lg border border-border bg-sidebar px-3 py-1.5 text-ink" />
            <select value={crit} onChange={(e) => setCrit(e.target.value as typeof crit)} className="w-full rounded-lg border border-border bg-sidebar px-3 py-1.5 text-ink">
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
            <Button variant="primary" size="sm" onClick={() => void addAsset()}><Plus className="h-3.5 w-3.5" /> Add Asset</Button>
          </div>
        </Card>
      </div>
    </div>
  );
}
