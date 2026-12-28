'use client';

import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Plus } from 'lucide-react';
import { apiFetch } from '@/lib/api';
import { Button, Card, PageSkeleton, StatusBadge } from '@/components/ui';

export default function ThreatIntelPage() {
  const [indicator, setIndicator] = useState('');
  const [iocType, setIocType] = useState<'ipv4' | 'domain' | 'url' | 'file_hash' | 'hostname'>('ipv4');
  const [reputation, setReputation] = useState<'malicious' | 'suspicious' | 'benign'>('malicious');
  const [notes, setNotes] = useState('');

  const { data, isLoading, refetch } = useQuery({
    queryKey: ['threat-intel'],
    queryFn: () =>
      apiFetch<{
        indicators: { id: string; indicator: string; ioc_type: string; source_name: string; reputation: string; confidence: number; last_seen_at: string; analyst_notes: string }[];
        sources: { name: string; provider_type: string; enabled: boolean; configured: boolean; rate_limit_per_min: number }[];
      }>('/threat-intel'),
  });

  const addIoc = async () => {
    if (!indicator.trim()) return;
    await apiFetch('/threat-intel/indicators', {
      method: 'POST',
      body: JSON.stringify({ indicator: indicator.trim(), ioc_type: iocType, reputation, confidence: 0.9, analyst_notes: notes }),
    });
    setIndicator('');
    setNotes('');
    void refetch();
  };

  if (isLoading) return <PageSkeleton />;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-ink">Threat Intelligence & IOC Management</h1>
        <p className="text-xs text-muted">Provider integrations stay disabled until configured in environment secrets; API keys are never exposed to the browser</p>
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <Card title="Stored Indicators of Compromise" className="lg:col-span-2">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-border text-[11px] uppercase text-muted">
                  <th className="pb-2 pr-3">Indicator</th>
                  <th className="pb-2 pr-3">Type</th>
                  <th className="pb-2 pr-3">Reputation</th>
                  <th className="pb-2 pr-3">Confidence</th>
                  <th className="pb-2">Source</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/60">
                {(data?.indicators || []).map((i) => (
                  <tr key={i.id}>
                    <td className="py-2.5 pr-3 font-mono font-semibold text-ink">{i.indicator}</td>
                    <td className="py-2.5 pr-3 uppercase text-muted">{i.ioc_type}</td>
                    <td className="py-2.5 pr-3"><StatusBadge status={i.reputation === 'malicious' ? 'failed' : i.reputation === 'suspicious' ? 'pending' : 'configured'} /></td>
                    <td className="py-2.5 pr-3 font-mono text-ink">{(i.confidence * 100).toFixed(0)}%</td>
                    <td className="py-2.5 text-muted">{i.source_name}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>

        <Card title="Add Indicator">
          <div className="space-y-3 text-xs">
            <input value={indicator} onChange={(e) => setIndicator(e.target.value)} placeholder="198.51.100.42 or evil.example" className="w-full rounded-lg border border-border bg-sidebar px-3 py-1.5 text-ink" />
            <div className="grid grid-cols-2 gap-2">
              <select value={iocType} onChange={(e) => setIocType(e.target.value as typeof iocType)} className="rounded-lg border border-border bg-sidebar px-2.5 py-1.5 text-ink">
                <option value="ipv4">IPv4</option>
                <option value="domain">Domain</option>
                <option value="url">URL</option>
                <option value="file_hash">File Hash</option>
                <option value="hostname">Hostname</option>
              </select>
              <select value={reputation} onChange={(e) => setReputation(e.target.value as typeof reputation)} className="rounded-lg border border-border bg-sidebar px-2.5 py-1.5 text-ink">
                <option value="malicious">Malicious</option>
                <option value="suspicious">Suspicious</option>
                <option value="benign">Benign</option>
              </select>
            </div>
            <input value={notes} onChange={(e) => setNotes(e.target.value)} placeholder="Analyst context / ticket ID" className="w-full rounded-lg border border-border bg-sidebar px-3 py-1.5 text-ink" />
            <Button variant="primary" size="sm" onClick={() => void addIoc()}><Plus className="h-3.5 w-3.5" /> Save IOC</Button>
          </div>
        </Card>
      </div>

      <Card title="External Threat Intel Feed Adapters">
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3 text-xs">
          {(data?.sources || []).map((s) => (
            <div key={s.name} className="rounded-lg border border-border bg-sidebar/70 p-3">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-ink">{s.name}</span>
                <StatusBadge status={s.configured ? 'configured' : 'unconfigured'} />
              </div>
              <div className="mt-1 text-[11px] text-muted">Rate limit: {s.rate_limit_per_min} req/min · Type: {s.provider_type}</div>
            </div>
          ))}
        </div>
      </Card>
    </div>
  );
}
