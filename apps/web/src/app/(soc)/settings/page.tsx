'use client';

import { useEffect, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Save } from 'lucide-react';
import { apiFetch } from '@/lib/api';
import { Button, Card, ErrorState, PageSkeleton } from '@/components/ui';

export default function SettingsPage() {
  const [retention, setRetention] = useState(90);
  const [demoMode, setDemoMode] = useState(true);
  const [llmProvider, setLlmProvider] = useState('deterministic');
  const [msg, setMsg] = useState<string | null>(null);

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['org-settings'],
    queryFn: () => apiFetch<{ organization_name: string; retention_days: number; demo_mode: boolean; llm_provider: string; risk_weights: Record<string, number> }>('/settings'),
  });

  useEffect(() => {
    if (data) {
      setRetention(data.retention_days);
      setDemoMode(data.demo_mode);
      setLlmProvider(data.llm_provider);
    }
  }, [data]);

  const saveSettings = async () => {
    try {
      await apiFetch('/settings', {
        method: 'PATCH',
        body: JSON.stringify({ retention_days: Number(retention), demo_mode: demoMode, llm_provider: llmProvider }),
      });
      setMsg('Organization SOC settings saved cleanly.');
      void refetch();
    } catch (e) {
      setMsg(e instanceof Error ? e.message : 'Only Org Admin / Super Admin may update settings');
    }
  };

  if (isLoading) return <PageSkeleton />;
  if (error) return <ErrorState message={error instanceof Error ? error.message : 'Unable to load settings'} />;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-ink">Organization & Security Settings</h1>
        <p className="text-xs text-muted">Data retention policy, demo label toggle, and AI investigation provider mode</p>
      </div>
      {msg && <div className="rounded-lg border border-accent/40 bg-accent/10 px-3 py-2 text-xs text-accent">{msg}</div>}
      <Card title={data?.organization_name || 'Organization Configuration'}>
        <div className="grid max-w-xl gap-4 text-xs">
          <div>
            <label className="mb-1 block text-muted">Security Telemetry Retention (days)</label>
            <input type="number" min={7} max={3650} value={retention} onChange={(e) => setRetention(Number(e.target.value))} className="w-full rounded-lg border border-border bg-sidebar px-3 py-2 text-ink" />
          </div>
          <div>
            <label className="mb-1 block text-muted">AI Copilot Provider Mode</label>
            <select value={llmProvider} onChange={(e) => setLlmProvider(e.target.value)} className="w-full rounded-lg border border-border bg-sidebar px-3 py-2 text-ink">
              <option value="deterministic">Deterministic Grounded Fallback (No API key required)</option>
              <option value="ollama">Local Ollama (Private)</option>
              <option value="openai">OpenAI (Requires server key)</option>
              <option value="anthropic">Anthropic (Requires server key)</option>
            </select>
          </div>
          <label className="flex items-center gap-2 text-ink">
            <input type="checkbox" checked={demoMode} onChange={(e) => setDemoMode(e.target.checked)} />
            Show explicit DEMO DATA label for synthetic telemetry
          </label>
          <div>
            <Button variant="primary" size="sm" onClick={() => void saveSettings()}><Save className="h-3.5 w-3.5" /> Save Settings</Button>
          </div>
        </div>
      </Card>
    </div>
  );
}
