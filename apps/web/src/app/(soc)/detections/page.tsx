'use client';

import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Plus } from 'lucide-react';
import { apiFetch } from '@/lib/api';
import { Button, Card, EpistemicBadge, PageSkeleton, SeverityBadge, StatusBadge } from '@/components/ui';

export default function ThreatDetectionPage() {
  const [name, setName] = useState('');
  const [ruleKey, setRuleKey] = useState('');
  const [port, setPort] = useState('4444');
  const [feedback, setFeedback] = useState<string | null>(null);

  const { data: detData, isLoading } = useQuery({
    queryKey: ['detections-list'],
    queryFn: () => apiFetch<{ items: { id: string; source_type: string; epistemic_level: string; title: string; severity: string; confidence: number; risk_score: number; risk_category: string; scoring_version: string; explanation_json: Record<string, unknown> }[] }>('/detections'),
  });
  const { data: rulesData, refetch: refetchRules } = useQuery({
    queryKey: ['detection-rules'],
    queryFn: () => apiFetch<{ items: { id: string; rule_key: string; name: string; category: string; severity: string; confidence: number; version: number; enabled: boolean; mitre_tactic?: string }[] }>('/detections/rules'),
  });

  const handleCreateRule = async () => {
    if (!name.trim() || !ruleKey.trim()) return;
    const res = await apiFetch<{ rule_key: string; version: number }>('/detections/rules', {
      method: 'POST',
      body: JSON.stringify({
        rule_key: ruleKey.trim(),
        name: name.trim(),
        category: 'lateral_movement',
        severity: 'high',
        confidence: 0.85,
        condition_json: { suspicious_ports: [Number(port) || 4444] },
      }),
    });
    setFeedback(`Created ${res.rule_key} v${res.version}`);
    setName('');
    setRuleKey('');
    void refetchRules();
  };

  const toggleRule = async (id: string, enabled: boolean) => {
    await apiFetch(`/detections/rules/${id}`, {
      method: 'PATCH',
      body: JSON.stringify({ enabled: !enabled }),
    });
    void refetchRules();
  };

  if (isLoading) return <PageSkeleton />;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-ink">Threat Detection Engine & Explainable Risk Scoring</h1>
        <p className="text-xs text-muted">Versioned deterministic rules + ML anomaly detections with separated Confidence vs Severity</p>
      </div>

      <Card title="Recent Persisted Detections">
        <div className="space-y-3">
          {(detData?.items || []).map((d) => (
            <div key={d.id} className="rounded-lg border border-border bg-sidebar/70 p-3.5 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <SeverityBadge severity={d.severity} />
                  <EpistemicBadge level={d.epistemic_level} />
                  <span className="font-semibold text-ink">{d.title}</span>
                </div>
                <div className="font-mono text-muted">
                  Risk <strong className="text-ink">{d.risk_score}/100</strong> · Conf <strong className="text-accent">{(d.confidence * 100).toFixed(0)}%</strong> · {d.scoring_version}
                </div>
              </div>
              <p className="mt-1.5 text-[11px] text-muted">{String(d.explanation_json?.explanation || d.explanation_json?.matched_reason || '')}</p>
            </div>
          ))}
        </div>
      </Card>

      <div className="grid gap-4 lg:grid-cols-3">
        <Card title="Versioned Detection Rules" className="lg:col-span-2">
          <div className="space-y-2 text-xs">
            {(rulesData?.items || []).map((r) => (
              <div key={r.id} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-sidebar/60 p-3">
                <div>
                  <div className="font-semibold text-ink">{r.name} <span className="font-mono text-[11px] text-muted">v{r.version}</span></div>
                  <div className="text-[11px] text-muted">{r.category} · {r.mitre_tactic || 'Custom'} · Key: {r.rule_key}</div>
                </div>
                <div className="flex items-center gap-2">
                  <SeverityBadge severity={r.severity} />
                  <StatusBadge status={r.enabled ? 'configured' : 'disabled'} />
                  <Button size="sm" onClick={() => void toggleRule(r.id, r.enabled)}>{r.enabled ? 'Disable' : 'Enable'}</Button>
                </div>
              </div>
            ))}
          </div>
        </Card>

        <Card title="Add / Version Rule">
          <div className="space-y-3 text-xs">
            <div>
              <label className="mb-1 block text-muted">Rule Key</label>
              <input value={ruleKey} onChange={(e) => setRuleKey(e.target.value)} placeholder="rule_custom_port" className="w-full rounded-lg border border-border bg-sidebar px-3 py-1.5 text-ink" />
            </div>
            <div>
              <label className="mb-1 block text-muted">Display Name</label>
              <input value={name} onChange={(e) => setName(e.target.value)} placeholder="Flag Reverse Shell Port" className="w-full rounded-lg border border-border bg-sidebar px-3 py-1.5 text-ink" />
            </div>
            <div>
              <label className="mb-1 block text-muted">Monitored Destination Port</label>
              <input value={port} onChange={(e) => setPort(e.target.value)} className="w-full rounded-lg border border-border bg-sidebar px-3 py-1.5 text-ink" />
            </div>
            <Button variant="primary" size="sm" onClick={() => void handleCreateRule()}>
              <Plus className="h-3.5 w-3.5" /> Save New Rule Version
            </Button>
            {feedback && <p className="text-accent">{feedback}</p>}
          </div>
        </Card>
      </div>
    </div>
  );
}
