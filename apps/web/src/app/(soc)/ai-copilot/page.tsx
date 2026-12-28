'use client';

import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Bot, Send } from 'lucide-react';
import { apiFetch } from '@/lib/api';
import type { IncidentItem } from '@/lib/types';
import { Button, Card, EpistemicBadge, PageSkeleton, StatusBadge } from '@/components/ui';

interface InvestigationRec {
  id: string;
  incident_id: string;
  provider: string;
  model_name: string;
  prompt_version: string;
  epistemic_level: string;
  summary_text: string;
  hypothesis_text: string;
  missing_evidence: string[];
  checklist: string[];
  recommended_actions: string[];
  messages: { role: string; content: string; epistemic_level: string; citations?: string[]; injection_guard_triggered?: boolean }[];
  evidence_references: { id: string; evidence_code: string; source_table: string; source_id: string; excerpt: string; epistemic_level: string }[];
  metadata: Record<string, unknown>;
}

export default function AiCopilotPage() {
  const [selectedIncidentId, setSelectedIncidentId] = useState('');
  const [question, setQuestion] = useState('');
  const [busy, setBusy] = useState(false);

  const { data: incidents } = useQuery({
    queryKey: ['copilot-incidents'],
    queryFn: () => apiFetch<{ items: IncidentItem[] }>('/incidents'),
  });

  const { data: invList, isLoading, refetch } = useQuery({
    queryKey: ['copilot-investigations'],
    queryFn: () => apiFetch<{ items: InvestigationRec[] }>('/investigations'),
  });

  const activeInv = invList?.items?.[0] || null;
  const targetInc = selectedIncidentId || incidents?.items?.[0]?.id || '';

  const startNewInvestigation = async () => {
    if (!targetInc) return;
    setBusy(true);
    try {
      await apiFetch('/investigations', { method: 'POST', body: JSON.stringify({ incident_id: targetInc }) });
      await refetch();
    } finally {
      setBusy(false);
    }
  };

  const askQuestion = async () => {
    if (!activeInv || !question.trim()) return;
    setBusy(true);
    try {
      await apiFetch(`/investigations/${activeInv.id}/ask`, {
        method: 'POST',
        body: JSON.stringify({ question: question.trim() }),
      });
      setQuestion('');
      await refetch();
    } finally {
      setBusy(false);
    }
  };

  if (isLoading) return <PageSkeleton />;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold text-ink">Evidence-Grounded AI Investigation Copilot</h1>
          <p className="text-xs text-muted">Never fabricates telemetry · Treats raw logs as untrusted data · Separates Observed Facts from AI Hypotheses</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <select value={targetInc} onChange={(e) => setSelectedIncidentId(e.target.value)} className="rounded-lg border border-border bg-card px-3 py-1.5 text-xs text-ink">
            {(incidents?.items || []).map((i) => (
              <option key={i.id} value={i.id}>{i.title}</option>
            ))}
          </select>
          <Button variant="primary" size="sm" disabled={busy} onClick={() => void startNewInvestigation()}>
            <Bot className="h-3.5 w-3.5" /> Run Grounded Analysis
          </Button>
        </div>
      </div>

      {activeInv && (
        <div className="grid gap-4 lg:grid-cols-3">
          <div className="space-y-4 lg:col-span-2">
            <Card
              title="Structured Epistemic Analysis"
              subtitle={`Provider: ${activeInv.provider} (${activeInv.model_name}) · Prompt ${activeInv.prompt_version}`}
              action={<StatusBadge status={activeInv.metadata?.fallback_active ? 'staging' : 'configured'} />}
            >
              <div className="space-y-3 text-xs">
                <div className="rounded-lg border border-accent/30 bg-accent/5 p-3">
                  <div className="mb-1"><EpistemicBadge level="observed_fact" /></div>
                  <p className="text-ink/90">{activeInv.summary_text}</p>
                </div>
                <div className="rounded-lg border border-warning/35 bg-warning/5 p-3">
                  <div className="mb-1"><EpistemicBadge level="ai_hypothesis" /></div>
                  <p className="text-ink/90">{activeInv.hypothesis_text}</p>
                </div>
                <div>
                  <h4 className="mb-1 font-semibold text-ink">Safe Recommended Actions (Dry-Run / Approval-Gated)</h4>
                  <ul className="list-disc space-y-1 pl-5 text-muted">
                    {activeInv.recommended_actions.map((a) => <li key={a}>{a}</li>)}
                  </ul>
                </div>
              </div>
            </Card>

            <Card title="Analyst Q&A Session (RAG Grounded)">
              <div className="mb-4 max-h-80 space-y-2.5 overflow-y-auto text-xs">
                {activeInv.messages.map((m, idx) => (
                  <div key={idx} className={`rounded-lg border p-3 ${m.role === 'analyst' ? 'border-accent/40 bg-surface' : 'border-warning/30 bg-sidebar/80'}`}>
                    <div className="mb-1 flex items-center justify-between">
                      <span className="font-semibold uppercase text-ink">{m.role}</span>
                      <EpistemicBadge level={m.epistemic_level} />
                    </div>
                    <p className="whitespace-pre-wrap text-ink/90">{m.content}</p>
                    {m.citations && m.citations.length > 0 && (
                      <div className="mt-2 font-mono text-[10px] text-accent">Citations: {m.citations.join(', ')}</div>
                    )}
                  </div>
                ))}
              </div>
              <div className="flex gap-2">
                <input
                  value={question}
                  onChange={(e) => setQuestion(e.target.value)}
                  onKeyDown={(e) => { if (e.key === 'Enter') void askQuestion(); }}
                  placeholder="Ask about linked IPs, missing logs, or containment steps…"
                  className="flex-1 rounded-lg border border-border bg-sidebar px-3 py-2 text-xs text-ink"
                />
                <Button variant="primary" size="sm" disabled={busy || !question.trim()} onClick={() => void askQuestion()}>
                  <Send className="h-3.5 w-3.5" /> Ask
                </Button>
              </div>
            </Card>
          </div>

          <Card title={`Cited Evidence Records (${activeInv.evidence_references.length})`} subtitle="Retrieved strictly within tenant boundary">
            <div className="space-y-2 text-xs">
              {activeInv.evidence_references.map((ev) => (
                <div key={ev.id} className="rounded-lg border border-border bg-sidebar/70 p-2.5">
                  <div className="flex items-center justify-between">
                    <span className="font-mono font-bold text-accent">{ev.evidence_code}</span>
                    <EpistemicBadge level={ev.epistemic_level} />
                  </div>
                  <div className="mt-1 font-mono text-[10px] text-muted">{ev.source_table}:{ev.source_id.slice(0, 8)}</div>
                  <p className="mt-1 break-words text-[11px] text-ink/85">{ev.excerpt}</p>
                </div>
              ))}
            </div>
          </Card>
        </div>
      )}
    </div>
  );
}
