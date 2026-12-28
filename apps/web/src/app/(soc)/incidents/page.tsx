'use client';

import { useEffect, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { apiFetch } from '@/lib/api';
import type { IncidentItem, IncidentStatus } from '@/lib/types';
import { Button, Card, EpistemicBadge, PageSkeleton, SeverityBadge, StatusBadge } from '@/components/ui';

const WORKFLOW: IncidentStatus[] = ['new', 'triaged', 'investigating', 'containment_recommended', 'resolved', 'closed'];

export default function IncidentsPage() {
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [comment, setComment] = useState('');
  const [conclusion, setConclusion] = useState('');

  const { data, isLoading, refetch } = useQuery({
    queryKey: ['incidents-list'],
    queryFn: () => apiFetch<{ items: IncidentItem[] }>('/incidents'),
  });

  useEffect(() => {
    if (!selectedId && data?.items?.length) setSelectedId(data.items[0].id);
  }, [data, selectedId]);

  const { data: detail, refetch: refetchDetail } = useQuery({
    queryKey: ['incident-detail', selectedId],
    queryFn: () => apiFetch<IncidentItem>(`/incidents/${selectedId}`),
    enabled: !!selectedId,
  });

  const changeStatus = async (status: IncidentStatus) => {
    if (!selectedId) return;
    await apiFetch(`/incidents/${selectedId}`, { method: 'PATCH', body: JSON.stringify({ status }) });
    void refetch();
    void refetchDetail();
  };

  const submitConclusion = async () => {
    if (!selectedId || !conclusion.trim()) return;
    await apiFetch(`/incidents/${selectedId}`, { method: 'PATCH', body: JSON.stringify({ analyst_conclusion: conclusion.trim() }) });
    setConclusion('');
    void refetch();
    void refetchDetail();
  };

  const submitComment = async () => {
    if (!selectedId || !comment.trim()) return;
    await apiFetch(`/incidents/${selectedId}/comments`, { method: 'POST', body: JSON.stringify({ body: comment.trim() }) });
    setComment('');
    void refetchDetail();
  };

  if (isLoading) return <PageSkeleton />;

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-bold text-ink">Incident Management</h1>
        <p className="text-xs text-muted">Lifecycle: New → Triaged → Investigating → Containment Recommended → Resolved → Closed</p>
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <Card title="Incident Queue" className="lg:col-span-1">
          <div className="space-y-2">
            {(data?.items || []).map((inc) => (
              <button
                key={inc.id}
                type="button"
                onClick={() => setSelectedId(inc.id)}
                className={`w-full rounded-lg border p-3 text-left text-xs transition-colors ${
                  selectedId === inc.id ? 'border-accent bg-surface' : 'border-border bg-sidebar/60 hover:bg-surface/60'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <SeverityBadge severity={inc.severity} />
                  <StatusBadge status={inc.status} />
                </div>
                <div className="mt-1.5 font-semibold text-ink">{inc.title}</div>
                <div className="mt-1 flex items-center justify-between text-[11px] text-muted">
                  <span>Risk: {inc.risk_score}/100</span>
                  <EpistemicBadge level={inc.epistemic_level} />
                </div>
              </button>
            ))}
          </div>
        </Card>

        <Card title={detail?.title || 'Select an Incident'} className="lg:col-span-2">
          {detail && (
            <div className="space-y-5 text-xs">
              <div className="flex flex-wrap items-center gap-2">
                <SeverityBadge severity={detail.severity} />
                <StatusBadge status={detail.status} />
                <EpistemicBadge level={detail.epistemic_level} />
                <span className="font-mono text-muted">Risk {detail.risk_score}/100 · Conf {(detail.confidence * 100).toFixed(0)}%</span>
              </div>

              <p className="text-ink/90">{detail.description}</p>

              <div>
                <div className="mb-1.5 font-semibold text-muted">Transition Lifecycle Status</div>
                <div className="flex flex-wrap gap-1.5">
                  {WORKFLOW.map((st) => (
                    <Button key={st} size="sm" variant={detail.status === st ? 'primary' : 'secondary'} onClick={() => void changeStatus(st)}>
                      {st.replace(/_/g, ' ')}
                    </Button>
                  ))}
                </div>
              </div>

              <div className="rounded-lg border border-success/30 bg-success/5 p-3">
                <div className="font-semibold text-success">Analyst-Confirmed Conclusion</div>
                <p className="mt-1 text-ink/90">{detail.analyst_conclusion || 'No analyst conclusion recorded yet.'}</p>
                <div className="mt-2 flex gap-2">
                  <input
                    value={conclusion}
                    onChange={(e) => setConclusion(e.target.value)}
                    placeholder="Record verified analyst determination (promotes from ML prediction/AI hypothesis)…"
                    className="flex-1 rounded-lg border border-border bg-sidebar px-3 py-1.5 text-ink"
                  />
                  <Button size="sm" variant="primary" onClick={() => void submitConclusion()}>Save Conclusion</Button>
                </div>
              </div>

              <div className="grid gap-4 md:grid-cols-2">
                <div>
                  <h4 className="mb-2 font-semibold text-ink">Linked Evidence ({detail.evidence?.length || 0})</h4>
                  <div className="space-y-1.5">
                    {(detail.evidence || []).map((ev) => (
                      <div key={ev.id} className="rounded border border-border bg-sidebar/60 p-2">
                        <div className="font-medium text-ink">{ev.title}</div>
                        <div className="truncate font-mono text-[10px] text-muted">{ev.reference_uri}</div>
                      </div>
                    ))}
                  </div>
                </div>
                <div>
                  <h4 className="mb-2 font-semibold text-ink">Analyst Comments ({detail.comments?.length || 0})</h4>
                  <div className="space-y-1.5">
                    {(detail.comments || []).map((c) => (
                      <div key={c.id} className="rounded border border-border bg-sidebar/60 p-2 text-ink/90">{c.body}</div>
                    ))}
                  </div>
                  <div className="mt-2 flex gap-2">
                    <input value={comment} onChange={(e) => setComment(e.target.value)} placeholder="Add investigation comment…" className="flex-1 rounded border border-border bg-sidebar px-2.5 py-1 text-ink" />
                    <Button size="sm" onClick={() => void submitComment()}>Post</Button>
                  </div>
                </div>
              </div>
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}
