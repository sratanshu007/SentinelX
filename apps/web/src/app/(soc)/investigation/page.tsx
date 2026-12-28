'use client';

import { useState } from 'react';
import Link from 'next/link';
import { useQuery } from '@tanstack/react-query';
import { apiFetch } from '@/lib/api';
import type { IncidentItem } from '@/lib/types';
import { Button, Card, EpistemicBadge, PageSkeleton, SeverityBadge, StatusBadge } from '@/components/ui';

export default function InvestigationPage() {
  const [selectedId, setSelectedId] = useState<string>('');
  const [notes, setNotes] = useState('');

  const { data: incidents } = useQuery({
    queryKey: ['inv-incidents'],
    queryFn: () => apiFetch<{ items: IncidentItem[] }>('/incidents'),
  });
  const activeIncId = selectedId || incidents?.items?.[0]?.id || '';

  const { data: detail, isLoading, refetch } = useQuery({
    queryKey: ['inv-inc-detail', activeIncId],
    queryFn: () => apiFetch<IncidentItem>(`/incidents/${activeIncId}`),
    enabled: !!activeIncId,
  });

  const { data: aiList, refetch: refetchAi } = useQuery({
    queryKey: ['inv-ai-list'],
    queryFn: () => apiFetch<{ items: { id: string; incident_id: string; summary_text: string; hypothesis_text: string; missing_evidence: string[]; checklist: string[] }[] }>('/investigations'),
  });

  const saveNotes = async () => {
    if (!activeIncId || !notes.trim()) return;
    await apiFetch(`/incidents/${activeIncId}`, { method: 'PATCH', body: JSON.stringify({ investigation_notes: notes.trim() }) });
    setNotes('');
    void refetch();
  };

  const runGroundedAnalysis = async () => {
    if (!activeIncId) return;
    await apiFetch('/investigations', { method: 'POST', body: JSON.stringify({ incident_id: activeIncId }) });
    void refetchAi();
  };

  if (isLoading && !detail) return <PageSkeleton />;

  const matchingAi = aiList?.items?.find((a) => a.incident_id === activeIncId);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold text-ink">Incident Investigation Workspace</h1>
          <p className="text-xs text-muted">Correlated event timeline, forensic evidence chain, missing telemetry gaps, and analyst findings</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <select
            value={activeIncId}
            onChange={(e) => setSelectedId(e.target.value)}
            className="rounded-lg border border-border bg-card px-3 py-1.5 text-xs text-ink"
          >
            {(incidents?.items || []).map((i) => (
              <option key={i.id} value={i.id}>{i.title}</option>
            ))}
          </select>
          <Button size="sm" variant="primary" onClick={() => void runGroundedAnalysis()}>Generate Grounded Summary</Button>
          {activeIncId && (
            <Link href={`/attack-graph?incident=${activeIncId}`} className="rounded-lg border border-border bg-surface px-3 py-1.5 text-xs font-medium text-accent hover:bg-slate-800">
              View Attack Graph
            </Link>
          )}
        </div>
      </div>

      {detail && (
        <div className="grid gap-4 lg:grid-cols-3">
          <Card title="Observed Timeline & Linked Events" className="lg:col-span-2">
            <div className="mb-3 flex flex-wrap items-center gap-2">
              <SeverityBadge severity={detail.severity} />
              <StatusBadge status={detail.status} />
              <EpistemicBadge level={detail.epistemic_level} />
            </div>
            <div className="space-y-2.5 border-l-2 border-accent/40 pl-4 text-xs">
              {(detail.events || []).map((ev) => (
                <div key={ev.id} className="rounded-lg border border-border bg-sidebar/70 p-3">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-ink">{ev.event_type} ({ev.source})</span>
                    <span className="font-mono text-[11px] text-muted">{new Date(ev.event_timestamp).toLocaleString()}</span>
                  </div>
                  <div className="mt-1 font-mono text-[11px] text-muted">
                    {ev.source_ip || '—'} → {ev.destination_ip || '—'} · Asset: {ev.asset_name || '—'}
                  </div>
                </div>
              ))}
            </div>
          </Card>

          <div className="space-y-4">
            <Card title="Investigation Checklist & Gaps">
              <div className="space-y-3 text-xs">
                <div>
                  <div className="mb-1 font-semibold text-warning">Missing Evidence Gaps</div>
                  <ul className="list-disc space-y-1 pl-4 text-muted">
                    {(matchingAi?.missing_evidence || ['Run grounded analysis to inspect missing evidence']).map((m) => (
                      <li key={m}>{m}</li>
                    ))}
                  </ul>
                </div>
                <div>
                  <div className="mb-1 font-semibold text-accent">Triage Checklist</div>
                  <ul className="list-disc space-y-1 pl-4 text-ink/90">
                    {(matchingAi?.checklist || ['Verify source IPs against corporate VPN', 'Collect host telemetry']).map((c) => (
                      <li key={c}>{c}</li>
                    ))}
                  </ul>
                </div>
              </div>
            </Card>

            <Card title="Investigation Notes">
              <p className="mb-2 text-xs text-muted">{detail.investigation_notes || 'No notes recorded yet.'}</p>
              <textarea
                rows={3}
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
                placeholder="Update analyst notes…"
                className="w-full rounded-lg border border-border bg-sidebar p-2 text-xs text-ink"
              />
              <Button size="sm" className="mt-2" onClick={() => void saveNotes()}>Save Notes</Button>
            </Card>
          </div>
        </div>
      )}
    </div>
  );
}
