'use client';

import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Upload } from 'lucide-react';
import { apiFetch } from '@/lib/api';
import type { SecurityEventItem } from '@/lib/types';
import { Button, Card, EpistemicBadge, PageSkeleton, SeverityBadge } from '@/components/ui';

export default function EventsPage() {
  const [fmt, setFmt] = useState<'json' | 'syslog' | 'cef' | 'zeek' | 'suricata'>('syslog');
  const [rawInput, setRawInput] = useState(
    'Dec 28 08:15:10 jump-host-01 sshd[2411]: Failed password for invalid user admin from 185.220.101.47 port 51920 ssh2\nMALFORMED_LINE_FOR_DLQ_TEST',
  );
  const [ingestResult, setIngestResult] = useState<string | null>(null);

  const { data, isLoading, refetch } = useQuery({
    queryKey: ['events-archive'],
    queryFn: () => apiFetch<{ items: SecurityEventItem[]; total: number }>('/events?hours=2160&page_size=100'),
  });
  const { data: dlqData, refetch: refetchDlq } = useQuery({
    queryKey: ['events-dlq'],
    queryFn: () => apiFetch<{ items: { id: string; source: string; error_reason: string; raw_payload: string; created_at: string }[] }>('/events/dlq'),
  });

  const handleBatch = async () => {
    const lines = rawInput.split('\n').filter((l) => l.trim().length > 0);
    const res = await apiFetch<{ ingested: number; duplicates: number; dlq_failed: number }>('/events/ingest/batch', {
      method: 'POST',
      body: JSON.stringify({ format: fmt, raw_lines: lines }),
    });
    setIngestResult(`Ingested ${res.ingested}, Deduplicated ${res.duplicates}, Dead-Letter Queued ${res.dlq_failed}`);
    void refetch();
    void refetchDlq();
  };

  if (isLoading) return <PageSkeleton />;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-ink">Security Events & Multi-Format Ingestion</h1>
        <p className="text-xs text-muted">Validated event store + Dead-Letter Queue (malformed records are never silently dropped)</p>
      </div>

      <Card title="Multi-Format Batch Ingestion (JSON / Syslog / CEF / Zeek / Suricata)" subtitle="Each line is sanitized, deduplicated, enriched, and evaluated by Rule + ML engines">
        <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-3">
            <select value={fmt} onChange={(e) => setFmt(e.target.value as typeof fmt)} className="rounded-lg border border-border bg-sidebar px-3 py-1.5 text-xs text-ink">
              <option value="syslog">Syslog</option>
              <option value="json">Structured JSON</option>
              <option value="cef">CEF Firewall</option>
              <option value="zeek">Zeek DNS/Conn</option>
              <option value="suricata">Suricata IDS</option>
            </select>
            <Button variant="primary" size="sm" onClick={() => void handleBatch()}>
              <Upload className="h-3.5 w-3.5" /> Validate & Ingest Batch
            </Button>
            {ingestResult && <span className="text-xs font-medium text-accent">{ingestResult}</span>}
          </div>
          <textarea
            rows={4}
            value={rawInput}
            onChange={(e) => setRawInput(e.target.value)}
            className="w-full rounded-lg border border-border bg-sidebar p-3 font-mono text-xs text-ink focus:border-accent focus:outline-none"
          />
        </div>
      </Card>

      <div className="grid gap-4 lg:grid-cols-3">
        <Card title={`Normalized Events (${data?.total || 0})`} className="lg:col-span-2">
          <div className="max-h-96 overflow-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-border text-[11px] uppercase text-muted">
                  <th className="pb-2 pr-3">Type</th>
                  <th className="pb-2 pr-3">Source</th>
                  <th className="pb-2 pr-3">Src → Dst</th>
                  <th className="pb-2 pr-3">Severity</th>
                  <th className="pb-2">Epistemic</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/60">
                {(data?.items || []).map((ev) => (
                  <tr key={ev.id}>
                    <td className="py-2 pr-3 font-medium text-ink">{ev.event_type}</td>
                    <td className="py-2 pr-3 font-mono text-[11px] text-accent">{ev.source}</td>
                    <td className="py-2 pr-3 font-mono text-[11px] text-muted">{ev.source_ip || '—'} → {ev.destination_ip || '—'}</td>
                    <td className="py-2 pr-3"><SeverityBadge severity={ev.severity} /></td>
                    <td className="py-2"><EpistemicBadge level={ev.epistemic_level} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>

        <Card title={`Dead-Letter Queue (${dlqData?.items.length || 0})`} subtitle="Malformed events retained for audit & replay">
          <div className="max-h-96 space-y-2 overflow-y-auto text-xs">
            {(dlqData?.items || []).length === 0 ? (
              <p className="py-8 text-center text-muted">No failed ingestion records in DLQ.</p>
            ) : (
              dlqData?.items.map((d) => (
                <div key={d.id} className="rounded-lg border border-critical/30 bg-critical/5 p-2.5">
                  <div className="font-semibold text-critical">{d.source}: {d.error_reason}</div>
                  <div className="mt-1 truncate font-mono text-[11px] text-muted">{d.raw_payload}</div>
                </div>
              ))
            )}
          </div>
        </Card>
      </div>
    </div>
  );
}
