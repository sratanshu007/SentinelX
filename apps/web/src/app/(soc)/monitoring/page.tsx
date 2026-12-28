'use client';

import { useEffect, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Download, Pause, Play, Plus, Radio } from 'lucide-react';
import { API_BASE, apiFetch, getAccessToken, getWsUrl } from '@/lib/api';
import type { SecurityEventItem } from '@/lib/types';
import { Button, Card, Drawer, EmptyState, EpistemicBadge, PageSkeleton, SeverityBadge, StatusBadge } from '@/components/ui';

export default function LiveMonitoringPage() {
  const [paused, setPaused] = useState(false);
  const [wsConnected, setWsConnected] = useState(false);
  const [liveFeed, setLiveFeed] = useState<SecurityEventItem[]>([]);
  const [search, setSearch] = useState('');
  const [severity, setSeverity] = useState('');
  const [selected, setSelected] = useState<SecurityEventItem | null>(null);

  const { data, isLoading, refetch } = useQuery({
    queryKey: ['live-events', severity, search],
    queryFn: () => {
      const params = new URLSearchParams({ hours: '168', page_size: '50' });
      if (severity) params.set('severity', severity);
      if (search) params.set('search', search);
      return apiFetch<{ items: SecurityEventItem[] }>(`/events?${params.toString()}`);
    },
  });

  useEffect(() => {
    if (data?.items) setLiveFeed(data.items);
  }, [data]);

  useEffect(() => {
    if (paused) return;
    let ws: WebSocket | null = null;
    try {
      ws = new WebSocket(getWsUrl());
      ws.onopen = () => setWsConnected(true);
      ws.onclose = () => setWsConnected(false);
      ws.onmessage = (msg) => {
        try {
          const parsed = JSON.parse(msg.data);
          if (parsed.type === 'security_event' && parsed.event) {
            setLiveFeed((prev) => [parsed.event as SecurityEventItem, ...prev.filter((e) => e.id !== parsed.event.id)].slice(0, 100));
          }
        } catch {
          /* ignore */
        }
      };
    } catch {
      setWsConnected(false);
    }
    return () => ws?.close();
  }, [paused]);

  const simulateSyntheticEvent = async () => {
    await apiFetch('/events/ingest', {
      method: 'POST',
      body: JSON.stringify({
        source: 'suricata',
        event_type: 'auth_failure',
        source_ip: '185.220.101.47',
        destination_ip: '10.20.4.15',
        destination_port: 22,
        protocol: 'TCP',
        asset_name: 'db-prod-01',
        username: 'svc_backup',
        severity: 'high',
        bytes_in: 1800,
        bytes_out: 64000000,
        is_synthetic: true,
        payload: { failed_count: 8, connection_count: 260 },
        raw_log: '[DEMO SYNTHETIC LIVE] Repeated SSH auth burst + high outbound volume on db-prod-01',
      }),
    });
    void refetch();
  };

  const handleExportCsv = async () => {
    const token = getAccessToken();
    const res = await fetch(`${API_BASE}/events/export`, {
      credentials: 'include',
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    const text = await res.text();
    const blob = new Blob([text], { type: 'text/csv' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'sentinelx-events.csv';
    a.click();
  };

  if (isLoading) return <PageSkeleton />;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold text-ink">Live Security Monitoring</h1>
          <p className="text-xs text-muted">Real-time WebSocket stream of normalized security telemetry</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <span className="inline-flex items-center gap-1.5 rounded-full border border-border bg-card px-2.5 py-1 text-xs">
            <Radio className={`h-3.5 w-3.5 ${wsConnected && !paused ? 'animate-pulse text-success' : 'text-muted'}`} />
            {paused ? 'Stream paused' : wsConnected ? 'WebSocket live' : 'Polling ready'}
          </span>
          <Button size="sm" onClick={() => setPaused((p) => !p)}>
            {paused ? <Play className="h-3.5 w-3.5" /> : <Pause className="h-3.5 w-3.5" />}
            {paused ? 'Resume' : 'Pause'}
          </Button>
          <Button size="sm" onClick={() => void handleExportCsv()}>
            <Download className="h-3.5 w-3.5" /> Export CSV
          </Button>
          <Button size="sm" variant="primary" onClick={() => void simulateSyntheticEvent()}>
            <Plus className="h-3.5 w-3.5" /> Ingest Synthetic Test Event
          </Button>
        </div>
      </div>

      <Card>
        <div className="mb-4 flex flex-wrap gap-3">
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter by IP, asset, user, or event type…"
            className="min-w-[240px] flex-1 rounded-lg border border-border bg-sidebar px-3 py-1.5 text-xs text-ink"
          />
          <select value={severity} onChange={(e) => setSeverity(e.target.value)} className="rounded-lg border border-border bg-sidebar px-3 py-1.5 text-xs text-ink">
            <option value="">All severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="informational">Informational</option>
          </select>
        </div>

        {liveFeed.length === 0 ? (
          <EmptyState title="No events matching criteria" description="Ingest synthetic or external telemetry to monitor live traffic." />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-border text-[11px] uppercase text-muted">
                  <th className="pb-2 pr-3">Timestamp</th>
                  <th className="pb-2 pr-3">Source</th>
                  <th className="pb-2 pr-3">Event Type</th>
                  <th className="pb-2 pr-3">Src IP → Dst IP</th>
                  <th className="pb-2 pr-3">Port/Proto</th>
                  <th className="pb-2 pr-3">Asset / User</th>
                  <th className="pb-2 pr-3">Severity</th>
                  <th className="pb-2">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/60 font-mono">
                {liveFeed.map((ev) => (
                  <tr key={ev.id} onClick={() => setSelected(ev)} className="cursor-pointer hover:bg-surface/60">
                    <td className="py-2.5 pr-3 text-[11px] text-muted">{new Date(ev.event_timestamp).toLocaleString()}</td>
                    <td className="py-2.5 pr-3 text-accent">{ev.source}</td>
                    <td className="py-2.5 pr-3 font-sans font-medium text-ink">{ev.event_type}</td>
                    <td className="py-2.5 pr-3 text-[11px]">{ev.source_ip || '—'} → {ev.destination_ip || '—'}</td>
                    <td className="py-2.5 pr-3 text-[11px] text-muted">{ev.destination_port ?? '—'}/{ev.protocol || '—'}</td>
                    <td className="py-2.5 pr-3 font-sans text-[11px]">{ev.asset_name || '—'} {ev.username ? `(${ev.username})` : ''}</td>
                    <td className="py-2.5 pr-3"><SeverityBadge severity={ev.severity} /></td>
                    <td className="py-2.5"><StatusBadge status={ev.status} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <Drawer open={!!selected} title="Event Telemetry Inspector" onClose={() => setSelected(null)}>
        {selected && (
          <div className="space-y-4 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity={selected.severity} />
              <EpistemicBadge level={selected.epistemic_level} />
              {selected.is_synthetic && <span className="rounded border border-warning/40 bg-warning/10 px-2 py-0.5 text-[10px] text-warning">SYNTHETIC</span>}
            </div>
            <dl className="grid grid-cols-2 gap-2 rounded-lg border border-border bg-card p-3 font-mono text-[11px]">
              <div><dt className="text-muted">Event ID</dt><dd className="break-all text-ink">{selected.id}</dd></div>
              <div><dt className="text-muted">Confidence</dt><dd className="text-ink">{selected.confidence}</dd></div>
              <div><dt className="text-muted">Source IP:Port</dt><dd className="text-ink">{selected.source_ip || '—'}:{selected.source_port ?? '—'}</dd></div>
              <div><dt className="text-muted">Dest IP:Port</dt><dd className="text-ink">{selected.destination_ip || '—'}:{selected.destination_port ?? '—'}</dd></div>
              <div><dt className="text-muted">Bytes In / Out</dt><dd className="text-ink">{selected.bytes_in} / {selected.bytes_out}</dd></div>
              <div><dt className="text-muted">Geo</dt><dd className="text-ink">{selected.geo_country || '—'} {selected.geo_city || ''}</dd></div>
            </dl>
            <div>
              <h4 className="mb-1 font-semibold text-ink">Sanitized Excerpt</h4>
              <pre className="whitespace-pre-wrap rounded-lg border border-border bg-card p-3 font-mono text-[11px] text-muted">{selected.raw_excerpt}</pre>
            </div>
            <div>
              <h4 className="mb-1 font-semibold text-ink">Normalized Payload</h4>
              <pre className="overflow-x-auto rounded-lg border border-border bg-card p-3 font-mono text-[11px] text-accent">{JSON.stringify(selected.normalized_payload || {}, null, 2)}</pre>
            </div>
          </div>
        )}
      </Drawer>
    </div>
  );
}
