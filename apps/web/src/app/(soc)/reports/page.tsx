'use client';

import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Download, FilePlus } from 'lucide-react';
import { API_BASE, apiFetch, getAccessToken } from '@/lib/api';
import { Button, Card, PageSkeleton, StatusBadge } from '@/components/ui';

export default function ReportsPage() {
  const [reportType, setReportType] = useState<'daily_soc' | 'weekly_threat' | 'incident' | 'asset_risk' | 'model_performance' | 'soc_kpi'>('daily_soc');
  const [exportFormat, setExportFormat] = useState<'pdf' | 'csv'>('pdf');
  const [days, setDays] = useState(7);

  const { data, isLoading, refetch } = useQuery({
    queryKey: ['reports-list'],
    queryFn: () => apiFetch<{ items: { id: string; report_type: string; title: string; export_format: string; created_at: string; summary: Record<string, unknown> }[] }>('/reports'),
  });

  const generateReport = async () => {
    await apiFetch('/reports/generate', {
      method: 'POST',
      body: JSON.stringify({ report_type: reportType, export_format: exportFormat, days }),
    });
    void refetch();
  };

  const downloadReport = async (id: string, fmt: string) => {
    const token = getAccessToken();
    const res = await fetch(`${API_BASE}/reports/${id}/download`, {
      credentials: 'include',
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    const blob = await res.blob();
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `sentinelx-report-${id}.${fmt}`;
    a.click();
  };

  if (isLoading) return <PageSkeleton />;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-ink">Reporting & Executive Analytics</h1>
        <p className="text-xs text-muted">Generate real PDF & CSV SOC reports with analyst attribution and stored evidence counts</p>
      </div>

      <Card title="Generate New Report">
        <div className="flex flex-wrap items-center gap-3 text-xs">
          <select value={reportType} onChange={(e) => setReportType(e.target.value as typeof reportType)} className="rounded-lg border border-border bg-sidebar px-3 py-1.5 text-ink">
            <option value="daily_soc">Daily SOC Summary</option>
            <option value="weekly_threat">Weekly Threat Report</option>
            <option value="incident">Incident Investigation Report</option>
            <option value="asset_risk">Asset Risk Report</option>
            <option value="model_performance">Model Performance Report</option>
            <option value="soc_kpi">SOC KPI Report</option>
          </select>
          <select value={exportFormat} onChange={(e) => setExportFormat(e.target.value as typeof exportFormat)} className="rounded-lg border border-border bg-sidebar px-3 py-1.5 text-ink">
            <option value="pdf">PDF Document</option>
            <option value="csv">CSV Export</option>
          </select>
          <select value={days} onChange={(e) => setDays(Number(e.target.value))} className="rounded-lg border border-border bg-sidebar px-3 py-1.5 text-ink">
            <option value={1}>Last 24h</option>
            <option value={7}>Last 7d</option>
            <option value={30}>Last 30d</option>
          </select>
          <Button variant="primary" size="sm" onClick={() => void generateReport()}><FilePlus className="h-3.5 w-3.5" /> Generate Report</Button>
        </div>
      </Card>

      <Card title="Generated Reports Archive">
        <div className="space-y-2.5 text-xs">
          {(data?.items || []).map((r) => (
            <div key={r.id} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-sidebar/70 p-3">
              <div>
                <div className="font-semibold text-ink">{r.title}</div>
                <div className="text-[11px] text-muted">Created {new Date(r.created_at).toLocaleString()} · Format: {r.export_format.toUpperCase()}</div>
              </div>
              <div className="flex items-center gap-2">
                <StatusBadge status="configured" />
                <Button size="sm" onClick={() => void downloadReport(r.id, r.export_format)}>
                  <Download className="h-3.5 w-3.5" /> Download {r.export_format.toUpperCase()}
                </Button>
              </div>
            </div>
          ))}
        </div>
      </Card>
    </div>
  );
}
