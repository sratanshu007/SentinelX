'use client';

import { useQuery } from '@tanstack/react-query';
import { apiFetch } from '@/lib/api';
import { Button, Card, PageSkeleton, StatusBadge } from '@/components/ui';

export default function IntegrationsPage() {
  const { data, isLoading, refetch } = useQuery({
    queryKey: ['integrations-list'],
    queryFn: () => apiFetch<{ items: { id: string; integration_key: string; name: string; category: string; status: string; enabled: boolean; config: Record<string, unknown> }[] }>('/integrations'),
  });

  const toggle = async (id: string, enabled: boolean) => {
    await apiFetch(`/integrations/${id}`, { method: 'PATCH', body: JSON.stringify({ enabled: !enabled }) });
    void refetch();
  };

  if (isLoading) return <PageSkeleton />;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-ink">Integrations & Telemetry Connectors</h1>
        <p className="text-xs text-muted">Connectors stay disabled until configured cleanly; API keys are stored only on backend/secrets vault</p>
      </div>
      <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
        {(data?.items || []).map((i) => (
          <Card key={i.id} title={i.name} subtitle={`Category: ${i.category} · Key: ${i.integration_key}`} action={<StatusBadge status={i.status} />}>
            <div className="flex items-center justify-between text-xs">
              <span className="text-muted">{i.enabled ? 'Connector Active' : 'Unconfigured / Standby'}</span>
              <Button size="sm" onClick={() => void toggle(i.id, i.enabled)}>{i.enabled ? 'Disable' : 'Enable'}</Button>
            </div>
          </Card>
        ))}
      </div>
    </div>
  );
}
