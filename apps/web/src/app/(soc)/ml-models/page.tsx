'use client';

import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Play } from 'lucide-react';
import { apiFetch } from '@/lib/api';
import { Button, Card, EpistemicBadge, PageSkeleton, StatusBadge } from '@/components/ui';

export default function MlModelsPage() {
  const [algo, setAlgo] = useState<'isolation_forest' | 'xgboost' | 'pytorch_sequence'>('xgboost');
  const [trainMsg, setTrainMsg] = useState<string | null>(null);
  const [predOut, setPredOut] = useState<Record<string, unknown> | null>(null);

  const { data, isLoading, refetch } = useQuery({
    queryKey: ['ml-models'],
    queryFn: () =>
      apiFetch<{
        items: {
          id: string;
          name: string;
          algorithm: string;
          task_type: string;
          status: string;
          is_experimental: boolean;
          versions: { id: string; version: string; stage: string; mlflow_run_id?: string; metrics: Record<string, unknown>; drift: Record<string, unknown> }[];
        }[];
      }>('/ml/models'),
  });

  const triggerTraining = async () => {
    setTrainMsg('Training & evaluating held-out split…');
    const res = await apiFetch<{ version: string; stage: string; metrics: Record<string, unknown> }>('/ml/training-runs', {
      method: 'POST',
      body: JSON.stringify({ algorithm: algo, sample_count: 600 }),
    });
    setTrainMsg(`Trained ${algo} v${res.version} (stage=${res.stage}, ROC-AUC=${res.metrics.roc_auc})`);
    void refetch();
  };

  const runSamplePredict = async (targetAlgo: 'isolation_forest' | 'xgboost' | 'pytorch_sequence') => {
    const res = await apiFetch<Record<string, unknown>>('/ml/predict', {
      method: 'POST',
      body: JSON.stringify({
        algorithm: targetAlgo,
        features: {
          connection_frequency: 112.0,
          bytes_in: 14500.0,
          bytes_out: 48000000.0,
          unique_dest_count: 19.0,
          protocol_tcp_ratio: 0.9,
          hour_of_day: 2.0,
          failed_auth_count: 8.0,
          dns_query_entropy: 4.15,
          asset_baseline_deviation: 4.2,
        },
      }),
    });
    setPredOut(res);
  };

  const promoteModel = async (id: string) => {
    try {
      const res = await apiFetch<{ version: string; stage: string }>(`/ml/models/${id}/promote`, { method: 'POST' });
      setTrainMsg(`Promoted model v${res.version} -> ${res.stage}`);
      void refetch();
    } catch (e) {
      setTrainMsg(e instanceof Error ? e.message : 'Promotion blocked');
    }
  };

  if (isLoading) return <PageSkeleton />;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold text-ink">MLOps Registry, Evaluation & Drift Monitor</h1>
          <p className="text-xs text-muted">Held-out metrics (zero leakage), SHAP attributions, MLflow tracking, and validation-gated promotion</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <select value={algo} onChange={(e) => setAlgo(e.target.value as typeof algo)} className="rounded-lg border border-border bg-card px-3 py-1.5 text-xs text-ink">
            <option value="xgboost">XGBoost Classifier</option>
            <option value="isolation_forest">Isolation Forest</option>
            <option value="pytorch_sequence">PyTorch Sequence [Experimental]</option>
          </select>
          <Button variant="primary" size="sm" onClick={() => void triggerTraining()}><Play className="h-3.5 w-3.5" /> Train & Evaluate</Button>
        </div>
      </div>

      {trainMsg && <div className="rounded-lg border border-accent/40 bg-accent/10 px-3 py-2 text-xs text-accent">{trainMsg}</div>}

      <div className="grid gap-4 lg:grid-cols-3">
        {(data?.items || []).map((m) => {
          const latest = m.versions[0];
          const metrics = (latest?.metrics || {}) as Record<string, unknown>;
          const drift = (latest?.drift || {}) as Record<string, unknown>;
          return (
            <Card key={m.id} title={m.name} subtitle={`${m.algorithm} · ${m.task_type}`} action={<StatusBadge status={m.is_experimental ? 'experimental' : m.status} />}>
              <div className="space-y-3 text-xs">
                {latest && (
                  <div className="rounded-lg border border-border bg-sidebar/70 p-3 font-mono text-[11px]">
                    <div className="text-muted">Latest Version: <strong className="text-ink">{latest.version}</strong> ({latest.stage})</div>
                    <div className="mt-2 grid grid-cols-2 gap-1.5">
                      <span>Precision: <strong className="text-ink">{String(metrics.precision ?? '—')}</strong></span>
                      <span>Recall: <strong className="text-ink">{String(metrics.recall ?? '—')}</strong></span>
                      <span>F1: <strong className="text-ink">{String(metrics.f1_score ?? '—')}</strong></span>
                      <span>ROC-AUC: <strong className="text-accent">{String(metrics.roc_auc ?? '—')}</strong></span>
                      {metrics.pr_auc != null && <span>PR-AUC: <strong className="text-ink">{String(metrics.pr_auc)}</strong></span>}
                      {metrics.calibration_ece != null && <span>ECE: <strong className="text-ink">{String(metrics.calibration_ece)}</strong></span>}
                    </div>
                    <div className="mt-2 text-muted">Data Drift (PSI): <strong className="text-success">{String(drift.overall_status ?? 'healthy')}</strong> (max {String(drift.max_psi ?? 0)})</div>
                  </div>
                )}
                <div className="flex flex-wrap gap-2">
                  <Button size="sm" onClick={() => void runSamplePredict(m.algorithm as typeof algo)}>Explain Sample Inference</Button>
                  {!m.is_experimental && (
                    <Button size="sm" variant="secondary" onClick={() => void promoteModel(m.id)}>Promote (Gated)</Button>
                  )}
                </div>
              </div>
            </Card>
          );
        })}
      </div>

      {predOut && (
        <Card title="Live ML Explainability Output (SHAP / Feature Deviations)" action={<EpistemicBadge level="ml_prediction" />}>
          <pre className="overflow-x-auto rounded-lg border border-border bg-sidebar p-3 font-mono text-xs text-accent">
            {JSON.stringify(predOut, null, 2)}
          </pre>
        </Card>
      )}
    </div>
  );
}
