'use client';

import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Play, ShieldCheck, ShieldX } from 'lucide-react';
import { apiFetch } from '@/lib/api';
import { Button, Card, ConfirmDialog, PageSkeleton, StatusBadge } from '@/components/ui';

interface PlaybookItem {
  id: string;
  playbook_key: string;
  name: string;
  description: string;
  requires_approval: boolean;
  is_destructive: boolean;
  dry_run_default: boolean;
  enabled: boolean;
  steps: string[];
  rollback_instructions: string;
}

interface ApprovalItem {
  id: string;
  execution_id: string;
  playbook_name: string;
  is_destructive: boolean;
  decision: string;
  justification: string;
  rollback_instructions: string;
  created_at: string;
}

export default function PlaybooksPage() {
  const [banner, setBanner] = useState<string | null>(null);
  const [confirmApp, setConfirmApp] = useState<ApprovalItem | null>(null);

  const { data: pbData, isLoading, refetch: refetchPb } = useQuery({
    queryKey: ['playbooks'],
    queryFn: () => apiFetch<{ items: PlaybookItem[] }>('/playbooks'),
  });
  const { data: appData, refetch: refetchApps } = useQuery({
    queryKey: ['approvals'],
    queryFn: () => apiFetch<{ items: ApprovalItem[] }>('/approvals'),
  });

  const runDryRun = async (pb: PlaybookItem) => {
    try {
      const res = await apiFetch<{ status: string; dry_run: boolean }>(`/playbooks/${pb.id}/execute`, {
        method: 'POST',
        body: JSON.stringify({ dry_run: true, justification: `Initiated from SOC Playbook console for ${pb.name}` }),
      });
      setBanner(`${pb.name}: status=${res.status}, dry_run=${res.dry_run}`);
      void refetchApps();
      void refetchPb();
    } catch (e) {
      setBanner(e instanceof Error ? e.message : 'Execution failed');
    }
  };

  const decide = async (id: string, decision: 'approved' | 'rejected') => {
    try {
      await apiFetch(`/approvals/${id}/decide`, {
        method: 'POST',
        body: JSON.stringify({ decision, justification: `Reviewer decision: ${decision}` }),
      });
      setBanner(`Approval ${decision} and recorded in audit trail.`);
      void refetchApps();
    } catch (e) {
      setBanner(e instanceof Error ? e.message : 'Approval action failed');
    }
  };

  if (isLoading) return <PageSkeleton />;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-ink">Automation & Approval-Gated Response Playbooks</h1>
        <p className="text-xs text-muted">All destructive actions start in dry-run mode and require explicit authorized human approval with rollback guidance</p>
      </div>

      {banner && <div className="rounded-lg border border-accent/40 bg-accent/10 px-3 py-2 text-xs text-accent">{banner}</div>}

      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Response Playbooks">
          <div className="space-y-3 text-xs">
            {(pbData?.items || []).map((pb) => (
              <div key={pb.id} className="rounded-lg border border-border bg-sidebar/70 p-3.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold text-ink">{pb.name}</span>
                  <div className="flex items-center gap-1.5">
                    {pb.is_destructive && <span className="rounded border border-critical/40 bg-critical/10 px-2 py-0.5 text-[10px] font-semibold text-critical">DESTRUCTIVE</span>}
                    {pb.requires_approval && <span className="rounded border border-warning/40 bg-warning/10 px-2 py-0.5 text-[10px] text-warning">Approval Required</span>}
                  </div>
                </div>
                <p className="mt-1 text-muted">{pb.description}</p>
                <div className="mt-2 text-[11px] text-muted">Rollback: {pb.rollback_instructions}</div>
                <div className="mt-3">
                  <Button size="sm" variant="primary" onClick={() => void runDryRun(pb)}>
                    <Play className="h-3.5 w-3.5" /> {pb.requires_approval ? 'Run Dry-Run & Request Approval' : 'Run Dry-Run'}
                  </Button>
                </div>
              </div>
            ))}
          </div>
        </Card>

        <Card title="Human Approval Queue">
          <div className="space-y-3 text-xs">
            {(appData?.items || []).map((ap) => (
              <div key={ap.id} className="rounded-lg border border-border bg-sidebar/70 p-3.5">
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-ink">{ap.playbook_name}</span>
                  <StatusBadge status={ap.decision} />
                </div>
                <p className="mt-1 text-muted">{ap.justification}</p>
                <div className="mt-1 text-[11px] text-muted">Rollback plan: {ap.rollback_instructions}</div>
                {ap.decision === 'pending' && (
                  <div className="mt-3 flex gap-2">
                    <Button size="sm" variant="primary" onClick={() => setConfirmApp(ap)}>
                      <ShieldCheck className="h-3.5 w-3.5" /> Approve Execution
                    </Button>
                    <Button size="sm" variant="danger" onClick={() => void decide(ap.id, 'rejected')}>
                      <ShieldX className="h-3.5 w-3.5" /> Reject
                    </Button>
                  </div>
                )}
              </div>
            ))}
          </div>
        </Card>
      </div>

      <ConfirmDialog
        open={!!confirmApp}
        danger
        title={`Approve "${confirmApp?.playbook_name}"?`}
        description="Confirming approval authorizes execution beyond dry-run mode and logs your user attribution in the audit trail."
        confirmLabel="Approve Execution"
        onCancel={() => setConfirmApp(null)}
        onConfirm={async () => {
          if (confirmApp) await decide(confirmApp.id, 'approved');
          setConfirmApp(null);
        }}
      />
    </div>
  );
}
