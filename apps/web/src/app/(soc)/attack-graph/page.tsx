'use client';

import { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  Background,
  Controls,
  MiniMap,
  ReactFlow,
  type Edge,
  type Node,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import { Download, RefreshCw } from 'lucide-react';
import { apiFetch } from '@/lib/api';
import type { IncidentItem } from '@/lib/types';
import { Button, Card, EpistemicBadge, PageSkeleton, SeverityBadge } from '@/components/ui';

interface ApiNode {
  id: string;
  node_type: string;
  label: string;
  severity: string;
  epistemic_level: string;
  evidence_ref?: string | null;
  metadata?: Record<string, unknown>;
}
interface ApiEdge {
  id: string;
  source: string;
  target: string;
  relationship_type: string;
  observed_at: string;
  confidence: number;
  epistemic_level: string;
}

const NODE_BORDER: Record<string, string> = {
  critical: '#EF4444',
  high: '#F97316',
  medium: '#F59E0B',
  low: '#38BDF8',
  informational: '#475569',
};

export default function AttackGraphPage() {
  const [selectedIncident, setSelectedIncident] = useState<string>('');
  const [search, setSearch] = useState('');
  const [nodeTypeFilter, setNodeTypeFilter] = useState('all');
  const [selectedNode, setSelectedNode] = useState<ApiNode | null>(null);

  const { data: incidents } = useQuery({
    queryKey: ['graph-incidents'],
    queryFn: () => apiFetch<{ items: IncidentItem[] }>('/incidents'),
  });
  const activeIncId = selectedIncident || incidents?.items?.[0]?.id || '';

  const { data: graphData, isLoading, refetch } = useQuery({
    queryKey: ['attack-graph', activeIncId],
    queryFn: () =>
      activeIncId
        ? apiFetch<{ incident_id: string; nodes: ApiNode[]; edges: ApiEdge[]; disclaimer: string }>(`/attack-graph/incident/${activeIncId}`)
        : apiFetch<{ incident_id: string; nodes: ApiNode[]; edges: ApiEdge[]; disclaimer: string }>('/attack-graph'),
  });

  const { rfNodes, rfEdges } = useMemo(() => {
    const rawNodes = (graphData?.nodes || []).filter((n) => {
      if (nodeTypeFilter !== 'all' && n.node_type !== nodeTypeFilter) return false;
      if (search.trim() && !n.label.toLowerCase().includes(search.toLowerCase())) return false;
      return true;
    });
    const allowedIds = new Set(rawNodes.map((n) => n.id));
    const lanes: Record<string, number> = { ip: 0, user: 1, domain: 1, process: 2, host: 2, endpoint: 2, event: 3, incident: 4 };
    const rowCounts: Record<number, number> = {};

    const nodes: Node[] = rawNodes.map((n) => {
      const col = lanes[n.node_type] ?? 2;
      const row = rowCounts[col] || 0;
      rowCounts[col] = row + 1;
      const borderColor = NODE_BORDER[n.severity] || '#38BDF8';
      return {
        id: n.id,
        position: { x: col * 240 + 30, y: row * 110 + 30 },
        data: { label: `[${n.node_type.toUpperCase()}] ${n.label}` },
        style: {
          background: '#111B2D',
          color: '#F1F5F9',
          border: `2px solid ${borderColor}`,
          borderRadius: '10px',
          padding: '8px 12px',
          fontSize: '11px',
          width: 200,
        },
      };
    });

    const edges: Edge[] = (graphData?.edges || [])
      .filter((e) => allowedIds.has(e.source) && allowedIds.has(e.target))
      .map((e) => ({
        id: e.id,
        source: e.source,
        target: e.target,
        label: e.relationship_type.replace(/_/g, ' '),
        animated: e.relationship_type === 'communicated_with',
        style: { stroke: '#38BDF8' },
        labelStyle: { fill: '#94A3B8', fontSize: 10 },
      }));

    return { rfNodes: nodes, rfEdges: edges };
  }, [graphData, nodeTypeFilter, search]);

  const rebuildGraph = async () => {
    if (!activeIncId) return;
    await apiFetch(`/attack-graph/build/${activeIncId}`, { method: 'POST' });
    void refetch();
  };

  const exportJson = () => {
    if (!graphData) return;
    const blob = new Blob([JSON.stringify(graphData, null, 2)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `sentinelx-attack-graph-${activeIncId || 'soc'}.json`;
    a.click();
  };

  if (isLoading) return <PageSkeleton />;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold text-ink">Evidence-Backed Attack Graph</h1>
          <p className="text-xs text-warning">{graphData?.disclaimer}</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <select value={activeIncId} onChange={(e) => setSelectedIncident(e.target.value)} className="rounded-lg border border-border bg-card px-3 py-1.5 text-xs text-ink">
            {(incidents?.items || []).map((i) => (
              <option key={i.id} value={i.id}>{i.title}</option>
            ))}
          </select>
          <Button size="sm" onClick={() => void rebuildGraph()}><RefreshCw className="h-3.5 w-3.5" /> Rebuild</Button>
          <Button size="sm" onClick={exportJson}><Download className="h-3.5 w-3.5" /> Export JSON</Button>
        </div>
      </div>

      <div className="grid gap-4 lg:grid-cols-4">
        <Card className="lg:col-span-3">
          <div className="mb-3 flex flex-wrap gap-2">
            <input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search node label or IP…" className="flex-1 rounded-lg border border-border bg-sidebar px-3 py-1.5 text-xs text-ink" />
            <select value={nodeTypeFilter} onChange={(e) => setNodeTypeFilter(e.target.value)} className="rounded-lg border border-border bg-sidebar px-3 py-1.5 text-xs text-ink">
              <option value="all">All node types</option>
              <option value="ip">IP</option>
              <option value="host">Host</option>
              <option value="user">User</option>
              <option value="domain">Domain</option>
              <option value="process">Process</option>
              <option value="event">Event</option>
              <option value="incident">Incident</option>
            </select>
          </div>
          <div className="h-[540px] w-full overflow-hidden rounded-lg border border-border bg-bg">
            <ReactFlow
              nodes={rfNodes}
              edges={rfEdges}
              fitView
              onNodeClick={(_ev, node) => {
                const match = graphData?.nodes.find((x) => x.id === node.id) || null;
                setSelectedNode(match);
              }}
            >
              <Background color="#1E2D45" gap={18} />
              <Controls />
              <MiniMap nodeColor="#38BDF8" maskColor="rgba(8, 13, 24, 0.75)" />
            </ReactFlow>
          </div>
        </Card>

        <Card title="Node & Edge Evidence Inspector">
          {selectedNode ? (
            <div className="space-y-3 text-xs">
              <div className="font-mono text-sm font-bold text-ink">{selectedNode.label}</div>
              <div className="flex flex-wrap gap-1.5">
                <SeverityBadge severity={selectedNode.severity} />
                <EpistemicBadge level={selectedNode.epistemic_level} />
              </div>
              <div className="rounded-lg border border-border bg-sidebar p-2.5 font-mono text-[11px] text-muted">
                <div>Type: {selectedNode.node_type}</div>
                <div className="mt-1 break-all">Evidence Ref: {selectedNode.evidence_ref || 'None'}</div>
              </div>
              <pre className="overflow-x-auto rounded-lg border border-border bg-sidebar p-2.5 font-mono text-[11px] text-accent">
                {JSON.stringify(selectedNode.metadata || {}, null, 2)}
              </pre>
            </div>
          ) : (
            <p className="text-xs text-muted">Click any node in the graph to inspect its collected evidence reference and epistemic status.</p>
          )}
        </Card>
      </div>
    </div>
  );
}
