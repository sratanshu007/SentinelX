export type EpistemicLevel = 'observed_fact' | 'ml_prediction' | 'ai_hypothesis' | 'analyst_conclusion';
export type SeverityLevel = 'critical' | 'high' | 'medium' | 'low' | 'informational';
export type IncidentStatus =
  | 'new'
  | 'triaged'
  | 'investigating'
  | 'containment_recommended'
  | 'resolved'
  | 'closed';

export interface UserPublic {
  id: string;
  organization_id: string;
  organization_name: string;
  email: string;
  full_name: string;
  role: string;
  permissions: string[];
  is_active: boolean;
  mfa_enabled: boolean;
  last_login_at?: string | null;
}

export interface AuthResponse {
  access_token: string;
  refresh_token: string;
  csrf_token: string;
  token_type: string;
  user: UserPublic;
}

export interface SecurityEventItem {
  id: string;
  event_timestamp: string;
  source: string;
  event_type: string;
  source_ip?: string | null;
  destination_ip?: string | null;
  source_port?: number | null;
  destination_port?: number | null;
  protocol?: string | null;
  asset_name?: string | null;
  username?: string | null;
  severity: SeverityLevel;
  detection_method: string;
  confidence: number;
  status: string;
  epistemic_level: EpistemicLevel;
  geo_country?: string | null;
  geo_city?: string | null;
  bytes_in: number;
  bytes_out: number;
  is_synthetic: boolean;
  normalized_payload?: Record<string, unknown>;
  raw_excerpt?: string;
}

export interface IncidentItem {
  id: string;
  title: string;
  description: string;
  severity: SeverityLevel;
  status: IncidentStatus;
  risk_score: number;
  confidence: number;
  epistemic_level: EpistemicLevel;
  detection_source: string;
  assigned_to_id?: string | null;
  primary_asset_id?: string | null;
  investigation_notes: string;
  resolution_summary: string;
  analyst_conclusion: string;
  mttd_seconds?: number | null;
  mttr_seconds?: number | null;
  is_synthetic: boolean;
  created_at: string;
  updated_at: string;
  events?: SecurityEventItem[];
  comments?: { id: string; body: string; epistemic_level: EpistemicLevel; created_at: string }[];
  evidence?: { id: string; title: string; evidence_type: string; reference_uri: string; sha256?: string | null; epistemic_level: EpistemicLevel; created_at: string }[];
}

export interface DashboardSummary {
  demo_mode: boolean;
  demo_notice?: string | null;
  window_hours: number;
  kpis: {
    total_events: number;
    events_per_second: number;
    active_incidents: number;
    critical_incidents: number;
    high_risk_assets: number;
    detection_accuracy_f1?: number | null;
    model_roc_auc?: number | null;
    model_health: string;
    mttd_seconds?: number | null;
    mttr_seconds?: number | null;
  };
  charts: {
    event_volume: { bucket: string; total: number; critical_high: number }[];
    severity_distribution: { severity: SeverityLevel; count: number }[];
    detection_source_breakdown: { source: string; count: number }[];
    attack_category_distribution: { category: string; count: number }[];
    geo_distribution: { country: string; count: number }[];
    top_detection_rules: { rule: string; hits: number }[];
    top_affected_assets: { id: string; hostname: string; ip_address: string; criticality: string; risk_score: number }[];
    model_performance: {
      name: string;
      algorithm: string;
      status: string;
      is_experimental: boolean;
      metrics: Record<string, unknown>;
      drift_status: string;
    }[];
  };
  recent_incidents: IncidentItem[];
}
