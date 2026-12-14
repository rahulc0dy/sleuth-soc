// Shapes returned by the SleuthSOC JSON API (docs/api.md). They mirror the
// Pydantic models in src/sleuthsoc; fields the UI does not use are omitted.

export type Disposition = "true_positive" | "benign_true_positive" | "false_positive" | "undetermined";

export interface Scope {
  hosts: string[];
  users: string[];
  ips: string[];
  domains: string[];
  processes: string[];
}

export interface Verdict {
  alert_id: string;
  investigation_id: string;
  run_id: string | null;
  agent_name: string | null;
  status: "investigated" | "not_investigated";
  disposition: Disposition;
  confidence: "high" | "medium" | "low";
  escalate: boolean;
  summary: string;
  scope: Scope;
  evidence_ids: string[];
  timeline_ids: string[];
  gaps: string[];
  next_steps: string[];
  checks: string[];
  model_disposition: string | null;
  stop_reason: string | null;
  resolution_status: string | null;
  /** False when no claim was checked against records (baselines, verifier off). */
  claims_checked?: boolean;
  claims_total: number;
  claims_verified: number;
  claims_unsupported: number;
  tool_calls: number;
  elapsed_seconds: number;
  cost: { total_tokens: number; cost_usd: number | null; models_used: string[]; llm_calls: number };
  audit_head: string | null;
  created_utc: string;
  error: string | null;
}

export interface Health {
  status: string;
  model_name: string;
  fallback_models: string[];
  db_exists: boolean;
  context: Record<string, number | string | null> | null;
  autonomy_level?: string;
  siem?: { kind: string; alert_index: string | null } | null;
  alerts_loaded?: boolean;
}

/** One evidence-ledger record, as in final_state.evidence and `evidence` events. */
export interface EvidenceItem {
  source_record_id: string;
  source_table: string;
  timestamp_utc: string;
  entities: string[];
  observed_fact: string;
  supports?: string[];
  contradicts?: string[];
}

export interface Alert {
  alert_id: string;
  rule_id: string;
  rule_title: string;
  level: string;
  techniques: string[];
  timestamp_utc: string;
  host_id: string | null;
  user_id: string | null;
  src_ip: string | null;
  summary: string;
  origin: string;
}

export interface Scenario {
  scenario_id: string;
  title: string;
  split: string;
  provenance: string;
  seed_alert: string;
}

export interface CaseSummary {
  alert_id: string;
  rule_title: string | null;
  host_id: string | null;
  user_id: string | null;
  level: string | null;
  status: string;
  disposition: Disposition;
  confidence: string;
  escalate: boolean;
  run_id: string | null;
  created_utc: string;
}

export interface CaseDetail {
  alert_id: string;
  verdict: Verdict;
  alert: Alert | null;
  report_markdown: string | null;
  snapshot: Record<string, unknown> | null;
}

export interface JobInfo {
  job_id: string;
  status: "queued" | "running" | "finished" | "failed";
  agent: string;
  run_id: string | null;
  investigation_id: string;
  created_utc: string;
  finished_utc: string | null;
  stop_reason: string | null;
  error: string | null;
  event_count: number;
  verdict: Verdict | null;
}

export interface AgentEvent {
  seq: number;
  run_id: string | null;
  type: string;
  timestamp_utc: string;
  data: Record<string, any>;
}

export interface RunSummary {
  /** Models that actually answered; model_name is the configured primary. */
  models_used?: string[];
  run_id: string;
  saved_at_utc: string | null;
  agent_name: string | null;
  scenario_id: string | null;
  model_name: string | null;
  stop_reason: string | null;
  disposition: Disposition | null;
  confidence: string | null;
  escalate: boolean | null;
  complete: boolean;
}

export interface Hypothesis {
  hypothesis_id: string;
  statement: string;
  status: string;
  // Missing in runs saved before scoring existed.
  support_score?: number;
  contradict_score?: number;
  evidence_for?: string[];
  evidence_against?: string[];
}

export interface RunDetail {
  run_id: string;
  meta: Record<string, any> | null;
  final_state: {
    stop_reason: string | null;
    stop_detail: string | null;
    seed_alert?: string;
    hypotheses: Hypothesis[];
    evidence?: EvidenceItem[];
    entities?: { entity_type: string; entity_id: string; label: string | null }[];
    tool_history: { step: number; query_id: string; tool_name: string; arguments: Record<string, unknown>; ok: boolean; row_count: number; error: string | null }[];
    usage: { tool_calls: number; rows_returned: number; total_tokens: number; elapsed_seconds: number };
  } | null;
  verdict: Verdict | null;
  report_markdown: string | null;
  llm_calls: { call_id: string; model_name: string; latency_ms: number; usage: { total_tokens: number }; fallback_used?: boolean; fallback_reasons?: string[] }[];
}

export interface RecordLookup {
  table: string;
  record: Record<string, unknown>;
}
