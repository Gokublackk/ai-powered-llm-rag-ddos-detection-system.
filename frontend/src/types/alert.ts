export type EvidenceItem = {
  id: string;
  label?: string | null;
  kind?: string | null;
  similarity?: number;
  document?: string;
};

export type TriageEvent = {
  from: "open" | "acknowledged" | "resolved";
  to: "open" | "acknowledged" | "resolved";
  changed_at: string;
};

export type Alert = {
  id: number | null;
  verdict: "BENIGN" | "ATTACK" | "SUSPICIOUS" | string;
  attack_type: string;
  confidence: number;
  severity: "low" | "medium" | "high" | "critical" | string;
  reasoning: string;
  evidence_used: string[];
  evidence?: EvidenceItem[];
  recommended_action: string;
  source: string;
  triage_status?: "open" | "acknowledged" | "resolved";
  triage_history?: TriageEvent[];
  skipped_llm?: boolean;
  destination_port: number;
  flow_packets_s: number;
  flow_bytes_s?: number;
  fwd_packets?: number;
  bwd_packets?: number;
  true_label?: string | null;
  flow_text: string;
  created_at?: string;
  src_ip?: string;
  dst_ip?: string;
  src_port?: number;
  protocol?: string;
  session_id?: string;
  source_file?: string;
};

export type Stats = {
  total: number;
  attacks: number;
  benign: number;
  suspicious: number;
  by_type: Record<string, number>;
  index_size: number;
  replay_running: boolean;
};

export type Health = {
  status: string;
  service: string;
  version: string;
  llm_provider: string;
  llm_adapter: string;
  ollama_up: boolean;
  index_size: number;
  model_datasets?: string[];
  capture?: {
    npcap: boolean;
    running: boolean;
    engine: string;
  };
  slo?: {
    status?: string;
    error_rate_60s?: number;
    recent_requests_60s?: number;
    recent_errors_60s?: number;
    warning_threshold?: number;
    critical_threshold?: number;
    error_budget_remaining?: number;
    windows?: Record<string, {
      window_seconds?: number;
      status?: string;
      error_rate?: number;
      recent_requests?: number;
      recent_errors?: number;
      warning_threshold?: number;
      critical_threshold?: number;
      error_budget_remaining?: number;
    }>;
  };
};

export type Comparison = {
  bicnn_bilstm: {
    accuracy: number | null;
    precision: number | null;
    recall: number | null;
    f1: number | null;
    note?: string;
  };
  llm_rag: {
    accuracy: number;
    precision: number;
    recall: number;
    f1: number;
    n_samples: number;
  } | null;
};
