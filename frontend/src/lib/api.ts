import type { Alert, Comparison, Health, Stats, TriageEvent } from "../types/alert";

export async function getHealth(): Promise<Health> {
  const response = await fetch("/health");
  if (!response.ok) throw new Error("health failed");
  return response.json();
}

export async function getMetricsSummary(): Promise<{
  summary?: {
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
  last_path?: string;
  last_status?: number;
}> {
  const response = await fetch("/api/metrics/summary");
  if (!response.ok) throw new Error("metrics summary failed");
  return response.json();
}

export async function getStats(): Promise<Stats> {
  const response = await fetch("/api/stats");
  if (!response.ok) throw new Error("stats failed");
  return response.json();
}

export async function getAlerts(limit = 80): Promise<{ total: number; items: Alert[] }> {
  const response = await fetch(`/api/alerts?limit=${limit}`);
  if (!response.ok) throw new Error("alerts failed");
  return response.json();
}

export async function updateAlertTriage(
  alertId: number,
  status: "open" | "acknowledged" | "resolved",
): Promise<{
  id: number;
  triage_status: "open" | "acknowledged" | "resolved";
  triage_history: TriageEvent[];
}> {
  const response = await fetch(`/api/alerts/${alertId}/triage`, {
    method: "PATCH",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ status }),
  });
  if (!response.ok) throw new Error("alert triage update failed");
  return response.json();
}

export async function startReplay(n = 36): Promise<void> {
  const response = await fetch(`/api/replay/start?n=${n}`, { method: "POST" });
  if (!response.ok) throw new Error("replay start failed");
}

export async function stopReplay(): Promise<void> {
  const response = await fetch("/api/replay/stop", { method: "POST" });
  if (!response.ok) throw new Error("replay stop failed");
}

export async function getBenchmark(): Promise<Comparison> {
  const response = await fetch("/api/benchmark");
  if (!response.ok) throw new Error("benchmark failed");
  return response.json();
}

export type QualityMetrics = {
  n_samples: number;
  n_attack_samples: number;
  n_benign_samples: number;
  n_predicted_attacks: number;
  accuracy: number | null;
  precision: number | null;
  recall: number | null;
  f1: number | null;
  false_positive_rate?: number;
  false_negative_rate?: number;
};

export async function getQualityMetrics(): Promise<{
  live_agent: QualityMetrics;
  ml_detector: QualityMetrics;
  rag_retrieval: QualityMetrics;
  labeled_samples: number;
  note: string;
}> {
  const response = await fetch("/api/metrics/quality");
  if (!response.ok) throw new Error("quality metrics failed");
  return response.json();
}

export async function getModelStatus(): Promise<{
  available: boolean;
  winner?: string;
  model_path?: string;
  artifact_dir?: string;
  dataset_fingerprint?: string;
  feature_columns?: string[];
  class_order?: string[];
  datasets?: string[];
  model_rankings?: Array<{
    name: string;
    f1_macro?: number;
    accuracy?: number;
    precision_macro?: number;
    recall_macro?: number;
    recall_weighted?: number;
    attack_detection?: {
      precision?: number;
      recall?: number;
      f1?: number;
      false_positive_rate?: number;
      false_negative_rate?: number;
    };
  }>;
  reason?: string;
}> {
  const response = await fetch("/api/model/status");
  if (!response.ok) throw new Error("model status failed");
  return response.json();
}

export async function getDiagnostics(): Promise<{
  service?: string;
  environment?: string;
  version?: string;
  model?: { available?: boolean; winner?: string; model_path?: string; datasets?: string[] };
  llm?: {
    provider?: string;
    ollama_available?: boolean;
    anthropic_configured?: boolean;
    adapter?: string;
  };
  rag?: { index_size?: number; available?: boolean; embedding_model?: string; datasets?: string[] };
}> {
  const response = await fetch("/api/diagnostics");
  if (!response.ok) throw new Error("diagnostics failed");
  return response.json();
}

export async function getOverview(): Promise<{
  status?: string;
  service?: string;
  environment?: string;
  version?: string;
  llm_provider?: string;
  llm_adapter?: string;
  ollama_up?: boolean;
  index_size?: number;
  model_available?: boolean;
  model_winner?: string;
  model_datasets?: string[];
  capture?: { running?: boolean; engine?: string; npcap?: boolean };
  model?: { available?: boolean; winner?: string; model_path?: string; datasets?: string[] };
  llm?: {
    provider?: string;
    ollama_available?: boolean;
    anthropic_configured?: boolean;
    adapter?: string;
  };
  rag?: { index_size?: number; available?: boolean; embedding_model?: string; datasets?: string[] };
}> {
  const response = await fetch("/api/overview");
  if (!response.ok) throw new Error("overview failed");
  return response.json();
}

export type CaptureIface = { name: string; description?: string; ips?: string[] };

export type CaptureStatus = {
  running: boolean;
  session_id: string;
  iface: string;
  packets: number;
  flows: number;
  attacks: number;
  last_error: string;
  engine: string;
  npcap: boolean;
  interfaces: CaptureIface[];
  started_at?: string | null;
  java_cicflowmeter?: { found: boolean; path?: string | null; kind?: string };
  logs?: { attacks: string; flows: string };
};

export async function getCaptureStatus(): Promise<CaptureStatus> {
  const response = await fetch("/api/capture/status");
  if (!response.ok) throw new Error("capture status failed");
  return response.json();
}

export async function startCapture(iface: string): Promise<CaptureStatus> {
  const response = await fetch(`/api/capture/start?iface=${encodeURIComponent(iface)}`, { method: "POST" });
  if (!response.ok) throw new Error("start failed");
  return response.json();
}

export async function stopCapture(): Promise<CaptureStatus> {
  const response = await fetch("/api/capture/stop", { method: "POST" });
  if (!response.ok) throw new Error("stop failed");
  return response.json();
}

export async function getAttackLogs(limit = 80): Promise<{ path: string; items: Record<string, string>[] }> {
  const response = await fetch(`/api/capture/logs/attacks?limit=${limit}`);
  if (!response.ok) throw new Error("logs failed");
  return response.json();
}

export async function uploadPcap(file: File): Promise<{
  status: string;
  error?: string;
  packets?: number;
  flows?: number;
  attacks?: number;
  session_id?: string;
}> {
  const body = new FormData();
  body.append("file", file);
  const response = await fetch("/api/capture/pcap", { method: "POST", body });
  if (!response.ok) throw new Error("pcap failed");
  return response.json();
}

export type EvaluationOverview = {
  model: {
    available: boolean;
    name?: string;
    version?: string;
    metrics?: Record<string, number>;
    feature_count: number;
    test_samples?: number;
    dataset: string[];
    confusion_matrix?: number[][] | null;
    per_class?: Record<string, { precision: number; recall: number; f1: number; support: number }>;
    classification_type: string;
  };
  experiments: number;
  reports: number;
  limitations: string[];
};

export type Experiment = {
  experiment_id: string;
  status: string;
  dataset: string;
  dataset_version?: string;
  model_name: string;
  model_version?: string;
  n_samples: number;
  created_at: string;
  metrics: Record<string, unknown>;
  config: Record<string, unknown>;
};

async function evaluationGet<T>(path: string): Promise<T> {
  const response = await fetch(path);
  if (!response.ok) throw new Error(`Evaluation request failed: ${response.status}`);
  return response.json();
}

export const getEvaluationOverview = () => evaluationGet<EvaluationOverview>("/api/evaluation/overview");
export const getEvaluationModel = () => evaluationGet<Record<string, any>>("/api/evaluation/model/metrics");
export const getEvaluationConfusionMatrix = () => evaluationGet<Record<string, any>>("/api/evaluation/model/confusion-matrix");
export const getEvaluationAgent = () => evaluationGet<Record<string, any>>("/api/evaluation/agent/metrics");
export const getEvaluationRag = () => evaluationGet<Record<string, any>>("/api/evaluation/rag/metrics");
export const getEvaluationFlows = () => evaluationGet<Record<string, any>>("/api/evaluation/flows/metrics");
export const getEvaluationDatasets = () => evaluationGet<Record<string, any>>("/api/evaluation/datasets");
export const getEvaluationExperiments = (page = 1, search = "") =>
  evaluationGet<{ items: Experiment[]; total: number; page: number; page_size: number }>(
    `/api/evaluation/experiments?page=${page}&page_size=20&search=${encodeURIComponent(search)}`,
  );
export const getEvaluationReports = () =>
  evaluationGet<{ items: Array<{ report_id: string; experiment_id: string; format: string; status: string; created_at: string }> }>(
    "/api/evaluation/reports",
  );

export async function runEvaluation(datasetId = "CIC-DDoS2019", perClass = 8): Promise<Experiment> {
  const response = await fetch("/api/evaluation/experiments/run", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ dataset_id: datasetId, per_class: perClass, model_name: "llm-rag" }),
  });
  if (!response.ok) {
    const payload = await response.json().catch(() => null);
    throw new Error(payload?.detail || "Evaluation failed");
  }
  return response.json();
}

export async function generateEvaluationReport(experimentId: string, format: "json" | "csv" | "pdf") {
  const response = await fetch("/api/evaluation/reports/generate", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ experiment_id: experimentId, format }),
  });
  if (!response.ok) throw new Error("Report generation failed");
  return response.json() as Promise<{ report_id: string; experiment_id: string; format: string; status: string }>;
}

export const getCicDdos2019Dataset = () =>
  evaluationGet<Record<string, any>>("/api/evaluation/datasets/cic-ddos2019");

export async function validateCicDdos2019() {
  const response = await fetch("/api/evaluation/datasets/cic-ddos2019/validate", { method: "POST" });
  if (!response.ok) throw new Error("Dataset validation failed");
  return response.json();
}

export async function preprocessCicDdos2019() {
  const response = await fetch("/api/evaluation/datasets/cic-ddos2019/preprocess", { method: "POST" });
  if (!response.ok) throw new Error("Dataset preprocessing failed");
  return response.json();
}
