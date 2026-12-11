import { lazy, Suspense, useEffect, useMemo, useState } from "react";
import { motion } from "motion/react";
import {
  Activity,
  ArrowDownRight,
  ArrowUpRight,
  Bell,
  Boxes,
  ChartNoAxesCombined,
  ChevronRight,
  CircleHelp,
  Command,
  Database,
  Fingerprint,
  Gauge,
  LayoutDashboard,
  FlaskConical,
  ShieldCheck,
  Shield,
  Sparkles,
  Workflow,
  Zap,
} from "lucide-react";
import { Link, Route, Routes } from "react-router-dom";
import AttackCsvTable from "./components/dashboard/AttackCsvTable";
import AttackTypeBreakdown from "./components/dashboard/AttackTypeBreakdown";
import CapturePanel from "./components/dashboard/CapturePanel";
import LiveAlertFeed from "./components/dashboard/LiveAlertFeed";
import ModelComparisonView from "./components/dashboard/ModelComparisonView";
import NetworkRadar from "./components/dashboard/NetworkRadar";
import ReasoningPanel from "./components/dashboard/ReasoningPanel";
import TrafficChart from "./components/dashboard/TrafficChart";
import { useAlertSocket } from "./hooks/useWebSocket";
import {
  getBenchmark,
  getDiagnostics,
  getHealth,
  getMetricsSummary,
  getModelStatus,
  getOverview,
  getQualityMetrics,
  getStats,
  startReplay,
  stopReplay,
} from "./lib/api";
import { Badge } from "./components/ui/badge";
import { Button } from "./components/ui/button";
import { Card } from "./components/ui/card";
import type { Alert, Comparison, Health, Stats, TriageEvent } from "./types/alert";
import type { QualityMetrics } from "./lib/api";

const WorkflowPage = lazy(() => import("./pages/WorkflowPage"));
const EvaluationPage = lazy(() => import("./pages/EvaluationPage"));

export default function App() {
  return (
    <Routes>
      <Route path="/" element={<DashboardPage />} />
      <Route
        path="/workflow"
        element={(
          <Suspense fallback={<div className="app-loading">Loading workflow studio…</div>}>
            <WorkflowPage />
          </Suspense>
        )}
      />
      <Route
        path="/architecture"
        element={(
          <Suspense fallback={<div className="app-loading">Loading architecture…</div>}>
            <WorkflowPage />
          </Suspense>
        )}
      />
      <Route
        path="/evaluation/*"
        element={(
          <Suspense fallback={<div className="app-loading">Loading research console…</div>}>
            <EvaluationPage />
          </Suspense>
        )}
      />
      <Route path="*" element={<div className="app-loading">Page not found — <Link to="/">return to overview</Link></div>} />
    </Routes>
  );
}

function DashboardPage() {
  const { alerts, connected, series, historyError } = useAlertSocket();
  const [selected, setSelected] = useState<Alert | null>(null);
  const [health, setHealth] = useState<Health | null>(null);
  const [stats, setStats] = useState<Stats | null>(null);
  const [comparison, setComparison] = useState<Comparison | null>(null);
  const [qualityMetrics, setQualityMetrics] = useState<{
    live_agent: QualityMetrics;
    ml_detector: QualityMetrics;
    rag_retrieval: QualityMetrics;
    labeled_samples: number;
    note: string;
  } | null>(null);
  const [modelStatus, setModelStatus] = useState<{
    available?: boolean;
    winner?: string;
    reason?: string;
    model_path?: string;
    dataset_fingerprint?: string;
    datasets?: string[];
    model_rankings?: Array<{
      name: string;
      accuracy?: number;
      f1_macro?: number;
      precision_macro?: number;
      recall_macro?: number;
      attack_detection?: {
        precision?: number;
        recall?: number;
        f1?: number;
        false_positive_rate?: number;
        false_negative_rate?: number;
      };
    }>;
  } | null>(null);
  const [diagnostics, setDiagnostics] = useState<{
    service?: string;
    environment?: string;
    model?: { available?: boolean; winner?: string; model_path?: string; datasets?: string[] };
    llm?: {
      provider?: string;
      ollama_available?: boolean;
      anthropic_configured?: boolean;
      adapter?: string;
    };
    rag?: { index_size?: number; available?: boolean; embedding_model?: string; datasets?: string[] };
  } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [feedFilter, setFeedFilter] = useState<"all" | "ATTACK" | "BENIGN" | "SUSPICIOUS">("all");
  const [triageUpdates, setTriageUpdates] = useState<Record<number, "open" | "acknowledged" | "resolved">>({});
  const [triageHistoryUpdates, setTriageHistoryUpdates] = useState<Record<number, TriageEvent[]>>({});

  useEffect(() => {
    if (historyError) setError(historyError);
  }, [historyError]);

  useEffect(() => {
    void Promise.all([
      getOverview().catch(() => null),
      getBenchmark().catch(() => null),
      getModelStatus().catch(() => ({ available: false, reason: "No model registry found." })),
      getDiagnostics().catch(() => ({
        model: { available: false },
        llm: { adapter: "retrieval fallback" },
        rag: { available: false, index_size: 0 },
      })),
      getHealth().catch(() => null),
      getMetricsSummary().catch(() => ({ summary: { status: "unknown" } })),
      getQualityMetrics().catch(() => null),
    ])
      .then(([overview, nextBenchmark, nextModelStatus, nextDiagnostics, nextHealth, nextMetricsSummary, nextQuality]) => {
        const mergedHealth = overview ?? nextHealth ?? null;
        const modelStatusPayload = nextModelStatus as {
          available?: boolean;
          winner?: string;
          reason?: string;
          model_path?: string;
          dataset_fingerprint?: string;
          datasets?: string[];
          model_rankings?: Array<{
            name: string;
            accuracy?: number;
            f1_macro?: number;
            precision_macro?: number;
            recall_macro?: number;
            attack_detection?: {
              precision?: number;
              recall?: number;
              f1?: number;
              false_positive_rate?: number;
              false_negative_rate?: number;
            };
          }>;
        };
        const mergedModel = overview
          ? {
              ...modelStatusPayload,
              ...overview.model,
              model_rankings: modelStatusPayload.model_rankings,
            }
          : modelStatusPayload;
        const mergedDiagnostics = overview
          ? {
              service: overview.service,
              environment: overview.environment,
              version: overview.version,
              model: overview.model,
              llm: overview.llm,
              rag: overview.rag,
            }
          : nextDiagnostics;

        const enhancedHealth = {
          ...(mergedHealth as Health | null),
          slo: nextMetricsSummary?.summary ?? (mergedHealth as Health | null)?.slo ?? undefined,
        } as Health | null;

        setHealth(enhancedHealth);
        setComparison(nextBenchmark);
        setQualityMetrics(nextQuality);
        setModelStatus(mergedModel as typeof modelStatus);
        setDiagnostics(mergedDiagnostics as typeof diagnostics);
        if (!overview && !nextHealth) {
          setError("Backend /health is unreachable. Start uvicorn on port 8000.");
        }
      })
      .catch(() => setError("Backend /health is unreachable. Start uvicorn on port 8000."));
  }, []);

  useEffect(() => {
    const timer = window.setInterval(() => {
      void getStats().then(setStats).catch(() => undefined);
    }, 2000);
    return () => window.clearInterval(timer);
  }, []);

  useEffect(() => {
    const timer = window.setInterval(() => {
      void getQualityMetrics().then(setQualityMetrics).catch(() => undefined);
    }, 10000);
    return () => window.clearInterval(timer);
  }, []);

  useEffect(() => {
    if (!selected && alerts[0]) setSelected(alerts[0]);
  }, [alerts, selected]);

  const byType = useMemo(() => {
    if (stats?.by_type && Object.keys(stats.by_type).length) return stats.by_type;
    const counts: Record<string, number> = {};
    for (const alert of alerts) {
      counts[alert.attack_type] = (counts[alert.attack_type] || 0) + 1;
    }
    return counts;
  }, [alerts, stats]);

  const triagedAlerts = useMemo(
    () => alerts.map((alert) => (
      alert.id !== null && triageUpdates[alert.id]
        ? { ...alert, triage_status: triageUpdates[alert.id] }
        : alert
    )),
    [alerts, triageUpdates],
  );

  const visibleAlerts = useMemo(() => {
    if (feedFilter === "all") return triagedAlerts;
    return triagedAlerts.filter((alert) => alert.verdict === feedFilter);
  }, [triagedAlerts, feedFilter]);

  useEffect(() => {
    if (!visibleAlerts.length) return;
    if (!selected || !visibleAlerts.some((alert) => (alert.id ?? 0) === (selected.id ?? 0))) {
      setSelected(visibleAlerts[0]);
    }
  }, [selected, visibleAlerts]);

  const selectedAlert = selected && selected.id !== null
    ? {
        ...selected,
        triage_status: triageUpdates[selected.id] ?? selected.triage_status ?? "open",
        triage_history: triageHistoryUpdates[selected.id] ?? selected.triage_history ?? [],
      }
    : selected;

  const hot = alerts[0]?.verdict === "ATTACK";
  const modelReady = Boolean(modelStatus?.available || diagnostics?.model?.available);
  const winningMetrics = modelStatus?.model_rankings?.find(
    (ranking) => ranking.name === modelStatus.winner,
  ) ?? modelStatus?.model_rankings?.[0];
  const llmReady = Boolean(
    diagnostics?.llm?.ollama_available || diagnostics?.llm?.anthropic_configured,
  );
  const ragReady = Boolean((diagnostics?.rag?.index_size ?? 0) > 0 || (health?.index_size ?? 0) > 0);
  const captureReady = Boolean(health?.capture?.running || health?.capture?.npcap);
  const readinessScore = Math.round(
    ((Number(modelReady) + Number(llmReady) + Number(ragReady) + Number(captureReady)) / 4) * 100,
  );
  const readinessLabel = readinessScore >= 75 ? "Healthy" : readinessScore >= 50 ? "Degraded" : "Standby";

  const topAttackType = useMemo(() => {
    const entries = Object.entries(byType);
    if (!entries.length) return { name: "No activity", value: 0 };
    const [name, value] = entries.sort((a, b) => b[1] - a[1])[0];
    return { name, value };
  }, [byType]);

  const sloStatus = health?.slo?.status ?? "unknown";
  const errorRate = health?.slo?.error_rate_60s ?? 0;
  const budgetRemaining = health?.slo?.error_budget_remaining ?? 1;
  const sloWindows = health?.slo?.windows ?? {};
  const incidentSummary = Object.entries(sloWindows)
    .sort((a, b) => Number(a[0].replace(/[a-z]/gi, "")) - Number(b[0].replace(/[a-z]/gi, "")))
    .map(([label, data]) => ({
      label,
      status: data.status ?? "healthy",
      rate: ((data.error_rate ?? 0) * 100).toFixed(1),
    }));
  const missionCards = [
    {
      label: "Threat posture",
      value: readinessLabel,
      accent: readinessScore >= 75 ? "emerald" : readinessScore >= 50 ? "amber" : "slate",
      detail: `${readinessScore}% signal coverage`,
    },
    {
      label: "SLO state",
      value: sloStatus === "unknown" ? "N/A" : sloStatus,
      accent: sloStatus === "critical" ? "rose" : sloStatus === "degraded" ? "amber" : "emerald",
      detail: `${(errorRate * 100).toFixed(1)}% 60s error rate • ${(budgetRemaining * 100).toFixed(0)}% budget left`,
    },
    {
      label: "Top attack type",
      value: topAttackType.name,
      accent: "sky",
      detail: `${topAttackType.value} flows in the current window`,
    },
    {
      label: "Control plane",
      value: connected ? "Stable" : "Watching",
      accent: connected ? "emerald" : "amber",
      detail: connected ? "WebSocket stream healthy" : "reconnecting to backend",
    },
  ];

  async function onReplay() {
    setBusy(true);
    setError(null);
    try {
      await startReplay(40);
    } catch {
      setError("Could not start replay.");
    } finally {
      setBusy(false);
    }
  }

  async function onStopReplay() {
    setBusy(true);
    setError(null);
    try {
      await stopReplay();
    } catch {
      setError("Could not stop replay.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="dashboard-shell">
      <aside className="dashboard-sidebar">
        <Link to="/" className="brand-lockup" aria-label="Sentinel home">
          <span className="brand-mark"><Shield size={20} strokeWidth={2.2} /></span>
          <span><strong>sentinel</strong><small>THREAT INTELLIGENCE</small></span>
        </Link>

        <div className="sidebar-workspace">
          <span className="workspace-avatar"><Fingerprint size={17} /></span>
          <span><strong>Security Ops</strong><small>Workspace / default</small></span>
          <ChevronRight className="ml-auto text-slate-600" size={15} />
        </div>

        <div className="mode-switcher" aria-label="Application mode">
          <Link to="/" className="mode-button is-active">
            <ShieldCheck size={18} />
            <span><strong>Production Mode</strong><small>Live Security Operations</small></span>
          </Link>
          <Link to="/evaluation" className="mode-button">
            <FlaskConical size={18} />
            <span><strong>Research Mode</strong><small>AI Model & Dataset Laboratory</small></span>
          </Link>
        </div>

        <nav className="sidebar-nav" aria-label="Main navigation">
          <p className="sidebar-label">WORKSPACE</p>
          <Link to="/" className="sidebar-link active"><LayoutDashboard size={17} /> Overview <span className="nav-indicator" /></Link>
          <a href="/#traffic" className="sidebar-link"><ChartNoAxesCombined size={17} /> Live Monitoring</a>
          <a href="/#incidents" className="sidebar-link"><Bell size={17} /> Threat Intelligence <span className="nav-count">{alerts.filter((alert) => alert.verdict === "ATTACK").length}</span></a>
          <a href="/#reasoning" className="sidebar-link"><Activity size={17} /> Agent Analysis</a>
          <a href="/#attack-logs" className="sidebar-link"><Database size={17} /> Incident Reports</a>
          <Link to="/workflow" className="sidebar-link"><Workflow size={17} /> Architecture</Link>
          <Link to="/evaluation" className="sidebar-link"><ChartNoAxesCombined size={17} /> Model evaluation</Link>

          <p className="sidebar-label sidebar-label-spaced">INTELLIGENCE</p>
          <a href="#model-performance" className="sidebar-link"><Boxes size={17} /> Model performance</a>
          <a href="#attack-logs" className="sidebar-link"><Database size={17} /> Evidence vault</a>
        </nav>

        <Card className="sidebar-health">
          <div className="flex items-center justify-between">
            <span className="sidebar-health-icon"><Activity size={15} /></span>
            <Badge tone={connected ? "success" : "warning"}><span className={`status-dot ${connected ? "is-live" : ""}`} />{connected ? "Live" : "Connecting"}</Badge>
          </div>
          <p className="mt-3 text-xs font-semibold text-slate-200">System monitor</p>
          <p className="mt-1 text-[10px] leading-relaxed text-slate-500">Threat signals are monitored continuously.</p>
          <div className="sidebar-health-meter"><span style={{ width: `${readinessScore}%` }} /></div>
          <div className="mt-2 flex justify-between font-mono text-[9px] uppercase tracking-wider text-slate-600">
            <span>Readiness</span><span>{readinessScore}%</span>
          </div>
        </Card>

        <div className="sidebar-footer">
          <a className="sidebar-link" href="#help"><CircleHelp size={16} /> Help center</a>
          <div className="user-profile">
            <span className="user-avatar">SO</span>
            <span><strong>Security operator</strong><small>Administrator</small></span>
            <span className="profile-menu">···</span>
          </div>
        </div>
      </aside>

      <div className="dashboard-content">
        <header className="dashboard-topbar">
          <div className="breadcrumbs"><span>Workspace</span><ChevronRight size={14} /><strong>Overview</strong></div>
          <div className="topbar-actions">
            <Badge tone={connected ? "success" : "warning"}><span className={`status-dot ${connected ? "is-live" : ""}`} />{connected ? "All systems operational" : "Reconnecting"}</Badge>
            <span className="topbar-divider" />
            <span className="topbar-date">{new Intl.DateTimeFormat("en", { weekday: "short", month: "short", day: "numeric" }).format(new Date())}</span>
            <Button variant="ghost" size="icon" aria-label="Notifications"><Bell size={17} /></Button>
            <Button variant="ghost" size="icon" aria-label="Command menu"><Command size={17} /></Button>
          </div>
        </header>

        <div className="dashboard-body">
          <section className="dashboard-page-heading">
            <div>
              <p className="eyebrow"><Sparkles size={13} /> THREAT OPERATIONS CENTER</p>
              <h1>Good evening, operator <span className="heading-wave">✳</span></h1>
              <p>Here’s what’s happening across your network right now.</p>
            </div>
            <div className="heading-actions">
              <Button variant="outline" asChild><Link to="/workflow"><Workflow size={15} />System architecture</Link></Button>
              <Button onClick={() => void onReplay()} disabled={busy}><Zap size={15} />{busy ? "Starting…" : "Run replay"}</Button>
              <Button variant="secondary" onClick={() => void onStopReplay()} disabled={busy}>Stop replay</Button>
            </div>
          </section>

      {error && (
        <p className="mx-auto mt-4 max-w-7xl rounded-xl border border-accent-red/30 bg-accent-red/10 px-4 py-3 text-sm text-accent-red">
          {error}
        </p>
      )}

      <section className="dashboard-hero mx-auto mt-6 max-w-7xl rounded-3xl border border-sky-500/20 bg-gradient-to-br from-slate-950/80 via-slate-900/80 to-sky-950/50 p-5 shadow-2xl shadow-sky-950/20">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between">
          <div>
            <p className="font-mono text-[10px] uppercase tracking-[0.32em] text-sky-200/70">Operations pulse</p>
            <h2 className="mt-2 text-2xl font-semibold text-white">{readinessLabel} security posture</h2>
            <p className="mt-1 text-xs text-slate-500">Your network is being watched. Here’s the current signal health.</p>
          </div>
          <div className="flex items-center gap-3">
            <div className="h-2.5 w-36 overflow-hidden rounded-full bg-white/10">
              <div
                className="h-full rounded-full bg-gradient-to-r from-emerald-400 via-sky-400 to-cyan-300"
                style={{ width: `${readinessScore}%` }}
              />
            </div>
            <span className="font-mono text-xs uppercase tracking-[0.2em] text-slate-200">{readinessScore}%</span>
          </div>
        </div>

        <div className="mt-5 grid gap-3 md:grid-cols-2 xl:grid-cols-4">
          {missionCards.map((card) => (
            <div
              key={card.label}
              className="rounded-2xl border border-white/10 bg-slate-950/60 p-4"
            >
              <p className="font-mono text-[10px] uppercase tracking-[0.24em] text-slate-500">{card.label}</p>
              <div className="mt-3 flex items-center justify-between gap-3">
                <p className="text-xl font-semibold text-white">{card.value}</p>
                <span
                  className={`rounded-full border px-2 py-1 font-mono text-[10px] uppercase tracking-[0.2em] ${
                    card.accent === "emerald"
                      ? "border-emerald-400/30 bg-emerald-500/10 text-emerald-200"
                      : card.accent === "amber"
                        ? "border-amber-400/30 bg-amber-500/10 text-amber-200"
                        : card.accent === "rose"
                          ? "border-rose-400/30 bg-rose-500/10 text-rose-200"
                          : card.accent === "sky"
                            ? "border-sky-400/30 bg-sky-500/10 text-sky-200"
                            : "border-white/10 bg-white/5 text-slate-200"
                  }`}
                >
                  {card.accent}
                </span>
              </div>
              <p className="mt-2 text-xs text-slate-400">{card.detail}</p>
            </div>
          ))}
        </div>
      </section>

      <div className="mx-auto mt-6 max-w-7xl" id="model-status">
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-4">
          <OverviewStat
            label="Flows seen"
            value={String(stats?.total ?? alerts.length)}
            sublabel="Session total"
          />
          <OverviewStat
            label="Attack rate"
            value={`${Math.min(100, Math.round(((stats?.attacks ?? alerts.filter((a) => a.verdict === "ATTACK").length) / Math.max(1, stats?.total ?? alerts.length)) * 100))}%`}
            sublabel="of current window"
          />
          <OverviewStat
            label="Avg confidence"
            value={
              alerts.length
                ? `${Math.round(
                    (alerts.reduce((sum, alert) => sum + (alert.confidence || 0), 0) / alerts.length) * 100,
                  )}%`
                : "0%"
            }
            sublabel="Recent alerts"
          />
          <OverviewStat
            label="Risk score"
            value={String(Math.min(100, Math.max(0, readinessScore)))}
            sublabel={readinessLabel}
          />
        </div>
      </div>

      <div className="mx-auto mt-6 max-w-7xl">
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-4">
          <HealthCard
            label="Model signal"
            value={modelStatus?.winner || (modelReady ? "Ready" : "Offline")}
            status={modelReady ? "online" : "idle"}
            detail={modelStatus?.reason || modelStatus?.datasets?.join(", ") || "Fallback-only mode"}
          />
          <HealthCard
            label="LLM status"
            value={diagnostics?.llm?.adapter || health?.llm_adapter || "retrieval fallback"}
            status={llmReady ? "online" : "idle"}
            detail={diagnostics?.llm?.provider || health?.llm_provider || "Local heuristic"}
          />
          <HealthCard
            label="RAG index"
            value={`${diagnostics?.rag?.index_size ?? health?.index_size ?? 0} items`}
            status={ragReady ? "online" : "idle"}
            detail={
              ragReady
                ? diagnostics?.rag?.datasets?.join(" + ") || "Retrieval ready"
                : "Index pending"
            }
          />
          <HealthCard
            label="Capture"
            value={captureReady ? (health?.capture?.running ? "Running" : "Ready") : "Standby"}
            status={captureReady ? "online" : "idle"}
            detail={health?.capture?.engine || "Awaiting interface"}
          />
        </div>
      </div>

      <section className="model-intelligence mx-auto mt-6 max-w-7xl" id="model-performance">
        <div className="model-intelligence-heading">
          <div>
            <p className="eyebrow"><Gauge size={13} /> MODEL PERFORMANCE</p>
            <h2>Detection quality</h2>
            <p>Held-out benchmark results and ground-truth-labeled live outcomes are kept separate.</p>
          </div>
          <Badge tone={modelReady ? "success" : "warning"}>
            <span className={`status-dot ${modelReady ? "is-live" : ""}`} />
            {modelReady ? "Registry verified" : "Fallback mode"}
          </Badge>
        </div>

        <div className="model-metric-groups">
          <div className="model-metric-group">
            <div className="model-metric-group-heading">
              <div><span>OFFLINE BENCHMARK</span><p>{modelStatus?.winner || "Selected model"} · held-out CIC flows</p></div>
              <Fingerprint size={15} />
            </div>
            <div className="model-metric-grid">
              <MetricCard label="Trained model accuracy" value={winningMetrics?.accuracy} primary />
              <MetricCard label="Macro precision" value={winningMetrics?.precision_macro} />
              <MetricCard label="Macro recall" value={winningMetrics?.recall_macro} />
              <MetricCard label="Macro F1" value={winningMetrics?.f1_macro} />
            </div>
          </div>
          <div className="model-metric-group model-metric-group-live">
            <div className="model-metric-group-heading">
              <div><span>LIVE LABELED OUTCOMES</span><p>Requires ground-truth labels; not model confidence or LLM action correctness</p></div>
              <Activity size={15} />
            </div>
            <div className="model-metric-grid">
              <MetricCard
                label="Live detection accuracy"
                value={qualityMetrics?.live_agent.accuracy}
                detail={`${qualityMetrics?.live_agent.n_samples ?? 0} labeled flows`}
                primary
              />
              <MetricCard
                label="Live attack precision"
                value={qualityMetrics?.live_agent.precision}
                detail={`${qualityMetrics?.live_agent.n_predicted_attacks ?? 0} predicted attacks`}
              />
              <MetricCard
                label="Live attack recall"
                value={qualityMetrics?.live_agent.recall}
                detail={`${qualityMetrics?.live_agent.n_attack_samples ?? 0} known attack flows`}
              />
              <MetricCard label="Live attack F1" value={qualityMetrics?.live_agent.f1} />
            </div>
          </div>
        </div>

        <div className="model-quality-grid">
          <div><span>Test attack precision</span><strong>{formatPercent(winningMetrics?.attack_detection?.precision)}</strong></div>
          <div><span>Test attack recall</span><strong>{formatPercent(winningMetrics?.attack_detection?.recall)}</strong></div>
          <div><span>Test false-positive rate</span><strong>{formatPercent(winningMetrics?.attack_detection?.false_positive_rate)}</strong></div>
          <div><span>Test false-negative rate</span><strong>{formatPercent(winningMetrics?.attack_detection?.false_negative_rate)}</strong></div>
          <div><span>ML live accuracy · {qualityMetrics?.ml_detector.n_samples ?? 0} samples</span><strong>{formatPercent(qualityMetrics?.ml_detector.accuracy)}</strong></div>
          <div><span>RAG live accuracy · {qualityMetrics?.rag_retrieval.n_samples ?? 0} samples</span><strong>{formatPercent(qualityMetrics?.rag_retrieval.accuracy)}</strong></div>
        </div>
      </section>

      <div className="slo-panel mx-auto mt-6 max-w-7xl rounded-3xl border border-white/10 bg-slate-950/60 p-5">
        <div className="mb-4 flex items-center justify-between gap-4">
          <div>
            <p className="font-mono text-[10px] uppercase tracking-[0.3em] text-slate-400">Incident drill-down</p>
            <h3 className="mt-2 text-xl font-semibold text-white">Service health timeline</h3>
          </div>
          <span className="rounded-full border border-slate-600/40 bg-slate-800/80 px-3 py-1 font-mono text-[10px] uppercase tracking-[0.2em] text-slate-200">
            {sloStatus}
          </span>
        </div>
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-4">
          {incidentSummary.length ? (
            incidentSummary.map((window) => (
              <div key={window.label} className="rounded-2xl border border-white/10 bg-slate-900/70 p-4">
                <div className="flex items-center justify-between gap-3">
                  <p className="font-mono text-[10px] uppercase tracking-[0.2em] text-slate-500">{window.label}</p>
                  <span
                    className={`rounded-full border px-2 py-1 font-mono text-[9px] uppercase tracking-[0.2em] ${
                      window.status === "critical"
                        ? "border-rose-400/30 bg-rose-500/10 text-rose-200"
                        : window.status === "degraded"
                          ? "border-amber-400/30 bg-amber-500/10 text-amber-200"
                          : "border-emerald-400/30 bg-emerald-500/10 text-emerald-200"
                    }`}
                  >
                    {window.status}
                  </span>
                </div>
                <p className="mt-4 text-2xl font-semibold text-white">{window.rate}%</p>
                <p className="mt-2 text-xs text-slate-400">error rate</p>
              </div>
            ))
          ) : (
            <div className="rounded-2xl border border-dashed border-white/10 bg-slate-900/40 p-4 text-sm text-slate-400 md:col-span-2 xl:col-span-4">
              No SLO window data yet. Metrics are still initializing.
            </div>
          )}
        </div>
      </div>

      <div className="mx-auto mt-6 max-w-7xl" id="capture">
        <CapturePanel onError={setError} />
      </div>

      <div className="mx-auto mt-4 grid max-w-7xl grid-cols-1 gap-4 xl:grid-cols-12" id="traffic">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:col-span-4 xl:grid-cols-1">
          <NetworkRadar hot={Boolean(hot)} />
          <div className="grid grid-cols-3 gap-3 rounded-2xl border border-white/5 bg-ink-900/70 p-4">
            <Metric label="Flows" value={stats?.total ?? alerts.length} />
            <Metric label="Attacks" value={stats?.attacks ?? alerts.filter((a) => a.verdict === "ATTACK").length} danger />
            <Metric label="Benign" value={stats?.benign ?? 0} />
          </div>
        </div>
        <div className="flex flex-col gap-4 xl:col-span-8">
          <TrafficChart series={series} />
          <AttackTypeBreakdown byType={byType} />
        </div>
        <div className="xl:col-span-5" id="incidents">
          <LiveAlertFeed
            alerts={visibleAlerts}
            selectedId={selectedAlert?.id ?? null}
            onSelect={setSelected}
            activeFilter={feedFilter}
            onFilterChange={setFeedFilter}
          />
        </div>
        <div className="flex flex-col gap-4 xl:col-span-7">
          <ReasoningPanel
            alert={selectedAlert}
            onTriageChange={(alertId, status, history) => {
              setTriageUpdates((current) => ({ ...current, [alertId]: status }));
              setTriageHistoryUpdates((current) => ({ ...current, [alertId]: history }));
            }}
          />
          <ModelComparisonView data={comparison} />
        </div>
        <div className="xl:col-span-12" id="attack-logs">
          <AttackCsvTable />
        </div>
      </div>
        </div>
      </div>
    </main>
  );
}

function OverviewStat({
  label,
  value,
  sublabel,
}: {
  label: string;
  value: string;
  sublabel: string;
}) {
  return (
    <motion.div
      whileHover={{ y: -2 }}
      className="metric-card rounded-2xl border border-white/10 bg-slate-950/60 p-4"
    >
      <div className="flex items-center justify-between gap-2">
        <p className="font-mono text-[10px] uppercase tracking-[0.18em] text-slate-500">{label}</p>
        <span className="metric-icon">
          {label === "Flows seen" ? <Activity size={16} /> : label === "Attack rate" ? <ArrowUpRight size={16} /> : label === "Avg confidence" ? <Gauge size={16} /> : <Shield size={16} />}
        </span>
      </div>
      <p className="mt-3 text-3xl font-semibold tracking-tight text-white">{value}</p>
      <p className="mt-2 flex items-center gap-1 text-[11px] text-slate-500"><ArrowDownRight size={12} className="text-emerald-300" />{sublabel}</p>
    </motion.div>
  );
}

function MetricCard({
  label,
  value,
  detail,
  primary = false,
}: {
  label: string;
  value: number | null | undefined;
  detail?: string;
  primary?: boolean;
}) {
  const percentage = value != null && Number.isFinite(value) ? Math.min(100, Math.max(0, value * 100)) : null;

  return (
    <div className={`model-metric-card${primary ? " model-metric-primary" : ""}`}>
      <div className="model-metric-label"><span>{label}</span></div>
      <strong>{percentage == null ? "N/A" : `${percentage.toFixed(2)}%`}</strong>
      <div className="model-metric-bar" aria-hidden="true">
        <span style={{ width: `${percentage ?? 0}%` }} />
      </div>
      <p>{detail || (percentage == null ? "Not enough labeled data to evaluate" : "Based on evaluated labeled flows")}</p>
    </div>
  );
}

function formatPercent(value: number | null | undefined) {
  return value != null && Number.isFinite(value) ? `${(value * 100).toFixed(2)}%` : "N/A";
}

function HealthCard({
  label,
  value,
  detail,
  status,
}: {
  label: string;
  value: string;
  detail: string;
  status: "online" | "idle";
}) {
  const tone =
    status === "online"
      ? "border-emerald-400/25 bg-emerald-500/10 text-emerald-200"
      : "border-white/10 bg-slate-900/70 text-slate-300";

  return (
    <motion.div
      whileHover={{ y: -2, scale: 1.01 }}
      transition={{ duration: 0.15 }}
      className={`health-card rounded-2xl border p-4 shadow-lg shadow-slate-950/10 ${tone}`}
    >
      <p className="font-mono text-[10px] uppercase tracking-[0.24em] text-slate-400">{label}</p>
      <p className="mt-3 text-xl font-semibold text-white">{value}</p>
      <p className="mt-2 text-xs text-slate-300">{detail}</p>
    </motion.div>
  );
}

function Metric({ label, value, danger }: { label: string; value: number; danger?: boolean }) {
  return (
    <div>
      <p className="font-mono text-[10px] uppercase tracking-wider text-slate-500">{label}</p>
      <p className={`mt-1 text-2xl font-semibold ${danger ? "text-accent-red" : "text-white"}`}>{value}</p>
    </div>
  );
}
