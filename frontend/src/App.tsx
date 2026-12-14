import { createContext, lazy, Suspense, useCallback, useContext, useEffect, useMemo, useState } from "react";
import type { ReactNode } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowUpRight,
  Bell,
  BrainCircuit,
  ChartNoAxesCombined,
  ChevronRight,
  CircleHelp,
  Database,
  FlaskConical,
  Gauge,
  LayoutDashboard,
  Menu,
  Network,
  Search,
  Shield,
  ShieldCheck,
  Workflow,
  X,
} from "lucide-react";
import type { LucideIcon } from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import {
  Link,
  Navigate,
  NavLink,
  Outlet,
  Route,
  Routes,
  useLocation,
} from "react-router-dom";
import AttackCsvTable from "./components/dashboard/AttackCsvTable";
import AttackTypeBreakdown from "./components/dashboard/AttackTypeBreakdown";
import CapturePanel from "./components/dashboard/CapturePanel";
import LiveAlertFeed from "./components/dashboard/LiveAlertFeed";
import NetworkRadar from "./components/dashboard/NetworkRadar";
import ReasoningPanel from "./components/dashboard/ReasoningPanel";
import TrafficChart from "./components/dashboard/TrafficChart";
import { useAlertSocket } from "./hooks/useWebSocket";
import {
  getHealth,
  getMetricsSummary,
  getOverview,
  getStats,
} from "./lib/api";
import type { Health, Stats, Alert, TriageEvent } from "./types/alert";

const EvaluationPage = lazy(() => import("./pages/EvaluationPage"));
const ArchitecturePage = lazy(() => import("./pages/ArchitecturePage"));

type OverviewData = Awaited<ReturnType<typeof getOverview>>;
type MetricsData = Awaited<ReturnType<typeof getMetricsSummary>>;

type DashboardState = {
  alerts: Alert[];
  alertTotal: number;
  connected: boolean;
  series: { t: number; packets: number; attacks: number }[];
  stats: Stats | null;
  overview: OverviewData | null;
  health: Health | null;
  metrics: MetricsData | null;
  selectedAlert: Alert | null;
  selectAlert: (alert: Alert) => void;
  updateTriage: (alertId: number, status: Alert["triage_status"], history: TriageEvent[]) => void;
  error: string | null;
};

const DashboardContext = createContext<DashboardState | null>(null);

function useDashboard() {
  const context = useContext(DashboardContext);
  if (!context) throw new Error("Dashboard context is unavailable.");
  return context;
}

export default function App() {
  const socket = useAlertSocket();
  const [stats, setStats] = useState<Stats | null>(null);
  const [overview, setOverview] = useState<OverviewData | null>(null);
  const [health, setHealth] = useState<Health | null>(null);
  const [metrics, setMetrics] = useState<MetricsData | null>(null);
  const [refreshError, setRefreshError] = useState<string | null>(null);
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [triageUpdates, setTriageUpdates] = useState<Record<number, {
    status: NonNullable<Alert["triage_status"]>;
    history: TriageEvent[];
  }>>({});

  const refresh = useCallback(async () => {
    const [statsResult, overviewResult, healthResult, metricsResult] = await Promise.allSettled([
      getStats(),
      getOverview(),
      getHealth(),
      getMetricsSummary(),
    ]);
    const unavailable: string[] = [];
    if (statsResult.status === "fulfilled") setStats(statsResult.value);
    else unavailable.push("statistics");
    if (overviewResult.status === "fulfilled") setOverview(overviewResult.value);
    else unavailable.push("component diagnostics");
    if (healthResult.status === "fulfilled") setHealth(healthResult.value);
    else unavailable.push("backend health");
    if (metricsResult.status === "fulfilled") setMetrics(metricsResult.value);
    else unavailable.push("SLO metrics");
    setRefreshError(
      unavailable.length
        ? `Some operational data is unavailable: ${unavailable.join(", ")}.`
        : null,
    );
  }, []);

  useEffect(() => {
    void refresh();
    const timer = window.setInterval(() => void refresh(), 5000);
    return () => window.clearInterval(timer);
  }, [refresh]);

  const alerts = useMemo(
    () => socket.alerts.map((alert) => {
      if (alert.id === null || !triageUpdates[alert.id]) return alert;
      return {
        ...alert,
        triage_status: triageUpdates[alert.id].status,
        triage_history: triageUpdates[alert.id].history,
      };
    }),
    [socket.alerts, triageUpdates],
  );
  const selectedAlert = selectedId === null
    ? alerts[0] ?? null
    : alerts.find((alert) => alert.id === selectedId) ?? null;
  const selectAlert = useCallback((alert: Alert) => setSelectedId(alert.id), []);
  const updateTriage = useCallback((alertId: number, status: Alert["triage_status"], history: TriageEvent[]) => {
    if (!status) return;
    setTriageUpdates((current) => ({ ...current, [alertId]: { status, history } }));
  }, []);

  const state: DashboardState = {
    alerts,
    alertTotal: stats?.total ?? socket.total,
    connected: socket.connected,
    series: socket.series,
    stats,
    overview,
    health,
    metrics,
    selectedAlert,
    selectAlert,
    updateTriage,
    error: refreshError ?? socket.historyError,
  };

  return (
    <DashboardContext.Provider value={state}>
      <Routes>
        <Route element={<ProductionLayout />}>
          <Route index element={<OverviewPage />} />
          <Route path="overview" element={<OverviewPage />} />
          <Route path="monitoring" element={<MonitoringPage />} />
          <Route path="threat-intelligence" element={<ThreatIntelligencePage />} />
          <Route path="agent-analysis" element={<AgentAnalysisPage />} />
          <Route path="incidents" element={<IncidentReportsPage />} />
          <Route
            path="architecture"
            element={<Suspense fallback={<PageLoading /> }><ArchitecturePage /></Suspense>}
          />
        </Route>
        <Route
          path="/research/*"
          element={<Suspense fallback={<PageLoading /> }><EvaluationPage /></Suspense>}
        />
        <Route path="/evaluation/*" element={<LegacyResearchRedirect />} />
        <Route path="/workflow" element={<Navigate to="/architecture" replace />} />
        <Route path="*" element={<NotFoundPage />} />
      </Routes>
    </DashboardContext.Provider>
  );
}

const productionLinks: { to: string; label: string; icon: LucideIcon; end?: boolean }[] = [
  { to: "/overview", label: "Overview", icon: LayoutDashboard },
  { to: "/monitoring", label: "Live Monitoring", icon: ChartNoAxesCombined },
  { to: "/threat-intelligence", label: "Threat Intelligence", icon: Bell },
  { to: "/agent-analysis", label: "Agent Analysis", icon: BrainCircuit },
  { to: "/incidents", label: "Incident Reports", icon: Database },
  { to: "/architecture", label: "System Architecture", icon: Workflow },
];

const pageTitles: Record<string, string> = {
  "/": "Overview",
  "/overview": "Overview",
  "/monitoring": "Live Monitoring",
  "/threat-intelligence": "Threat Intelligence",
  "/agent-analysis": "Agent Analysis",
  "/incidents": "Incident Reports",
  "/architecture": "System Architecture",
};

function ProductionLayout() {
  const { pathname } = useLocation();
  const { connected, health } = useDashboard();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [navigationExpanded, setNavigationExpanded] = useState(true);
  useEffect(() => setMobileOpen(false), [pathname]);
  const pageTitle = pageTitles[pathname] ?? "Security Operations";

  return (
    <main className="dashboard-shell soc-shell">
      {mobileOpen && <button className="soc-scrim" aria-label="Close navigation" onClick={() => setMobileOpen(false)} />}
      <aside className={`dashboard-sidebar soc-sidebar${mobileOpen ? " is-open" : ""}`}>
        <Link to="/overview" className="brand-lockup" aria-label="Sentinel overview">
          <span className="brand-mark"><Shield size={20} /></span>
          <span><strong>sentinel</strong><small>SECURITY OPERATIONS</small></span>
        </Link>

        <div className="mode-switcher" aria-label="Application mode">
          <Link to="/overview" className="mode-button is-active">
            <ShieldCheck size={18} />
            <span><strong>Production Mode</strong><small>Live Security Operations</small></span>
          </Link>
          <Link to="/research" className="mode-button">
            <FlaskConical size={18} />
            <span><strong>Research Mode</strong><small>AI Model &amp; Dataset Laboratory</small></span>
          </Link>
        </div>

        <nav className="sidebar-nav" aria-label="Production navigation">
          <button
            type="button"
            className="sidebar-label soc-nav-toggle"
            aria-label="Toggle production navigation"
            aria-expanded={navigationExpanded}
            onClick={() => setNavigationExpanded((expanded) => !expanded)}
          >
            PRODUCTION WORKSPACE
          </button>
          {navigationExpanded && productionLinks.map(({ to, label, icon: Icon, end }) => (
              <NavLink
                key={to}
                to={to}
                end={end}
                className={({ isActive }) => `sidebar-link${isActive ? " active" : ""}`}
              >
                <Icon size={17} />{label}
                {label === "Threat Intelligence" && <span className="nav-count">{health?.status === "ok" ? "LIVE" : "—"}</span>}
              </NavLink>
            ))}
        </nav>

        <div className="sidebar-health">
          <div className="flex items-center justify-between">
            <span className="sidebar-health-icon"><Activity size={15} /></span>
            <span className={`status-chip ${health?.status === "ok" ? "is-good" : "is-warning"}`}>
              <span className={`status-dot ${health?.status === "ok" ? "is-live" : ""}`} />
              {health?.status === "ok" ? "API online" : "API unavailable"}
            </span>
          </div>
          <p className="mt-3 text-xs font-semibold text-slate-200">Control plane</p>
          <p className="mt-1 text-[10px] leading-relaxed text-slate-500">
            Alert stream {connected ? "connected" : "reconnecting"}.
          </p>
        </div>

        <div className="sidebar-footer">
          <Link className="sidebar-link" to="/agent-analysis"><CircleHelp size={16} /> System details</Link>
          <div className="user-profile">
            <span className="user-avatar">SO</span>
            <span><strong>Security operator</strong><small>Operations workspace</small></span>
          </div>
        </div>
      </aside>

      <div className="dashboard-content">
        <header className="dashboard-topbar">
          <div className="soc-topbar-leading">
            <button className="soc-menu-button" onClick={() => setMobileOpen((open) => !open)} aria-label={mobileOpen ? "Close navigation" : "Open navigation"}>
              {mobileOpen ? <X size={18} /> : <Menu size={18} />}
            </button>
            <div className="breadcrumbs"><span>Production</span><ChevronRight size={14} /><strong>{pageTitle}</strong></div>
          </div>
          <div className="topbar-actions">
            <span className={`status-chip ${connected ? "is-good" : "is-warning"}`}>
              <span className={`status-dot ${connected ? "is-live" : ""}`} />
              {connected ? "Alert stream connected" : "Reconnecting"}
            </span>
            <span className="topbar-divider" />
            <span className="topbar-date">{new Intl.DateTimeFormat("en", { weekday: "short", month: "short", day: "numeric" }).format(new Date())}</span>
          </div>
        </header>
        <div className="dashboard-body"><Outlet /></div>
      </div>
    </main>
  );
}

function PageHeading({ eyebrow, title, description, action }: {
  eyebrow: string;
  title: string;
  description: string;
  action?: ReactNode;
}) {
  return (
    <header className="page-heading">
      <div>
        <p className="eyebrow">{eyebrow}</p>
        <h1>{title}</h1>
        <p>{description}</p>
      </div>
      {action}
    </header>
  );
}

function OverviewPage() {
  const { alerts, connected, stats, overview, health, metrics, error } = useDashboard();
  const categories = stats?.by_type ?? {};
  const topAttack = Object.entries(categories)
    .filter(([name]) => name.toLowerCase() !== "benign")
    .sort((left, right) => right[1] - left[1])[0];
  const avgConfidence = alerts.length
    ? alerts.reduce((sum, alert) => sum + (Number.isFinite(alert.confidence) ? alert.confidence : 0), 0) / alerts.length
    : null;
  const capture = overview?.capture;
  const llm = overview?.llm;
  const rag = overview?.rag;
  const model = overview?.model;
  const greeting = getGreeting();
  const slo = metrics?.summary;

  return (
    <div className="soc-page">
      <PageHeading
        eyebrow="THREAT OPERATIONS CENTER"
        title={`${greeting}, operator.`}
        description="Here's what's happening across your network right now."
        action={<Link className="soc-text-link" to="/architecture">View System Architecture <ArrowUpRight size={15} /></Link>}
      />
      {error && <div className="soc-notice" role="status">{error}</div>}

      <section className="soc-section">
        <div className="section-title"><div><h2>Operations Pulse</h2><p>Monitor the health and security posture of your network.</p></div></div>
        <div className="pulse-grid">
          <PulseCard title="Threat posture" value={stats ? (stats.attacks > 0 ? "Attack records" : "No attack records") : "Unavailable"} detail={`Signal coverage N/A · ${stats?.attacks ?? "—"} recorded attack verdicts`} icon={ShieldCheck} tone={stats?.attacks ? "critical" : "neutral"} />
          <PulseCard title="SLO state" value={slo?.status ?? health?.slo?.status ?? "Unavailable"} detail={`${percentOrNA(slo?.error_rate_60s ?? health?.slo?.error_rate_60s)} error rate · ${percentOrNA(slo?.error_budget_remaining ?? health?.slo?.error_budget_remaining)} budget remaining`} icon={Gauge} tone="neutral" />
          <PulseCard title="Top attack type" value={topAttack?.[0] ?? "Unavailable"} detail={topAttack ? `${topAttack[1]} persisted records` : "No attack category data"} icon={AlertTriangle} tone="warning" />
          <PulseCard title="Control plane" value={health?.status === "ok" ? "API online" : "Unavailable"} detail={`WebSocket ${connected ? "connected" : "disconnected"}`} icon={Activity} tone={health?.status === "ok" && connected ? "good" : "warning"} />
        </div>
      </section>

      <section className="soc-section">
        <div className="section-title"><div><h2>Key operational metrics</h2><p>Based on persisted detection records and the latest available alert stream.</p></div></div>
        <div className="pulse-grid">
          <KpiCard label="Flows seen" value={stats ? stats.total.toLocaleString() : "N/A"} detail="Persisted detection records" icon={Network} />
          <KpiCard label="Attack rate" value={stats && stats.total > 0 ? `${((stats.attacks / stats.total) * 100).toFixed(1)}%` : stats ? "0.0%" : "N/A"} detail="Of persisted detection records" icon={ChartNoAxesCombined} />
          <KpiCard label="Average confidence" value={avgConfidence === null ? "N/A" : `${(avgConfidence * 100).toFixed(1)}%`} detail={avgConfidence === null ? "No alert confidence available" : `Latest ${alerts.length} alerts`} icon={BrainCircuit} />
          <KpiCard label="Risk score" value="N/A" detail="No risk-score metric is exposed by the backend" icon={AlertTriangle} />
        </div>
      </section>

      <section className="soc-section">
        <div className="section-title">
          <div><h2>Recent alerts</h2><p>Latest persisted detection events.</p></div>
          <Link className="soc-text-link" to="/incidents">View All Incidents <ArrowUpRight size={15} /></Link>
        </div>
        <div className="soc-card">
          {alerts.length === 0 ? <EmptyMessage text="No alert records are currently available." /> : (
            <div className="recent-alert-list">
              {alerts.slice(0, 5).map((alert) => (
                <Link to="/incidents" className="recent-alert-row" key={alert.id ?? `${alert.created_at}-${alert.attack_type}`}>
                  <span className={`severity-mark severity-${safeSeverity(alert.severity)}`} />
                  <span className="recent-alert-name"><strong>{alert.attack_type}</strong><small>{alert.verdict} · {alert.source || "source unavailable"}</small></span>
                  <span className="alert-confidence">{percentOrNA(alert.confidence)}</span>
                  <span className="severity-pill">{alert.triage_status ?? "open"}</span>
                  <span className="alert-time">{formatTime(alert.created_at)}</span>
                </Link>
              ))}
            </div>
          )}
        </div>
      </section>

      <section className="soc-section">
        <div className="section-title">
          <div><h2>System component status</h2><p>Runtime information reported by the backend.</p></div>
          <Link className="soc-text-link" to="/agent-analysis">View Technical Details <ArrowUpRight size={15} /></Link>
        </div>
        <div className="component-grid">
          <StatusCard title="Active ML model" value={model?.available ? model.winner ?? "Registered model" : "Unavailable"} detail={model?.available ? "Registry reports an available model" : "No active model reported"} ok={Boolean(model?.available)} />
          <StatusCard title="Associated dataset" value={model?.datasets?.join(", ") || health?.model_datasets?.join(", ") || "Unavailable"} detail="Dataset identity reported by the model registry" ok={Boolean(model?.datasets?.length || health?.model_datasets?.length)} />
          <StatusCard title="LLM status" value={llm?.adapter ?? "Unavailable"} detail={llm?.provider ? `Provider: ${llm.provider}` : "Provider status unavailable"} ok={Boolean(llm?.ollama_available || llm?.anthropic_configured)} />
          <StatusCard title="RAG index" value={rag ? `${rag.index_size ?? 0} items` : "Unavailable"} detail={rag?.available ? "Index available" : "Index unavailable"} ok={Boolean(rag?.available)} />
          <StatusCard title="Capture engine" value={capture?.running ? "Running" : capture?.npcap ? "Ready" : "Unavailable"} detail={capture?.engine ?? "Capture engine status unavailable"} ok={Boolean(capture?.running || capture?.npcap)} />
        </div>
      </section>
    </div>
  );
}

function MonitoringPage() {
  const { alerts, connected, series, stats } = useDashboard();
  const [filter, setFilter] = useState<"all" | "ATTACK" | "BENIGN" | "SUSPICIOUS">("all");
  const [captureError, setCaptureError] = useState<string | null>(null);
  const { selectedAlert, selectAlert } = useDashboard();
  const byType = stats?.by_type ?? {};

  return (
    <div className="soc-page">
      <PageHeading eyebrow="PRODUCTION / TELEMETRY" title="Live Monitoring" description="Capture configuration, live flow activity, and streaming detection verdicts." />
      {captureError && <div className="soc-notice" role="alert">{captureError}</div>}
      <CapturePanel onError={setCaptureError} />
      <section className="soc-metric-strip">
        <SmallMetric label="Persisted records" value={stats?.total.toLocaleString() ?? "N/A"} />
        <SmallMetric label="Attack verdicts" value={stats?.attacks.toLocaleString() ?? "N/A"} />
        <SmallMetric label="Benign verdicts" value={stats?.benign.toLocaleString() ?? "N/A"} />
        <SmallMetric label="Alert WebSocket" value={connected ? "Connected" : "Reconnecting"} />
      </section>
      <div className="soc-two-column">
        <div className="soc-stack">
          <section className="soc-card soc-radar-card">
            <NetworkRadar hot={series.length > 0 && alerts[0]?.verdict === "ATTACK"} connected={connected} />
            <div className="radar-stats">
              <SmallMetric label="Recorded flows" value={stats?.total.toLocaleString() ?? "N/A"} />
              <SmallMetric label="Attack flows" value={stats?.attacks.toLocaleString() ?? "N/A"} />
              <SmallMetric label="Benign flows" value={stats?.benign.toLocaleString() ?? "N/A"} />
            </div>
          </section>
          <AttackTypeBreakdown byType={byType} />
          <p className="soc-footnote">The API currently reports persisted alert totals, not a session-scoped attack mix.</p>
        </div>
        <TrafficChart series={series} />
      </div>
      <section className="soc-section">
        <div className="section-title"><div><h2>Live verdict feed</h2><p>Streamed from the existing alerts WebSocket; no page reload required.</p></div></div>
        <LiveAlertFeed
          alerts={alerts}
          selectedId={selectedAlert?.id ?? null}
          onSelect={selectAlert}
          activeFilter={filter}
          onFilterChange={setFilter}
        />
      </section>
    </div>
  );
}

function ThreatIntelligencePage() {
  const { alerts, selectAlert, selectedAlert, updateTriage } = useDashboard();
  const [period, setPeriod] = useState("all");
  const [category, setCategory] = useState("all");
  const [severity, setSeverity] = useState("all");
  const [source, setSource] = useState("all");
  const categories = [...new Set(alerts.map((alert) => alert.attack_type).filter(Boolean))].sort();
  const sources = [...new Set(alerts.map((alert) => alert.source).filter((value): value is string => Boolean(value)))].sort();
  const filtered = alerts.filter((alert) => {
    if (category !== "all" && alert.attack_type !== category) return false;
    if (severity !== "all" && alert.severity.toLowerCase() !== severity) return false;
    if (source !== "all" && alert.source !== source) return false;
    if (period !== "all") {
      const timestamp = alert.created_at ? new Date(alert.created_at).getTime() : Number.NaN;
      const duration = period === "1h" ? 60 * 60 * 1000 : period === "24h" ? 24 * 60 * 60 * 1000 : 7 * 24 * 60 * 60 * 1000;
      if (!Number.isFinite(timestamp) || Date.now() - timestamp > duration) return false;
    }
    return true;
  });
  const counts = filtered.reduce<Record<string, number>>((result, alert) => {
    result[alert.attack_type] = (result[alert.attack_type] ?? 0) + 1;
    return result;
  }, {});
  const severityCounts = filtered.reduce<Record<string, number>>((result, alert) => {
    const key = alert.severity.toLowerCase();
    result[key] = (result[key] ?? 0) + 1;
    return result;
  }, {});
  const frequency = filtered.reduce<Record<string, number>>((result, alert) => {
    const timestamp = alert.created_at ? new Date(alert.created_at) : null;
    const label = timestamp && Number.isFinite(timestamp.getTime())
      ? timestamp.toLocaleDateString()
      : "Unknown date";
    result[label] = (result[label] ?? 0) + 1;
    return result;
  }, {});
  const frequencyData = Object.entries(frequency).map(([name, count]) => ({ name, count })).slice(-10);

  return (
    <div className="soc-page">
      <PageHeading eyebrow="PRODUCTION / THREAT INTELLIGENCE" title="Threat Intelligence" description="Explore attack categories, severity, frequency, and evidence from persisted detection records." />
      <div className="soc-filter-bar">
        <label>Time range<select value={period} onChange={(event) => setPeriod(event.target.value)}><option value="1h">Last hour</option><option value="24h">Last 24 hours</option><option value="7d">Last 7 days</option><option value="all">All available records</option></select></label>
        <label>Attack category<select value={category} onChange={(event) => setCategory(event.target.value)}><option value="all">All categories</option>{categories.map((item) => <option key={item}>{item}</option>)}</select></label>
        <label>Severity<select value={severity} onChange={(event) => setSeverity(event.target.value)}><option value="all">All severities</option>{["critical", "high", "medium", "low"].map((item) => <option key={item}>{item}</option>)}</select></label>
        <label>Detection source<select value={source} onChange={(event) => setSource(event.target.value)}><option value="all">All sources</option>{sources.map((item) => <option key={item}>{item}</option>)}</select></label>
      </div>
      <div className="soc-two-column">
        <AttackTypeBreakdown byType={counts} />
        <section className="soc-card">
          <h2 className="soc-card-title">Attack frequency</h2>
          {frequencyData.length ? (
            <div className="soc-chart">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={frequencyData}>
                  <CartesianGrid stroke="rgba(148,163,184,.08)" vertical={false} />
                  <XAxis dataKey="name" stroke="#718096" tick={{ fontSize: 11 }} />
                  <YAxis allowDecimals={false} stroke="#718096" tick={{ fontSize: 11 }} />
                  <Tooltip contentStyle={{ background: "#111827", border: "1px solid #263244", borderRadius: 10 }} />
                  <Bar dataKey="count" fill="#8b5cf6" radius={[5, 5, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : <EmptyMessage text="No records match the selected filters." />}
        </section>
      </div>
      <section className="soc-section">
        <div className="section-title"><div><h2>Severity distribution</h2><p>Counts from the latest persisted alerts loaded from the backend.</p></div></div>
        <div className="severity-grid">
          {["critical", "high", "medium", "low"].map((level) => <SmallMetric key={level} label={level} value={String(severityCounts[level] ?? 0)} />)}
        </div>
      </section>
      <section className="soc-section">
        <div className="section-title"><div><h2>Investigation records</h2><p>Evidence and reasoning are available for individual detections.</p></div></div>
        <div className="soc-card soc-list-card">
          {filtered.slice(0, 12).map((alert) => (
            <button type="button" className="intel-record" key={alert.id ?? `${alert.attack_type}-${alert.created_at}`} onClick={() => selectAlert(alert)}>
              <span className={`severity-mark severity-${safeSeverity(alert.severity)}`} />
              <span><strong>{alert.attack_type}</strong><small>{alert.source || "Detection source unavailable"} · {formatTime(alert.created_at)}</small></span>
              <span className="alert-confidence">{percentOrNA(alert.confidence)}</span>
            </button>
          ))}
          {!filtered.length && <EmptyMessage text="No records match the selected filters." />}
        </div>
      </section>
      <ReasoningPanel alert={selectedAlert} onTriageChange={updateTriage} />
    </div>
  );
}

function AgentAnalysisPage() {
  const { alerts, overview, selectedAlert, selectAlert, updateTriage } = useDashboard();
  const llm = overview?.llm;
  return (
    <div className="soc-page">
      <PageHeading eyebrow="PRODUCTION / EXPLAINABILITY" title="Agent Analysis" description="Inspect the actual ML, retrieval, heuristic, and conditional LLM evidence recorded for each detection." />
      <div className="component-grid">
        <StatusCard title="LLM adapter" value={llm?.adapter ?? "Unavailable"} detail={llm?.provider ?? "Provider details unavailable"} ok={Boolean(llm?.ollama_available || llm?.anthropic_configured)} />
        <StatusCard title="RAG retrieval" value={overview?.rag ? `${overview.rag.index_size ?? 0} indexed items` : "Unavailable"} detail={overview?.rag?.available ? "Index status reported available" : "No available index reported"} ok={Boolean(overview?.rag?.available)} />
        <StatusCard title="Selected detection source" value={selectedAlert?.source ?? "Unavailable"} detail={selectedAlert ? "Source from the persisted detection record" : "Select a record to inspect"} ok={Boolean(selectedAlert?.source)} />
        <StatusCard title="Heuristic trace" value="Unavailable" detail="Per-stage heuristic output is not exposed by the alert API" ok={false} />
        <StatusCard title="LLM execution" value={selectedAlert?.skipped_llm === true ? "Skipped" : selectedAlert ? "Unavailable" : "No record selected"} detail={selectedAlert?.skipped_llm === true ? "Pipeline reports LLM was skipped" : "This alert does not expose invocation details"} ok={selectedAlert?.skipped_llm === true} />
      </div>
      <div className="soc-two-column">
        <section className="soc-card soc-list-card">
          <h2 className="soc-card-title">Detection execution history</h2>
          {alerts.slice(0, 30).map((alert) => (
            <button type="button" className={`intel-record${selectedAlert?.id === alert.id ? " is-selected" : ""}`} key={alert.id ?? `${alert.attack_type}-${alert.created_at}`} onClick={() => selectAlert(alert)}>
              <span className={`severity-mark severity-${safeSeverity(alert.severity)}`} />
              <span><strong>{alert.attack_type} · {alert.verdict}</strong><small>{alert.source || "Source unavailable"} · {formatTime(alert.created_at)}</small></span>
            </button>
          ))}
          {!alerts.length && <EmptyMessage text="No execution records are available." />}
        </section>
        <div className="soc-stack">
          <section className="soc-card">
            <h2 className="soc-card-title">ML prediction</h2>
            <dl className="soc-detail-list">
              <DetailRow label="Verdict" value={selectedAlert?.verdict ?? "Unavailable"} />
              <DetailRow label="Predicted category" value={selectedAlert?.attack_type ?? "Unavailable"} />
              <DetailRow label="Confidence" value={selectedAlert ? percentOrNA(selectedAlert.confidence) : "Unavailable"} />
              <DetailRow label="Source" value={selectedAlert?.source ?? "Unavailable"} />
            </dl>
          </section>
          <section className="soc-card">
            <h2 className="soc-card-title">RAG evidence</h2>
            {selectedAlert?.evidence?.length ? selectedAlert.evidence.map((item) => (
              <article className="evidence-item" key={item.id}>
                <strong>{item.id} · {item.kind ?? "Evidence"}</strong>
                <p>{item.document ?? item.label ?? "No document text was provided."}</p>
              </article>
            )) : selectedAlert?.evidence_used?.length
              ? <ul className="evidence-names">{selectedAlert.evidence_used.map((item) => <li key={item}>{item}</li>)}</ul>
              : <EmptyMessage text="No retrieval evidence was attached to this record." />}
          </section>
        </div>
      </div>
      <details className="soc-trace-accordion" open>
        <summary>Selected decision reasoning trace</summary>
        <ReasoningPanel alert={selectedAlert} onTriageChange={updateTriage} />
      </details>
    </div>
  );
}

function IncidentReportsPage() {
  const { alerts, alertTotal, selectedAlert, selectAlert, updateTriage } = useDashboard();
  const [query, setQuery] = useState("");
  const [verdict, setVerdict] = useState("all");
  const [status, setStatus] = useState("all");
  const [ascending, setAscending] = useState(false);
  const [page, setPage] = useState(1);
  const pageSize = 10;

  const filtered = alerts.filter((alert) => {
    const text = [alert.attack_type, alert.verdict, alert.severity, alert.source, alert.session_id, alert.flow_text]
      .filter(Boolean).join(" ").toLowerCase();
    return text.includes(query.toLowerCase())
      && (verdict === "all" || alert.verdict === verdict)
      && (status === "all" || (alert.triage_status ?? "open") === status);
  }).sort((left, right) => {
    const a = left.created_at ? new Date(left.created_at).getTime() : 0;
    const b = right.created_at ? new Date(right.created_at).getTime() : 0;
    return ascending ? a - b : b - a;
  });
  const pageCount = Math.max(1, Math.ceil(filtered.length / pageSize));
  const pageItems = filtered.slice((page - 1) * pageSize, page * pageSize);

  return (
    <div className="soc-page">
      <PageHeading eyebrow="PRODUCTION / CASE MANAGEMENT" title="Incident Reports" description="Search, triage, inspect, and export persisted alerts and capture records." />
      <section className="soc-card">
        <div className="incident-toolbar">
          <label className="soc-search"><Search size={16} /><input value={query} onChange={(event) => { setQuery(event.target.value); setPage(1); }} placeholder="Search attack type, source, session…" /></label>
          <label>Verdict<select value={verdict} onChange={(event) => { setVerdict(event.target.value); setPage(1); }}><option value="all">All verdicts</option><option value="ATTACK">Attack</option><option value="BENIGN">Benign</option><option value="SUSPICIOUS">Suspicious</option></select></label>
          <label>Status<select value={status} onChange={(event) => { setStatus(event.target.value); setPage(1); }}><option value="all">All statuses</option><option value="open">Open</option><option value="acknowledged">Acknowledged</option><option value="resolved">Resolved</option></select></label>
          <button className="soc-secondary-button" onClick={() => setAscending((value) => !value)}>Sort: {ascending ? "Oldest first" : "Newest first"}</button>
        </div>
        <div className="soc-table-wrap">
          <table className="soc-table">
            <thead><tr><th>Timestamp</th><th>Attack type</th><th>Severity</th><th>Source IP</th><th>Destination IP</th><th>Port</th><th>Confidence</th><th>Session</th><th>Status</th></tr></thead>
            <tbody>
              {pageItems.map((alert) => (
                <tr key={alert.id ?? `${alert.attack_type}-${alert.created_at}`} onClick={() => selectAlert(alert)} className={selectedAlert?.id === alert.id ? "is-selected" : ""}>
                  <td>{formatTime(alert.created_at)}</td><td>{alert.attack_type}</td><td><span className={`severity-pill severity-${safeSeverity(alert.severity)}`}>{alert.severity}</span></td>
                  <td>{alert.src_ip ?? "Unavailable"}</td><td>{alert.dst_ip ?? "Unavailable"}</td><td>{alert.destination_port || "Unavailable"}</td>
                  <td>{percentOrNA(alert.confidence)}</td><td>{alert.session_id ?? "Unavailable"}</td><td>{alert.triage_status ?? "open"}</td>
                </tr>
              ))}
              {!pageItems.length && <tr><td colSpan={9} className="empty-table">No incidents match the current filters.</td></tr>}
            </tbody>
          </table>
        </div>
        <div className="table-pagination">
          <span>{filtered.length} loaded of {alertTotal.toLocaleString()} persisted records</span>
          <div><button disabled={page <= 1} onClick={() => setPage((value) => Math.max(1, value - 1))}>Previous</button><span>Page {page} / {pageCount}</span><button disabled={page >= pageCount} onClick={() => setPage((value) => Math.min(pageCount, value + 1))}>Next</button></div>
        </div>
      </section>
      <section className="soc-section">
        <div className="section-title"><div><h2>Incident details and triage</h2><p>Choose a record above to review its reasoning and update triage status.</p></div></div>
        <ReasoningPanel alert={selectedAlert} onTriageChange={updateTriage} />
      </section>
      <section className="soc-section">
        <div className="section-title"><div><h2>Incident exports</h2><p>Downloads use existing backend export and capture-log endpoints.</p></div></div>
        <AttackCsvTable />
      </section>
    </div>
  );
}

function PulseCard({ title, value, detail, icon: Icon, tone }: {
  title: string;
  value: string;
  detail: string;
  icon: LucideIcon;
  tone: "critical" | "neutral" | "warning" | "good";
}) {
  return (
    <article className={`pulse-card tone-${tone}`}>
      <div className="pulse-card-head"><span>{title}</span><Icon size={17} /></div>
      <strong>{value}</strong>
      <p>{detail}</p>
    </article>
  );
}

function KpiCard({ label, value, detail, icon: Icon }: {
  label: string;
  value: string;
  detail: string;
  icon: LucideIcon;
}) {
  return (
    <article className="kpi-card">
      <div><span>{label}</span><Icon size={17} /></div>
      <strong>{value}</strong>
      <p>{detail}</p>
    </article>
  );
}

function StatusCard({ title, value, detail, ok }: { title: string; value: string; detail: string; ok: boolean }) {
  return (
    <article className="status-card">
      <div className="status-card-head"><span className={`status-dot ${ok ? "is-live" : ""}`} />{title}</div>
      <strong>{value}</strong>
      <p>{detail}</p>
    </article>
  );
}

function SmallMetric({ label, value }: { label: string; value: string }) {
  return <div className="small-metric"><span>{label}</span><strong>{value}</strong></div>;
}

function DetailRow({ label, value }: { label: string; value: string }) {
  return <div className="detail-row"><dt>{label}</dt><dd>{value}</dd></div>;
}

function EmptyMessage({ text }: { text: string }) {
  return <p className="empty-message">{text}</p>;
}

function PageLoading() {
  return <div className="app-loading">Loading page…</div>;
}

function NotFoundPage() {
  return <main className="app-loading"><div><h1>Page not found</h1><p>This route is not part of the current workspace.</p><Link to="/overview">Return to Overview</Link></div></main>;
}

function LegacyResearchRedirect() {
  const location = useLocation();
  const suffix = location.pathname.slice("/evaluation".length);
  return <Navigate to={`/research${suffix}${location.search}`} replace />;
}

function getGreeting() {
  const hour = new Date().getHours();
  if (hour < 12) return "Good morning";
  if (hour < 17) return "Good afternoon";
  return "Good evening";
}

function percentOrNA(value: number | null | undefined) {
  return value == null || !Number.isFinite(value) ? "N/A" : `${(value * 100).toFixed(1)}%`;
}

function formatTime(value: string | null | undefined) {
  if (!value) return "Unavailable";
  const date = new Date(value);
  return Number.isFinite(date.getTime()) ? date.toLocaleString() : "Unavailable";
}

function safeSeverity(value: string) {
  return ["low", "medium", "high", "critical"].includes(value.toLowerCase()) ? value.toLowerCase() : "unknown";
}
