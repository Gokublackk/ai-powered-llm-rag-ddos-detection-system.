import { useEffect, useMemo, useState } from "react";
import { motion } from "motion/react";
import { Link, useLocation } from "react-router-dom";
import {
  Activity,
  BarChart3,
  ChevronRight,
  Download,
  FlaskConical,
  Gauge,
  History,
  LayoutDashboard,
  Play,
  ShieldCheck,
  TableProperties,
} from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import {
  generateEvaluationReport,
  getCicDdos2019Dataset,
  getEvaluationAgent,
  getEvaluationConfusionMatrix,
  getEvaluationDatasets,
  getEvaluationExperiments,
  getEvaluationFlows,
  getEvaluationModel,
  getEvaluationOverview,
  getEvaluationRag,
  getEvaluationReports,
  runEvaluation,
  preprocessCicDdos2019,
  validateCicDdos2019,
  getBenchmark,
  type Experiment,
} from "../lib/api";
import type { Comparison } from "../types/alert";
import ModelComparisonView from "../components/dashboard/ModelComparisonView";

const navItems = [
  { path: "/research", label: "Research Overview", icon: LayoutDashboard },
  { path: "/research/model-evaluation", label: "Model Evaluation", icon: BarChart3 },
  { path: "/research/datasets", label: "Dataset Laboratory", icon: TableProperties },
  { path: "/research/agent-rag", label: "Agent & RAG Evaluation", icon: Activity },
  { path: "/research/live-flows", label: "Live Flow Analytics", icon: Gauge },
  { path: "/research/experiments", label: "Experiment History", icon: History },
  { path: "/research/reports", label: "Research Reports", icon: Download },
];

function MetricCard({ label, value, detail }: { label: string; value: string; detail: string }) {
  return (
    <motion.article className="eval-metric-card" whileHover={{ y: -3 }}>
      <p>{label}</p>
      <strong>{value}</strong>
      <span>{detail}</span>
    </motion.article>
  );
}

function EmptyState({ title, detail }: { title: string; detail: string }) {
  return (
    <div className="eval-empty">
      <ShieldCheck size={26} />
      <strong>{title}</strong>
      <p>{detail}</p>
    </div>
  );
}

function formatMetric(value: unknown) {
  return typeof value === "number" && Number.isFinite(value)
    ? `${(value * 100).toFixed(2)}%`
    : "N/A";
}

export default function EvaluationPage() {
  const location = useLocation();
  const [navigationExpanded, setNavigationExpanded] = useState(true);
  const routeAliases: Record<string, string> = {
    "/research/model": "/research/model-evaluation",
    "/research/dataset-lab": "/research/datasets",
    "/research/agent": "/research/agent-rag",
    "/research/flows": "/research/live-flows",
    "/research/lab": "/research/model-evaluation",
    "/research/research": "/research/model-evaluation",
    "/research/rag": "/research/agent-rag",
  };
  const currentPath = routeAliases[location.pathname] ?? location.pathname;
  const section = navItems.find((item) =>
    item.path === "/research"
      ? currentPath === "/research"
      : currentPath.startsWith(item.path),
  ) ?? navItems[0];
  const [overview, setOverview] = useState<Record<string, any> | null>(null);
  const [model, setModel] = useState<Record<string, any> | null>(null);
  const [comparison, setComparison] = useState<Comparison | null>(null);
  const [matrix, setMatrix] = useState<Record<string, any> | null>(null);
  const [agent, setAgent] = useState<Record<string, any> | null>(null);
  const [rag, setRag] = useState<Record<string, any> | null>(null);
  const [flows, setFlows] = useState<Record<string, any> | null>(null);
  const [datasets, setDatasets] = useState<Record<string, any> | null>(null);
  const [datasetInspection, setDatasetInspection] = useState<Record<string, any> | null>(null);
  const [experiments, setExperiments] = useState<Experiment[]>([]);
  const [reports, setReports] = useState<Array<Record<string, any>>>([]);
  const [search, setSearch] = useState("");
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [datasetId, setDatasetId] = useState("CIC-DDoS2019");
  const [perClass, setPerClass] = useState(8);

  async function refreshExperiments() {
    const payload = await getEvaluationExperiments(1, search);
    setExperiments(payload.items);
  }

  useEffect(() => {
    Promise.allSettled([
      getEvaluationOverview(),
      getBenchmark(),
      getEvaluationModel(),
      getEvaluationConfusionMatrix(),
      getEvaluationAgent(),
      getEvaluationRag(),
      getEvaluationFlows(),
      getEvaluationDatasets(),
      getEvaluationExperiments(),
      getEvaluationReports(),
      getCicDdos2019Dataset(),
    ]).then((results) => {
      const endpointNames = [
        "evaluation overview",
        "model comparison",
        "model metrics",
        "confusion matrix",
        "agent evaluation",
        "RAG evaluation",
        "live flow metrics",
        "dataset registry",
        "experiment history",
        "research reports",
        "dataset inspection",
      ];
      const unavailable = results.flatMap((result, index) => result.status === "rejected" ? [endpointNames[index]] : []);
      if (unavailable.length) setError(`Some research data is unavailable: ${unavailable.join(", ")}.`);
      const comparisonResult = results[1];
      if (comparisonResult.status === "fulfilled") setComparison(comparisonResult.value);
      const remainingResults = results.filter((_, index) => index !== 1);
      const setters = [setOverview, setModel, setMatrix, setAgent, setRag, setFlows, setDatasets,
        (payload: any) => setExperiments(payload.items),
        (payload: any) => setReports(payload.items),
        setDatasetInspection];
      remainingResults.forEach((result, index) => {
        if (result.status !== "fulfilled") return;
        setters[index](result.value);
      });
    });
  }, []);

  useEffect(() => {
    void refreshExperiments().catch(() => setError("Could not load experiment history."));
  }, [search]);

  const chartData = useMemo(() => {
    if (!model?.status || model.status === "unavailable") return [];
    const metrics = model.metrics ?? {};
    const availableMetrics: Record<string, unknown> = {
      Accuracy: metrics.accuracy,
      Precision: metrics.precision,
      Recall: metrics.recall,
      F1: metrics.f1,
      "ROC AUC": metrics.roc_auc,
    };
    return Object.entries(availableMetrics)
      .filter((entry): entry is [string, number] => typeof entry[1] === "number" && Number.isFinite(entry[1]))
      .map(([name, value]) => ({ name, value: value * 100 }));
  }, [model]);

  async function onRun() {
    setRunning(true);
    setError(null);
    try {
      await runEvaluation(datasetId, perClass);
      await refreshExperiments();
      const [nextModel, nextOverview] = await Promise.all([getEvaluationModel(), getEvaluationOverview()]);
      setModel(nextModel);
      setOverview(nextOverview);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Evaluation failed.");
    } finally {
      setRunning(false);
    }
  }

  async function onDatasetAction(action: "validate" | "preprocess") {
    setError(null);
    try {
      const payload = action === "validate"
        ? await validateCicDdos2019()
        : await preprocessCicDdos2019();
      setDatasetInspection(payload);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Dataset operation failed.");
    }
  }

  async function onReport(experimentId: string, format: "json" | "csv" | "pdf") {
    setError(null);
    try {
      const report = await generateEvaluationReport(experimentId, format);
      window.open(`/api/evaluation/reports/${report.report_id}/download`, "_blank", "noopener,noreferrer");
      setReports((current) => [{ report_id: report.report_id, experiment_id: experimentId, format, status: "completed", created_at: new Date().toISOString() }, ...current]);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Report generation failed.");
    }
  }

  const modelMetrics = model?.metrics;
  const matrixLabels = matrix?.labels ?? [];
  const matrixValues = matrix?.matrix ?? [];
  const availableDatasets = datasets?.items?.filter((item: any) => item.available).length ?? null;
  const latestExperiment = experiments[0] ?? null;

  return (
    <main className="eval-shell">
      <aside className="eval-sidebar">
        <Link to="/overview" className="eval-brand">
          <span><ShieldCheck size={20} /></span>
          <div><strong>Sentinel</strong><small>RESEARCH CONSOLE</small></div>
        </Link>
        <div className="eval-mode-switcher" aria-label="Application mode">
          <Link to="/overview" className="eval-mode-button">
            <ShieldCheck size={17} />
            <span><strong>Production Mode</strong><small>Live Security Operations</small></span>
          </Link>
          <Link to="/research" className="eval-mode-button is-active">
            <FlaskConical size={17} />
            <span><strong>Research Mode</strong><small>AI Model & Dataset Laboratory</small></span>
          </Link>
        </div>
        <nav aria-label="Research navigation">
          <button
            type="button"
            className="eval-nav-toggle"
            aria-label="Toggle research navigation"
            aria-expanded={navigationExpanded}
            onClick={() => setNavigationExpanded((expanded) => !expanded)}
          >
            MODEL RESEARCH
          </button>
          {navigationExpanded && navItems.map((item) => {
              const Icon = item.icon;
              const active = section.path === item.path;
              return (
                <Link key={item.path} to={item.path} className={active ? "active" : ""}>
                  <Icon size={17} /><span>{item.label}</span>
                </Link>
              );
            })}
        </nav>
        <Link to="/overview" className="eval-back">← Production dashboard</Link>
      </aside>

      <div className="eval-content">
        <header className="eval-header">
          <div className="eval-breadcrumb"><span>Workspace</span><ChevronRight size={13} /><strong>{section.label}</strong></div>
          <div><span className="eval-live-dot" /> Research workspace</div>
        </header>

        <motion.div className="eval-body" key={location.pathname} initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }}>
          {error && <div className="eval-error">{error}</div>}

          {(currentPath === "/research" || currentPath === "/research/") && (
            <>
              <div className="eval-heading"><div><p>MODEL RESEARCH / OVERVIEW</p><h1>Evaluation intelligence</h1></div></div>
              <div className="eval-metrics-grid">
                <MetricCard label="Available datasets" value={availableDatasets === null ? "N/A" : String(availableDatasets)} detail="Registered datasets reported available" />
                <MetricCard label="Registered model" value={overview?.model?.name ?? "N/A"} detail={overview?.model?.available ? "Active registry entry" : "No registered model"} />
                <MetricCard label="Latest experiment" value={latestExperiment?.experiment_id ?? "N/A"} detail={latestExperiment ? `${latestExperiment.dataset} · ${latestExperiment.status}` : "No saved experiment"} />
                <MetricCard label="Training status" value="N/A" detail="No training-status endpoint is available" />
                <MetricCard label="RAG index" value={rag?.index_size == null ? "N/A" : String(rag.index_size)} detail={rag?.status === "available" ? "Indexed items" : "Index unavailable"} />
                <MetricCard label="Research activity" value={`${overview?.experiments ?? 0} experiments`} detail={`${overview?.reports ?? 0} saved reports`} />
              </div>
              {model?.status === "available" ? (
                <>
                  <div className="eval-metrics-grid">
                    <MetricCard label="Accuracy" value={formatMetric(modelMetrics?.accuracy)} detail="Held-out test split" />
                    <MetricCard label="Precision" value={formatMetric(modelMetrics?.precision)} detail="Macro average" />
                    <MetricCard label="Recall" value={formatMetric(modelMetrics?.recall)} detail="Macro average" />
                    <MetricCard label="F1-score" value={formatMetric(modelMetrics?.f1)} detail="Macro average" />
                  </div>
                  <section className="eval-panel"><div className="eval-panel-head"><div><p>PERFORMANCE COMPARISON</p><h2>Registered model metrics</h2></div></div>
                    <div className="eval-chart"><ResponsiveContainer width="100%" height={260}>
                      <BarChart data={chartData}><CartesianGrid stroke="rgba(148,163,184,.08)" vertical={false} /><XAxis dataKey="name" stroke="#64748b" /><YAxis domain={[0, 100]} stroke="#64748b" /><Tooltip /><Bar dataKey="value" radius={[6, 6, 0, 0]}>{chartData.map((_, i) => <Cell key={i} fill={["#7c5cfc", "#06b6d4", "#10b981", "#3b82f6", "#f59e0b"][i]} />)}</Bar></BarChart>
                    </ResponsiveContainer></div>
                  </section>
                </>
              ) : <EmptyState title="No trained-model evaluation is registered" detail="Run a benchmark or train a model before model metrics become available." />}
              {!!overview?.limitations?.length && <div className="eval-notice"><strong>Evaluation limitations</strong>{overview.limitations.map((item: string) => <p key={item}>{item}</p>)}</div>}
            </>
          )}

          {currentPath === "/research/datasets" && (
            <>
              <div className="eval-heading"><div><p>CIC-DDoS2019 / DATASET LABORATORY</p><h1>Dataset inventory</h1></div></div>
              <section className="eval-panel">
                <div className="eval-panel-head">
                  <div><p>DATASET STATUS</p><h2>CIC-DDoS2019</h2></div>
                  <span className={`eval-status ${datasetInspection?.status === "available" ? "is-live" : ""}`}>
                    {datasetInspection?.status ?? "checking"}
                  </span>
                </div>
                <div className="eval-kv">
                <span>Dataset version</span><strong>Unavailable — no version is registered by the dataset API</strong>
                <span>Dataset source</span><strong>{datasetInspection?.configured_directory ?? "Unavailable"}</strong>
                  <span>Detected CSV files</span><strong>{datasetInspection?.files?.length ?? 0}</strong>
                  <span>Inspected records</span><strong>{datasetInspection?.record_count ?? 0}</strong>
                <span>Canonical feature count</span><strong>{datasetInspection?.feature_schema?.canonical_feature_count ?? "Unavailable"}</strong>
                <span>Detected feature count</span><strong>{datasetInspection?.feature_schema?.detected_feature_count ?? "Unavailable"}</strong>
                <span>Missing canonical features</span><strong>{datasetInspection?.missing_features?.length ?? "Unavailable"}</strong>
                <span>Columns with missing values</span><strong>{datasetInspection?.missing_values ? Object.keys(datasetInspection.missing_values).length : "Unavailable"}</strong>
                <span>Mapping version</span><strong>{datasetInspection?.feature_schema?.mapping_version ?? "Unavailable"}</strong>
                </div>
                <div className="eval-dataset-actions">
                  <button className="eval-primary" onClick={() => void onDatasetAction("validate")}><Gauge size={15} />Validate dataset</button>
                  <button className="eval-primary" onClick={() => void onDatasetAction("preprocess")}><TableProperties size={15} />Run preprocessing manifest</button>
                  <button className="eval-primary" onClick={() => void getCicDdos2019Dataset().then(setDatasetInspection).catch(() => setError("Could not inspect dataset."))}><Activity size={15} />Inspect dataset</button>
                </div>
              </section>
              {datasetInspection?.class_distribution && (
                <div className="eval-notice"><strong>Observed class distribution</strong>{Object.entries(datasetInspection.class_distribution).map(([label, count]) => <p key={label}>{label}: {String(count)}</p>)}</div>
              )}
              {datasetInspection?.validation?.errors?.length ? (
                <div className="eval-notice"><strong>Validation findings</strong>{datasetInspection.validation.errors.map((item: string) => <p key={item}>{item}</p>)}</div>
              ) : datasetInspection ? (
                <div className="eval-notice"><strong>Validation status</strong><p>No validation errors were returned.</p></div>
              ) : null}
            </>
          )}

          {currentPath === "/research/model-evaluation" && (
            <>
              <div className="eval-heading"><div><p>CLASSIFICATION PERFORMANCE</p><h1>Model evaluation</h1></div></div>
              {model?.status === "available" ? (
                <>
                  <div className="eval-metrics-grid">
                    <MetricCard label="Accuracy" value={`${((modelMetrics.accuracy ?? 0) * 100).toFixed(2)}%`} detail={`${modelMetrics.n_samples ?? 0} test samples`} />
                    <MetricCard label="Precision" value={`${((modelMetrics.precision ?? 0) * 100).toFixed(2)}%`} detail="Macro average" />
                    <MetricCard label="Recall" value={`${((modelMetrics.recall ?? 0) * 100).toFixed(2)}%`} detail="Macro average" />
                    <MetricCard label="F1-score" value={`${((modelMetrics.f1 ?? 0) * 100).toFixed(2)}%`} detail="Macro average" />
                  </div>
                  <section className="eval-panel">
                    <div className="eval-panel-head"><div><p>CONFUSION MATRIX</p><h2>Actual versus predicted labels</h2></div></div>
                    {matrixValues.length ? (
                      <div className="eval-confusion" style={{ gridTemplateColumns: `120px repeat(${matrixLabels.length}, minmax(58px, 1fr))` }}>
                        <span /><span className="eval-axis">Predicted →</span>{matrixLabels.map((label: string) => <strong key={label}>{label}</strong>)}
                        {matrixValues.map((row: number[], index: number) => (
                          <div className="eval-confusion-row" key={matrixLabels[index]}>
                            <strong>{matrixLabels[index]}</strong>{row.map((value, col) => <span key={col} title={`${matrixLabels[index]} → ${matrixLabels[col]}: ${value}`} className={index === col ? "hit" : ""}>{value}</span>)}
                          </div>
                        ))}
                      </div>
                    ) : <EmptyState title="Confusion matrix unavailable" detail="The registered model artifact does not contain matrix values." />}
                  </section>
                  {matrix?.per_class && (
                    <section className="eval-panel">
                      <div className="eval-panel-head"><div><p>PER-CLASS PERFORMANCE</p><h2>Class-level metrics</h2></div></div>
                      <div className="eval-table-wrap"><table className="eval-table"><thead><tr><th>Class</th><th>Precision</th><th>Recall</th><th>F1</th><th>Support</th></tr></thead><tbody>
                        {Object.entries(matrix.per_class).map(([label, values]: [string, any]) => (
                          <tr key={label}><td>{label}</td><td>{formatMetric(values.precision)}</td><td>{formatMetric(values.recall)}</td><td>{formatMetric(values.f1)}</td><td>{typeof values.support === "number" ? values.support : "N/A"}</td></tr>
                        ))}
                      </tbody></table></div>
                    </section>
                  )}
                  <ModelComparisonView data={comparison} />
                  <section className="eval-panel eval-runner">
                    <div><p>CONTROLLED BENCHMARK</p><h2>Run a recorded-dataset evaluation</h2></div>
                    <div><p>DATASET</p><select value={datasetId} onChange={(event) => setDatasetId(event.target.value)}>{datasets?.items?.map((item: any) => <option key={item.id} value={item.id} disabled={!item.available}>{item.id}{item.available ? "" : " — unavailable"}</option>)}</select></div>
                    <div><p>SAMPLES PER CLASS</p><input type="number" min={1} max={100} value={perClass} onChange={(event) => setPerClass(Number(event.target.value))} /></div>
                    <button className="eval-primary" onClick={() => void onRun()} disabled={running || !datasets?.items?.find((item: any) => item.id === datasetId)?.available}><Play size={16} />{running ? "Running evaluation…" : "Run evaluation"}</button>
                  </section>
                </>
              ) : <EmptyState title="No model evaluation" detail={model?.reason ?? "Train or register a model to view metrics."} />}
            </>
          )}

          {(currentPath === "/research/agent-rag" || currentPath === "/research/live-flows") && (
            <>
              {currentPath === "/research/agent-rag" && (
                <>
                  <div className="eval-heading"><div><p>LLM / RAG OBSERVABILITY</p><h1>Agent &amp; RAG evaluation</h1></div></div>
                  <div className="eval-metrics-grid">
                    <MetricCard label="Indexed items" value={String(rag?.index_size ?? 0)} detail={rag?.status === "available" ? "Current vector index count" : "Index unavailable"} />
                    <MetricCard label="Retrieval relevance" value="N/A" detail="Requires labeled reference cases" />
                    <MetricCard label="Retrieval latency" value="N/A" detail="No latency telemetry is persisted" />
                    <MetricCard label="LLM execution metrics" value="N/A" detail="No invocation statistics are persisted" />
                  </div>
                  {rag?.datasets?.length ? <div className="eval-notice"><strong>Indexed dataset sources</strong>{rag.datasets.map((item: string) => <p key={item}>{item}</p>)}</div> : null}
                  <EmptyState title="Agent evaluation unavailable" detail={agent?.reason ?? "Curated LLM test cases and reference answers are not configured."} />
                  {rag?.reason && <div className="eval-notice"><strong>RAG evaluation limitations</strong><p>{rag.reason}</p></div>}
                </>
              )}
              {currentPath === "/research/live-flows" && (
                <>
                  <div className="eval-heading"><div><p>LIVE PIPELINE TELEMETRY</p><h1>Flow analytics</h1></div></div>
                  <div className="eval-metrics-grid">
                    <MetricCard label="Total flows" value={String(flows?.total ?? 0)} detail="Persisted alert records" />
                    <MetricCard label="Normal" value={String(flows?.normal ?? 0)} detail="BENIGN verdicts" />
                    <MetricCard label="Malicious" value={String(flows?.malicious ?? 0)} detail="ATTACK verdicts" />
                    <MetricCard label="Labeled samples" value={String(flows?.labeled_samples ?? 0)} detail="Validated ground truth" />
                  </div>
                  {flows?.labeled_samples ? (
                    <section className="eval-panel"><div className="eval-panel-head"><div><p>LIVE DETECTION METRICS</p><h2>Ground-truth-based statistics</h2></div></div>
                      <div className="eval-kv"><span>Accuracy</span><strong>{flows.live_metrics.accuracy ?? "Unavailable"}</strong><span>Precision</span><strong>{flows.live_metrics.precision ?? "Unavailable"}</strong><span>Recall</span><strong>{flows.live_metrics.recall ?? "Unavailable"}</strong><span>F1</span><strong>{flows.live_metrics.f1 ?? "Unavailable"}</strong></div>
                    </section>
                  ) : <EmptyState title="Live accuracy unavailable" detail="No persisted rows have validated ground-truth labels. Operational statistics are shown above." />}
                  <div className="eval-notice"><strong>Latency telemetry</strong><p>{flows?.latency?.reason}</p></div>
                </>
              )}
            </>
          )}

          {(currentPath === "/research/experiments" || currentPath === "/research/reports") && (
            <>
              {currentPath === "/research/experiments" && (
                <>
                  <div className="eval-heading"><div><p>EXPERIMENT CONTROL</p><h1>Experiment history</h1></div></div>
                  <input className="eval-search" value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Search experiments…" />
                  <section className="eval-table-wrap">
                    {experiments.length ? <table className="eval-table"><thead><tr><th>Experiment ID</th><th>Model</th><th>Dataset</th><th>Evaluation date</th><th>Accuracy</th><th>F1</th><th>Configuration</th><th>Status</th><th>Report</th></tr></thead><tbody>{experiments.map((item) => <tr key={item.experiment_id}><td><strong>{item.experiment_id}</strong></td><td>{item.model_name}</td><td>{item.dataset}</td><td>{new Date(item.created_at).toLocaleString()}</td><td>{typeof item.metrics.accuracy === "number" ? `${(item.metrics.accuracy * 100).toFixed(2)}%` : "—"}</td><td>{typeof item.metrics.f1 === "number" ? `${(item.metrics.f1 * 100).toFixed(2)}%` : "—"}</td><td><details><summary>View</summary><pre>{JSON.stringify(item.config, null, 2)}</pre></details></td><td><span className="eval-status">{item.status}</span></td><td><button onClick={() => void onReport(item.experiment_id, "pdf")}><Download size={14} /> PDF</button></td></tr>)}</tbody></table> : <EmptyState title="No saved experiments" detail="Run a benchmark in Research Mode to create the first experiment." />}
                  </section>
                </>
              )}
              {currentPath === "/research/reports" && (
                <>
                  <div className="eval-heading"><div><p>REPORT VAULT</p><h1>Evaluation reports</h1></div></div>
                  <section className="eval-table-wrap">
                    {reports.length ? <table className="eval-table"><thead><tr><th>Report</th><th>Experiment</th><th>Format</th><th>Status</th><th>Download</th></tr></thead><tbody>{reports.map((item) => <tr key={item.report_id}><td>{item.report_id}</td><td>{item.experiment_id}</td><td>{item.format.toUpperCase()}</td><td><span className="eval-status">{item.status}</span></td><td><button onClick={() => window.open(`/api/evaluation/reports/${item.report_id}/download`, "_blank", "noopener,noreferrer")}><Download size={14} /> Download</button></td></tr>)}</tbody></table> : <EmptyState title="No reports generated" detail="Generate a PDF, CSV, or JSON report from an experiment in the history view." />}
                  </section>
                </>
              )}
            </>
          )}

        </motion.div>
      </div>
    </main>
  );
}
