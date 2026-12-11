import { useEffect, useMemo, useState } from "react";
import { motion } from "motion/react";
import {
  Activity,
  BrainCircuit,
  ChartNoAxesCombined,
  CirclePlay,
  Cpu,
  Database,
  Network,
  Pause,
  Radar,
  RotateCcw,
  ScanSearch,
  Shield,
  ShieldCheck,
  Siren,
  Zap,
} from "lucide-react";
import { Link } from "react-router-dom";
import {
  getCaptureStatus,
  getDiagnostics,
  getHealth,
  getModelStatus,
  startCapture,
  stopCapture,
  type CaptureStatus,
} from "../lib/api";

type Stage = {
  id: string;
  title: string;
  short: string;
  description: string;
  inputs: string[];
  outputs: string[];
  module: string;
  icon: typeof Network;
};

const stages: Stage[] = [
  { id: "traffic", title: "Network Traffic", short: "Live or recorded traffic enters", description: "Traffic arrives through Npcap, PCAP upload, replay, CICFlowMeter output, or controlled ingestion.", inputs: ["Packets", "PCAP", "CIC CSV"], outputs: ["Packet events"], module: "Capture / Replay / Ingestion", icon: Network },
  { id: "npcap", title: "Npcap Capture", short: "Packets are observed on an adapter", description: "Npcap captures packets on the selected network interface in the capture engine.", inputs: ["Adapter", "Packet bytes"], outputs: ["Packet events", "Interface health"], module: "app/capture/npcap.py", icon: Radar },
  { id: "aggregation", title: "Flow Aggregation", short: "Packets become bidirectional flows", description: "The CIC exporter groups packets using flow identity and idle/active timeout rules.", inputs: ["Packet events"], outputs: ["Bidirectional flow records"], module: "app/capture/cic_exporter.py", icon: ChartNoAxesCombined },
  { id: "features", title: "CICFlowMeter Features", short: "78 CIC-compatible features are generated", description: "Counts, durations, lengths, rates, IAT values, flags, bulk metrics, subflows, and window fields are generated.", inputs: ["Flow record"], outputs: ["78-feature row"], module: "app/capture/cic_exporter.py", icon: Cpu },
  { id: "normalize", title: "Feature Normalization", short: "Canonical names and numeric values", description: "Column aliases are cleaned, names are normalized, invalid numbers become safe values, and the canonical schema is applied.", inputs: ["Raw CIC row"], outputs: ["Normalized FlowRecord"], module: "app/ingestion/flow_normalizer.py", icon: ScanSearch },
  { id: "ml", title: "ML Detection Engine", short: "A registered model predicts a class", description: "The trained model receives the exact registered feature vector and returns a label and probability.", inputs: ["Normalized features", "Registered model"], outputs: ["Predicted class", "Confidence"], module: "app/ml/inference.py", icon: BrainCircuit },
  { id: "rag", title: "RAG Retrieval", short: "Relevant labeled examples are retrieved", description: "The live flow is embedded and similar CIC examples or knowledge sections are retrieved from the persisted index.", inputs: ["Flow text", "Vector index"], outputs: ["Evidence IDs", "Similarity scores"], module: "app/rag/vector_store.py", icon: Database },
  { id: "heuristics", title: "Heuristic Analysis", short: "Lightweight prefilter validates the candidate", description: "The detection pipeline applies a cheap candidate check before choosing whether LLM reasoning is necessary.", inputs: ["Flow features"], outputs: ["Candidate decision"], module: "app/detection/heuristics.py", icon: Activity },
  { id: "llm", title: "Conditional LLM", short: "LLM only runs in selected decision branches", description: "Ollama or Anthropic produces a structured explanation when needed. Retrieval fallback is used if generation fails.", inputs: ["Flow", "RAG evidence"], outputs: ["Reasoning", "Recommended action"], module: "app/llm/factory.py", icon: Zap },
  { id: "decision", title: "Final Threat Decision", short: "The verdict is resolved", description: "ML attack predictions take precedence. RAG or heuristic branches handle fallback cases and the LLM supplies evidence-based reasoning.", inputs: ["ML", "RAG", "Heuristic", "LLM"], outputs: ["Verdict", "Attack type", "Severity"], module: "app/detection/pipeline.py", icon: Siren },
  { id: "database", title: "Database Persistence", short: "Alerts and triage records are stored", description: "The alert and ground-truth fields are stored through SQLAlchemy, while CSV logs preserve flow and attack evidence.", inputs: ["Verdict"], outputs: ["Alert row", "Triage history"], module: "app/db/models.py", icon: Database },
  { id: "websocket", title: "WebSocket Broadcast", short: "Real-time events reach clients", description: "The backend broadcasts new public alert payloads to connected dashboard clients.", inputs: ["Alert payload"], outputs: ["ws/alerts event"], module: "app/api/ws.py", icon: Activity },
  { id: "dashboard", title: "Production Dashboard", short: "Operators inspect and triage the result", description: "The React dashboard updates live alerts, charts, evidence, capture status, and triage controls.", inputs: ["WebSocket", "REST APIs"], outputs: ["SOC visualization", "Incident action"], module: "frontend/src/App.tsx", icon: ShieldCheck },
];

export default function WorkflowPage() {
  const [selectedId, setSelectedId] = useState("traffic");
  const [paused, setPaused] = useState(false);
  const [capture, setCapture] = useState<CaptureStatus | null>(null);
  const [health, setHealth] = useState<Record<string, any> | null>(null);
  const [diagnostics, setDiagnostics] = useState<Record<string, any> | null>(null);
  const [model, setModel] = useState<Record<string, any> | null>(null);
  const [busy, setBusy] = useState(false);

  async function refreshStatus() {
    const [nextCapture, nextHealth, nextDiagnostics, nextModel] = await Promise.all([
      getCaptureStatus().catch(() => null),
      getHealth().catch(() => null),
      getDiagnostics().catch(() => null),
      getModelStatus().catch(() => null),
    ]);
    setCapture(nextCapture);
    setHealth(nextHealth);
    setDiagnostics(nextDiagnostics);
    setModel(nextModel);
  }

  useEffect(() => {
    void refreshStatus();
    const timer = window.setInterval(() => void refreshStatus(), 5000);
    return () => window.clearInterval(timer);
  }, []);

  useEffect(() => {
    if (paused) return;
    const timer = window.setInterval(() => {
      setSelectedId((current) => {
        const index = stages.findIndex((stage) => stage.id === current);
        return stages[(index + 1) % stages.length].id;
      });
    }, 3000);
    return () => window.clearInterval(timer);
  }, [paused]);

  const selected = useMemo(() => stages.find((stage) => stage.id === selectedId) ?? stages[0], [selectedId]);
  const selectedIndex = stages.findIndex((stage) => stage.id === selected.id);

  async function toggleCapture() {
    setBusy(true);
    try {
      if (capture?.running) {
        await stopCapture();
      } else {
        const iface = capture?.interfaces?.[0]?.name;
        if (iface) await startCapture(iface);
      }
      await refreshStatus();
    } finally {
      setBusy(false);
    }
  }

  const stageStatus = (index: number) => {
    if (index === 1 || index === 2) return capture?.running ? "Processing" : "Idle";
    if (index === 5) return model?.available ? "Completed" : "Warning";
    if (index === 6) return (diagnostics?.rag?.index_size ?? 0) > 0 ? "Completed" : "Warning";
    if (index === 11) return health ? "Completed" : "Waiting";
    return index === selectedIndex ? "Processing" : "Idle";
  };

  const SelectedIcon = selected.icon;

  return (
    <main className="architecture-shell">
      <header className="architecture-header">
        <Link to="/" className="architecture-brand"><span><Shield size={19} /></span><strong>Sentinel</strong><small>Architecture Console</small></Link>
        <div className="architecture-actions">
          <button onClick={() => setPaused((value) => !value)}>{paused ? <CirclePlay size={15} /> : <Pause size={15} />}{paused ? "Resume" : "Pause"} visualization</button>
          <button onClick={() => setSelectedId("traffic")}><RotateCcw size={15} />Reset</button>
          <button className={capture?.running ? "is-stop" : "is-start"} onClick={() => void toggleCapture()} disabled={busy || !capture?.interfaces?.length}>
            {capture?.running ? <Pause size={15} /> : <CirclePlay size={15} />}{capture?.running ? "Stop monitoring" : "Start monitoring"}
          </button>
        </div>
      </header>

      <div className="architecture-body">
        <div className="architecture-heading">
          <div><p>SYSTEM ARCHITECTURE / LIVE PIPELINE</p><h1>From network traffic to <span>actionable intelligence</span></h1></div>
          <div className="architecture-health"><span className={health ? "is-live" : ""} />{health ? "Backend connected" : "Backend unavailable"}</div>
        </div>

        <section className="architecture-canvas" aria-label="Detection pipeline">
          <div className="architecture-grid" />
          <div className="architecture-progress" style={{ width: `${((selectedIndex + 1) / stages.length) * 100}%` }} />
          <div className="architecture-nodes">
            {stages.map((stage, index) => {
              const Icon = stage.icon;
              const status = stageStatus(index);
              return (
                <motion.button
                  key={stage.id}
                  className={`architecture-node ${stage.id === selectedId ? "is-selected" : ""} ${status === "Completed" ? "is-complete" : ""}`}
                  onClick={() => setSelectedId(stage.id)}
                  initial={{ opacity: 0, y: 12 }}
                  animate={{ opacity: 1, y: 0 }}
                  transition={{ delay: index * 0.035 }}
                >
                  <span className="architecture-node-index">{String(index + 1).padStart(2, "0")}</span>
                  <span className="architecture-node-icon"><Icon size={20} /></span>
                  <strong>{stage.title}</strong>
                  <small>{stage.short}</small>
                  <span className={`architecture-status status-${status.toLowerCase()}`}><i />{status}</span>
                  {index < stages.length - 1 && <span className="architecture-particle particle-a" />}
                  {index < stages.length - 1 && <span className="architecture-particle particle-b" />}
                </motion.button>
              );
            })}
          </div>
        </section>

        <section className="architecture-detail">
          <motion.div key={selected.id} initial={{ opacity: 0, x: 10 }} animate={{ opacity: 1, x: 0 }}>
            <span className="architecture-detail-icon"><SelectedIcon size={24} /></span>
            <p>STAGE {String(selectedIndex + 1).padStart(2, "0")} / {selected.module}</p>
            <h2>{selected.title}</h2>
            <div className="architecture-detail-status"><span className={health ? "is-live" : ""} />{stageStatus(selectedIndex)}</div>
            <p className="architecture-description">{selected.description}</p>
            <div className="architecture-data-grid">
              <div><p>Input</p>{selected.inputs.map((item) => <span key={item}>{item}</span>)}</div>
              <div><p>Output</p>{selected.outputs.map((item) => <span key={item}>{item}</span>)}</div>
              <div><p>Backend module</p><code>{selected.module}</code></div>
            </div>
          </motion.div>
        </section>

        <section className="architecture-bottom">
          <div className="architecture-info-card">
            <p>TECHNOLOGY STACK</p>
            <div className="architecture-tags"><span>Npcap</span><span>CICFlowMeter</span><span>Python</span><span>FastAPI</span><span>ML</span><span>RAG</span><span>Ollama / Anthropic</span><span>SQLAlchemy</span><span>React</span><span>WebSocket</span></div>
          </div>
          <div className="architecture-info-card">
            <p>OPERATIONAL STATUS</p>
            <div className="architecture-status-grid">
              <div><span>Capture</span><strong>{capture?.running ? "Running" : "Stopped"}</strong></div>
              <div><span>Model</span><strong>{model?.available ? model.winner || "Ready" : "Unavailable"}</strong></div>
              <div><span>RAG index</span><strong>{diagnostics?.rag?.index_size ?? 0} chunks</strong></div>
              <div><span>WebSocket</span><strong>{health ? "Backend ready" : "Unavailable"}</strong></div>
            </div>
          </div>
        </section>
      </div>
    </main>
  );
}
