import { useEffect, useMemo, useState } from "react";
import AttackCsvTable from "./components/dashboard/AttackCsvTable";
import AttackTypeBreakdown from "./components/dashboard/AttackTypeBreakdown";
import CapturePanel from "./components/dashboard/CapturePanel";
import LiveAlertFeed from "./components/dashboard/LiveAlertFeed";
import ModelComparisonView from "./components/dashboard/ModelComparisonView";
import NetworkRadar from "./components/dashboard/NetworkRadar";
import ReasoningPanel from "./components/dashboard/ReasoningPanel";
import TrafficChart from "./components/dashboard/TrafficChart";
import { useAlertSocket } from "./hooks/useWebSocket";
import { getBenchmark, getHealth, getStats, startReplay, stopReplay } from "./lib/api";
import type { Alert, Comparison, Health, Stats } from "./types/alert";

export default function App() {
  const { alerts, connected, series } = useAlertSocket();
  const [selected, setSelected] = useState<Alert | null>(null);
  const [health, setHealth] = useState<Health | null>(null);
  const [stats, setStats] = useState<Stats | null>(null);
  const [comparison, setComparison] = useState<Comparison | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    void getHealth()
      .then(setHealth)
      .catch(() => setError("Backend /health is unreachable. Start uvicorn on port 8000."));
    void getBenchmark().then(setComparison).catch(() => undefined);
  }, []);

  useEffect(() => {
    const timer = window.setInterval(() => {
      void getStats().then(setStats).catch(() => undefined);
    }, 2000);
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

  const hot = alerts[0]?.verdict === "ATTACK";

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

  return (
    <main className="min-h-screen bg-[radial-gradient(ellipse_at_top,_rgba(45,212,191,0.07),_transparent_50%),linear-gradient(180deg,#070b12,_#0c1220)] px-4 py-6 sm:px-8">
      <header className="mx-auto flex max-w-7xl flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <p className="font-mono text-[11px] uppercase tracking-[0.3em] text-accent-teal/80">
            Final year · Npcap · CICFlowMeter · LLM + RAG
          </p>
          <h1 className="mt-2 text-3xl font-semibold tracking-tight text-white">
            Live intrusion radar
          </h1>
          <p className="mt-2 max-w-2xl text-sm text-slate-400">
            Npcap captures packets, CICFlowMeter-style export builds 78-feature flows, RAG+LLM
            labels attacks, and every confirmed attack is written to CSV automatically.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <StatusChip ok={connected} label={connected ? "WS live" : "WS down"} />
          <StatusChip ok={Boolean(health?.capture?.npcap)} label={health?.capture?.npcap ? "Npcap" : "no Npcap"} />
          <StatusChip
            ok={(health?.index_size || 0) > 0}
            label={`index ${health?.index_size ?? 0}`}
          />
          <StatusChip ok={health?.llm_adapter !== undefined} label={health?.llm_adapter || "no llm"} />
          <button
            onClick={() => void onReplay()}
            disabled={busy}
            className="rounded-full bg-accent-teal px-4 py-2 text-sm font-medium text-ink-950 disabled:opacity-50"
          >
            {busy ? "Starting…" : "Replay CIC-2017"}
          </button>
          <button
            onClick={() => void stopReplay()}
            className="rounded-full border border-white/10 px-4 py-2 text-sm text-slate-300"
          >
            Stop
          </button>
        </div>
      </header>

      {error && (
        <p className="mx-auto mt-4 max-w-7xl rounded-xl border border-accent-red/30 bg-accent-red/10 px-4 py-3 text-sm text-accent-red">
          {error}
        </p>
      )}

      <div className="mx-auto mt-6 max-w-7xl">
        <CapturePanel onError={setError} />
      </div>

      <div className="mx-auto mt-4 grid max-w-7xl grid-cols-1 gap-4 xl:grid-cols-12">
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
        <div className="xl:col-span-5">
          <LiveAlertFeed
            alerts={alerts}
            selectedId={selected?.id ?? null}
            onSelect={setSelected}
          />
        </div>
        <div className="flex flex-col gap-4 xl:col-span-7">
          <ReasoningPanel alert={selected} />
          <ModelComparisonView data={comparison} />
        </div>
        <div className="xl:col-span-12">
          <AttackCsvTable />
        </div>
      </div>
    </main>
  );
}

function StatusChip({ ok, label }: { ok: boolean; label: string }) {
  return (
    <span
      className={`rounded-full border px-3 py-1 font-mono text-[11px] uppercase tracking-wide ${
        ok ? "border-accent-teal/30 text-accent-teal" : "border-white/10 text-slate-500"
      }`}
    >
      {label}
    </span>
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
