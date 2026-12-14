import { AnimatePresence } from "motion/react";
import type { Alert } from "../../types/alert";
import AlertCard from "./AlertCard";

export default function LiveAlertFeed({
  alerts,
  selectedId,
  onSelect,
  activeFilter,
  onFilterChange,
}: {
  alerts: Alert[];
  selectedId: number | string | null;
  onSelect: (alert: Alert) => void;
  activeFilter: "all" | "ATTACK" | "BENIGN" | "SUSPICIOUS";
  onFilterChange: (value: "all" | "ATTACK" | "BENIGN" | "SUSPICIOUS") => void;
}) {
  const filters = [
    { value: "all", label: "All" },
    { value: "ATTACK", label: "Attack" },
    { value: "BENIGN", label: "Benign" },
    { value: "SUSPICIOUS", label: "Suspicious" },
  ] as const;

  const filteredAlerts = activeFilter === "all"
    ? alerts
    : alerts.filter((alert) => alert.verdict === activeFilter);
  const sortedAlerts = [...filteredAlerts].sort((left, right) => Number(right.id ?? 0) - Number(left.id ?? 0));

  return (
    <section className="flex h-full min-h-[28rem] flex-col rounded-2xl border border-white/5 bg-ink-900/70 p-4">
      <header className="mb-3 flex items-center justify-between gap-3">
        <h2 className="text-sm font-medium tracking-wide text-white">Live verdict feed</h2>
        <span className="font-mono text-[11px] text-slate-500">{alerts.length} events</span>
      </header>
      <div className="mb-3 flex flex-wrap gap-2">
        {filters.map((filter) => {
          const count = filter.value === "all" ? alerts.length : alerts.filter((alert) => alert.verdict === filter.value).length;
          return (
            <button
              key={filter.value}
              type="button"
              onClick={() => onFilterChange(filter.value)}
              className={`rounded-full border px-2.5 py-1 text-[10px] uppercase tracking-[0.18em] transition ${
                activeFilter === filter.value
                  ? "border-accent-teal/40 bg-accent-teal/10 text-accent-teal"
                  : "border-white/10 bg-slate-900/60 text-slate-400 hover:border-white/20"
              }`}
            >
              {filter.label} {count > 0 && `(${count})`}
            </button>
          );
        })}
      </div>
      <div className="flex-1 space-y-3 overflow-y-auto pr-1">
        {sortedAlerts.length === 0 && (
          <p className="px-2 py-8 text-center text-sm text-slate-500">
            Waiting for flows. Start Npcap capture, upload a pcap, replay CIC-2017, or push from the cloud lab (port 8501).
          </p>
        )}
        <AnimatePresence initial={false}>
          {sortedAlerts.map((alert, index) => (
            <AlertCard
              key={`${alert.id ?? "tmp"}-${index}`}
              alert={alert}
              selected={(alert.id ?? index) === selectedId}
              onSelect={() => onSelect(alert)}
            />
          ))}
        </AnimatePresence>
      </div>
    </section>
  );
}
