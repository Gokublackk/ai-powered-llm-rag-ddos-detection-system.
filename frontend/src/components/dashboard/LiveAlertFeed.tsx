import { AnimatePresence } from "framer-motion";
import type { Alert } from "../../types/alert";
import AlertCard from "./AlertCard";

export default function LiveAlertFeed({
  alerts,
  selectedId,
  onSelect,
}: {
  alerts: Alert[];
  selectedId: number | string | null;
  onSelect: (alert: Alert) => void;
}) {
  return (
    <section className="flex h-full min-h-[28rem] flex-col rounded-2xl border border-white/5 bg-ink-900/70 p-4">
      <header className="mb-3 flex items-center justify-between">
        <h2 className="text-sm font-medium tracking-wide text-white">Live verdict feed</h2>
        <span className="font-mono text-[11px] text-slate-500">{alerts.length} events</span>
      </header>
      <div className="flex-1 space-y-3 overflow-y-auto pr-1">
        {alerts.length === 0 && (
          <p className="px-2 py-8 text-center text-sm text-slate-500">
            Waiting for flows. Start Npcap capture, upload a pcap, replay CIC-2017, or push from the cloud lab (port 8501).
          </p>
        )}
        <AnimatePresence initial={false}>
          {alerts.map((alert, index) => (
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
