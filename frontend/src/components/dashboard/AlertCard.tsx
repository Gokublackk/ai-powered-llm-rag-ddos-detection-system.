import { motion } from "motion/react";
import type { Alert } from "../../types/alert";

const severityBorder: Record<string, string> = {
  low: "border-l-accent-teal",
  medium: "border-l-accent-amber",
  high: "border-l-orange-500",
  critical: "border-l-accent-red",
};

export default function AlertCard({
  alert,
  selected,
  onSelect,
}: {
  alert: Alert;
  selected: boolean;
  onSelect: () => void;
}) {
  const isAttack = alert.verdict === "ATTACK";
  const confidencePct = Math.max(0, Math.min(100, Math.round((alert.confidence || 0) * 100)));

  return (
    <motion.button
      layout
      initial={{ opacity: 0, x: 28 }}
      animate={{ opacity: 1, x: 0 }}
      exit={{ opacity: 0, x: -12 }}
      onClick={onSelect}
      className={`w-full rounded-xl border border-white/5 bg-ink-800/80 p-4 text-left border-l-4 ${
        severityBorder[alert.severity] || "border-l-slate-500"
      } ${selected ? "ring-1 ring-accent-teal/40" : ""}`}
    >
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0 flex-1">
          <p className="truncate font-mono text-[11px] uppercase tracking-wider text-slate-500">
            {alert.src_ip ? `${alert.src_ip} → ${alert.dst_ip || "*"} · ` : ""}
            port {alert.destination_port} · {alert.source}
          </p>
          <h3 className="mt-2 text-sm font-medium text-white">{alert.attack_type}</h3>
        </div>
        <span
          className={`shrink-0 rounded-full px-2 py-0.5 font-mono text-[10px] uppercase ${
            isAttack ? "bg-accent-red/15 text-accent-red" : "bg-accent-teal/15 text-accent-teal"
          }`}
        >
          {alert.verdict}
        </span>
      </div>

      <div className="mt-3 flex items-center justify-between gap-2 text-[10px] uppercase tracking-[0.18em] text-slate-500">
        <span>{alert.severity} · {alert.triage_status ?? "open"}</span>
        <span>{confidencePct}% confidence</span>
      </div>

      <p className="mt-2 line-clamp-2 text-xs text-slate-400">{alert.reasoning}</p>
      <div className="mt-3 h-1.5 overflow-hidden rounded-full bg-slate-800">
        <div
          className={`h-full ${isAttack ? "bg-accent-red" : "bg-accent-teal"}`}
          style={{ width: `${confidencePct}%` }}
        />
      </div>
    </motion.button>
  );
}
