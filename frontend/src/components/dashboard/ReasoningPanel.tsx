import { useState } from "react";
import { updateAlertTriage } from "../../lib/api";
import type { Alert, TriageEvent } from "../../types/alert";

type TriageStatus = "open" | "acknowledged" | "resolved";

export default function ReasoningPanel({
  alert,
  onTriageChange,
}: {
  alert: Alert | null;
  onTriageChange: (alertId: number, status: TriageStatus, history: TriageEvent[]) => void;
}) {
  const [updating, setUpdating] = useState(false);
  const [updateError, setUpdateError] = useState<string | null>(null);

  if (!alert) {
    return (
      <section className="rounded-2xl border border-white/5 bg-ink-900/70 p-5">
        <h2 className="text-sm font-medium text-white">LLM / RAG reasoning trace</h2>
        <p className="mt-3 text-sm text-slate-500">Select an alert to inspect retrieved evidence.</p>
      </section>
    );
  }
  const currentAlert = alert;
  const triageStatus = currentAlert.triage_status ?? "open";

  async function setTriageStatus(status: TriageStatus) {
    if (currentAlert.id === null) return;
    setUpdating(true);
    setUpdateError(null);
    try {
      const result = await updateAlertTriage(currentAlert.id, status);
      onTriageChange(currentAlert.id, result.triage_status, result.triage_history);
    } catch {
      setUpdateError("Could not save the incident status. Please retry.");
    } finally {
      setUpdating(false);
    }
  }

  return (
    <section className="rounded-2xl border border-white/5 bg-ink-900/70 p-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="text-sm font-medium text-white">Reasoning trace</h2>
        <span className="rounded-full border border-white/10 bg-slate-950/60 px-2.5 py-1 font-mono text-[10px] uppercase tracking-[0.16em] text-slate-300">
          {triageStatus}
        </span>
      </div>
      <div className="mt-3 flex flex-wrap gap-2">
        {(["open", "acknowledged", "resolved"] as const).map((status) => (
          <button
            key={status}
            type="button"
            disabled={updating || alert.id === null || status === triageStatus}
            onClick={() => void setTriageStatus(status)}
            className={`rounded-full border px-3 py-1.5 font-mono text-[10px] uppercase tracking-[0.16em] transition disabled:cursor-not-allowed disabled:opacity-40 ${
              status === triageStatus
                ? "border-accent-teal/40 bg-accent-teal/10 text-accent-teal"
                : "border-white/10 text-slate-400 hover:border-white/25 hover:text-white"
            }`}
          >
            {status}
          </button>
        ))}
      </div>
      {currentAlert.id === null && <p className="mt-2 text-xs text-slate-500">This live event is not persisted and cannot be triaged.</p>}
      {updateError && <p role="alert" className="mt-2 text-xs text-accent-red">{updateError}</p>}
      <div className="mt-4 rounded-xl border border-white/5 bg-slate-950/40 p-3">
        <p className="font-mono text-[10px] uppercase tracking-[0.2em] text-slate-500">Triage history</p>
        {currentAlert.triage_history?.length ? (
          <ol className="mt-3 space-y-2">
            {[...currentAlert.triage_history].reverse().map((event, index) => (
              <li key={`${event.changed_at}-${index}`} className="flex flex-wrap justify-between gap-x-3 gap-y-1 text-xs">
                <span className="text-slate-300">{event.from} → {event.to}</span>
                <time className="font-mono text-[10px] text-slate-500" dateTime={event.changed_at}>
                  {new Date(event.changed_at).toLocaleString()}
                </time>
              </li>
            ))}
          </ol>
        ) : (
          <p className="mt-2 text-xs text-slate-500">No triage changes recorded.</p>
        )}
      </div>
      <p className="mt-3 text-sm leading-relaxed text-slate-300">{currentAlert.reasoning}</p>
      <p className="mt-4 font-mono text-[11px] uppercase tracking-wider text-slate-500">
        Recommended action
      </p>
      <p className="mt-1 text-sm text-accent-amber">{currentAlert.recommended_action}</p>
      <ul className="mt-4 space-y-3">
        {(currentAlert.evidence ?? []).map((item) => (
          <li key={item.id} className="rounded-lg border border-white/5 bg-ink-800/80 p-3">
            <p className="font-mono text-[11px] text-accent-teal">
              {item.id} · {item.kind} · {item.label} · sim {item.similarity}
            </p>
            <p className="mt-1 line-clamp-4 text-xs text-slate-400">{item.document}</p>
          </li>
        ))}
      </ul>
      <p className="mt-4 text-xs leading-relaxed text-slate-500">{currentAlert.flow_text}</p>
    </section>
  );
}
