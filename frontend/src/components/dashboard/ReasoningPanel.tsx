import type { Alert } from "../../types/alert";

export default function ReasoningPanel({ alert }: { alert: Alert | null }) {
  if (!alert) {
    return (
      <section className="rounded-2xl border border-white/5 bg-ink-900/70 p-5">
        <h2 className="text-sm font-medium text-white">LLM / RAG reasoning trace</h2>
        <p className="mt-3 text-sm text-slate-500">Select an alert to inspect retrieved evidence.</p>
      </section>
    );
  }
  return (
    <section className="rounded-2xl border border-white/5 bg-ink-900/70 p-5">
      <h2 className="text-sm font-medium text-white">Reasoning trace</h2>
      <p className="mt-3 text-sm leading-relaxed text-slate-300">{alert.reasoning}</p>
      <p className="mt-4 font-mono text-[11px] uppercase tracking-wider text-slate-500">
        Recommended action
      </p>
      <p className="mt-1 text-sm text-accent-amber">{alert.recommended_action}</p>
      <ul className="mt-4 space-y-3">
        {(alert.evidence ?? []).map((item) => (
          <li key={item.id} className="rounded-lg border border-white/5 bg-ink-800/80 p-3">
            <p className="font-mono text-[11px] text-accent-teal">
              {item.id} · {item.kind} · {item.label} · sim {item.similarity}
            </p>
            <p className="mt-1 line-clamp-4 text-xs text-slate-400">{item.document}</p>
          </li>
        ))}
      </ul>
      <p className="mt-4 text-xs leading-relaxed text-slate-500">{alert.flow_text}</p>
    </section>
  );
}
