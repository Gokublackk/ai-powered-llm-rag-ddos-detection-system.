import type { Comparison } from "../../types/alert";

function fmt(value: number | null | undefined) {
  if (value === null || value === undefined) return "—";
  return `${(value * 100).toFixed(2)}%`;
}

export default function ModelComparisonView({ data }: { data: Comparison | null }) {
  const rows = [
    ["Accuracy", data?.bicnn_bilstm.accuracy, data?.llm_rag?.accuracy],
    ["Precision", data?.bicnn_bilstm.precision, data?.llm_rag?.precision],
    ["Recall", data?.bicnn_bilstm.recall, data?.llm_rag?.recall],
    ["F1", data?.bicnn_bilstm.f1, data?.llm_rag?.f1],
  ] as const;

  return (
    <section className="rounded-2xl border border-white/5 bg-ink-900/70 p-5">
      <h2 className="text-sm font-medium text-white">BiCNN/BiLSTM vs LLM+RAG</h2>
      <p className="mt-1 text-xs text-slate-500">
        {data?.bicnn_bilstm.note || "Side-by-side defense table. Fill BiCNN numbers in backend/data/benchmarks/bicnn_bilstm.json."}
      </p>
      <table className="mt-4 w-full text-left text-sm">
        <thead className="font-mono text-[11px] uppercase tracking-wider text-slate-500">
          <tr>
            <th className="pb-2">Metric</th>
            <th className="pb-2">BiCNN+BiLSTM</th>
            <th className="pb-2">LLM+RAG</th>
          </tr>
        </thead>
        <tbody>
          {rows.map(([name, a, b]) => (
            <tr key={name} className="border-t border-white/5">
              <td className="py-2 text-slate-300">{name}</td>
              <td className="py-2 text-white">{fmt(a)}</td>
              <td className="py-2 text-accent-teal">{fmt(b)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}
