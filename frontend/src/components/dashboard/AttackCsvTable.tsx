import { useEffect, useState } from "react";
import { getAttackLogs } from "../../lib/api";

type Row = Record<string, string>;

export default function AttackCsvTable() {
  const [rows, setRows] = useState<Row[]>([]);
  const [path, setPath] = useState("");

  useEffect(() => {
    const tick = () => {
      void getAttackLogs(40)
        .then((data) => {
          setRows(data.items);
          setPath(data.path);
        })
        .catch(() => undefined);
    };
    tick();
    const id = window.setInterval(tick, 2500);
    return () => window.clearInterval(id);
  }, []);

  return (
    <section className="rounded-2xl border border-white/5 bg-ink-900/70 p-4">
      <header className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-sm font-medium text-white">Automatic attack CSV</h2>
          <p className="mt-1 font-mono text-[10px] text-slate-500">{path || "data/logs/attacks.csv"}</p>
        </div>
        <div className="flex gap-2">
          <a
            href="/api/alerts/export/json"
            className="rounded-full border border-accent-teal/30 bg-accent-teal/10 px-3 py-1.5 font-mono text-[11px] uppercase tracking-wide text-accent-teal"
          >
            Download incident bundle
          </a>
          <a
            href="/api/capture/logs/attacks.csv"
            className="rounded-full bg-accent-red/15 px-3 py-1.5 font-mono text-[11px] uppercase tracking-wide text-accent-red"
          >
            Download attacks.csv
          </a>
          <a
            href="/api/capture/logs/flows.csv"
            className="rounded-full border border-white/10 px-3 py-1.5 font-mono text-[11px] uppercase tracking-wide text-slate-300"
          >
            Download flows.csv
          </a>
        </div>
      </header>
      <div className="max-h-72 overflow-auto">
        <table className="w-full min-w-[56rem] text-left text-xs">
          <thead className="sticky top-0 bg-ink-900 font-mono text-[10px] uppercase tracking-wider text-slate-500">
            <tr>
              {["timestamp", "attack_type", "severity", "src_ip", "dst_ip", "dst_port", "confidence", "session_id"].map(
                (col) => (
                  <th key={col} className="pb-2 pr-3">
                    {col}
                  </th>
                ),
              )}
            </tr>
          </thead>
          <tbody>
            {rows.length === 0 && (
              <tr>
                <td colSpan={8} className="py-8 text-center text-slate-500">
                  No attacks logged yet. Start Npcap capture, upload a pcap, or replay CIC-2017.
                </td>
              </tr>
            )}
            {rows.map((row, index) => (
              <tr key={`${row.timestamp}-${index}`} className="border-t border-white/5">
                <td className="py-2 pr-3 font-mono text-[11px] text-slate-400">{row.timestamp?.slice(11, 19)}</td>
                <td className="py-2 pr-3 text-white">{row.attack_type}</td>
                <td className="py-2 pr-3 text-accent-amber">{row.severity}</td>
                <td className="py-2 pr-3 font-mono">{row.src_ip}</td>
                <td className="py-2 pr-3 font-mono">{row.dst_ip}</td>
                <td className="py-2 pr-3">{row.dst_port}</td>
                <td className="py-2 pr-3 text-accent-teal">
                  {row.confidence ? `${Math.round(Number(row.confidence) * 100)}%` : "—"}
                </td>
                <td className="py-2 pr-3 font-mono text-[10px] text-slate-500">{row.session_id}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
