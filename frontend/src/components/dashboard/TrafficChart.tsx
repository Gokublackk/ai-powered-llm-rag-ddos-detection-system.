import { Area, AreaChart, CartesianGrid, Line, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

export default function TrafficChart({
  series,
}: {
  series: { t: number; packets: number; attacks: number }[];
}) {
  return (
    <section className="rounded-2xl border border-white/5 bg-ink-900/70 p-4">
      <div className="mb-3 flex items-center justify-between gap-3">
        <h2 className="text-sm font-medium text-white">Streaming flow intensity</h2>
        <div className="flex items-center gap-3 text-[10px] uppercase tracking-[0.2em] text-slate-400">
          <span className="flex items-center gap-1.5"><span className="h-2.5 w-2.5 rounded-full bg-accent-teal" />Packets</span>
          <span className="flex items-center gap-1.5"><span className="h-2.5 w-2.5 rounded-full bg-accent-red" />Attacks</span>
        </div>
      </div>
      <div className="h-52">
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={series}>
            <defs>
              <linearGradient id="pkt" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#2dd4bf" stopOpacity={0.35} />
                <stop offset="95%" stopColor="#2dd4bf" stopOpacity={0} />
              </linearGradient>
              <linearGradient id="atk" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#f43f5e" stopOpacity={0.95} />
                <stop offset="100%" stopColor="#f43f5e" stopOpacity={0.12} />
              </linearGradient>
            </defs>
            <CartesianGrid stroke="#1e293b" strokeDasharray="3 3" />
            <XAxis dataKey="t" hide />
            <YAxis stroke="#64748b" fontSize={11} />
            <Tooltip
              contentStyle={{ background: "#121a2b", border: "1px solid #1e293b", borderRadius: 12 }}
            />
            <Area
              type="monotone"
              dataKey="packets"
              stroke="#2dd4bf"
              fill="url(#pkt)"
              isAnimationActive
              animationDuration={400}
            />
            <Line
              type="monotone"
              dataKey="attacks"
              stroke="#f43f5e"
              strokeWidth={2}
              dot={{ r: 0 }}
              activeDot={{ r: 4 }}
              isAnimationActive
              animationDuration={400}
            />
          </AreaChart>
        </ResponsiveContainer>
      </div>
    </section>
  );
}
