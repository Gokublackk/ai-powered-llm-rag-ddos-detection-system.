import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

export default function TrafficChart({
  series,
}: {
  series: { t: number; packets: number; attacks: number }[];
}) {
  return (
    <section className="rounded-2xl border border-white/5 bg-ink-900/70 p-4">
      <h2 className="mb-3 text-sm font-medium text-white">Streaming flow intensity</h2>
      <div className="h-52">
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={series}>
            <defs>
              <linearGradient id="pkt" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#2dd4bf" stopOpacity={0.35} />
                <stop offset="95%" stopColor="#2dd4bf" stopOpacity={0} />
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
          </AreaChart>
        </ResponsiveContainer>
      </div>
    </section>
  );
}
