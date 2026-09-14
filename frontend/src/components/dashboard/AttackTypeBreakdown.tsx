import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from "recharts";

const COLORS = ["#2dd4bf", "#f43f5e", "#f59e0b", "#818cf8", "#38bdf8", "#fb7185", "#a3e635"];

export default function AttackTypeBreakdown({ byType }: { byType: Record<string, number> }) {
  const data = Object.entries(byType).map(([name, value]) => ({ name, value }));
  return (
    <section className="rounded-2xl border border-white/5 bg-ink-900/70 p-4">
      <h2 className="mb-3 text-sm font-medium text-white">Session attack mix</h2>
      <div className="h-52">
        {data.length === 0 ? (
          <p className="flex h-full items-center justify-center text-sm text-slate-500">No verdicts yet</p>
        ) : (
          <ResponsiveContainer width="100%" height="100%">
            <PieChart>
              <Pie data={data} dataKey="value" nameKey="name" innerRadius={48} outerRadius={74} paddingAngle={2}>
                {data.map((_, index) => (
                  <Cell key={index} fill={COLORS[index % COLORS.length]} />
                ))}
              </Pie>
              <Tooltip
                contentStyle={{ background: "#121a2b", border: "1px solid #1e293b", borderRadius: 12 }}
              />
            </PieChart>
          </ResponsiveContainer>
        )}
      </div>
    </section>
  );
}
