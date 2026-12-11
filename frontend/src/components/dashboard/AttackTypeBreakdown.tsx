import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from "recharts";

const COLORS = ["#2dd4bf", "#f43f5e", "#f59e0b", "#818cf8", "#38bdf8", "#fb7185", "#a3e635"];

export default function AttackTypeBreakdown({ byType }: { byType: Record<string, number> }) {
  const data = Object.entries(byType).map(([name, value]) => ({ name, value }));
  const total = data.reduce((sum, item) => sum + item.value, 0);

  return (
    <section className="rounded-2xl border border-white/5 bg-ink-900/70 p-4">
      <h2 className="mb-3 text-sm font-medium text-white">Session attack mix</h2>
      <div className="h-52">
        {data.length === 0 ? (
          <p className="flex h-full items-center justify-center text-sm text-slate-500">No verdicts yet</p>
        ) : (
          <div className="grid h-full gap-3 lg:grid-cols-[1fr_0.9fr]">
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
            <div className="flex flex-col justify-center gap-2 overflow-y-auto pr-1">
              {data.map((item, index) => {
                const percent = total ? Math.round((item.value / total) * 100) : 0;
                return (
                  <div key={item.name} className="flex items-center justify-between gap-2 rounded-xl border border-white/5 bg-slate-900/60 px-2.5 py-2 text-xs">
                    <div className="flex items-center gap-2 truncate">
                      <span className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: COLORS[index % COLORS.length] }} />
                      <span className="truncate text-slate-200">{item.name}</span>
                    </div>
                    <span className="font-mono text-slate-400">{percent}%</span>
                  </div>
                );
              })}
            </div>
          </div>
        )}
      </div>
    </section>
  );
}
