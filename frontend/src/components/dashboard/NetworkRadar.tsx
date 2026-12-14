export default function NetworkRadar({ hot, connected }: { hot: boolean; connected: boolean }) {
  const attackActive = connected && hot;
  return (
    <section className="relative overflow-hidden rounded-2xl border border-white/5 bg-ink-900/70 p-4">
      <h2 className="relative z-10 text-sm font-medium text-white">Attack radar</h2>
      <div className="relative mx-auto mt-2 h-44 w-44">
        <div className="absolute inset-0 rounded-full border border-accent-teal/20" />
        <div className="absolute inset-6 rounded-full border border-accent-teal/20" />
        <div className="absolute inset-12 rounded-full border border-accent-teal/30" />
        <div
          className={`absolute left-1/2 top-1/2 h-3 w-3 -translate-x-1/2 -translate-y-1/2 rounded-full ${
            attackActive
              ? "bg-accent-red shadow-[0_0_24px_rgba(244,63,94,0.9)]"
              : connected
                ? "bg-accent-teal shadow-[0_0_18px_rgba(45,212,191,0.7)]"
                : "bg-slate-600"
          }`}
        />
        <div
          className={`absolute inset-0 rounded-full border-t-2 ${
            !connected
              ? "border-slate-600/50"
              : attackActive
                ? "border-accent-red/70 animate-spin"
                : "border-accent-teal/50 animate-[spin_6s_linear_infinite]"
          }`}
        />
        {attackActive && (
          <div className="absolute inset-4 animate-ping rounded-full border border-accent-red/40" />
        )}
      </div>
      <p className="mt-2 text-center font-mono text-[11px] uppercase tracking-widest text-slate-500">
        {!connected ? "Alert stream unavailable" : attackActive ? "Attack event received" : "Alert stream connected"}
      </p>
    </section>
  );
}
