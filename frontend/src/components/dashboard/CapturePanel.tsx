import { useEffect, useState } from "react";
import {
  getCaptureStatus,
  startCapture,
  stopCapture,
  uploadPcap,
  type CaptureStatus,
} from "../../lib/api";

export default function CapturePanel({
  onError,
}: {
  onError: (message: string | null) => void;
}) {
  const [status, setStatus] = useState<CaptureStatus | null>(null);
  const [iface, setIface] = useState("");
  const [busy, setBusy] = useState(false);
  const [pcapNote, setPcapNote] = useState<string | null>(null);

  useEffect(() => {
    const tick = () => {
      void getCaptureStatus()
        .then((next) => {
          setStatus(next);
          setIface((prev) => prev || next.interfaces[0]?.name || "");
        })
        .catch(() => undefined);
    };
    tick();
    const id = window.setInterval(tick, 1500);
    return () => window.clearInterval(id);
  }, []);

  async function onStart() {
    setBusy(true);
    onError(null);
    try {
      const next = await startCapture(iface);
      setStatus(next);
      if (next.last_error) onError(next.last_error);
    } catch {
      onError("Could not start Npcap capture. Run the API as Administrator.");
    } finally {
      setBusy(false);
    }
  }

  async function onStop() {
    setBusy(true);
    onError(null);
    try {
      setStatus(await stopCapture());
    } catch {
      onError("Could not stop packet capture.");
    } finally {
      setBusy(false);
    }
  }

  async function onPcap(file: File | undefined) {
    if (!file) return;
    setBusy(true);
    onError(null);
    setPcapNote("CICFlowMeter-style export running…");
    try {
      const result = await uploadPcap(file);
      if (result.status === "error") {
        onError(result.error || "PCAP ingest failed");
        setPcapNote(null);
      } else {
        setPcapNote(
          `${file.name}: ${result.packets} packets → ${result.flows} flows → ${result.attacks} attacks (CSV auto-saved)`,
        );
      }
    } catch {
      onError("PCAP upload failed.");
      setPcapNote(null);
    } finally {
      setBusy(false);
    }
  }

  const npcap = status?.npcap ?? false;

  return (
    <section className="rounded-2xl border border-white/5 bg-ink-900/70 p-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-sm font-medium text-white">Npcap + CICFlowMeter capture</h2>
          <p className="mt-1 max-w-xl text-xs leading-relaxed text-slate-500">
            Live packets are captured with Npcap, converted to CIC-IDS 78-feature flows, classified,
            and every ATTACK row is appended to <span className="font-mono text-accent-teal">data/logs/attacks.csv</span>.
          </p>
        </div>
        <span
          className={`rounded-full border px-3 py-1 font-mono text-[11px] uppercase ${
            status === null
              ? "border-white/10 text-slate-400"
              : npcap
                ? "border-accent-teal/30 text-accent-teal"
                : "border-accent-red/30 text-accent-red"
          }`}
        >
          {status === null ? "Checking Npcap" : npcap ? "Npcap ready" : "Npcap missing"}
        </span>
      </div>

      <div className="mt-4 grid gap-3 lg:grid-cols-12">
        <label className="lg:col-span-5">
          <span className="font-mono text-[10px] uppercase tracking-wider text-slate-500">Interface</span>
          <input
            list="capture-interfaces"
            aria-label="Network interface"
            value={iface}
            onChange={(event) => setIface(event.target.value)}
            placeholder={status?.interfaces.length ? "Search or select an interface" : "No interface available"}
            className="mt-1 w-full rounded-xl border border-white/10 bg-ink-800 px-3 py-2 text-sm text-white"
          />
          <datalist id="capture-interfaces">
            {status?.interfaces.map((item) => (
              <option key={item.name} value={item.name} label={item.description || item.name} />
            ))}
          </datalist>
        </label>
        <div className="flex flex-wrap items-end gap-2 lg:col-span-7">
          <button
            disabled={busy || status?.running || !iface}
            onClick={() => void onStart()}
            className="rounded-full bg-accent-teal px-4 py-2 text-sm font-medium text-ink-950 disabled:opacity-40"
          >
            {status?.running ? "Capturing…" : "Start live capture"}
          </button>
          <button
            disabled={busy || !status?.running}
            onClick={() => void onStop()}
            className="rounded-full border border-white/10 px-4 py-2 text-sm text-slate-300 disabled:opacity-40"
          >
            Stop
          </button>
          <label className="cursor-pointer rounded-full border border-white/10 px-4 py-2 text-sm text-slate-300">
            Upload PCAP
            <input
              type="file"
              accept=".pcap,.pcapng,.cap"
              className="hidden"
              onChange={(event) => void onPcap(event.target.files?.[0])}
            />
          </label>
        </div>
      </div>

      <dl className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-4">
        <Stat label="Session" value={status?.session_id || "—"} mono />
        <Stat label="Packets" value={status ? String(status.packets) : "—"} />
        <Stat label="Flows" value={status ? String(status.flows) : "—"} />
        <Stat label="Attacks logged" value={status ? String(status.attacks) : "—"} danger />
      </dl>
      <p className="mt-3 font-mono text-[11px] text-slate-500">
        Engine {status?.engine || "Unavailable"}
        {status?.java_cicflowmeter?.found
          ? ` · Java CICFlowMeter ${status.java_cicflowmeter.path}`
          : status
            ? " · bundled CIC exporter"
            : ""}
      </p>
      {pcapNote && <p className="mt-2 text-xs text-accent-teal">{pcapNote}</p>}
      {status?.last_error && <p className="mt-2 text-xs text-accent-red">{status.last_error}</p>}
    </section>
  );
}

function Stat({
  label,
  value,
  mono,
  danger,
}: {
  label: string;
  value: string;
  mono?: boolean;
  danger?: boolean;
}) {
  return (
    <div className="rounded-xl border border-white/5 bg-ink-800/70 p-3">
      <p className="font-mono text-[10px] uppercase tracking-wider text-slate-500">{label}</p>
      <p className={`mt-1 truncate text-sm ${danger ? "text-accent-red" : "text-white"} ${mono ? "font-mono text-xs" : "font-medium"}`}>
        {value}
      </p>
    </div>
  );
}
