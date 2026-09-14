import type { Comparison, Health, Stats } from "../types/alert";

export async function getHealth(): Promise<Health> {
  const response = await fetch("/health");
  if (!response.ok) throw new Error("health failed");
  return response.json();
}

export async function getStats(): Promise<Stats> {
  const response = await fetch("/api/stats");
  if (!response.ok) throw new Error("stats failed");
  return response.json();
}

export async function startReplay(n = 36): Promise<void> {
  await fetch(`/api/replay/start?n=${n}`, { method: "POST" });
}

export async function stopReplay(): Promise<void> {
  await fetch("/api/replay/stop", { method: "POST" });
}

export async function getBenchmark(): Promise<Comparison> {
  const response = await fetch("/api/benchmark");
  if (!response.ok) throw new Error("benchmark failed");
  return response.json();
}

export type CaptureIface = { name: string; description?: string; ips?: string[] };

export type CaptureStatus = {
  running: boolean;
  session_id: string;
  iface: string;
  packets: number;
  flows: number;
  attacks: number;
  last_error: string;
  engine: string;
  npcap: boolean;
  interfaces: CaptureIface[];
  started_at?: string | null;
  java_cicflowmeter?: { found: boolean; path?: string | null; kind?: string };
  logs?: { attacks: string; flows: string };
};

export async function getCaptureStatus(): Promise<CaptureStatus> {
  const response = await fetch("/api/capture/status");
  if (!response.ok) throw new Error("capture status failed");
  return response.json();
}

export async function startCapture(iface: string): Promise<CaptureStatus> {
  const response = await fetch(`/api/capture/start?iface=${encodeURIComponent(iface)}`, { method: "POST" });
  if (!response.ok) throw new Error("start failed");
  return response.json();
}

export async function stopCapture(): Promise<CaptureStatus> {
  const response = await fetch("/api/capture/stop", { method: "POST" });
  if (!response.ok) throw new Error("stop failed");
  return response.json();
}

export async function getAttackLogs(limit = 80): Promise<{ path: string; items: Record<string, string>[] }> {
  const response = await fetch(`/api/capture/logs/attacks?limit=${limit}`);
  if (!response.ok) throw new Error("logs failed");
  return response.json();
}

export async function uploadPcap(file: File): Promise<{
  status: string;
  error?: string;
  packets?: number;
  flows?: number;
  attacks?: number;
  session_id?: string;
}> {
  const body = new FormData();
  body.append("file", file);
  const response = await fetch("/api/capture/pcap", { method: "POST", body });
  if (!response.ok) throw new Error("pcap failed");
  return response.json();
}
