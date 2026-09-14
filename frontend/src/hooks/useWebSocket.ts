import { useEffect, useRef, useState } from "react";
import type { Alert } from "../types/alert";

export function useAlertSocket() {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [connected, setConnected] = useState(false);
  const [series, setSeries] = useState<{ t: number; packets: number; attacks: number }[]>([]);
  const attackCount = useRef(0);

  useEffect(() => {
    const protocol = window.location.protocol === "https:" ? "wss" : "ws";
    const url = `${protocol}://${window.location.host}/ws/alerts`;
    let ws: WebSocket | null = null;
    let closed = false;

    function connect() {
      if (closed) return;
      ws = new WebSocket(url);
      ws.onopen = () => setConnected(true);
      ws.onclose = () => {
        setConnected(false);
        if (!closed) setTimeout(connect, 1500);
      };
      ws.onmessage = (event) => {
        const payload = JSON.parse(event.data) as { type: string; alert: Alert };
        if (payload.type !== "alert" || !payload.alert) return;
        const alert = payload.alert;
        setAlerts((prev) => [alert, ...prev].slice(0, 80));
        if (alert.verdict === "ATTACK") attackCount.current += 1;
        setSeries((prev) => {
          const next = [
            ...prev,
            {
              t: prev.length,
              packets: Math.min(alert.flow_packets_s || 0, 200000) / 1000,
              attacks: attackCount.current,
            },
          ];
          return next.slice(-48);
        });
      };
    }

    connect();
    return () => {
      closed = true;
      ws?.close();
    };
  }, []);

  return { alerts, connected, series };
}
