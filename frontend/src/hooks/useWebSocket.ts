import { useEffect, useRef, useState } from "react";
import { getAlerts } from "../lib/api";
import type { Alert } from "../types/alert";

export function useAlertSocket() {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [total, setTotal] = useState(0);
  const [connected, setConnected] = useState(false);
  const [series, setSeries] = useState<{ t: number; packets: number; attacks: number }[]>([]);
  const [historyError, setHistoryError] = useState<string | null>(null);
  const attackCount = useRef(0);

  useEffect(() => {
    void getAlerts(200)
      .then(({ total: alertTotal, items }) => {
        setTotal(alertTotal);
        setAlerts((current) => {
          const knownIds = new Set(current.map((alert) => alert.id).filter((id) => id !== null));
          return [...current, ...items.filter((alert) => alert.id !== null && !knownIds.has(alert.id))].slice(0, 200);
        });
      })
      .catch(() => setHistoryError("Could not load persisted alert history."));

    const protocol = window.location.protocol === "https:" ? "wss" : "ws";
    const url = `${protocol}://${window.location.host}/ws/alerts`;
    let ws: WebSocket | null = null;
    let closed = false;
    let reconnectTimer: number | undefined;

    function connect() {
      if (closed) return;
      ws = new WebSocket(url);
      ws.onopen = () => setConnected(true);
      ws.onclose = () => {
        setConnected(false);
        if (!closed) reconnectTimer = window.setTimeout(connect, 1500);
      };
      ws.onmessage = (event) => {
        let payload: { type: string; alert: Alert };
        try {
          payload = JSON.parse(event.data) as { type: string; alert: Alert };
        } catch {
          setHistoryError("Received malformed alert data from the backend.");
          return;
        }
        if (payload.type !== "alert" || !payload.alert) return;
        const alert = payload.alert;
        setAlerts((prev) => [alert, ...prev].slice(0, 200));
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

    reconnectTimer = window.setTimeout(connect, 0);
    return () => {
      closed = true;
      if (reconnectTimer !== undefined) window.clearTimeout(reconnectTimer);
      ws?.close();
    };
  }, []);

  return { alerts, connected, series, historyError, total };
}
