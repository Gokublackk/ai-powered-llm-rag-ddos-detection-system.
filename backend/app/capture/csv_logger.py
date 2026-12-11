from __future__ import annotations

import csv
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.config import get_settings
from app.ingestion.flow_normalizer import CIC_FEATURE_COLUMNS, FlowRecord, flow_to_cic_row

ATTACK_COLUMNS = [
    "timestamp",
    "session_id",
    "alert_id",
    "verdict",
    "attack_type",
    "confidence",
    "severity",
    "src_ip",
    "src_port",
    "dst_ip",
    "dst_port",
    "protocol",
    "flow_packets_s",
    "flow_bytes_s",
    "fwd_packets",
    "bwd_packets",
    "model_source",
    "recommended_action",
    "reasoning",
    "true_label",
    "source_file",
]


class AttackCsvLogger:
    """Thread-safe append of CICFlowMeter flows and detected attacks."""

    def __init__(self, logs_dir: Path | None = None) -> None:
        settings = get_settings()
        self.logs_dir = Path(logs_dir or settings.logs_dir)
        self.logs_dir.mkdir(parents=True, exist_ok=True)
        self.attacks_path = self.logs_dir / "attacks.csv"
        self.flows_path = self.logs_dir / "flows.csv"
        self._lock = threading.Lock()
        self._ensure(self.attacks_path, ATTACK_COLUMNS)
        self._ensure(self.flows_path, self._flow_header())

    def _flow_header(self) -> list[str]:
        return [
            "Source IP",
            "Source Port",
            "Destination IP",
            "Destination Port",
            "Protocol",
            "Timestamp",
            *CIC_FEATURE_COLUMNS[1:],  # skip Destination Port (already present)
            "Session ID",
            "Label",
        ]

    def _ensure(self, path: Path, columns: list[str] | None = None) -> None:
        header = columns if columns is not None else (ATTACK_COLUMNS if path == self.attacks_path else self._flow_header())
        if not path.exists() or path.stat().st_size == 0:
            with path.open("w", encoding="utf-8", newline="") as handle:
                csv.writer(handle).writerow(header)

    def log_flow(self, flow: FlowRecord, extra: dict[str, Any] | None = None) -> None:
        row = flow_to_cic_row(flow)
        if extra:
            row.update(extra)
        values = [row.get(col, "") for col in self._flow_header()]
        with self._lock:
            self._ensure(self.flows_path)
            with self.flows_path.open("a", encoding="utf-8", newline="") as handle:
                csv.writer(handle).writerow(values)

    def log_attack(self, payload: dict[str, Any], flow: FlowRecord) -> None:
        if str(payload.get("verdict", "")).upper() != "ATTACK":
            return
        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "session_id": flow.session_id or payload.get("session_id") or "",
            "alert_id": payload.get("id") or "",
            "verdict": payload.get("verdict"),
            "attack_type": payload.get("attack_type"),
            "confidence": payload.get("confidence"),
            "severity": payload.get("severity"),
            "src_ip": flow.src_ip,
            "src_port": flow.src_port,
            "dst_ip": flow.dst_ip,
            "dst_port": payload.get("destination_port", flow.destination_port),
            "protocol": flow.protocol,
            "flow_packets_s": payload.get("flow_packets_s", flow.flow_packets_s),
            "flow_bytes_s": payload.get("flow_bytes_s", flow.flow_bytes_s),
            "fwd_packets": payload.get("fwd_packets", flow.total_fwd_packets),
            "bwd_packets": payload.get("bwd_packets", flow.total_bwd_packets),
            "model_source": payload.get("source"),
            "recommended_action": payload.get("recommended_action"),
            "reasoning": payload.get("reasoning"),
            "true_label": payload.get("true_label") or flow.label or "",
            "source_file": flow.source_file or "",
        }
        with self._lock:
            self._ensure(self.attacks_path)
            with self.attacks_path.open("a", encoding="utf-8", newline="") as handle:
                csv.writer(handle).writerow([record.get(col, "") for col in ATTACK_COLUMNS])

    def recent_attacks(self, limit: int = 100) -> list[dict[str, str]]:
        if not self.attacks_path.exists():
            return []
        with self.attacks_path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
            rows = list(csv.DictReader(handle))
        return list(reversed(rows[-limit:]))

    def session_attack_path(self, session_id: str) -> Path:
        safe_session_id = re.sub(r"[^A-Za-z0-9_-]+", "_", session_id).strip("_")[:128]
        path = self.logs_dir / f"attacks_{safe_session_id or 'unknown'}.csv"
        self._ensure(path, ATTACK_COLUMNS)
        return path

    def log_attack_session(self, session_id: str, payload: dict[str, Any], flow: FlowRecord) -> None:
        if str(payload.get("verdict", "")).upper() != "ATTACK":
            return
        path = self.session_attack_path(session_id)
        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "session_id": session_id,
            "alert_id": payload.get("id") or "",
            "verdict": payload.get("verdict"),
            "attack_type": payload.get("attack_type"),
            "confidence": payload.get("confidence"),
            "severity": payload.get("severity"),
            "src_ip": flow.src_ip,
            "src_port": flow.src_port,
            "dst_ip": flow.dst_ip,
            "dst_port": flow.destination_port,
            "protocol": flow.protocol,
            "flow_packets_s": flow.flow_packets_s,
            "flow_bytes_s": flow.flow_bytes_s,
            "fwd_packets": flow.total_fwd_packets,
            "bwd_packets": flow.total_bwd_packets,
            "model_source": payload.get("source"),
            "recommended_action": payload.get("recommended_action"),
            "reasoning": payload.get("reasoning"),
            "true_label": flow.label or "",
            "source_file": flow.source_file or "",
        }
        with self._lock:
            with path.open("a", encoding="utf-8", newline="") as handle:
                csv.writer(handle).writerow([record.get(col, "") for col in ATTACK_COLUMNS])


_logger: AttackCsvLogger | None = None


def get_logger() -> AttackCsvLogger:
    global _logger
    if _logger is None:
        _logger = AttackCsvLogger()
    return _logger
