from __future__ import annotations

import asyncio
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.capture.cic_exporter import FlowTable, scapy_packet_to_event
from app.capture.csv_logger import get_logger
from app.capture.npcap import detect_java_cicflowmeter, list_interfaces, npcap_installed
from app.config import get_settings
from app.detection.pipeline import analyze_csv_row


class CaptureEngine:
    def __init__(self) -> None:
        self.running = False
        self.session_id = ""
        self.iface = ""
        self.packets = 0
        self.flows = 0
        self.attacks = 0
        self.last_error = ""
        self.engine_name = "python-cicflowmeter"
        self.started_at: str | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._table: FlowTable | None = None

    def bind_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    def status(self) -> dict[str, Any]:
        settings = get_settings()
        java = detect_java_cicflowmeter(settings.cicflowmeter_bin)
        return {
            "running": self.running,
            "session_id": self.session_id,
            "iface": self.iface,
            "packets": self.packets,
            "flows": self.flows,
            "attacks": self.attacks,
            "last_error": self.last_error,
            "engine": java["kind"] if java["found"] else self.engine_name,
            "java_cicflowmeter": java,
            "npcap": npcap_installed(),
            "interfaces": list_interfaces(),
            "started_at": self.started_at,
            "logs": {
                "attacks": str(get_logger().attacks_path),
                "flows": str(get_logger().flows_path),
            },
        }

    def start(self, iface: str) -> dict[str, Any]:
        if self.running:
            return {"status": "already_running", **self.status()}
        if not npcap_installed():
            self.last_error = "Npcap was not found. Install Npcap (WinPcap API-compatible mode) and retry as Administrator."
            return {"status": "error", "error": self.last_error, **self.status()}
        settings = get_settings()
        self.session_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:6]
        self.iface = iface
        self.packets = 0
        self.flows = 0
        self.attacks = 0
        self.last_error = ""
        self.started_at = datetime.now(timezone.utc).isoformat()
        self._stop.clear()
        self._table = FlowTable(
            idle_timeout=settings.capture_idle_timeout_sec,
            active_timeout=settings.capture_active_timeout_sec,
            session_id=self.session_id,
        )
        self.running = True
        self._thread = threading.Thread(target=self._sniff_loop, daemon=True, name="npcap-capture")
        self._thread.start()
        return {"status": "started", **self.status()}

    def stop(self) -> dict[str, Any]:
        self._stop.set()
        thread = self._thread
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=2.0)
        if thread is not None and thread.is_alive():
            self.last_error = "Capture is still stopping; wait for the capture thread to finish."
            return {"status": "stopping", **self.status()}
        self.running = False
        if thread is None and self._table:
            for row in self._table.flush_all():
                self._emit_flow(row)
        return {"status": "stopped", **self.status()}

    def _sniff_loop(self) -> None:
        try:
            from scapy.all import sniff
        except Exception as exc:
            self.last_error = f"Scapy is unavailable: {exc}"
            self.running = False
            return

        def on_packet(pkt: Any) -> None:
            if self._stop.is_set():
                return
            event = scapy_packet_to_event(pkt)
            if event is None or self._table is None:
                return
            self.packets += 1
            for row in self._table.add(event):
                self._emit_flow(row)

        try:
            while not self._stop.is_set():
                sniff(
                    iface=self.iface or None,
                    prn=on_packet,
                    store=False,
                    timeout=1.0,
                    stop_filter=lambda _pkt: self._stop.is_set(),
                )
        except Exception as exc:
            self.last_error = (
                f"Live capture failed ({exc}). Run the API as Administrator after installing Npcap."
            )
        finally:
            self.running = False
            if self._table:
                for row in self._table.flush_all():
                    self._emit_flow(row)

    def _emit_flow(self, row: dict[str, Any]) -> None:
        self.flows += 1
        row["Session ID"] = self.session_id
        if self._loop is None:
            return
        def _done(task: Any) -> None:
            try:
                exc = task.exception()
                if exc:
                    self.last_error = str(exc)
            except Exception:
                pass

        fut = asyncio.run_coroutine_threadsafe(self._analyze(row), self._loop)
        fut.add_done_callback(_done)

    async def _analyze(self, row: dict[str, Any]) -> None:
        payload = await analyze_csv_row(row, source_file=f"npcap:{self.session_id}")
        if str(payload.get("verdict", "")).upper() == "ATTACK":
            self.attacks += 1

    async def ingest_pcap(self, path: Path) -> dict[str, Any]:
        try:
            from scapy.all import PcapReader
        except Exception as exc:
            return {"status": "error", "error": f"Scapy is unavailable: {exc}"}
        settings = get_settings()
        session_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-pcap"
        table = FlowTable(
            idle_timeout=120.0,
            active_timeout=settings.capture_active_timeout_sec,
            session_id=session_id,
        )
        packets = 0
        flows = 0
        attacks = 0
        try:
            reader = PcapReader(str(path))
        except Exception as exc:
            return {"status": "error", "error": f"Could not read pcap: {exc}"}

        with reader:
            packets_iter = iter(reader)
            while True:
                try:
                    pkt = next(packets_iter)
                except StopIteration:
                    break
                except Exception as exc:
                    return {"status": "error", "error": f"Could not read pcap: {exc}"}
                event = scapy_packet_to_event(pkt)
                if event is None:
                    continue
                packets += 1
                for row in table.add(event):
                    flows += 1
                    row["Session ID"] = session_id
                    payload = await analyze_csv_row(row, source_file=f"pcap:{path.name}")
                    if str(payload.get("verdict", "")).upper() == "ATTACK":
                        attacks += 1

        for row in table.flush_all():
            flows += 1
            row["Session ID"] = session_id
            payload = await analyze_csv_row(row, source_file=f"pcap:{path.name}")
            if str(payload.get("verdict", "")).upper() == "ATTACK":
                attacks += 1
        return {
            "status": "ok",
            "session_id": session_id,
            "packets": packets,
            "flows": flows,
            "attacks": attacks,
            "file": path.name,
        }


_engine: CaptureEngine | None = None


def get_engine() -> CaptureEngine:
    global _engine
    if _engine is None:
        _engine = CaptureEngine()
    return _engine
