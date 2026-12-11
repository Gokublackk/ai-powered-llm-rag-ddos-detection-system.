import asyncio
import threading
import time
from unittest.mock import AsyncMock, Mock

from scapy.all import Ether, IP, TCP, wrpcap

from app.capture.engine import CaptureEngine


def test_pcap_ingestion_streams_packets_into_one_flow(monkeypatch, tmp_path):
    capture_path = tmp_path / "sample.pcap"
    first = Ether() / IP(src="192.0.2.1", dst="198.51.100.1") / TCP(sport=12345, dport=80, flags="S")
    second = Ether() / IP(src="198.51.100.1", dst="192.0.2.1") / TCP(sport=80, dport=12345, flags="SA")
    first.time = 1.0
    second.time = 1.1
    wrpcap(str(capture_path), [first, second])
    analyze = AsyncMock(return_value={"verdict": "BENIGN"})
    monkeypatch.setattr("app.capture.engine.analyze_csv_row", analyze)

    result = asyncio.run(CaptureEngine().ingest_pcap(capture_path))

    assert result["status"] == "ok"
    assert result["packets"] == 2
    assert result["flows"] == 1
    assert result["attacks"] == 0
    analyze.assert_awaited_once()


def test_pcap_ingestion_returns_parse_error_for_invalid_file(tmp_path):
    capture_path = tmp_path / "invalid.pcap"
    capture_path.write_bytes(b"not a pcap")

    result = asyncio.run(CaptureEngine().ingest_pcap(capture_path))

    assert result["status"] == "error"
    assert result["error"].startswith("Could not read pcap:")


def test_stopping_capture_waits_for_sniffer_to_exit(monkeypatch):
    sniff_started = threading.Event()
    timeout_values = []

    def fake_sniff(**kwargs):
        timeout_values.append(kwargs["timeout"])
        sniff_started.set()
        time.sleep(0.05)

    monkeypatch.setattr("scapy.all.sniff", fake_sniff)
    engine = CaptureEngine()
    engine.running = True
    engine.status = Mock(return_value={"running": False})
    engine._thread = threading.Thread(target=engine._sniff_loop)
    engine._thread.start()
    assert sniff_started.wait(timeout=2)

    result = engine.stop()

    assert result["status"] == "stopped"
    assert not engine._thread.is_alive()
    assert timeout_values == [1.0]
