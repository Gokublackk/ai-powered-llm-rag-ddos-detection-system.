from unittest.mock import AsyncMock, Mock

from fastapi.testclient import TestClient

import app.api.routes_capture as capture_routes
import app.main as main


def test_pcap_upload_enforces_limit_without_leaving_partial_file(monkeypatch, tmp_path):
    monkeypatch.setattr(capture_routes, "_MAX_PCAP_BYTES", 4)
    monkeypatch.setattr(
        capture_routes,
        "get_settings",
        Mock(return_value=Mock(pcap_dir=str(tmp_path))),
    )

    response = TestClient(main.app).post(
        "/api/capture/pcap",
        files={"file": ("sample.pcap", b"0123456789", "application/octet-stream")},
    )

    assert response.status_code == 413
    assert list(tmp_path.iterdir()) == []


def test_pcap_upload_reports_invalid_capture_as_client_error(monkeypatch, tmp_path):
    monkeypatch.setattr(
        capture_routes,
        "get_settings",
        Mock(return_value=Mock(pcap_dir=str(tmp_path))),
    )
    engine = Mock()
    engine.ingest_pcap = AsyncMock(return_value={
        "status": "error",
        "error": "Could not read pcap: invalid capture",
    })
    monkeypatch.setattr(capture_routes, "get_engine", Mock(return_value=engine))

    response = TestClient(main.app).post(
        "/api/capture/pcap",
        files={"file": ("sample.pcap", b"valid-sized", "application/octet-stream")},
    )

    assert response.status_code == 422
    assert response.json()["detail"] == "Could not read pcap: invalid capture"


def test_pcap_upload_reports_unavailable_scapy_as_service_error(monkeypatch, tmp_path):
    monkeypatch.setattr(
        capture_routes,
        "get_settings",
        Mock(return_value=Mock(pcap_dir=str(tmp_path))),
    )
    engine = Mock()
    engine.ingest_pcap = AsyncMock(return_value={
        "status": "error",
        "error": "Scapy is unavailable: missing dependency",
    })
    monkeypatch.setattr(capture_routes, "get_engine", Mock(return_value=engine))

    response = TestClient(main.app).post(
        "/api/capture/pcap",
        files={"file": ("sample.pcap", b"valid-sized", "application/octet-stream")},
    )

    assert response.status_code == 503
    assert response.json()["detail"] == "Scapy is unavailable: missing dependency"
