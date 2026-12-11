import json
from datetime import datetime, timedelta
from unittest.mock import AsyncMock, Mock

from fastapi.testclient import TestClient

import app.api.routes as routes
import app.api.routes_alerts as alerts_routes
import app.api.routes_stats as stats_routes
import app.main as main
from app.db.models import Alert, SessionLocal, init_db


def setup_module():
    init_db()


def test_root_returns_backend_entry_points():
    response = TestClient(main.app).get("/")

    assert response.status_code == 200
    assert response.json() == {
        "message": "LLM RAG DDoS Detector API is running",
        "docs": "/docs",
        "health": "/health",
    }


def test_health_reuses_ollama_probe(monkeypatch):
    store = Mock()
    store.count.return_value = 265
    engine = Mock()
    engine.status.return_value = {"running": False}
    ollama_probe = AsyncMock(return_value=False)
    adapter_resolver = AsyncMock(return_value=None)
    monkeypatch.setattr(main, "get_store", Mock(return_value=store))
    monkeypatch.setattr(main, "get_engine", Mock(return_value=engine))
    monkeypatch.setattr(main, "ollama_available", ollama_probe)
    monkeypatch.setattr(main, "resolve_adapter", adapter_resolver)

    response = TestClient(main.app).get("/health")

    assert response.status_code == 200
    assert response.json()["ollama_up"] is False
    ollama_probe.assert_awaited_once()
    adapter_resolver.assert_awaited_once_with(ollama_is_available=False)


def test_model_status_reports_registry(monkeypatch):
    payload = {
        "available": True,
        "winner": "extra_trees",
        "model_path": "demo/model.joblib",
        "manifest": {
            "winner": "extra_trees",
            "class_order": ["BENIGN", "DDoS"],
            "datasets": ["CIC-DDoS2019"],
            "model_rankings": [{"name": "extra_trees", "f1_macro": 0.96}],
        },
    }
    monkeypatch.setattr(routes, "load_registry", Mock(return_value=payload))

    response = TestClient(main.app).get("/api/model/status")

    assert response.status_code == 200
    assert response.json()["winner"] == "extra_trees"
    assert response.json()["available"] is True
    assert response.json()["datasets"] == ["CIC-DDoS2019"]


def test_rag_status_reports_indexed_dataset_sources(monkeypatch, tmp_path):
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text('{"datasets": ["CIC-IDS2017", "CIC-DDoS2019"]}', encoding="utf-8")
    monkeypatch.setattr(routes, "get_settings", Mock(return_value=Mock(
        chroma_persist_dir=str(tmp_path),
        embedding_model="test-embedding",
    )))
    monkeypatch.setattr(routes, "_safe_store_count", Mock(return_value=12))

    response = TestClient(main.app).get("/api/rag/status")

    assert response.status_code == 200
    assert response.json()["available"] is True
    assert response.json()["datasets"] == ["CIC-IDS2017", "CIC-DDoS2019"]


def test_health_handles_llm_failures_gracefully(monkeypatch):
    monkeypatch.setattr(main, "get_store", Mock(side_effect=RuntimeError("store unavailable")))
    monkeypatch.setattr(main, "get_engine", Mock(return_value=Mock(status=Mock(return_value={"running": False}))))
    monkeypatch.setattr(main, "ollama_available", AsyncMock(side_effect=RuntimeError("ollama offline")))
    monkeypatch.setattr(main, "resolve_adapter", AsyncMock(side_effect=RuntimeError("adapter failed")))
    monkeypatch.setattr(main, "load_registry", Mock(side_effect=RuntimeError("registry missing")))

    response = TestClient(main.app).get("/health")

    assert response.status_code == 200
    body = response.json()
    assert body["ollama_up"] is False
    assert body["llm_adapter"] == "retrieval"
    assert body["index_size"] == 0
    assert body["model_available"] is False


def test_api_key_enforced_for_protected_routes(monkeypatch):
    monkeypatch.setattr(main.settings, "require_api_key", True)
    monkeypatch.setattr(main.settings, "api_key", "super-secret")
    monkeypatch.setattr(routes, "load_registry", Mock(return_value={"available": True, "manifest": {"winner": "extra_trees"}}))

    blocked = TestClient(main.app).get("/api/model/status")
    allowed = TestClient(main.app).get("/api/model/status", headers={"x-api-key": "super-secret"})

    assert blocked.status_code == 401
    assert allowed.status_code == 200


def test_rate_limiter_blocks_excessive_requests(monkeypatch):
    monkeypatch.setattr(main.settings, "rate_limit_requests_per_minute", 1)
    monkeypatch.setattr(main.settings, "rate_limit_burst", 1)
    main.rate_limiter._buckets.clear()
    monkeypatch.setattr(routes, "load_registry", Mock(return_value={"available": True, "manifest": {"winner": "extra_trees"}}))

    client = TestClient(main.app)
    first = client.get("/api/model/status")
    second = client.get("/api/model/status")

    assert first.status_code == 200
    assert second.status_code == 429


def test_capture_start_requires_iface():
    response = TestClient(main.app).post("/api/capture/start")

    assert response.status_code == 400
    assert response.json()["detail"] == "iface is required to start capture."


def test_replay_rejects_invalid_window():
    response = TestClient(main.app).post("/api/replay/start?n=0")

    assert response.status_code == 422


def test_metrics_endpoint_exposes_runtime_health():
    response = TestClient(main.app).get("/api/metrics")

    assert response.status_code == 200
    body = response.json()
    assert "requests" in body
    assert "uptime_seconds" in body
    assert "status_counts" in body
    assert "summary" in body


def test_metrics_summary_reports_health_state():
    response = TestClient(main.app).get("/api/metrics/summary")

    assert response.status_code == 200
    body = response.json()
    assert "summary" in body
    assert body["summary"]["status"] in {"healthy", "degraded", "critical"}
    assert "error_budget_remaining" in body["summary"]
    assert "windows" in body["summary"]
    assert set(body["summary"]["windows"].keys()) >= {"60s", "5m", "15m", "1h"}


def test_live_quality_metrics_report_binary_attack_rates(monkeypatch):
    rows = [
        Alert(verdict="ATTACK", attack_type="DDoS", confidence=0.9, severity="high",
              reasoning="attack", recommended_action="block", evidence_json="[]",
              flow_text="attack", true_label="DDoS", source="ml_detector"),
        Alert(verdict="ATTACK", attack_type="DDoS", confidence=0.9, severity="high",
              reasoning="false positive", recommended_action="block", evidence_json="[]",
              flow_text="benign", true_label="BENIGN", source="retrieval"),
        Alert(verdict="BENIGN", attack_type="BENIGN", confidence=0.9, severity="low",
              reasoning="benign", recommended_action="monitor", evidence_json="[]",
              flow_text="benign", true_label="BENIGN", source="retrieval"),
    ]

    class FakeSession:
        def scalars(self, _statement):
            class ScalarResult:
                def all(inner_self):
                    return rows
            return ScalarResult()

        def close(self):
            pass

    monkeypatch.setattr(stats_routes, "SessionLocal", FakeSession)
    payload = stats_routes.quality_metrics()

    assert payload["labeled_samples"] == 3
    assert payload["live_agent"]["n_samples"] == 3
    assert payload["live_agent"]["accuracy"] == 0.666667
    assert payload["live_agent"]["precision"] == 0.5
    assert payload["live_agent"]["recall"] == 1.0
    assert payload["live_agent"]["n_attack_samples"] == 1
    assert payload["live_agent"]["n_benign_samples"] == 2
    assert payload["live_agent"]["n_predicted_attacks"] == 2
    assert payload["live_agent"]["false_positive_rate"] == 0.5
    assert payload["live_agent"]["false_negative_rate"] == 0.0


def test_live_quality_metrics_mark_unsupported_attack_rates_unavailable():
    row = Alert(
        verdict="BENIGN",
        attack_type="BENIGN",
        confidence=0.9,
        severity="low",
        reasoning="benign",
        recommended_action="monitor",
        evidence_json="[]",
        flow_text="benign",
        true_label="BENIGN",
        source="replay",
    )

    metrics = stats_routes._quality_metrics([row])

    assert metrics["n_samples"] == 1
    assert metrics["n_attack_samples"] == 0
    assert metrics["accuracy"] == 1.0
    assert metrics["precision"] is None
    assert metrics["recall"] is None
    assert metrics["f1"] is None
    assert metrics["false_negative_rate"] is None


def test_live_quality_metrics_score_missed_attacks_as_zero_f1():
    row = Alert(
        verdict="BENIGN",
        attack_type="BENIGN",
        confidence=0.9,
        severity="low",
        reasoning="benign",
        recommended_action="monitor",
        evidence_json="[]",
        flow_text="attack",
        true_label="DDoS",
        source="ml_detector",
    )

    metrics = stats_routes._quality_metrics([row])

    assert metrics["precision"] is None
    assert metrics["recall"] == 0.0
    assert metrics["f1"] == 0.0
    assert metrics["false_negative_rate"] == 1.0


def test_alert_export_creates_csv_file():
    session = SessionLocal()
    session.add(
        Alert(
            verdict="ATTACK",
            attack_type="DDoS",
            confidence=0.94,
            severity="high",
            reasoning="test export",
            recommended_action="block",
            evidence_json='["evidence"]',
            flow_text="src:1.1.1.1",
            destination_port=80,
            flow_packets_s=100.0,
            source="test",
            true_label="DDoS",
            created_at=datetime.utcnow(),
        )
    )
    session.commit()
    session.close()

    response = TestClient(main.app).get("/api/alerts/export")

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/csv")
    assert "ATTACK" in response.text


def test_incident_bundle_export_includes_investigation_fields():
    session = SessionLocal()
    session.add(
        Alert(
            verdict="ATTACK",
            attack_type="DDoS",
            confidence=0.94,
            severity="high",
            reasoning="high packet rate and retrieved DDoS evidence",
            recommended_action="investigate source",
            evidence_json='["CIC-IDS2017 DDoS flow"]',
            flow_text="src:10.0.0.5 dst:10.0.0.8",
            destination_port=443,
            flow_packets_s=120.0,
            source="ml_detector",
            true_label="DDoS",
            created_at=datetime.utcnow(),
        )
    )
    session.commit()
    session.close()

    response = TestClient(main.app).get("/api/alerts/export/json")

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/json")
    assert 'filename="incident_bundle.json"' in response.headers["content-disposition"]
    body = response.json()
    assert body["total"] >= 1
    exported_alert = next(item for item in body["items"] if item["flow_text"] == "src:10.0.0.5 dst:10.0.0.8")
    assert exported_alert["verdict"] == "ATTACK"
    assert exported_alert["source"] == "ml_detector"
    assert exported_alert["evidence_used"] == ["CIC-IDS2017 DDoS flow"]
    assert exported_alert["triage_status"] == "open"
    assert exported_alert["triage_history"] == []


def test_alert_triage_status_updates_and_rejects_unknown_alerts():
    session = SessionLocal()
    row = Alert(
        verdict="ATTACK",
        attack_type="DDoS",
        confidence=0.94,
        severity="high",
        reasoning="triage test",
        recommended_action="investigate",
        evidence_json="[]",
        flow_text="triage test flow",
        destination_port=443,
        flow_packets_s=120.0,
        source="test",
    )
    session.add(row)
    session.commit()
    alert_id = row.id
    session.close()

    client = TestClient(main.app)
    updated = client.patch(f"/api/alerts/{alert_id}/triage", json={"status": "acknowledged"})
    repeated = client.patch(f"/api/alerts/{alert_id}/triage", json={"status": "acknowledged"})
    invalid = client.patch(f"/api/alerts/{alert_id}/triage", json={"status": "ignored"})
    missing = client.patch("/api/alerts/99999999/triage", json={"status": "resolved"})
    listed = client.get("/api/alerts?limit=200")

    assert updated.status_code == 200
    assert updated.json()["id"] == alert_id
    assert updated.json()["triage_status"] == "acknowledged"
    assert len(updated.json()["triage_history"]) == 1
    event = updated.json()["triage_history"][0]
    assert event["from"] == "open"
    assert event["to"] == "acknowledged"
    assert event["changed_at"].endswith("Z")
    assert repeated.json()["triage_history"] == updated.json()["triage_history"]
    assert invalid.status_code == 422
    assert missing.status_code == 404
    persisted_alert = next(item for item in listed.json()["items"] if item["id"] == alert_id)
    assert persisted_alert["triage_status"] == "acknowledged"
    assert persisted_alert["triage_history"] == updated.json()["triage_history"]

    session = SessionLocal()
    persisted = session.get(Alert, alert_id)
    assert persisted is not None
    assert persisted.triage_status == "acknowledged"
    assert json.loads(persisted.triage_history_json) == updated.json()["triage_history"]
    session.delete(persisted)
    session.commit()
    session.close()


def test_alert_cleanup_removes_expired_and_overflow_rows():
    session = SessionLocal()
    session.add_all([
        Alert(
            verdict="ATTACK",
            attack_type="DDoS",
            confidence=0.98,
            severity="critical",
            reasoning="old",
            recommended_action="quarantine",
            evidence_json='[]',
            flow_text="old flow",
            destination_port=443,
            flow_packets_s=20.0,
            source="test",
            true_label="DDoS",
            created_at=datetime.utcnow() - timedelta(days=40),
        ),
        Alert(
            verdict="BENIGN",
            attack_type="BENIGN",
            confidence=0.2,
            severity="low",
            reasoning="recent",
            recommended_action="allow",
            evidence_json='[]',
            flow_text="recent flow",
            destination_port=53,
            flow_packets_s=5.0,
            source="test",
            true_label="BENIGN",
            created_at=datetime.utcnow(),
        ),
    ])
    session.commit()
    session.close()

    response = TestClient(main.app).post("/api/alerts/cleanup?retention_days=7&max_rows=100")

    assert response.status_code == 200
    body = response.json()
    assert body["expired_deleted"] >= 1
    assert body["remaining"] >= 0


def test_overview_returns_aggregated_system_status(monkeypatch):
    store = Mock()
    store.count.return_value = 412
    engine = Mock()
    engine.status.return_value = {"running": False, "engine": "demo"}
    payload = {
        "available": True,
        "winner": "extra_trees",
        "model_path": "demo/model.joblib",
        "manifest": {"winner": "extra_trees"},
    }
    monkeypatch.setattr(routes, "get_store", Mock(return_value=store))
    monkeypatch.setattr(routes, "get_engine", Mock(return_value=engine))
    monkeypatch.setattr(routes, "load_registry", Mock(return_value=payload))
    monkeypatch.setattr(routes, "ollama_available", AsyncMock(return_value=False))
    monkeypatch.setattr(routes, "resolve_adapter", AsyncMock(return_value=None))

    response = TestClient(main.app).get("/api/overview")

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["model_available"] is True
    assert body["index_size"] == 412
    assert body["llm"]["adapter"] == "retrieval"


def test_diagnostics_reports_whether_anthropic_is_configured(monkeypatch, tmp_path):
    settings = Mock(
        app_name="test",
        environment="test",
        app_version="1",
        llm_provider="auto",
        anthropic_api_key="configured",
        chroma_persist_dir=str(tmp_path),
        embedding_model="test-embedding",
    )
    monkeypatch.setattr(routes, "get_settings", Mock(return_value=settings))
    monkeypatch.setattr(routes, "get_store", Mock(return_value=Mock(count=Mock(return_value=1))))
    monkeypatch.setattr(routes, "load_registry", Mock(return_value={"available": False}))
    monkeypatch.setattr(routes, "ollama_available", AsyncMock(return_value=False))
    monkeypatch.setattr(routes, "resolve_adapter", AsyncMock(return_value=None))

    client = TestClient(main.app)
    configured = client.get("/api/diagnostics")
    settings.anthropic_api_key = ""
    unconfigured = client.get("/api/diagnostics")

    assert configured.status_code == 200
    assert configured.json()["llm"]["anthropic_configured"] is True
    assert unconfigured.json()["llm"]["anthropic_configured"] is False
