import asyncio
import csv
from unittest.mock import AsyncMock, Mock

from app.capture.csv_logger import AttackCsvLogger
from app.detection import pipeline
from app.llm.verdict_schema import Verdict


class FakeSession:
    def __init__(self):
        self.row = None

    def add(self, row):
        self.row = row

    def commit(self):
        pass

    def refresh(self, row):
        row.id = 42

    def close(self):
        pass


def test_ingested_attack_is_persisted_logged_and_broadcast(monkeypatch, tmp_path):
    session = FakeSession()
    logger = AttackCsvLogger(tmp_path)
    evidence = []
    attack = Verdict(
        verdict="ATTACK",
        attack_type="DDoS",
        confidence=0.95,
        severity="high",
        reasoning="test detection",
        recommended_action="investigate",
        source="ml_detector",
    )
    store = Mock()
    store.query.return_value = evidence
    broadcast = AsyncMock()

    monkeypatch.setattr(pipeline, "get_settings", Mock(return_value=Mock(
        retrieval_k=5,
        enable_heuristic_prefilter=True,
    )))
    monkeypatch.setattr(pipeline, "get_store", Mock(return_value=store))
    monkeypatch.setattr(pipeline, "_ml_prediction", Mock(return_value={"label": "DDoS", "confidence": 0.95}))
    monkeypatch.setattr(pipeline, "_ml_verdict", Mock(return_value=attack))
    monkeypatch.setattr(pipeline, "SessionLocal", Mock(return_value=session))
    monkeypatch.setattr(pipeline, "get_logger", Mock(return_value=logger))
    monkeypatch.setattr(pipeline.hub, "broadcast", broadcast)

    payload = asyncio.run(pipeline.analyze_csv_row({
        "Source IP": "192.0.2.10",
        "Destination IP": "198.51.100.20",
        "Destination Port": 443,
        "Session ID": "capture-1",
        "Label": "DDoS",
    }, source_file="sample.csv"))

    assert payload["id"] == 42
    assert payload["verdict"] == "ATTACK"
    assert payload["source"] == "ml_detector"
    assert session.row.verdict == "ATTACK"
    assert session.row.true_label == "DDoS"
    assert logger.recent_attacks()[0]["session_id"] == "capture-1"
    with logger.flows_path.open(encoding="utf-8", newline="") as handle:
        assert next(csv.DictReader(handle))["Source IP"] == "192.0.2.10"
    logger.session_attack_path("capture-1")
    with (tmp_path / "attacks_capture-1.csv").open(encoding="utf-8", newline="") as handle:
        assert next(csv.DictReader(handle))["attack_type"] == "DDoS"
    broadcast.assert_awaited_once()
    assert broadcast.await_args.args[0]["alert"]["id"] == 42
