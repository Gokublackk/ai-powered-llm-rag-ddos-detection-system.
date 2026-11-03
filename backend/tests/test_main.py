from unittest.mock import AsyncMock, Mock

from fastapi.testclient import TestClient

import app.main as main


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
