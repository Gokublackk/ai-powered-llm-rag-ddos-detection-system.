from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Query

from app.capture.engine import get_engine
from app.config import get_settings
from app.detection.pipeline import analyze_csv_row, get_store
from app.llm.factory import resolve_adapter, ollama_available
from app.ml.train import load_registry

router = APIRouter()


def _safe_store_count() -> int:
    try:
        store = get_store()
        if store is None:
            return 0
        return int(store.count())
    except Exception:
        return 0


def _rag_manifest() -> dict[str, Any]:
    path = Path(get_settings().chroma_persist_dir) / "manifest.json"
    if not path.exists():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


async def _llm_snapshot() -> tuple[bool, str]:
    ollama_up = False
    adapter_name = "retrieval"
    try:
        ollama_up = await ollama_available()
    except Exception:
        ollama_up = False
    try:
        adapter = await resolve_adapter(ollama_is_available=ollama_up)
        if adapter is not None:
            adapter_name = adapter.name
    except Exception:
        adapter_name = "retrieval"
    return ollama_up, adapter_name


def _model_snapshot() -> dict[str, Any]:
    try:
        registry = load_registry()
    except Exception:
        return {"available": False, "reason": "Model registry could not be loaded."}
    if not registry.get("available"):
        return {"available": False, "reason": registry.get("reason", "No trained model is registered.")}
    manifest = registry.get("manifest", {})
    return {
        "available": True,
        "winner": manifest.get("winner"),
        "artifact_dir": manifest.get("artifact_dir"),
        "dataset_fingerprint": manifest.get("dataset_fingerprint"),
        "datasets": manifest.get("datasets", []),
        "feature_columns": manifest.get("feature_columns", []),
        "class_order": manifest.get("class_order", []),
        "model_path": registry.get("model_path"),
        "model_rankings": manifest.get("model_rankings", []),
    }


@router.get("/model/status")
def model_status():
    return _model_snapshot()


@router.get("/rag/status")
def rag_status():
    settings = get_settings()
    index_size = _safe_store_count()
    rag_manifest = _rag_manifest()
    return {
        "available": index_size > 0,
        "index_size": index_size,
        "datasets": rag_manifest.get("datasets", []),
        "embedding_model": settings.embedding_model,
        "persist_dir": settings.chroma_persist_dir,
    }


@router.get("/diagnostics")
async def diagnostics():
    settings = get_settings()
    index_size = _safe_store_count()
    llm_available, llm_adapter = await _llm_snapshot()
    model = _model_snapshot()
    rag_manifest = _rag_manifest()
    return {
        "service": settings.app_name,
        "environment": settings.environment,
        "version": settings.app_version,
        "model": {
            "available": model.get("available", False),
            "winner": model.get("winner"),
            "model_path": model.get("model_path"),
            "datasets": model.get("datasets", []),
        },
        "llm": {
            "provider": settings.llm_provider,
            "ollama_available": llm_available,
            "anthropic_configured": bool(settings.anthropic_api_key),
            "adapter": llm_adapter,
        },
        "rag": {
            "index_size": index_size,
            "available": index_size > 0,
            "datasets": rag_manifest.get("datasets", []),
            "embedding_model": settings.embedding_model,
        },
    }


@router.get("/overview")
async def overview():
    settings = get_settings()
    index_size = _safe_store_count()
    llm_available, llm_adapter = await _llm_snapshot()
    try:
        capture = get_engine().status()
    except Exception:
        capture = {"running": False, "engine": "unavailable"}
    model = _model_snapshot()
    rag_manifest = _rag_manifest()
    return {
        "status": "ok",
        "service": settings.app_name,
        "environment": settings.environment,
        "version": settings.app_version,
        "llm_provider": settings.llm_provider,
        "llm_adapter": llm_adapter,
        "ollama_up": llm_available,
        "index_size": index_size,
        "model_available": model.get("available", False),
        "model_winner": model.get("winner"),
        "capture": capture,
        "model": {
            "available": model.get("available", False),
            "winner": model.get("winner"),
            "model_path": model.get("model_path"),
            "datasets": model.get("datasets", []),
        },
        "llm": {
            "provider": settings.llm_provider,
            "ollama_available": llm_available,
            "anthropic_configured": bool(settings.anthropic_api_key),
            "adapter": llm_adapter,
        },
        "rag": {
            "index_size": index_size,
            "available": index_size > 0,
            "datasets": rag_manifest.get("datasets", []),
            "embedding_model": settings.embedding_model,
        },
    }


@router.post("/detect")
async def detect(row: dict[str, Any]):
    return await analyze_csv_row(row)


@router.post("/ingest/flow")
async def ingest_flow(row: dict[str, Any], source: str = Query("live", min_length=1, max_length=80)):
    """CICFlowMeter / live_monitor.py / demo cloud-lab posts one flow object (CSV-column keys)."""
    return await analyze_csv_row(row, source_file=source)
