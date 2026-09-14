from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Query
from sqlalchemy import desc, func, select

from app.config import get_settings
from app.db.models import Alert, SessionLocal
from app.detection.pipeline import analyze_csv_row, get_store

router = APIRouter()
_replay_task: asyncio.Task | None = None
_replay_running = False


def _alert_to_dict(row: Alert) -> dict[str, Any]:
    try:
        evidence = json.loads(row.evidence_json)
    except json.JSONDecodeError:
        evidence = []
    return {
        "id": row.id,
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "verdict": row.verdict,
        "attack_type": row.attack_type,
        "confidence": row.confidence,
        "severity": row.severity,
        "reasoning": row.reasoning,
        "recommended_action": row.recommended_action,
        "evidence_used": evidence,
        "flow_text": row.flow_text,
        "destination_port": row.destination_port,
        "flow_packets_s": row.flow_packets_s,
        "source": row.source,
        "true_label": row.true_label,
    }


@router.get("/alerts")
def list_alerts(limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)):
    session = SessionLocal()
    try:
        total = session.scalar(select(func.count(Alert.id))) or 0
        rows = session.scalars(
            select(Alert).order_by(desc(Alert.id)).offset(offset).limit(limit)
        ).all()
        return {"total": total, "items": [_alert_to_dict(r) for r in rows]}
    finally:
        session.close()


@router.get("/stats")
def stats():
    session = SessionLocal()
    try:
        total = session.scalar(select(func.count(Alert.id))) or 0
        attacks = session.scalar(select(func.count(Alert.id)).where(Alert.verdict == "ATTACK")) or 0
        benign = session.scalar(select(func.count(Alert.id)).where(Alert.verdict == "BENIGN")) or 0
        by_type = session.execute(
            select(Alert.attack_type, func.count(Alert.id)).group_by(Alert.attack_type)
        ).all()
        store = get_store()
        return {
            "total": total,
            "attacks": attacks,
            "benign": benign,
            "suspicious": total - attacks - benign,
            "by_type": {name: count for name, count in by_type},
            "index_size": store.count(),
            "replay_running": _replay_running,
        }
    finally:
        session.close()


@router.get("/benchmark")
def benchmark():
    settings = get_settings()
    path = Path(settings.benchmarks_dir) / "comparison.json"
    if not path.exists():
        return {
            "bicnn_bilstm": {
                "accuracy": None,
                "precision": None,
                "recall": None,
                "f1": None,
                "note": "Paste your BiCNN/BiLSTM thesis numbers here.",
            },
            "llm_rag": None,
        }
    return json.loads(path.read_text(encoding="utf-8"))


@router.post("/detect")
async def detect(row: dict[str, Any]):
    return await analyze_csv_row(row)


@router.post("/ingest/flow")
async def ingest_flow(row: dict[str, Any], source: str = Query("live", min_length=1, max_length=80)):
    """CICFlowMeter / live_monitor.py / demo cloud-lab posts one flow object (CSV-column keys)."""
    return await analyze_csv_row(row, source_file=source)


async def _replay_loop(n: int, interval: float) -> None:
    global _replay_running
    _replay_running = True
    settings = get_settings()
    data_dir = Path(settings.cic2017_data_dir)
    files = sorted(data_dir.glob("*.csv"))
    sent = 0
    try:
        import pandas as pd

        mixed = []
        # Prefer attack-heavy files first so the demo lights up.
        ordered = sorted(files, key=lambda p: ("DDos" not in p.name and "DDoS" not in p.name, p.name))
        for csv_path in ordered:
            chunk = pd.read_csv(csv_path, nrows=400, low_memory=False)
            chunk.columns = [str(c).strip() for c in chunk.columns]
            mixed.extend([(csv_path.name, r) for r in chunk.to_dict(orient="records")])
            if len(mixed) >= n * 3:
                break
        # Interleave benign and attacks when labels exist.
        attacks = [m for m in mixed if str(m[1].get("Label", "")).strip().upper() != "BENIGN"]
        benign = [m for m in mixed if str(m[1].get("Label", "")).strip().upper() == "BENIGN"]
        queue = []
        while attacks or benign:
            if attacks:
                queue.append(attacks.pop(0))
            if benign:
                queue.append(benign.pop(0))
        for source, row in queue[:n]:
            if not _replay_running:
                break
            await analyze_csv_row(row, source_file=f"replay:{source}")
            sent += 1
            await asyncio.sleep(interval)
    finally:
        _replay_running = False


@router.post("/replay/start")
async def replay_start(n: int = 40, interval: float | None = None):
    global _replay_task, _replay_running
    if _replay_running:
        return {"status": "already_running"}
    settings = get_settings()
    delay = interval if interval is not None else settings.replay_interval_sec
    _replay_task = asyncio.create_task(_replay_loop(n, delay))
    return {"status": "started", "n": n, "interval": delay}


@router.post("/replay/stop")
async def replay_stop():
    global _replay_running
    _replay_running = False
    return {"status": "stopping"}


@router.get("/replay/status")
def replay_status():
    return {"running": _replay_running}
