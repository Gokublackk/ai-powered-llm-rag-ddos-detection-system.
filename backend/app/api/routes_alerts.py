from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import FileResponse, Response
from pydantic import BaseModel
from sqlalchemy import delete, desc, func, select

from app.config import get_settings
from app.db.models import Alert, SessionLocal

router = APIRouter()


class TriageUpdate(BaseModel):
    status: Literal["open", "acknowledged", "resolved"]


def _triage_history(row: Alert) -> list[dict[str, Any]]:
    try:
        history = json.loads(row.triage_history_json)
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=500, detail="Alert triage history is invalid.") from exc
    if not isinstance(history, list):
        raise HTTPException(status_code=500, detail="Alert triage history is invalid.")
    return history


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
        "triage_status": row.triage_status,
        "triage_history": _triage_history(row),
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


@router.patch("/alerts/{alert_id}/triage")
def update_alert_triage(alert_id: int, update: TriageUpdate):
    session = SessionLocal()
    try:
        row = session.get(Alert, alert_id)
        if row is None:
            raise HTTPException(status_code=404, detail="Alert not found.")
        history = _triage_history(row)
        if row.triage_status != update.status:
            changed_at = datetime.utcnow()
            history.append({
                "from": row.triage_status,
                "to": update.status,
                "changed_at": changed_at.isoformat() + "Z",
            })
            row.triage_status = update.status
            row.triage_history_json = json.dumps(history)
        session.commit()
        return {
            "id": row.id,
            "triage_status": row.triage_status,
            "triage_history": history,
        }
    finally:
        session.close()


@router.get("/alerts/export")
def export_alerts():
    settings = get_settings()
    session = SessionLocal()
    try:
        rows = session.scalars(select(Alert).order_by(desc(Alert.id))).all()
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow([
            "id",
            "created_at",
            "verdict",
            "attack_type",
            "confidence",
            "severity",
            "source",
            "destination_port",
            "flow_packets_s",
            "true_label",
            "reasoning",
        ])
        for row in rows:
            writer.writerow([
                row.id,
                row.created_at.isoformat() if row.created_at else "",
                row.verdict,
                row.attack_type,
                row.confidence,
                row.severity,
                row.source,
                row.destination_port,
                row.flow_packets_s,
                row.true_label or "",
                row.reasoning,
            ])
        export_path = Path(settings.logs_dir) / "alerts_export.csv"
        export_path.parent.mkdir(parents=True, exist_ok=True)
        export_path.write_text(output.getvalue(), encoding="utf-8")
        return FileResponse(export_path, media_type="text/csv", filename="alerts_export.csv")
    finally:
        session.close()


@router.get("/alerts/export/json")
def export_alerts_json():
    session = SessionLocal()
    try:
        rows = session.scalars(select(Alert).order_by(desc(Alert.id))).all()
        payload = {
            "exported_at": datetime.utcnow().isoformat() + "Z",
            "total": len(rows),
            "items": [_alert_to_dict(row) for row in rows],
        }
        content = json.dumps(payload, ensure_ascii=False, indent=2)
        return Response(
            content=content,
            media_type="application/json",
            headers={"Content-Disposition": 'attachment; filename="incident_bundle.json"'},
        )
    finally:
        session.close()


@router.post("/alerts/cleanup")
def cleanup_alerts(
    retention_days: int | None = Query(default=None, ge=1, le=3650),
    max_rows: int | None = Query(default=None, ge=100, le=100000),
):
    settings = get_settings()
    session = SessionLocal()
    try:
        retention = retention_days if retention_days is not None else settings.alert_retention_days
        max_allowed = max_rows if max_rows is not None else settings.max_alerts
        cutoff = datetime.utcnow() - timedelta(days=retention)

        expired = session.execute(
            delete(Alert).where(Alert.created_at < cutoff)
        ).rowcount or 0

        total = session.scalar(select(func.count(Alert.id))) or 0
        if total > max_allowed:
            overflow = total - max_allowed
            stale = session.scalars(
                select(Alert).order_by(desc(Alert.id)).offset(max_allowed).limit(overflow)
            ).all()
            for row in stale:
                session.delete(row)
            extra_deleted = len(stale)
        else:
            extra_deleted = 0

        session.commit()
        return {
            "status": "ok",
            "retention_days": retention,
            "max_alerts": max_allowed,
            "expired_deleted": expired,
            "overflow_deleted": extra_deleted,
            "remaining": session.scalar(select(func.count(Alert.id))) or 0,
        }
    finally:
        session.close()
