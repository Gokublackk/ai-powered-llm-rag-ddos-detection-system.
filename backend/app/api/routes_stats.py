from __future__ import annotations

import json
from pathlib import Path

from fastapi import APIRouter
from sqlalchemy import func, select

from app.api.routes_replay import is_replay_running
from app.config import get_settings
from app.db.models import Alert, SessionLocal
from app.detection.pipeline import get_store
from app.monitoring import metrics
from app.ml.train import load_registry

router = APIRouter()


@router.get("/metrics")
def runtime_metrics():
    return metrics.snapshot()


@router.get("/metrics/summary")
def runtime_metrics_summary():
    snapshot = metrics.snapshot()
    return {
        "summary": snapshot["summary"],
        "last_path": snapshot["last_path"],
        "last_status": snapshot["last_status"],
        "windows": snapshot["summary"]["windows"],
    }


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
            "replay_running": is_replay_running(),
        }
    finally:
        session.close()


def _quality_metrics(rows: list[Alert], source_prefix: str | None = None) -> dict:
    labeled = [row for row in rows if row.true_label]
    if source_prefix:
        labeled = [row for row in labeled if str(row.source or "").startswith(source_prefix)]
    if not labeled:
        return {
            "n_samples": 0,
            "n_attack_samples": 0,
            "n_benign_samples": 0,
            "n_predicted_attacks": 0,
            "accuracy": None,
            "precision": None,
            "recall": None,
            "f1": None,
            "false_positive_rate": None,
            "false_negative_rate": None,
        }

    y_true = [str(row.true_label).upper() for row in labeled]
    y_pred = [str(row.attack_type).upper() for row in labeled]
    true_attack = [label != "BENIGN" for label in y_true]
    pred_attack = [label != "BENIGN" for label in y_pred]
    tp = sum(t and p for t, p in zip(true_attack, pred_attack))
    fp = sum((not t) and p for t, p in zip(true_attack, pred_attack))
    fn = sum(t and (not p) for t, p in zip(true_attack, pred_attack))
    tn = sum((not t) and (not p) for t, p in zip(true_attack, pred_attack))
    accuracy = (tp + tn) / len(labeled) if labeled else 0.0
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    benign_samples = sum(not label for label in true_attack)
    attack_samples = len(true_attack) - benign_samples
    if not attack_samples:
        f1 = None
    elif precision is None or recall == 0:
        f1 = 0.0
    elif recall is None:
        f1 = None
    else:
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "n_samples": len(labeled),
        "n_attack_samples": attack_samples,
        "n_benign_samples": benign_samples,
        "n_predicted_attacks": sum(pred_attack),
        "accuracy": round(accuracy, 6),
        "precision": round(precision, 6) if precision is not None else None,
        "recall": round(recall, 6) if recall is not None else None,
        "f1": round(f1, 6) if f1 is not None else None,
        "false_positive_rate": round(fp / (fp + tn), 6) if benign_samples else None,
        "false_negative_rate": round(fn / (fn + tp), 6) if attack_samples else None,
    }


@router.get("/metrics/quality")
def quality_metrics():
    session = SessionLocal()
    try:
        rows = session.scalars(select(Alert)).all()
        labeled = [row for row in rows if row.true_label]
        return {
            "live_agent": _quality_metrics(rows),
            "ml_detector": _quality_metrics(rows, "ml_detector"),
            "rag_retrieval": _quality_metrics(rows, "retrieval"),
            "labeled_samples": len(labeled),
            "note": "Live ground-truth metrics are available only for replay or labeled ingest flows.",
        }
    finally:
        session.close()


@router.get("/benchmark")
def benchmark():
    settings = get_settings()
    path = Path(settings.benchmarks_dir) / "comparison.json"
    llm_rag = None
    try:
        registry = load_registry()
        if registry.get("available"):
            winner = next(
                (
                    item
                    for item in registry["manifest"].get("model_rankings", [])
                    if item.get("name") == registry["manifest"].get("winner")
                ),
                None,
            )
            if winner:
                llm_rag = {
                    "accuracy": winner.get("accuracy"),
                    "precision": winner.get("precision_macro"),
                    "recall": winner.get("recall_macro"),
                    "f1": winner.get("f1_macro"),
                    "n_samples": registry["manifest"].get("evaluation", {}).get("test_samples"),
                }
    except Exception:
        llm_rag = None
    if not path.exists():
        return {
            "bicnn_bilstm": {
                "accuracy": None,
                "precision": None,
                "recall": None,
                "f1": None,
                "note": "Paste your BiCNN/BiLSTM thesis numbers here.",
            },
            "llm_rag": llm_rag,
        }
    payload = json.loads(path.read_text(encoding="utf-8"))
    payload["llm_rag"] = llm_rag
    return payload
