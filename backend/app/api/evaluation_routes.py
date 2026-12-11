from __future__ import annotations

import csv
import io
import json
import uuid
from datetime import datetime
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from sqlalchemy import func, select

from app.config import get_settings
from app.db.models import EvaluationExperiment, EvaluationReport, SessionLocal
from app.evaluation.benchmark import run_benchmark
from app.ml.train import load_registry
from app.detection.pipeline import get_store
from app.evaluation.dataset_manager import discover_ddos2019_files, inspect_dataset, preprocess_dataset

router = APIRouter(prefix="/evaluation", tags=["evaluation"])


class ExperimentRunRequest(BaseModel):
    dataset_id: str = Field(default="CIC-DDoS2019", min_length=1, max_length=128)
    per_class: int = Field(default=8, ge=1, le=100)
    model_name: str = Field(default="llm-rag", min_length=1, max_length=128)


class ReportRequest(BaseModel):
    experiment_id: str
    format: Literal["json", "csv", "pdf"]


def _registry_snapshot() -> dict:
    try:
        return load_registry()
    except Exception:
        return {"available": False, "reason": "Model registry could not be loaded."}


def _experiment_payload(row: EvaluationExperiment) -> dict:
    return {
        "experiment_id": row.id,
        "status": row.status,
        "dataset": row.dataset_id,
        "dataset_version": row.dataset_version,
        "model_name": row.model_name,
        "model_version": row.model_version,
        "n_samples": row.n_samples,
        "created_at": row.created_at.isoformat() + "Z",
        "metrics": json.loads(row.metrics_json),
        "config": json.loads(row.config_json),
    }


@router.get("/overview")
def evaluation_overview():
    registry = _registry_snapshot()
    manifest = registry.get("manifest", {}) if registry.get("available") else {}
    winner = manifest.get("winner")
    ranking = next((item for item in manifest.get("model_rankings", []) if item.get("name") == winner), None)

    session = SessionLocal()
    try:
        experiments = session.scalar(select(func.count(EvaluationExperiment.id))) or 0
        reports = session.scalar(select(func.count(EvaluationReport.id))) or 0
    finally:
        session.close()

    return {
        "model": {
            "available": bool(registry.get("available")),
            "name": winner,
            "version": manifest.get("created_at"),
            "metrics": ranking,
            "feature_count": len(manifest.get("feature_columns", [])),
            "test_samples": manifest.get("evaluation", {}).get("test_samples"),
            "dataset": manifest.get("datasets", []),
            "confusion_matrix": ranking.get("confusion_matrix") if ranking else None,
            "per_class": ranking.get("per_class") if ranking else None,
            "classification_type": "multiclass",
        },
        "experiments": experiments,
        "reports": reports,
        "limitations": [
            "Live accuracy is unavailable unless validated ground-truth labels exist.",
            "LLM and RAG curated-test metrics require reference answers that are not currently configured.",
        ],
    }


@router.get("/model/metrics")
def model_metrics():
    registry = _registry_snapshot()
    manifest = registry.get("manifest", {}) if registry.get("available") else {}
    winner = manifest.get("winner")
    ranking = next((item for item in manifest.get("model_rankings", []) if item.get("name") == winner), None)
    if not ranking:
        return {"status": "unavailable", "reason": "No completed trained-model evaluation is registered.", "metrics": None}
    return {
        "status": "available",
        "experiment_id": manifest.get("dataset_fingerprint"),
        "dataset": manifest.get("datasets", []),
        "model": {"name": winner, "version": manifest.get("created_at")},
        "metrics": {
            "accuracy": ranking.get("accuracy"),
            "precision": ranking.get("precision_macro"),
            "recall": ranking.get("recall_macro"),
            "f1": ranking.get("f1_macro"),
            "roc_auc": ranking.get("roc_auc_macro_ovr"),
            "n_samples": manifest.get("evaluation", {}).get("test_samples"),
        },
        "confusion_matrix": ranking.get("confusion_matrix"),
        "per_class": ranking.get("per_class"),
        "evaluation": manifest.get("evaluation"),
    }


@router.get("/model/confusion-matrix")
def confusion_matrix():
    result = model_metrics()
    registry = _registry_snapshot()
    manifest = registry.get("manifest", {}) if registry.get("available") else {}
    return {
        "labels": manifest.get("class_order", []),
        "matrix": result.get("confusion_matrix"),
        "per_class": result.get("per_class"),
    }


@router.get("/agent/metrics")
def agent_metrics():
    return {
        "status": "unavailable",
        "reason": "Curated LLM test cases and reference answers are not configured.",
        "metrics": None,
        "results": [],
    }


@router.get("/rag/metrics")
def rag_metrics():
    try:
        index_size = int(get_store().count())
    except Exception:
        index_size = 0
    settings = get_settings()
    manifest_path = Path(settings.chroma_persist_dir) / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.exists() else {}
    return {
        "status": "available" if index_size > 0 else "unavailable",
        "index_size": index_size,
        "embedding_model": settings.embedding_model,
        "datasets": manifest.get("datasets", []),
        "metrics": None,
        "reason": "Live retrieval is observable; relevance, faithfulness, and groundedness need labeled reference cases.",
        "results": [],
    }


@router.get("/flows/metrics")
def flow_metrics():
    from app.api.routes_stats import _quality_metrics
    from app.db.models import Alert

    session = SessionLocal()
    try:
        rows = session.scalars(select(Alert)).all()
        live = _quality_metrics(rows)
        ml = _quality_metrics(rows, "ml_detector")
        rag = _quality_metrics(rows, "retrieval")
    finally:
        session.close()

    return {
        "total": sum(1 for row in rows),
        "normal": sum(1 for row in rows if row.verdict == "BENIGN"),
        "malicious": sum(1 for row in rows if row.verdict == "ATTACK"),
        "unknown": sum(1 for row in rows if row.verdict not in {"BENIGN", "ATTACK"}),
        "labeled_samples": live["n_samples"],
        "live_metrics": live,
        "ml_detector": ml,
        "rag_retrieval": rag,
        "latency": {"status": "unavailable", "reason": "No response-latency telemetry is currently persisted."},
    }


@router.get("/datasets")
def datasets():
    settings = get_settings()
    ddos2019_files = discover_ddos2019_files()
    return {
        "items": [
            {
                "id": "CIC-IDS2017",
                "path": "cic2017",
                "available": Path(settings.cic2017_data_dir).exists() and bool(list(Path(settings.cic2017_data_dir).glob("*.csv"))),
                "kind": "recorded benchmark",
            },
            {
                "id": "CIC-DDoS2019",
                "path": str(settings.cic2019_data_dir),
                "available": bool(ddos2019_files),
                "kind": "recorded benchmark",
                "file_count": len(ddos2019_files),
            },
        ]
    }


@router.get("/datasets/cic-ddos2019")
def cic_ddos2019_dataset():
    return inspect_dataset()


@router.post("/datasets/cic-ddos2019/validate")
def validate_cic_ddos2019():
    return inspect_dataset()


@router.post("/datasets/cic-ddos2019/preprocess")
def preprocess_cic_ddos2019():
    return preprocess_dataset()


@router.post("/experiments/run")
async def run_experiment(request: ExperimentRunRequest):
    experiment_id = "exp-" + uuid.uuid4().hex[:12]
    if request.dataset_id not in {"CIC-IDS2017", "CIC-DDoS2019"}:
        raise HTTPException(status_code=422, detail="The requested dataset is not supported.")
    try:
        comparison = await run_benchmark(per_class=request.per_class, dataset_id=request.dataset_id)
        llm_rag = comparison.get("llm_rag") or {}
    except Exception as exc:
        raise HTTPException(status_code=422, detail=f"Evaluation could not run: {exc}") from exc

    n_samples = int(llm_rag.get("n_samples") or 0)
    metrics = {
        "accuracy": llm_rag.get("accuracy"),
        "precision": llm_rag.get("precision"),
        "recall": llm_rag.get("recall"),
        "f1": llm_rag.get("f1"),
        "labels": llm_rag.get("labels"),
        "confusion_matrix": llm_rag.get("confusion_matrix"),
        "classification_report": llm_rag.get("classification_report"),
    }
    row = EvaluationExperiment(
        id=experiment_id,
        status="completed",
        dataset_id=request.dataset_id,
        dataset_version=datetime.utcnow().date().isoformat(),
        model_name=request.model_name,
        model_version=_registry_snapshot().get("manifest", {}).get("created_at"),
        n_samples=n_samples,
        metrics_json=json.dumps(metrics),
        config_json=json.dumps(request.model_dump()),
    )
    session = SessionLocal()
    try:
        session.add(row)
        session.commit()
        payload = _experiment_payload(row)
    finally:
        session.close()
    return payload


@router.get("/experiments")
def list_experiments(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    search: str = Query(default="", max_length=128),
):
    session = SessionLocal()
    try:
        rows = session.scalars(select(EvaluationExperiment).order_by(EvaluationExperiment.created_at.desc())).all()
        filtered = [row for row in rows if not search or search.lower() in json.dumps(_experiment_payload(row)).lower()]
        total = len(filtered)
        start = (page - 1) * page_size
        items = [_experiment_payload(row) for row in filtered[start:start + page_size]]
        return {"items": items, "total": total, "page": page, "page_size": page_size}
    finally:
        session.close()


@router.get("/experiments/{experiment_id}")
def get_experiment(experiment_id: str):
    session = SessionLocal()
    try:
        row = session.get(EvaluationExperiment, experiment_id)
        if row is None:
            raise HTTPException(status_code=404, detail="Experiment not found.")
        return _experiment_payload(row)
    finally:
        session.close()


@router.post("/reports/generate")
def generate_report(request: ReportRequest):
    session = SessionLocal()
    try:
        experiment = session.get(EvaluationExperiment, request.experiment_id)
        if experiment is None:
            raise HTTPException(status_code=404, detail="Experiment not found.")
    finally:
        session.close()

    payload = _experiment_payload(experiment)
    report_id = "rpt-" + uuid.uuid4().hex[:12]
    reports_dir = Path(get_settings().reports_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)
    path = reports_dir / f"{report_id}.{request.format}"

    if request.format == "json":
        path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    elif request.format == "csv":
        metrics = payload["metrics"]
        with path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle)
            writer.writerow(["metric", "value"])
            for key in ("accuracy", "precision", "recall", "f1"):
                writer.writerow([key, metrics.get(key)])
            writer.writerow(["n_samples", payload["n_samples"]])
            writer.writerow(["experiment_id", payload["experiment_id"]])
    else:
        try:
            from reportlab.lib.enums import TA_LEFT
            from reportlab.lib.pagesizes import letter
            from reportlab.lib.styles import getSampleStyleSheet
            from reportlab.pdfgen import canvas
        except ImportError as exc:
            raise HTTPException(status_code=503, detail="PDF report support dependency is not installed.") from exc
        pdf = canvas.Canvas(str(path), pagesize=letter)
        styles = getSampleStyleSheet()
        pdf.setTitle("LLM + RAG DDoS Evaluation Report")
        pdf.setFont("Helvetica-Bold", 16)
        pdf.drawString(54, 720, "LLM + RAG DDoS Evaluation Report")
        pdf.setFont("Helvetica", 10)
        y = 680
        for key, value in (
            ("Experiment", payload["experiment_id"]),
            ("Dataset", payload["dataset"]),
            ("Model", payload["model_name"]),
            ("Samples", payload["n_samples"]),
            ("Accuracy", payload["metrics"].get("accuracy")),
            ("Precision", payload["metrics"].get("precision")),
            ("Recall", payload["metrics"].get("recall")),
            ("F1", payload["metrics"].get("f1")),
            ("Timestamp", payload["created_at"]),
        ):
            pdf.drawString(54, y, f"{key}: {value}")
            y -= 22
        pdf.drawString(54, y - 10, "Limitations: Live accuracy and unconfigured LLM/RAG scores are not fabricated.")
        pdf.save()

    session = SessionLocal()
    try:
        report = EvaluationReport(
            id=report_id,
            experiment_id=request.experiment_id,
            format=request.format,
            status="completed",
            file_path=str(path),
        )
        session.add(report)
        session.commit()
    finally:
        session.close()
    return {"report_id": report_id, "experiment_id": request.experiment_id, "format": request.format, "status": "completed"}


@router.get("/reports")
def list_reports():
    session = SessionLocal()
    try:
        rows = session.scalars(select(EvaluationReport).order_by(EvaluationReport.created_at.desc())).all()
        return {
            "items": [
                {
                    "report_id": row.id,
                    "experiment_id": row.experiment_id,
                    "format": row.format,
                    "status": row.status,
                    "created_at": row.created_at.isoformat() + "Z",
                }
                for row in rows
            ]
        }
    finally:
        session.close()


@router.get("/reports/{report_id}/download")
def download_report(report_id: str):
    session = SessionLocal()
    try:
        row = session.get(EvaluationReport, report_id)
    finally:
        session.close()
    if row is None or not row.file_path:
        raise HTTPException(status_code=404, detail="Report not found.")
    path = Path(row.file_path)
    if not path.is_file():
        raise HTTPException(status_code=404, detail="Report file is unavailable.")
    media_type = {"json": "application/json", "csv": "text/csv", "pdf": "application/pdf"}.get(row.format, "application/octet-stream")
    return FileResponse(path, media_type=media_type, filename=path.name)
