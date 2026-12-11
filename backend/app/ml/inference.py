from __future__ import annotations

from pathlib import Path
from typing import Any

import numpy as np

from app.ingestion.flow_normalizer import (
    CIC_FEATURE_COLUMNS,
    FlowRecord,
    _to_float,
    flow_from_csv_row,
    flow_to_cic_row,
)
from app.config import get_settings
from app.ml.train import load_registry


def _canonical_row_from_flow(flow: Any) -> dict[str, Any]:
    record = flow if isinstance(flow, FlowRecord) else flow_from_csv_row(flow)
    return flow_to_cic_row(record)


def feature_vector_from_flow(flow: Any) -> list[float]:
    row = _canonical_row_from_flow(flow)
    return [float(_to_float(row.get(name, 0.0))) for name in CIC_FEATURE_COLUMNS]


def predict_flow(flow: Any, artifact_dir: str | Path | None = None) -> dict[str, Any] | None:
    registry = load_registry(artifact_dir or get_settings().model_artifact_dir)
    if not registry.get("available"):
        return None

    model = registry["model"]
    manifest = registry["manifest"]
    feature_names = manifest.get("feature_columns", list(CIC_FEATURE_COLUMNS))
    row = _canonical_row_from_flow(flow)
    vector = [float(_to_float(row.get(name, 0.0))) for name in feature_names]

    prediction = model.predict(np.asarray([vector], dtype=float))[0]
    confidence = 0.0
    if hasattr(model, "predict_proba"):
        probs = model.predict_proba(np.asarray([vector], dtype=float))[0]
        confidence = float(np.max(probs))
        labels = getattr(model, "classes_", [])
        if len(labels) > 0:
            prediction = str(labels[int(np.argmax(probs))])

    return {
        "label": str(prediction),
        "confidence": confidence,
        "class_order": manifest.get("class_order", []),
        "datasets": manifest.get("datasets", []),
    }
