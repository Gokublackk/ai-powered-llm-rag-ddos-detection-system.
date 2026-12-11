from __future__ import annotations

import argparse
import asyncio
import json
from collections import defaultdict
from pathlib import Path

import pandas as pd
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, f1_score, precision_score, recall_score

from app.config import get_settings
from app.detection.pipeline import analyze_flow
from app.ingestion.flow_normalizer import flow_from_csv_row, normalize_dataset_label


def _load_eval_rows(per_class: int, dataset_id: str = "CIC-IDS2017") -> list[dict]:
    settings = get_settings()
    data_dir = (
        Path(settings.cic2019_data_dir)
        if dataset_id == "CIC-DDoS2019"
        else Path(settings.cic2017_data_dir)
    )
    if not data_dir.exists():
        legacy = Path(settings.BACKEND_ROOT if hasattr(settings, "BACKEND_ROOT") else "") if False else None
        if dataset_id == "CIC-DDoS2019":
            data_dir = Path(__file__).resolve().parents[2] / "data" / "cic_ddos2019"
    if not data_dir.exists():
        raise FileNotFoundError(f"{dataset_id} CSV dataset was not found at {data_dir}.")
    buckets: dict[str, list[dict]] = defaultdict(list)
    for csv_path in sorted(data_dir.rglob("*.csv")):
        if not csv_path.is_file():
            continue
        chunk = pd.read_csv(csv_path, nrows=25_000, low_memory=False)
        chunk.columns = [str(c).strip() for c in chunk.columns]
        # Use later rows so they are less likely to be the same as index samples.
        if len(chunk) > 400:
            chunk = chunk.iloc[200:]
        for record in chunk.to_dict(orient="records"):
            label = normalize_dataset_label(record.get("Label"))
            if not label:
                continue
            if len(buckets[label]) < per_class:
                record["_source"] = csv_path.name
                buckets[label].append(record)
    rows: list[dict] = []
    for items in buckets.values():
        rows.extend(items)
    return rows


async def run_benchmark(per_class: int = 8, dataset_id: str = "CIC-IDS2017") -> dict:
    settings = get_settings()
    rows = _load_eval_rows(per_class, dataset_id)
    y_true: list[str] = []
    y_pred: list[str] = []
    for record in rows:
        flow = flow_from_csv_row(record, source_file=record.get("_source"))
        true_label = flow.label or "UNKNOWN"
        result = await analyze_flow(flow, persist=False, broadcast=False)
        y_true.append(true_label)
        y_pred.append(result["attack_type"])

    labels = sorted(set(y_true) | set(y_pred))
    report = classification_report(y_true, y_pred, labels=labels, zero_division=0, output_dict=True)
    matrix = confusion_matrix(y_true, y_pred, labels=labels).tolist()
    llm_metrics = {
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision": float(precision_score(y_true, y_pred, average="macro", zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, average="macro", zero_division=0)),
        "f1": float(f1_score(y_true, y_pred, average="macro", zero_division=0)),
        "precision_weighted": float(precision_score(y_true, y_pred, average="weighted", zero_division=0)),
        "recall_weighted": float(recall_score(y_true, y_pred, average="weighted", zero_division=0)),
        "f1_weighted": float(f1_score(y_true, y_pred, average="weighted", zero_division=0)),
        "n_samples": len(y_true),
        "labels": labels,
        "confusion_matrix": matrix,
        "classification_report": report,
    }

    out_dir = Path(settings.benchmarks_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    bicnn_path = out_dir / "bicnn_bilstm.json"
    if bicnn_path.exists():
        bicnn = json.loads(bicnn_path.read_text(encoding="utf-8"))
    else:
        bicnn = {
            "accuracy": None,
            "precision": None,
            "recall": None,
            "f1": None,
            "note": "Replace with your BiCNN+BiLSTM test-split metrics from the thesis.",
        }
        bicnn_path.write_text(json.dumps(bicnn, indent=2), encoding="utf-8")

    comparison = {"bicnn_bilstm": bicnn, "llm_rag": llm_metrics}
    (out_dir / "comparison.json").write_text(json.dumps(comparison, indent=2), encoding="utf-8")
    (out_dir / "llm_rag.json").write_text(json.dumps(llm_metrics, indent=2), encoding="utf-8")
    return comparison


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--per-class", type=int, default=8)
    args = parser.parse_args()
    result = asyncio.run(run_benchmark(per_class=args.per_class))
    slim = {
        "bicnn_bilstm": result["bicnn_bilstm"],
        "llm_rag": {k: result["llm_rag"][k] for k in ("accuracy", "precision", "recall", "f1", "n_samples")},
    }
    print(json.dumps(slim, indent=2))


if __name__ == "__main__":
    main()
