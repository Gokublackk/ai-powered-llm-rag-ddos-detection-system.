from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Iterable

import pandas as pd

from app.config import get_settings
from app.ingestion.flow_normalizer import CIC_FEATURE_COLUMNS, CIC_FEATURE_MAPPING_VERSION


def discover_ddos2019_files() -> list[Path]:
    settings = get_settings()
    primary = Path(settings.cic2019_data_dir)
    candidates = [primary]
    legacy = Path(settings.BACKEND_ROOT if hasattr(settings, "BACKEND_ROOT") else "") if False else None
    configured_legacy = Path(__file__).resolve().parents[2] / "data" / "cic_ddos2019"
    if configured_legacy not in candidates:
        candidates.append(configured_legacy)
    for directory in candidates:
        if directory.exists():
            files = sorted(directory.rglob("*.csv"))
            if files:
                return files
    return []


def normalize_column_name(value: str) -> str:
    return " ".join(str(value).lstrip("\ufeff").strip().replace("/", " / ").split())


def inspect_dataset(max_rows_per_file: int = 50_000) -> dict:
    files = discover_ddos2019_files()
    if not files:
        return {
            "status": "unavailable",
            "dataset": "CIC-DDoS2019",
            "configured_directory": str(Path(get_settings().cic2019_data_dir)),
            "files": [],
            "record_count": 0,
            "class_distribution": {},
            "feature_schema": {"canonical_feature_count": len(CIC_FEATURE_COLUMNS), "mapping_version": CIC_FEATURE_MAPPING_VERSION},
            "missing_features": CIC_FEATURE_COLUMNS,
            "missing_values": {},
            "validation": {"valid": False, "errors": ["CIC-DDoS2019 CSV files were not found in the configured directory."]},
        }

    class_counts: Counter[str] = Counter()
    record_count = 0
    missing_values: Counter[str] = Counter()
    columns_seen: set[str] = set()
    schema_errors: list[str] = []
    label_column: str | None = None

    for path in files:
        try:
            frame = pd.read_csv(path, nrows=max_rows_per_file, low_memory=False)
        except Exception as exc:
            schema_errors.append(f"{path.name}: could not read CSV ({exc})")
            continue
        frame.columns = [normalize_column_name(column) for column in frame.columns]
        columns_seen.update(frame.columns)
        record_count += len(frame)
        if "Label" in frame.columns:
            label_column = "Label"
        elif "label" in frame.columns:
            label_column = "label"

        if label_column:
            class_counts.update(str(value).strip() or "UNKNOWN" for value in frame[label_column].tolist())
        for column in frame.columns:
            missing_values[column] += int(frame[column].isna().sum())

    if label_column is None:
        schema_errors.append("No Label column was found.")
    missing_features = [name for name in CIC_FEATURE_COLUMNS if name not in columns_seen]
    if missing_features:
        schema_errors.append(f"{len(missing_features)} canonical CIC features were not found.")

    valid = bool(files) and not schema_errors
    return {
        "status": "available" if valid else "warning",
        "dataset": "CIC-DDoS2019",
        "configured_directory": str(Path(get_settings().cic2019_data_dir)),
        "files": [{"name": path.name, "size_bytes": path.stat().st_size} for path in files],
        "record_count": record_count,
        "class_distribution": dict(sorted(class_counts.items())),
        "feature_schema": {
            "canonical_feature_count": len(CIC_FEATURE_COLUMNS),
            "detected_feature_count": len(columns_seen),
            "mapping_version": CIC_FEATURE_MAPPING_VERSION,
        },
        "missing_features": missing_features,
        "missing_values": dict(sorted(missing_values.items(), key=lambda item: item[0])[:100]),
        "validation": {
            "valid": valid,
            "errors": schema_errors,
        },
    }


def preprocess_dataset(max_rows_per_file: int = 100_000) -> dict:
    inspection = inspect_dataset(max_rows_per_file)
    if inspection["status"] == "unavailable":
        return inspection

    output_dir = Path(get_settings().benchmarks_dir) / "ddos2019_preprocessed"
    output_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = output_dir / "manifest.json"
    manifest = {
        "dataset": "CIC-DDoS2019",
        "mapping_version": CIC_FEATURE_MAPPING_VERSION,
        "canonical_feature_count": len(CIC_FEATURE_COLUMNS),
        "source_files": [item["name"] for item in inspection["files"]],
        "record_count": inspection["record_count"],
        "class_distribution": inspection["class_distribution"],
        "status": "validated" if inspection["validation"]["valid"] else "warning",
        "validation": inspection["validation"],
    }
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return {"status": manifest["status"], "manifest": manifest, "manifest_path": str(manifest_path)}
