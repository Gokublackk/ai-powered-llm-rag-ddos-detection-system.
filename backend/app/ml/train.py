from __future__ import annotations

import argparse
import hashlib
import hmac
import json
from collections import Counter
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable

import joblib
import numpy as np
import pandas as pd
from sklearn.dummy import DummyClassifier
from sklearn.ensemble import ExtraTreesClassifier, RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_recall_fscore_support,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from app.config import get_settings
from app.ingestion.flow_normalizer import (
    CIC_FEATURE_COLUMNS,
    _to_float,
    flow_from_csv_row,
    flow_to_cic_row,
    normalize_dataset_label,
)

DEFAULT_ARTIFACT_DIR = Path(__file__).resolve().parents[2] / "data" / "models" / "cic-flow"


def _feature_vector_from_row(row: dict[str, Any]) -> list[float]:
    canonical_row = flow_to_cic_row(flow_from_csv_row(row))
    values: list[float] = []
    for name in CIC_FEATURE_COLUMNS:
        values.append(float(_to_float(canonical_row.get(name, 0.0))))
    return values


def _dataset_fingerprint(files: list[Path]) -> str:
    payload = "|".join(f"{path.name}:{path.stat().st_size}" for path in files)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:12]


def discover_dataset_files(data_dir: str | Path | None = None) -> list[Path]:
    settings = get_settings()
    base = Path(data_dir) if data_dir is not None else Path(settings.cic2019_data_dir)
    if not base.exists():
        legacy = Path(__file__).resolve().parents[2] / "data" / "cic_ddos2019"
        if legacy.exists():
            base = legacy
    if not base.exists():
        return []
    return sorted(base.rglob("*.csv"))


def load_training_rows(
    data_dir: str | Path | None = None,
    max_rows_per_class: int = 30_000,
    random_state: int = 42,
) -> list[dict[str, Any]]:
    if max_rows_per_class < 1:
        raise ValueError("max_rows_per_class must be at least 1.")
    files = discover_dataset_files(data_dir)
    if not files:
        raise FileNotFoundError(
            f"No CIC-DDoS2019 training CSV files were found in {Path(data_dir) if data_dir is not None else get_settings().cic2019_data_dir}."
        )

    samples: dict[str, list[dict[str, Any]]] = {}
    seen: Counter[str] = Counter()
    rng = np.random.default_rng(random_state)
    for path in files:
        for chunk in pd.read_csv(path, chunksize=50_000, low_memory=False):
            chunk.columns = [str(column).lstrip("\ufeff").strip() for column in chunk.columns]
            for record in chunk.to_dict(orient="records"):
                label = normalize_dataset_label(record.get("Label"))
                if not label:
                    continue
                cleaned = {str(key).strip(): value for key, value in record.items()}
                cleaned["_dataset_file"] = path.name
                cleaned["_label"] = label
                bucket = samples.setdefault(label, [])
                seen[label] += 1
                if len(bucket) < max_rows_per_class:
                    bucket.append(cleaned)
                    continue
                replacement = int(rng.integers(seen[label]))
                if replacement < max_rows_per_class:
                    bucket[replacement] = cleaned

    selected = [row for bucket in samples.values() for row in bucket]
    if not selected:
        raise ValueError("No usable training rows were loaded from the dataset files.")
    return selected


def build_feature_matrix(rows: Iterable[dict[str, Any]]) -> tuple[np.ndarray, np.ndarray, list[str]]:
    labels: list[str] = []
    values: list[list[float]] = []
    for row in rows:
        label = row.get("_label")
        if not label:
            continue
        try:
            values.append(_feature_vector_from_row(row))
            labels.append(str(label))
        except Exception:
            continue

    if not values:
        raise ValueError("The dataset has no usable feature rows after cleaning.")

    features = np.asarray(values, dtype=float)
    y = np.asarray(labels)
    unique_labels = list(dict.fromkeys(labels))
    return features, y, unique_labels


def _prepare_model_specs() -> dict[str, Any]:
    return {
        "dummy": DummyClassifier(strategy="most_frequent"),
        "logistic_regression": Pipeline(
            [
                ("imputer", SimpleImputer(strategy="median")),
                ("scaler", StandardScaler()),
                ("model", LogisticRegression(max_iter=2000, class_weight="balanced", random_state=42)),
            ]
        ),
        "random_forest": Pipeline(
            [
                ("imputer", SimpleImputer(strategy="median")),
                ("model", RandomForestClassifier(
                    n_estimators=300,
                    random_state=42,
                    class_weight="balanced_subsample",
                    n_jobs=-1,
                    min_samples_leaf=2,
                )),
            ]
        ),
        "extra_trees": Pipeline(
            [
                ("imputer", SimpleImputer(strategy="median")),
                ("model", ExtraTreesClassifier(
                    n_estimators=400,
                    random_state=42,
                    class_weight="balanced",
                    n_jobs=-1,
                    min_samples_leaf=2,
                )),
            ]
        ),
    }


def _safe_false_positive_rate(cm: np.ndarray, labels: list[str]) -> float:
    totals: list[float] = []
    for idx, _ in enumerate(labels):
        tp = float(cm[idx, idx])
        fp = float(cm[:, idx].sum() - tp)
        tn = float(cm.sum() - (cm[idx, :].sum() + cm[:, idx].sum() - tp))
        denom = fp + tn
        totals.append((fp / denom) if denom > 0 else 0.0)
    return float(np.mean(totals)) if totals else 0.0


def _safe_false_negative_rate(cm: np.ndarray, labels: list[str]) -> float:
    totals: list[float] = []
    for idx, _ in enumerate(labels):
        tp = float(cm[idx, idx])
        fn = float(cm[idx, :].sum() - tp)
        denom = tp + fn
        totals.append((fn / denom) if denom > 0 else 0.0)
    return float(np.mean(totals)) if totals else 0.0


def _evaluate_model(model: Any, X_test: np.ndarray, y_test: np.ndarray, labels: list[str]) -> dict[str, Any]:
    y_pred = model.predict(X_test)
    y_attack = y_test != "BENIGN"
    pred_attack = y_pred != "BENIGN"
    true_positives = int(np.sum(y_attack & pred_attack))
    false_positives = int(np.sum(~y_attack & pred_attack))
    true_negatives = int(np.sum(~y_attack & ~pred_attack))
    false_negatives = int(np.sum(y_attack & ~pred_attack))
    metrics: dict[str, Any] = {
        "accuracy": float(accuracy_score(y_test, y_pred)),
        "precision_macro": float(precision_score(y_test, y_pred, average="macro", labels=labels, zero_division=0)),
        "recall_macro": float(recall_score(y_test, y_pred, average="macro", labels=labels, zero_division=0)),
        "f1_macro": float(f1_score(y_test, y_pred, average="macro", labels=labels, zero_division=0)),
        "precision_weighted": float(precision_score(y_test, y_pred, average="weighted", labels=labels, zero_division=0)),
        "recall_weighted": float(recall_score(y_test, y_pred, average="weighted", labels=labels, zero_division=0)),
        "f1_weighted": float(f1_score(y_test, y_pred, average="weighted", labels=labels, zero_division=0)),
        "attack_detection": {
            "precision": float(precision_score(y_attack, pred_attack, zero_division=0)),
            "recall": float(recall_score(y_attack, pred_attack, zero_division=0)),
            "f1": float(f1_score(y_attack, pred_attack, zero_division=0)),
            "false_positive_rate": (
                float(false_positives / (false_positives + true_negatives))
                if false_positives + true_negatives
                else 0.0
            ),
            "false_negative_rate": (
                float(false_negatives / (false_negatives + true_positives))
                if false_negatives + true_positives
                else 0.0
            ),
            "true_positives": true_positives,
            "false_positives": false_positives,
            "true_negatives": true_negatives,
            "false_negatives": false_negatives,
        },
    }

    if hasattr(model, "predict_proba"):
        proba = model.predict_proba(X_test)
        try:
            metrics["roc_auc_macro_ovr"] = float(roc_auc_score(y_test, proba, multi_class="ovr", average="macro"))
        except ValueError:
            metrics["roc_auc_macro_ovr"] = None

    cm = confusion_matrix(y_test, y_pred, labels=labels)
    metrics["confusion_matrix"] = cm.tolist()
    metrics["false_positive_rate_macro"] = _safe_false_positive_rate(cm, labels)
    metrics["false_negative_rate_macro"] = _safe_false_negative_rate(cm, labels)

    precision, recall, f1, support = precision_recall_fscore_support(
        y_test,
        y_pred,
        labels=labels,
        zero_division=0,
        average=None,
    )
    per_class: dict[str, dict[str, float]] = {}
    for name, p, r, f, s in zip(labels, precision, recall, f1, support):
        per_class[name] = {"precision": float(p), "recall": float(r), "f1": float(f), "support": int(s)}
    metrics["per_class"] = per_class
    metrics["classification_report"] = classification_report(
        y_test,
        y_pred,
        labels=labels,
        zero_division=0,
        output_dict=True,
    )
    return metrics


def _model_rankings(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(results, key=lambda item: item["metrics"]["f1_macro"], reverse=True)


def train_and_evaluate(
    data_dir: str | Path | None = None,
    artifact_dir: str | Path | None = None,
    max_rows_per_class: int = 30_000,
    test_size: float = 0.2,
    random_state: int = 42,
) -> dict[str, Any]:
    rows = load_training_rows(
        data_dir=data_dir,
        max_rows_per_class=max_rows_per_class,
        random_state=random_state,
    )
    X, y, labels = build_feature_matrix(rows)
    if len(np.unique(y)) < 2:
        raise ValueError("The loaded dataset has fewer than two classes, so no supervised model can be trained.")

    labels = sorted(np.unique(y).tolist())
    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=test_size,
        random_state=random_state,
        stratify=y,
    )

    results: list[dict[str, Any]] = []
    for name, model in _prepare_model_specs().items():
        model.fit(X_train, y_train)
        metrics = _evaluate_model(model, X_test, y_test, labels)
        results.append({"name": name, "model": model, "metrics": metrics})

    ranked = _model_rankings(results)
    winner = ranked[0]
    output_dir = Path(artifact_dir) if artifact_dir is not None else Path(get_settings().model_artifact_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    dataset_files = discover_dataset_files(data_dir)
    dataset_names = sorted(
        {
            "CIC-DDoS2019"
            if "2019" in path.as_posix().lower() or "ddos2019" in path.as_posix().lower()
            else "CIC-IDS2017"
            for path in dataset_files
        }
    )

    manifest = {
        "artifact_dir": str(output_dir),
        "dataset_fingerprint": _dataset_fingerprint(dataset_files),
        "dataset_files": [path.name for path in dataset_files],
        "dataset_dir": str(Path(data_dir) if data_dir is not None else Path(get_settings().cic2019_data_dir)),
        "datasets": dataset_names,
        "created_at": pd.Timestamp.now(tz="UTC").strftime("%Y-%m-%dT%H:%M:%SZ"),
        "feature_columns": list(CIC_FEATURE_COLUMNS),
        "class_order": labels,
        "class_counts": {label: int(count) for label, count in Counter(y).items()},
        "max_rows_per_class": max_rows_per_class,
        "test_size": test_size,
        "evaluation": {
            "split": "stratified random row split",
            "test_samples": int(len(y_test)),
            "test_class_counts": {label: int(count) for label, count in Counter(y_test).items()},
            "caveat": "Metrics may be optimistic for correlated flows from the same capture files.",
        },
        "random_state": random_state,
        "winner": winner["name"],
        "model_rankings": [
            {
                "name": item["name"],
                "accuracy": item["metrics"]["accuracy"],
                "f1_macro": item["metrics"]["f1_macro"],
                "precision_macro": item["metrics"]["precision_macro"],
                "recall_macro": item["metrics"]["recall_macro"],
                "false_positive_rate_macro": item["metrics"]["false_positive_rate_macro"],
                "false_negative_rate_macro": item["metrics"]["false_negative_rate_macro"],
                "attack_detection": item["metrics"]["attack_detection"],
                "per_class": item["metrics"]["per_class"],
                "confusion_matrix": item["metrics"]["confusion_matrix"],
                "roc_auc_macro_ovr": item["metrics"].get("roc_auc_macro_ovr"),
            }
            for item in ranked
        ],
    }

    model_path = output_dir / "best_model.joblib"
    joblib.dump(winner["model"], model_path)
    model_sha256 = hashlib.sha256(model_path.read_bytes()).hexdigest()
    artifact_signature = ""
    settings = get_settings()
    if settings.artifact_hmac_key:
        artifact_signature = hmac.new(
            settings.artifact_hmac_key.encode("utf-8"),
            model_sha256.encode("ascii"),
            hashlib.sha256,
        ).hexdigest()
    manifest_path = output_dir / "manifest.json"
    manifest["model_sha256"] = model_sha256
    manifest["artifact_signature"] = artifact_signature
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    report = {
        "winner": winner["name"],
        "model_rankings": manifest["model_rankings"],
        "class_counts": manifest["class_counts"],
        "evaluation": manifest["evaluation"],
        "feature_columns": list(CIC_FEATURE_COLUMNS),
        "label_order": labels,
        "metrics": winner["metrics"],
        "manifest_path": str(manifest_path),
        "model_path": str(model_path),
        "dataset_fingerprint": manifest["dataset_fingerprint"],
    }
    return report


@lru_cache(maxsize=2)
def _load_registry_cached(
    manifest_path: str,
    model_path: str,
    file_signature: tuple[int, int, int, int],
) -> dict[str, Any]:
    manifest_file = Path(manifest_path)
    model_file = Path(model_path)
    current_signature = (
        manifest_file.stat().st_mtime_ns,
        manifest_file.stat().st_size,
        model_file.stat().st_mtime_ns,
        model_file.stat().st_size,
    )
    if current_signature != file_signature:
        raise RuntimeError("Model registry changed while it was being loaded; retry prediction.")
    manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    return {
        "available": True,
        "model_path": str(model_path),
        "manifest": manifest,
        "model": joblib.load(model_file),
    }


def load_registry(artifact_dir: str | Path | None = None) -> dict[str, Any]:
    output_dir = (
        Path(artifact_dir) if artifact_dir is not None else Path(get_settings().model_artifact_dir)
    ).resolve()
    manifest_path = output_dir / "manifest.json"
    model_path = output_dir / "best_model.joblib"
    if not manifest_path.exists() or not model_path.exists():
        return {"available": False, "reason": "No saved model registry was found."}
    manifest_stat = manifest_path.stat()
    model_stat = model_path.stat()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    expected_sha = manifest.get("model_sha256")
    actual_sha = hashlib.sha256(model_path.read_bytes()).hexdigest()
    if expected_sha and not hmac.compare_digest(str(expected_sha), actual_sha):
        raise RuntimeError("The saved model artifact failed its SHA-256 integrity check.")
    settings = get_settings()
    if settings.require_signed_artifacts:
        signature = manifest.get("artifact_signature")
        if not settings.artifact_hmac_key or not expected_sha or not signature:
            raise RuntimeError("Signed model artifacts are required, but the registry is unsigned.")
        expected_signature = hmac.new(
            settings.artifact_hmac_key.encode("utf-8"),
            str(expected_sha).encode("ascii"),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(str(signature), expected_signature):
            raise RuntimeError("The saved model artifact failed signature verification.")
    return _load_registry_cached(
        str(manifest_path),
        str(model_path),
        (
            manifest_stat.st_mtime_ns,
            manifest_stat.st_size,
            model_stat.st_mtime_ns,
            model_stat.st_size,
        ),
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Train and evaluate a supervised CIC flow-classification model.")
    parser.add_argument(
        "--data-dir",
        type=str,
        default=str(Path(__file__).resolve().parents[2] / "data" / "cic2017"),
    )
    parser.add_argument("--artifact-dir", type=str, default=get_settings().model_artifact_dir)
    parser.add_argument("--max-rows-per-class", type=int, default=30_000)
    parser.add_argument("--test-size", type=float, default=0.2)
    parser.add_argument("--random-state", type=int, default=42)
    args = parser.parse_args()

    result = train_and_evaluate(
        data_dir=args.data_dir,
        artifact_dir=args.artifact_dir,
        max_rows_per_class=args.max_rows_per_class,
        test_size=args.test_size,
        random_state=args.random_state,
    )
    print(json.dumps({
        "winner": result["winner"],
        "dataset_fingerprint": result["dataset_fingerprint"],
        "accuracy": result["metrics"]["accuracy"],
        "f1_macro": result["metrics"]["f1_macro"],
        "precision_macro": result["metrics"]["precision_macro"],
        "recall_macro": result["metrics"]["recall_macro"],
        "attack_detection": result["metrics"]["attack_detection"],
        "evaluation": result["evaluation"],
        "model_path": result["model_path"],
        "model_rankings": result["model_rankings"],
    }, indent=2))


if __name__ == "__main__":
    main()
