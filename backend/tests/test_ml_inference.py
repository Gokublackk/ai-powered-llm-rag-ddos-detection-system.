import json

import numpy as np

from app.ingestion.flow_normalizer import CIC_FEATURE_COLUMNS, flow_from_csv_row
from app.ml.inference import feature_vector_from_flow, predict_flow
from app.ml.train import _feature_vector_from_row, load_registry


ALIASED_ROW = {
    "Dst Port": 443,
    "Flow Duration": 12,
    "Tot Fwd Pkts": 7,
    "Tot Bwd Pkts": 3,
    "TotLen Fwd Pkts": 900,
    "TotLen Bwd Pkts": 180,
    "Label": "BENIGN",
}


def test_inference_canonicalizes_dataset_aliases_like_training():
    expected = _feature_vector_from_row(ALIASED_ROW)

    assert feature_vector_from_flow(ALIASED_ROW) == expected


def test_inference_canonicalizes_flow_record_fields():
    flow = flow_from_csv_row(ALIASED_ROW)
    expected = _feature_vector_from_row(ALIASED_ROW)

    assert feature_vector_from_flow(flow) == expected


def test_predict_flow_passes_canonical_features_in_manifest_order(monkeypatch):
    observed: list[list[float]] = []

    class Model:
        def predict(self, values):
            observed.extend(values.tolist())
            return np.asarray(["DDoS"])

    feature_columns = [
        "Destination Port",
        "Total Fwd Packets",
        "Total Backward Packets",
        "Total Length of Fwd Packets",
    ]
    monkeypatch.setattr(
        "app.ml.inference.load_registry",
        lambda _artifact_dir: {
            "available": True,
            "manifest": {"feature_columns": feature_columns, "class_order": ["BENIGN", "DDoS"]},
            "model": Model(),
        },
    )

    result = predict_flow(ALIASED_ROW, artifact_dir="unused")

    assert observed == [[443.0, 7.0, 3.0, 900.0]]
    assert result is not None
    assert result["label"] == "DDoS"
    assert result["class_order"] == ["BENIGN", "DDoS"]
    assert len(CIC_FEATURE_COLUMNS) == len(_feature_vector_from_row(ALIASED_ROW))


def test_model_registry_is_cached_and_reloaded_when_artifact_changes(tmp_path, monkeypatch):
    artifact_dir = tmp_path / "model"
    artifact_dir.mkdir()
    (artifact_dir / "manifest.json").write_text(json.dumps({"winner": "first"}), encoding="utf-8")
    model_path = artifact_dir / "best_model.joblib"
    model_path.write_bytes(b"first model")
    load = iter(("first loaded", "second loaded"))
    load_calls = []

    def fake_load(path):
        load_calls.append(path)
        return next(load)

    monkeypatch.setattr("app.ml.train.joblib.load", fake_load)

    first = load_registry(artifact_dir)
    repeated = load_registry(artifact_dir)
    model_path.write_bytes(b"updated model has a different size")
    updated = load_registry(artifact_dir)

    assert first["model"] == "first loaded"
    assert repeated is first
    assert updated["model"] == "second loaded"
    assert len(load_calls) == 2
