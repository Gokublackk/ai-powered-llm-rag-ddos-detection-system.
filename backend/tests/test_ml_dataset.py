import csv

import numpy as np

from app.config import get_settings
from app.ingestion.flow_normalizer import normalize_dataset_label
from app.ml.train import (
    CIC_FEATURE_COLUMNS,
    _evaluate_model,
    build_feature_matrix,
    discover_dataset_files,
    load_training_rows,
)
from app.rag.knowledge_base import build_index as build_index_module


class FakeVectorStore:
    def __init__(self, _persist_dir):
        self.documents = []
        self.embedder = None

    def count(self):
        return len(self.documents)

    def reset(self):
        self.documents.clear()

    def add(self, ids, documents, metadatas):
        self.documents.extend(zip(ids, documents, metadatas))


class FakeEmbedder:
    backend = "test"

    def __init__(self, _persist_dir):
        pass

    def fit(self, _documents):
        pass


def test_cic_ddos_2019_labels_normalize_to_attack_and_benign_classes():
    assert normalize_dataset_label("DrDoS_DNS") == "DDoS"
    assert normalize_dataset_label("UDPLag") == "DDoS"
    assert normalize_dataset_label("Syn") == "DDoS"
    assert normalize_dataset_label("TFTP") == "DDoS"
    assert normalize_dataset_label("BENIGN") == "BENIGN"


def test_training_loader_reads_nested_cic_ddos_2019_csv_and_normalizes_labels(tmp_path):
    nested_dir = tmp_path / "week1"
    nested_dir.mkdir()
    csv_path = nested_dir / "flows.csv"
    rows = [
        {"Flow Duration": "100", "Tot Fwd Pkts": "5", "Label": "BENIGN"},
        {"Flow Duration": "200", "Tot Fwd Pkts": "25", "Label": "DrDoS_DNS"},
        {"Flow Duration": "300", "Tot Fwd Pkts": "30", "Label": "UDPLag"},
        {"Flow Duration": "400", "Tot Fwd Pkts": "35", "Label": "Syn"},
    ]
    with csv_path.open("w", newline="", encoding="utf-8-sig") as file:
        writer = csv.DictWriter(file, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)

    files = discover_dataset_files(tmp_path)
    loaded = load_training_rows(tmp_path, max_rows_per_class=20)
    features, labels, _ = build_feature_matrix(loaded)

    assert files == [csv_path]
    assert features.shape == (4, len(CIC_FEATURE_COLUMNS))
    assert set(labels) == {"BENIGN", "DDoS"}
    assert list(labels).count("DDoS") == 3
    packet_feature = CIC_FEATURE_COLUMNS.index("Total Fwd Packets")
    assert features[:, packet_feature].tolist() == [5.0, 25.0, 30.0, 35.0]


def test_training_loader_samples_each_class_across_all_dataset_files(tmp_path):
    for folder, offset in (("capture_a", 1), ("capture_b", 2)):
        directory = tmp_path / folder
        directory.mkdir()
        csv_path = directory / "flows.csv"
        with csv_path.open("w", newline="", encoding="utf-8") as file:
            writer = csv.DictWriter(file, fieldnames=["Flow Duration", "Label"])
            writer.writeheader()
            writer.writerows(
                {"Flow Duration": offset * 1000 + index, "Label": "BENIGN"}
                for index in range(100)
            )

    sampled = load_training_rows(tmp_path, max_rows_per_class=20, random_state=42)
    sampled_again = load_training_rows(tmp_path, max_rows_per_class=20, random_state=42)

    assert len(sampled) == 20
    assert {row["_dataset_file"] for row in sampled} == {"flows.csv"}
    assert {row["Flow Duration"] // 1000 for row in sampled} == {1, 2}
    assert [row["Flow Duration"] for row in sampled] == [
        row["Flow Duration"] for row in sampled_again
    ]


def test_model_metrics_report_binary_attack_detection_rates():
    class FixedModel:
        def predict(self, _features):
            return np.asarray(["BENIGN", "DDoS", "DDoS", "BENIGN"])

    metrics = _evaluate_model(
        FixedModel(),
        X_test=np.zeros((4, 1)),
        y_test=np.asarray(["BENIGN", "BENIGN", "DDoS", "DDoS"]),
        labels=["BENIGN", "DDoS"],
    )

    assert metrics["attack_detection"] == {
        "precision": 0.5,
        "recall": 0.5,
        "f1": 0.5,
        "false_positive_rate": 0.5,
        "false_negative_rate": 0.5,
        "true_positives": 1,
        "false_positives": 1,
        "true_negatives": 1,
        "false_negatives": 1,
    }


def test_rag_index_includes_both_configured_dataset_sources(tmp_path, monkeypatch):
    cic2017_dir = tmp_path / "cic2017"
    cic2019_dir = tmp_path / "cic_ddos2019" / "attacks"
    cic2017_dir.mkdir()
    cic2019_dir.mkdir(parents=True)
    for path, label in ((cic2017_dir / "flows.csv", "BENIGN"), (cic2019_dir / "flows.csv", "DrDoS_DNS")):
        with path.open("w", newline="", encoding="utf-8") as file:
            writer = csv.DictWriter(file, fieldnames=["Flow Duration", "Label"])
            writer.writeheader()
            writer.writerow({"Flow Duration": "100", "Label": label})

    settings = get_settings()
    monkeypatch.setattr(settings, "cic2017_data_dir", str(cic2017_dir))
    monkeypatch.setattr(settings, "cic2019_data_dir", str(tmp_path / "cic_ddos2019"))
    monkeypatch.setattr(settings, "chroma_persist_dir", str(tmp_path / "index"))
    monkeypatch.setattr(settings, "samples_per_class", 2)
    monkeypatch.setattr(build_index_module, "VectorStore", FakeVectorStore)
    monkeypatch.setattr(build_index_module, "Embedder", FakeEmbedder)

    result = build_index_module.build_index(force=True)

    assert result["datasets"] == ["CIC-IDS2017", "CIC-DDoS2019"]
    assert result["class_counts"] == {"BENIGN": 1, "DDoS": 1}
