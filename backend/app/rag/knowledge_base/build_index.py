from __future__ import annotations

import argparse
import hashlib
import hmac
import json
from collections import defaultdict
from pathlib import Path

import pandas as pd
from sklearn import __version__ as sklearn_version

from app.config import get_settings
from app.ingestion.flow_normalizer import flow_from_csv_row, normalize_dataset_label
from app.rag.embedder import Embedder
from app.rag.templater import flow_to_text
from app.rag.vector_store import VectorStore

KB_PATH = Path(__file__).with_name("attack_definitions.md")


def _iter_csv_files(data_dir: Path) -> list[Path]:
    return sorted(data_dir.rglob("*.csv"))


def sample_labeled_rows(data_dir: Path, per_class: int, dataset_name: str) -> list[tuple[str, dict]]:
    buckets: dict[str, list[tuple[str, dict]]] = defaultdict(list)
    for csv_path in _iter_csv_files(data_dir):
        for chunk in pd.read_csv(csv_path, chunksize=12_000, nrows=90_000, low_memory=False):
            chunk.columns = [str(c).lstrip("\ufeff").strip() for c in chunk.columns]
            if "Label" not in chunk.columns:
                continue
            added_this_chunk = 0
            for record in chunk.to_dict(orient="records"):
                label = normalize_dataset_label(record.get("Label"))
                if not label:
                    continue
                if len(buckets[label]) < per_class:
                    buckets[label].append((f"{dataset_name}/{csv_path.name}", record))
                    added_this_chunk += 1
            if added_this_chunk == 0:
                break
    sampled: list[tuple[str, dict]] = []
    for rows in buckets.values():
        sampled.extend(rows[:per_class])
    return sampled


def split_kb_sections(markdown: str) -> list[tuple[str, str]]:
    sections: list[tuple[str, str]] = []
    current_title = "overview"
    current_lines: list[str] = []
    for line in markdown.splitlines():
        if line.startswith("## "):
            if current_lines:
                sections.append((current_title, "\n".join(current_lines).strip()))
            current_title = line[3:].strip()
            current_lines = [line]
        else:
            current_lines.append(line)
    if current_lines:
        sections.append((current_title, "\n".join(current_lines).strip()))
    return [(title, body) for title, body in sections if body]


def build_index(force: bool = False) -> dict:
    settings = get_settings()
    dataset_dirs = [
        ("CIC-IDS2017", Path(settings.cic2017_data_dir)),
        ("CIC-DDoS2019", Path(settings.cic2019_data_dir)),
    ]
    persist_dir = Path(settings.chroma_persist_dir)
    persist_dir.mkdir(parents=True, exist_ok=True)

    store = VectorStore(str(persist_dir))
    if store.count() > 0 and not force:
        return {"status": "exists", "count": store.count(), "path": str(persist_dir)}

    samples: list[tuple[str, dict]] = []
    dataset_sources: list[str] = []
    for dataset_name, data_dir in dataset_dirs:
        if not _iter_csv_files(data_dir):
            continue
        dataset_samples = sample_labeled_rows(data_dir, settings.samples_per_class, dataset_name)
        if dataset_samples:
            samples.extend(dataset_samples)
            dataset_sources.append(dataset_name)
    if not samples:
        raise FileNotFoundError("No labeled CIC-IDS2017 or CIC-DDoS2019 CSV flows were found.")

    store.reset()
    embedder = Embedder(str(persist_dir))
    store.embedder = embedder

    ids: list[str] = []
    docs: list[str] = []
    metas: list[dict] = []
    class_counts: dict[str, int] = defaultdict(int)

    for index, (source, row) in enumerate(samples):
        flow = flow_from_csv_row(row, source_file=source)
        text = flow_to_text(flow)
        label = normalize_dataset_label(row.get("Label")) or "UNKNOWN"
        doc_id = f"flow-{index:05d}-{label.replace(' ', '_')}"
        ids.append(doc_id)
        docs.append(text)
        metas.append(
            {
                "kind": "labeled_flow",
                "label": label,
                "source_file": source,
                "dataset": source.split("/", 1)[0],
                "destination_port": int(flow.destination_port),
            }
        )
        class_counts[label] += 1

    kb_text = KB_PATH.read_text(encoding="utf-8")
    for title, body in split_kb_sections(kb_text):
        doc_id = f"kb-{title.lower().replace(' ', '-')[:40]}"
        ids.append(doc_id)
        docs.append(body)
        metas.append({"kind": "knowledge", "label": title, "source_file": KB_PATH.name})

    embedder.fit(docs)
    store.add(ids=ids, documents=docs, metadatas=metas)

    vectorizer_path = persist_dir / "tfidf_vectorizer.pkl"
    vectorizer_sha256 = (
        hashlib.sha256(vectorizer_path.read_bytes()).hexdigest()
        if vectorizer_path.exists()
        else None
    )
    vectorizer_signature = ""
    if vectorizer_sha256 and settings.artifact_hmac_key:
        vectorizer_signature = hmac.new(
            settings.artifact_hmac_key.encode("utf-8"),
            vectorizer_sha256.encode("ascii"),
            hashlib.sha256,
        ).hexdigest()

    manifest = {
        "status": "built",
        "count": store.count(),
        "embedding_backend": embedder.backend,
        "embedding_model": settings.embedding_model if embedder.backend == "sbert" else None,
        "embedding_library_version": sklearn_version if embedder.backend == "tfidf" else None,
        "tfidf_vectorizer_sha256": vectorizer_sha256,
        "tfidf_vectorizer_signature": vectorizer_signature,
        "class_counts": dict(class_counts),
        "datasets": dataset_sources,
        "path": str(persist_dir),
    }
    (persist_dir / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(description="Build CIC-IDS2017/CIC-DDoS2019 + KB vector index")
    parser.add_argument("--force", action="store_true", help="Rebuild even if index exists")
    args = parser.parse_args()
    result = build_index(force=args.force)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
