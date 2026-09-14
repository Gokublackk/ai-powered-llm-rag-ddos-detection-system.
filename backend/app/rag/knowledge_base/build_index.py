from __future__ import annotations

import argparse
import json
from collections import defaultdict
from pathlib import Path

import pandas as pd

from app.config import get_settings
from app.ingestion.flow_normalizer import flow_from_csv_row, normalize_label
from app.rag.embedder import Embedder
from app.rag.templater import flow_to_text
from app.rag.vector_store import VectorStore

KB_PATH = Path(__file__).with_name("attack_definitions.md")


def _iter_csv_files(data_dir: Path) -> list[Path]:
    return sorted(data_dir.glob("*.csv"))


def sample_labeled_rows(data_dir: Path, per_class: int) -> list[tuple[str, dict]]:
    buckets: dict[str, list[tuple[str, dict]]] = defaultdict(list)
    for csv_path in _iter_csv_files(data_dir):
        for chunk in pd.read_csv(csv_path, chunksize=12_000, nrows=90_000, low_memory=False):
            chunk.columns = [str(c).strip() for c in chunk.columns]
            if "Label" not in chunk.columns:
                continue
            added_this_chunk = 0
            for record in chunk.to_dict(orient="records"):
                label = normalize_label(record.get("Label"))
                if not label:
                    continue
                if len(buckets[label]) < per_class:
                    buckets[label].append((csv_path.name, record))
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
    data_dir = Path(settings.cic2017_data_dir)
    persist_dir = Path(settings.chroma_persist_dir)
    persist_dir.mkdir(parents=True, exist_ok=True)

    store = VectorStore(str(persist_dir))
    if store.count() > 0 and not force:
        return {"status": "exists", "count": store.count(), "path": str(persist_dir)}

    store.reset()
    embedder = Embedder(str(persist_dir))
    store.embedder = embedder

    samples = sample_labeled_rows(data_dir, settings.samples_per_class)
    ids: list[str] = []
    docs: list[str] = []
    metas: list[dict] = []
    class_counts: dict[str, int] = defaultdict(int)

    for index, (source, row) in enumerate(samples):
        flow = flow_from_csv_row(row, source_file=source)
        text = flow_to_text(flow)
        label = flow.label or "UNKNOWN"
        doc_id = f"flow-{index:05d}-{label.replace(' ', '_')}"
        ids.append(doc_id)
        docs.append(text)
        metas.append(
            {
                "kind": "labeled_flow",
                "label": label,
                "source_file": source,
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

    manifest = {
        "status": "built",
        "count": store.count(),
        "embedding_backend": embedder.backend,
        "class_counts": dict(class_counts),
        "path": str(persist_dir),
    }
    (persist_dir / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(description="Build CIC-2017 + KB vector index")
    parser.add_argument("--force", action="store_true", help="Rebuild even if index exists")
    args = parser.parse_args()
    result = build_index(force=args.force)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
