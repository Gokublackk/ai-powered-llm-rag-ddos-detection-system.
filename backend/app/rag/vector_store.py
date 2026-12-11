from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np

from app.config import get_settings
from app.rag.embedder import Embedder


@dataclass
class RetrievedItem:
    id: str
    document: str
    metadata: dict[str, Any]
    distance: float


class VectorStore:
    """Persisted cosine-similarity index (Chroma-compatible folder)."""

    def __init__(self, persist_dir: str | None = None, embedder: Embedder | None = None) -> None:
        settings = get_settings()
        self.persist_dir = Path(persist_dir or settings.chroma_persist_dir)
        self.persist_dir.mkdir(parents=True, exist_ok=True)
        self.embedder = embedder or Embedder(str(self.persist_dir))
        self._ids: list[str] = []
        self._docs: list[str] = []
        self._metas: list[dict[str, Any]] = []
        self._embeddings: np.ndarray | None = None
        self.load()

    def _paths(self) -> dict[str, Path]:
        return {
            "ids": self.persist_dir / "ids.json",
            "docs": self.persist_dir / "documents.json",
            "metas": self.persist_dir / "metadatas.json",
            "emb": self.persist_dir / "embeddings.npy",
        }

    def count(self) -> int:
        return len(self._ids)

    def load(self) -> None:
        paths = self._paths()
        present_paths = [path.exists() for path in paths.values()]
        if not any(present_paths):
            return
        if not all(present_paths):
            raise RuntimeError(f"Incomplete vector index in {self.persist_dir}; rebuild the index.")
        self._ids = json.loads(paths["ids"].read_text(encoding="utf-8"))
        self._docs = json.loads(paths["docs"].read_text(encoding="utf-8"))
        self._metas = json.loads(paths["metas"].read_text(encoding="utf-8"))
        self._embeddings = np.load(paths["emb"])
        if (
            len(self._ids) != len(self._docs)
            or len(self._ids) != len(self._metas)
            or self._embeddings.ndim != 2
            or self._embeddings.shape[0] != len(self._ids)
        ):
            raise RuntimeError(f"Vector index files in {self.persist_dir} are inconsistent; rebuild the index.")

    def persist(self) -> None:
        paths = self._paths()
        paths["ids"].write_text(json.dumps(self._ids), encoding="utf-8")
        paths["docs"].write_text(json.dumps(self._docs), encoding="utf-8")
        paths["metas"].write_text(json.dumps(self._metas), encoding="utf-8")
        if self._embeddings is not None:
            np.save(paths["emb"], self._embeddings)

    def reset(self) -> None:
        self._ids, self._docs, self._metas = [], [], []
        self._embeddings = None
        for path in self._paths().values():
            if path.exists():
                path.unlink()

    def add(
        self,
        ids: list[str],
        documents: list[str],
        metadatas: list[dict[str, Any]],
        embeddings: np.ndarray | None = None,
    ) -> None:
        vectors = embeddings if embeddings is not None else self.embedder.embed(documents)
        if self._embeddings is None:
            self._embeddings = vectors
            self._ids = list(ids)
            self._docs = list(documents)
            self._metas = list(metadatas)
        else:
            self._embeddings = np.vstack([self._embeddings, vectors])
            self._ids.extend(ids)
            self._docs.extend(documents)
            self._metas.extend(metadatas)
        self.persist()

    def query(self, text: str, k: int = 5) -> list[RetrievedItem]:
        if self._embeddings is None or len(self._ids) == 0:
            return []
        query_vec = self.embedder.embed([text])[0]
        scores = self._embeddings @ query_vec
        k = min(k, len(self._ids))
        top = np.argsort(-scores)[:k]
        results: list[RetrievedItem] = []
        for idx in top:
            similarity = float(scores[idx])
            results.append(
                RetrievedItem(
                    id=self._ids[int(idx)],
                    document=self._docs[int(idx)],
                    metadata=self._metas[int(idx)],
                    distance=1.0 - similarity,
                )
            )
        return results
