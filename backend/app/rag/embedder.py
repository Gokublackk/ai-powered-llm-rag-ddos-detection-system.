from __future__ import annotations

import pickle
from pathlib import Path

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer

from app.config import get_settings


class Embedder:
    """Embed flow descriptions.

    Prefers sentence-transformers (`BAAI/bge-small-en-v1.5`) when installed.
    Falls back to a persisted TF-IDF vectorizer so the demo still runs on CPU
    without a large model download.
    """

    def __init__(self, persist_dir: str | None = None) -> None:
        settings = get_settings()
        self.persist_dir = Path(persist_dir or settings.chroma_persist_dir)
        self.persist_dir.mkdir(parents=True, exist_ok=True)
        self.model_name = settings.embedding_model
        self.backend = "tfidf"
        self._sbert = None
        self.vectorizer: TfidfVectorizer | None = None
        self._try_sbert()
        if self.backend == "tfidf":
            self._load_vectorizer()

    def _try_sbert(self) -> None:
        try:
            from sentence_transformers import SentenceTransformer

            self._sbert = SentenceTransformer(self.model_name)
            self.backend = "sbert"
        except Exception:
            self.backend = "tfidf"
            self._sbert = None

    def _vectorizer_path(self) -> Path:
        return self.persist_dir / "tfidf_vectorizer.pkl"

    def _load_vectorizer(self) -> None:
        path = self._vectorizer_path()
        if path.exists():
            with path.open("rb") as handle:
                self.vectorizer = pickle.load(handle)

    def fit(self, texts: list[str]) -> None:
        if self.backend == "sbert":
            return
        self.vectorizer = TfidfVectorizer(
            max_features=4096,
            ngram_range=(1, 2),
            min_df=1,
            sublinear_tf=True,
        )
        self.vectorizer.fit(texts)
        with self._vectorizer_path().open("wb") as handle:
            pickle.dump(self.vectorizer, handle)

    def embed(self, texts: list[str]) -> np.ndarray:
        if self.backend == "sbert" and self._sbert is not None:
            vectors = self._sbert.encode(texts, normalize_embeddings=True, show_progress_bar=False)
            return np.asarray(vectors, dtype=np.float32)
        if self.vectorizer is None:
            self.fit(texts)
        assert self.vectorizer is not None
        matrix = self.vectorizer.transform(texts).astype(np.float32)
        dense = matrix.toarray()
        norms = np.linalg.norm(dense, axis=1, keepdims=True)
        norms[norms == 0] = 1.0
        return dense / norms
