from __future__ import annotations

import json
import logging
import pickle
import hashlib
import hmac
from pathlib import Path

import numpy as np
from sklearn import __version__ as sklearn_version
from sklearn.feature_extraction.text import TfidfVectorizer

from app.config import get_settings

logger = logging.getLogger(__name__)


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
        manifest_path = self.persist_dir / "manifest.json"
        manifest = {}
        if manifest_path.exists():
            try:
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                raise RuntimeError(f"Could not read embedding manifest at {manifest_path}.") from exc

        stored_backend = manifest.get("embedding_backend")
        if stored_backend not in {None, "sbert", "tfidf"}:
            raise RuntimeError(f"Unsupported persisted embedding backend: {stored_backend}.")
        if stored_backend == "sbert":
            self._try_sbert()
            if self.backend != "sbert":
                raise RuntimeError(
                    "The saved vector index requires sentence-transformers, but that backend is unavailable."
                )
            stored_model = manifest.get("embedding_model")
            if stored_model and stored_model != self.model_name:
                raise RuntimeError(
                    f"The saved vector index uses embedding model {stored_model!r}, "
                    f"but the configured model is {self.model_name!r}."
                )
        elif stored_backend == "tfidf":
            stored_sklearn_version = manifest.get("embedding_library_version")
            if stored_sklearn_version and stored_sklearn_version != sklearn_version:
                logger.warning(
                    "The saved TF-IDF index was built with scikit-learn %s; current version is %s. "
                    "Rebuild the vector index if retrieval results are inconsistent.",
                    stored_sklearn_version,
                    sklearn_version,
                )
            self._load_vectorizer()
            if self.vectorizer is None:
                raise RuntimeError(
                    "The saved TF-IDF vector index has no matching vectorizer; rebuild the vector index."
                )
        else:
            self._try_sbert()
            if self.backend == "tfidf":
                self._load_vectorizer()

    def _try_sbert(self) -> None:
        try:
            from sentence_transformers import SentenceTransformer

            self._sbert = SentenceTransformer(self.model_name)
            self.backend = "sbert"
        except Exception:
            logger.info("Sentence-transformers is unavailable; using the TF-IDF embedding backend.", exc_info=True)
            self.backend = "tfidf"
            self._sbert = None

    def _vectorizer_path(self) -> Path:
        return self.persist_dir / "tfidf_vectorizer.pkl"

    def _load_vectorizer(self) -> None:
        path = self._vectorizer_path()
        if path.exists():
            manifest = {}
            manifest_path = self.persist_dir / "manifest.json"
            if manifest_path.exists():
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            expected_sha = manifest.get("tfidf_vectorizer_sha256")
            actual_sha = hashlib.sha256(path.read_bytes()).hexdigest()
            if expected_sha and not hmac.compare_digest(str(expected_sha), actual_sha):
                raise RuntimeError("The saved TF-IDF vectorizer failed its SHA-256 integrity check.")
            settings = get_settings()
            if settings.require_signed_artifacts:
                signature = manifest.get("tfidf_vectorizer_signature")
                if not settings.artifact_hmac_key or not expected_sha or not signature:
                    raise RuntimeError("Signed RAG artifacts are required, but the vectorizer is unsigned.")
                expected_signature = hmac.new(
                    settings.artifact_hmac_key.encode("utf-8"),
                    str(expected_sha).encode("ascii"),
                    hashlib.sha256,
                ).hexdigest()
                if not hmac.compare_digest(str(signature), expected_signature):
                    raise RuntimeError("The saved TF-IDF vectorizer failed signature verification.")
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
