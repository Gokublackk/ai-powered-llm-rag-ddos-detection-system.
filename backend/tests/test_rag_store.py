import json
import pickle

import numpy as np
import pytest
from sklearn.feature_extraction.text import TfidfVectorizer

from app.rag.embedder import Embedder
from app.rag.vector_store import VectorStore


def test_vector_store_uses_the_embedding_backend_recorded_in_manifest(tmp_path, monkeypatch):
    documents = ["benign web request", "ddos traffic flood"]
    vectorizer = TfidfVectorizer()
    embeddings = vectorizer.fit_transform(documents).toarray().astype(np.float32)
    (tmp_path / "manifest.json").write_text(
        json.dumps({"embedding_backend": "tfidf"}),
        encoding="utf-8",
    )
    with (tmp_path / "tfidf_vectorizer.pkl").open("wb") as handle:
        pickle.dump(vectorizer, handle)
    (tmp_path / "ids.json").write_text(json.dumps(["benign", "ddos"]), encoding="utf-8")
    (tmp_path / "documents.json").write_text(json.dumps(documents), encoding="utf-8")
    (tmp_path / "metadatas.json").write_text(
        json.dumps([{"label": "BENIGN"}, {"label": "DDoS"}]),
        encoding="utf-8",
    )
    np.save(tmp_path / "embeddings.npy", embeddings)
    monkeypatch.setattr(
        Embedder,
        "_try_sbert",
        lambda _self: pytest.fail("The stored TF-IDF index must not switch embedding backends."),
    )

    store = VectorStore(str(tmp_path))

    results = store.query("ddos traffic", k=1)

    assert results[0].id == "ddos"
    assert results[0].metadata["label"] == "DDoS"


def test_tfidf_index_warns_when_scikit_learn_version_changes(tmp_path, caplog):
    vectorizer = TfidfVectorizer().fit(["benign flow", "ddos flow"])
    (tmp_path / "manifest.json").write_text(
        json.dumps({
            "embedding_backend": "tfidf",
            "embedding_library_version": "0.0.0",
        }),
        encoding="utf-8",
    )
    with (tmp_path / "tfidf_vectorizer.pkl").open("wb") as handle:
        pickle.dump(vectorizer, handle)

    Embedder(str(tmp_path))

    assert "Rebuild the vector index" in caplog.text


def test_tfidf_index_without_its_vectorizer_fails_with_rebuild_guidance(tmp_path):
    (tmp_path / "manifest.json").write_text(
        json.dumps({"embedding_backend": "tfidf"}),
        encoding="utf-8",
    )

    with pytest.raises(RuntimeError, match="rebuild the vector index"):
        Embedder(str(tmp_path))


def test_vector_store_rejects_incomplete_persisted_index(tmp_path):
    (tmp_path / "ids.json").write_text(json.dumps(["flow-1"]), encoding="utf-8")

    with pytest.raises(RuntimeError, match="Incomplete vector index"):
        VectorStore(str(tmp_path), embedder=object())


def test_vector_store_rejects_misaligned_index_files(tmp_path):
    (tmp_path / "ids.json").write_text(json.dumps(["flow-1"]), encoding="utf-8")
    (tmp_path / "documents.json").write_text(json.dumps([]), encoding="utf-8")
    (tmp_path / "metadatas.json").write_text(json.dumps([{}]), encoding="utf-8")
    np.save(tmp_path / "embeddings.npy", np.zeros((1, 3), dtype=np.float32))

    with pytest.raises(RuntimeError, match="inconsistent"):
        VectorStore(str(tmp_path), embedder=object())
