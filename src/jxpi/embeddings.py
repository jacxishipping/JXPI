"""Real offline embedding inference: corpus-trained LSA or a local neural model.

LSA learns a TF-IDF subspace using truncated SVD. It is a statistical model,
not a pretrained language model. No network, synthetic vectors or pickle files.
Vectors and their model generation share a SQLite transaction with metadata.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from pathlib import Path

import numpy as np

from .db import Database, now
from .security import no_links


def tokens(text: str) -> list[str]:
    text = re.sub(r"([a-z])([A-Z])", r"\1 \2", text)
    return re.findall(r"[^\W_]{2,}", text.lower().replace("_", " "), re.UNICODE)


def normalize(matrix: np.ndarray) -> np.ndarray:
    return matrix / np.maximum(np.linalg.norm(matrix, axis=-1, keepdims=True), 1e-12)


class Embeddings:
    def __init__(self, db: Database):
        self.db = db
        self.settings = db.settings
        self._neural = None

    def _neural_model(self):
        if self._neural is None:
            from sentence_transformers import SentenceTransformer

            path = no_links(Path(self.settings.embedding_model))
            if (
                not path.is_relative_to((self.settings.storage_dir / "models/embeddings").resolve())
                or not path.is_dir()
            ):
                raise ValueError(
                    "Neural model must be an existing directory under JXPI models/embeddings"
                )
            self._neural = SentenceTransformer(
                str(path),
                device=self.settings.embedding_device,
                local_files_only=True,
                trust_remote_code=False,
            )
        return self._neural

    def status(self) -> dict:
        models = self.db.rows(
            "SELECT backend,model,generation,dimensions,trained_documents,updated_at FROM embedding_models"
        )
        counts = self.db.rows(
            "SELECT (SELECT count(*) FROM knowledge_chunks) chunks,(SELECT count(*) FROM embeddings_metadata) vectors"
        )[0]
        return {
            "backend": self.settings.embedding_backend,
            "model": models[0] if models else None,
            **counts,
            "status": "disabled"
            if self.settings.embedding_backend == "disabled"
            else "ready"
            if models
            and models[0]["backend"] == self.settings.embedding_backend
            and counts["chunks"] == counts["vectors"]
            else "pending",
            "limitations": [
                "LSA learns corpus co-occurrence; it has no pretrained language knowledge",
                "Exact cosine search is linear in indexed chunks; no approximate vector index",
            ]
            if self.settings.embedding_backend == "lsa"
            else [],
        }

    def _matrix(self, texts: list[str], vocabulary: dict[str, int], idf: np.ndarray) -> np.ndarray:
        result = np.zeros((len(texts), len(vocabulary)), dtype=np.float32)
        for row, text in enumerate(texts):
            for term, count in Counter(tokens(text)).items():
                if term in vocabulary:
                    result[row, vocabulary[term]] = 1 + np.log(count)
        return normalize(result * idf)

    def build(self, retrain: bool = False) -> dict:
        if self.settings.embedding_backend == "disabled":
            return {"status": "disabled", "vectors_created": 0}
        try:
            return self._build(retrain)
        except ImportError as exc:
            return {
                "status": "unavailable",
                "reason": f"Missing local dependency: {exc.name}",
                "vectors_created": 0,
            }

    def _build(self, retrain: bool) -> dict:
        rows = self.db.rows("SELECT * FROM embedding_models WHERE id=1")
        model = rows[0] if rows else None
        backend = self.settings.embedding_backend
        model_name = self.settings.embedding_model if backend != "lsa" else "local-lsa-v1"
        needs_train = (
            retrain or not model or model["backend"] != backend or model["model"] != model_name
        )
        created = 0
        with self.db.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            if needs_train:
                samples = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT id,body,content_hash FROM knowledge_chunks ORDER BY id LIMIT ?",
                        (self.settings.semantic_max_documents,),
                    )
                ]
                if not samples:
                    return {"status": "empty", "vectors_created": 0}
                generation = (model["generation"] + 1) if model else 1
                corpus_hash = hashlib.sha256(
                    "".join(s["content_hash"] for s in samples).encode()
                ).hexdigest()
                if backend == "lsa":
                    frequencies = Counter(
                        term for row in samples for term in set(tokens(row["body"]))
                    )
                    terms = [
                        term
                        for term, _ in frequencies.most_common(
                            self.settings.semantic_max_vocabulary
                        )
                    ]
                    if not terms:
                        return {"status": "empty vocabulary", "vectors_created": 0}
                    vocabulary = {term: i for i, term in enumerate(terms)}
                    idf = np.array(
                        [np.log((1 + len(samples)) / (1 + frequencies[t])) + 1 for t in terms],
                        dtype=np.float32,
                    )
                    matrix = self._matrix([row["body"] for row in samples], vocabulary, idf)
                    dimensions = min(self.settings.embedding_dimensions, *matrix.shape)
                    # Randomized range finder bounds decomposition cost for large corpora.
                    if min(matrix.shape) > dimensions + 16:
                        rng = np.random.default_rng(0)
                        basis = matrix @ rng.standard_normal(
                            (matrix.shape[1], dimensions + 8)
                        ).astype(np.float32)
                        for _ in range(2):
                            basis = matrix @ (matrix.T @ basis)
                            basis, _ = np.linalg.qr(basis, mode="reduced")
                        basis, _ = np.linalg.qr(basis, mode="reduced")
                        _, _, vt = np.linalg.svd(basis.T @ matrix, full_matrices=False)
                    else:
                        _, _, vt = np.linalg.svd(matrix, full_matrices=False)
                    projection = vt[:dimensions].T.copy().astype(np.float32)
                else:
                    neural = self._neural_model()
                    dimensions = neural.get_sentence_embedding_dimension()
                    vocabulary = {}
                    idf = np.array([], dtype=np.float32)
                    projection = np.array([], dtype=np.float32)
                model = dict(
                    backend=backend,
                    model=model_name,
                    generation=generation,
                    corpus_hash=corpus_hash,
                    vocabulary=json.dumps(vocabulary),
                    idf=idf.astype("<f4").tobytes(),
                    projection=projection.astype("<f4").tobytes(),
                    dimensions=dimensions,
                    features=len(vocabulary),
                    trained_documents=len(samples),
                    updated_at=now(),
                )
                conn.execute("DELETE FROM embeddings_metadata")
                conn.execute("DELETE FROM embedding_models")
                conn.execute(
                    "INSERT INTO embedding_models(id,"
                    + ",".join(model)
                    + ") VALUES(1,"
                    + ",".join("?" for _ in model)
                    + ")",
                    tuple(model.values()),
                )
            elif backend == "lsa":
                vocabulary = json.loads(model["vocabulary"])
                idf = np.frombuffer(model["idf"], dtype="<f4")
                projection = np.frombuffer(model["projection"], dtype="<f4").reshape(
                    model["features"], model["dimensions"]
                )
            cursor = conn.execute(
                "SELECT c.id,c.body,c.content_hash FROM knowledge_chunks c LEFT JOIN embeddings_metadata e ON e.chunk_id=c.id WHERE e.id IS NULL OR e.content_hash<>c.content_hash OR e.generation<>? ORDER BY c.id",
                (model["generation"],),
            )
            while batch := cursor.fetchmany(self.settings.embedding_batch_size):
                texts = [row["body"] for row in batch]
                if backend == "lsa":
                    vectors = normalize(self._matrix(texts, vocabulary, idf) @ projection)
                else:
                    vectors = np.asarray(
                        self._neural_model().encode(
                            texts,
                            batch_size=self.settings.embedding_batch_size,
                            normalize_embeddings=True,
                            show_progress_bar=False,
                        ),
                        dtype=np.float32,
                    )
                for row, vector in zip(batch, vectors, strict=True):
                    conn.execute(
                        "INSERT INTO embeddings_metadata(chunk_id,model,content_hash,dimensions,vector,generation) VALUES(?,?,?,?,?,?) ON CONFLICT(chunk_id) DO UPDATE SET model=excluded.model,content_hash=excluded.content_hash,dimensions=excluded.dimensions,vector=excluded.vector,generation=excluded.generation",
                        (
                            row["id"],
                            model_name,
                            row["content_hash"],
                            len(vector),
                            vector.astype("<f4").tobytes(),
                            model["generation"],
                        ),
                    )
                    created += 1
        return {**self.status(), "vectors_created": created, "retrained": needs_train}

    def query(
        self, query: str, limit: int = 20, repository_id: int | None = None
    ) -> list[tuple[int, float]]:
        if self.settings.embedding_backend == "disabled":
            return []
        models = self.db.rows("SELECT * FROM embedding_models WHERE id=1")
        if not models:
            return []
        model = models[0]
        if model["backend"] != self.settings.embedding_backend:
            return []
        if model["backend"] == "lsa":
            vocabulary = json.loads(model["vocabulary"])
            idf = np.frombuffer(model["idf"], dtype="<f4")
            projection = np.frombuffer(model["projection"], dtype="<f4").reshape(
                model["features"], model["dimensions"]
            )
            vector = normalize(self._matrix([query], vocabulary, idf) @ projection)[0]
        else:
            vector = np.asarray(
                self._neural_model().encode(
                    [query], normalize_embeddings=True, show_progress_bar=False
                ),
                dtype=np.float32,
            )[0]
        if not np.any(vector):
            return []
        # Keep only top k; stream vectors rather than materializing a repository.
        import heapq

        best = []
        with self.db.connect() as conn:
            sql = "SELECT e.chunk_id,e.vector FROM embeddings_metadata e JOIN knowledge_chunks c ON c.id=e.chunk_id JOIN knowledge_documents d ON d.id=c.document_id WHERE e.generation=? AND e.content_hash=c.content_hash"
            args = [model["generation"]]
            if repository_id is not None:
                sql += " AND d.repository_id=?"
                args.append(repository_id)
            for row in conn.execute(sql, args):
                score = float(np.dot(vector, np.frombuffer(row["vector"], dtype="<f4")))
                item = (score, row["chunk_id"])
                if score <= 0:
                    continue
                if len(best) < limit:
                    heapq.heappush(best, item)
                elif item > best[0]:
                    heapq.heapreplace(best, item)
        return [(chunk, score) for score, chunk in sorted(best, reverse=True)]
