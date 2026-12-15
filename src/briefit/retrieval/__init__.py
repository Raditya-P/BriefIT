"""Offline hybrid retrieval engine (SQLite FTS5 BM25 + word/char TF-IDF + RRF)."""

from briefit.retrieval.hybrid import (
    HybridRetriever,
    RetrievedCandidate,
    extract_content_tokens,
    sanitize_fts5_query,
)

__all__ = [
    "HybridRetriever",
    "RetrievedCandidate",
    "extract_content_tokens",
    "sanitize_fts5_query",
]
