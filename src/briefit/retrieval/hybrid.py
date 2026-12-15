"""100% offline hybrid retriever: SQLite FTS5 BM25 + scikit-learn word & char_wb TF-IDF + RRF."""

from __future__ import annotations

import re
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer

from briefit.models import PassageRecord
from briefit.storage import db_session

RRF_K = 20
CHAR_SIM_FLOOR = 0.03

_TOKEN_RE = re.compile(r"[0-9A-Za-z\u00C0-\u024F_]+")
_RAW_TECH_CHUNK_RE = re.compile(r"[0-9A-Za-z._-]{3,}")
_WORD_REGEX = r"(?u)\b[0-9A-Za-z\u00C0-\u024F_]+\b"

# Compact bilingual English + Indonesian functional/interrogative stop words.
STOP_WORDS: frozenset[str] = frozenset(
    {
        # English
        "a",
        "about",
        "above",
        "after",
        "all",
        "also",
        "an",
        "and",
        "any",
        "are",
        "as",
        "at",
        "be",
        "been",
        "being",
        "between",
        "both",
        "but",
        "by",
        "can",
        "could",
        "did",
        "do",
        "does",
        "doing",
        "done",
        "each",
        "for",
        "from",
        "had",
        "has",
        "have",
        "having",
        "how",
        "i",
        "if",
        "in",
        "inside",
        "into",
        "is",
        "it",
        "its",
        "may",
        "might",
        "more",
        "most",
        "must",
        "no",
        "nor",
        "not",
        "of",
        "on",
        "only",
        "or",
        "other",
        "our",
        "out",
        "over",
        "own",
        "per",
        "same",
        "say",
        "says",
        "should",
        "so",
        "some",
        "such",
        "than",
        "that",
        "the",
        "their",
        "them",
        "then",
        "there",
        "these",
        "they",
        "this",
        "those",
        "through",
        "to",
        "too",
        "under",
        "up",
        "very",
        "via",
        "was",
        "we",
        "were",
        "what",
        "when",
        "where",
        "which",
        "while",
        "who",
        "whom",
        "why",
        "will",
        "with",
        "would",
        "you",
        "your",
        # Indonesian
        "ada",
        "adalah",
        "agar",
        "akan",
        "antara",
        "apa",
        "apabila",
        "apakah",
        "atau",
        "bagaimana",
        "bagi",
        "bahwa",
        "berapa",
        "berdasarkan",
        "bila",
        "bisa",
        "bukan",
        "bulan",
        "cara",
        "dalam",
        "dan",
        "dapat",
        "dari",
        "dengan",
        "di",
        "dimana",
        "guna",
        "hanya",
        "hari",
        "harus",
        "hingga",
        "ini",
        "itu",
        "jadi",
        "jika",
        "juga",
        "kapan",
        "karena",
        "ke",
        "kenapa",
        "kepada",
        "lagi",
        "lain",
        "lama",
        "lebih",
        "maka",
        "masih",
        "maupun",
        "melalui",
        "mengapa",
        "menurut",
        "namun",
        "nomor",
        "oleh",
        "pada",
        "paling",
        "para",
        "saja",
        "sampai",
        "sangat",
        "sebagai",
        "sebelum",
        "seberapa",
        "secara",
        "sedang",
        "sehingga",
        "sejak",
        "semua",
        "seperti",
        "sering",
        "serta",
        "setelah",
        "setiap",
        "siapa",
        "suatu",
        "sudah",
        "tahun",
        "telah",
        "tentang",
        "terhadap",
        "tersebut",
        "tetapi",
        "untuk",
        "yang",
    }
)

_ID_PREFIXES: tuple[str, ...] = (
    "meng",
    "meny",
    "mem",
    "men",
    "peng",
    "peny",
    "pem",
    "pen",
    "ber",
    "ter",
    "me",
    "pe",
    "di",
    "ke",
)
_ID_SUFFIXES: tuple[str, ...] = ("kan", "nya", "an", "i")


@dataclass(frozen=True)
class RetrievedCandidate:
    """Single passage candidate scored across lexical, word/char TF-IDF, and RRF signals."""

    passage: PassageRecord
    bm25_raw: float
    bm25_norm: float
    tfidf_word: float
    tfidf_char: float
    rrf_score: float
    term_coverage: float
    exact_phrase_hit: float
    top_matching_terms: list[str]


def tokenize_alnum(text: str) -> list[str]:
    return [m.group(0).lower() for m in _TOKEN_RE.finditer(text)]


def extract_content_tokens(text: str) -> list[str]:
    """Return meaningful non-stopword tokens while preserving digits and technical IDs."""
    raw = tokenize_alnum(text)
    content = [t for t in raw if t not in STOP_WORDS and (len(t) >= 2 or t.isdigit())]
    if content:
        return content
    return [t for t in raw if len(t) >= 2 or t.isdigit()]


def light_stem(token: str) -> str:
    """Deterministic zero-dependency light morphological stemmer for Indonesian & English."""
    if len(token) < 5 or token.isdigit():
        return token

    # English inflections
    if token.endswith("ies") and len(token) >= 6:
        return token[:-3] + "y"
    if token.endswith("ing") and len(token) >= 7:
        return token[:-3]
    if token.endswith("ed") and len(token) >= 6:
        return token[:-2]
    if token.endswith("es") and len(token) >= 6:
        return token[:-2]
    if token.endswith("s") and not token.endswith("ss") and len(token) >= 5:
        return token[:-1]

    # Indonesian affixes (prefix + optional suffix)
    root = token
    for pref in _ID_PREFIXES:
        if root.startswith(pref) and len(root) - len(pref) >= 4:
            root = root[len(pref) :]
            break
    for suff in _ID_SUFFIXES:
        if root.endswith(suff) and len(root) - len(suff) >= 4:
            root = root[: -len(suff)]
            break
    return root


def sanitize_fts5_query(query: str) -> str:
    """Convert arbitrary user text into a safe SQLite FTS5 OR query immune to syntax crashes."""
    tokens = extract_content_tokens(query)
    if not tokens:
        tokens = tokenize_alnum(query)
    seen: set[str] = set()
    quoted: list[str] = []
    for tok in tokens:
        safe = tok.replace('"', "")
        if not safe or safe in seen:
            continue
        seen.add(safe)
        quoted.append(f'"{safe}"')
    return " OR ".join(quoted)


def _compute_term_coverage_and_matches(
    query_terms: list[str], passage_text: str
) -> tuple[float, list[str]]:
    if not query_terms:
        return 0.0, []

    unique_q_terms = list(dict.fromkeys(query_terms))
    p_tokens = set(tokenize_alnum(passage_text))
    p_stems = {light_stem(t) for t in p_tokens}

    matched: list[str] = []
    for q_tok in unique_q_terms:
        if q_tok in p_tokens:
            matched.append(q_tok)
            continue
        if len(q_tok) >= 5 and not q_tok.isdigit():
            q_stem = light_stem(q_tok)
            if q_stem in p_stems or any(
                (q_tok in p_tok or p_tok in q_tok)
                for p_tok in p_tokens
                if len(p_tok) >= 5 and not p_tok.isdigit()
            ):
                matched.append(q_tok)

    coverage = len(matched) / len(unique_q_terms)
    # Surface most informative (longer/technical) matched terms first
    top_terms = sorted(matched, key=lambda t: (-len(t), t))[:8]
    return float(coverage), top_terms


def _compute_exact_phrase_hit(query: str, query_terms: list[str], passage_text: str) -> float:
    norm_passage = " ".join(tokenize_alnum(passage_text))
    if not norm_passage:
        return 0.0
    padded_passage = f" {norm_passage} "

    # Collect consecutive content-word bigrams from the query sequence
    raw_tokens = tokenize_alnum(query)
    bigrams: list[str] = []
    for i in range(len(raw_tokens) - 1):
        a, b = raw_tokens[i], raw_tokens[i + 1]
        if a not in STOP_WORDS and b not in STOP_WORDS and (len(a) >= 2 or a.isdigit()):
            pair = f"{a} {b}"
            if pair not in bigrams:
                bigrams.append(pair)

    # Also check distinctive technical identifiers (e.g. "1x24", "800-218", "llm01", "8.0.2")
    tech_hits = 0
    tech_ids = [
        m.group(0).lower().strip("._-")
        for m in _RAW_TECH_CHUNK_RE.finditer(query)
        if any(ch.isdigit() for ch in m.group(0))
        and any(ch.isalpha() or ch in "-." for ch in m.group(0))
    ]
    lower_passage = passage_text.lower()
    for tid in dict.fromkeys(t for t in tech_ids if len(t) >= 3):
        if tid in lower_passage:
            tech_hits += 1

    if bigrams:
        bigram_hits = sum(1 for bg in bigrams if f" {bg} " in padded_passage)
        denom = max(1, min(3, len(bigrams)))
        score = (bigram_hits + 0.5 * tech_hits) / denom
        return float(min(1.0, score))

    if tech_hits > 0:
        return 1.0

    # Single-word or very short query fallback
    if query_terms:
        norm_q = " ".join(query_terms)
        return 1.0 if f" {norm_q} " in padded_passage else 0.0
    return 0.0


class HybridRetriever:
    """Offline hybrid retriever combining FTS5 BM25, word TF-IDF, char_wb TF-IDF, and RRF."""

    def __init__(self, db_path: Path, rrf_k: int = RRF_K) -> None:
        self.db_path = Path(db_path)
        self.rrf_k = rrf_k
        self._signature: tuple[int, str] | None = None
        self._passages: list[PassageRecord] = []
        self._id_to_idx: dict[str, int] = {}
        self._word_vectorizer: TfidfVectorizer | None = None
        self._word_matrix: Any = None
        self._char_vectorizer: TfidfVectorizer | None = None
        self._char_matrix: Any = None

    def _ensure_index_with_conn(self, conn: sqlite3.Connection) -> None:
        row = conn.execute(
            """
            SELECT COUNT(*) AS cnt,
                   COALESCE(MAX(passage_id), '') AS max_pid
            FROM passages
            WHERE trust_level = 'TRUSTED_CONTENT'
            """
        ).fetchone()
        doc_row = conn.execute(
            "SELECT COUNT(*) AS dcnt, COALESCE(MAX(ingested_at), '') AS max_ts FROM documents"
        ).fetchone()
        cnt = int(row["cnt"]) if row else 0
        max_pid = str(row["max_pid"]) if row else ""
        dcnt = int(doc_row["dcnt"]) if doc_row else 0
        max_ts = str(doc_row["max_ts"]) if doc_row else ""
        sig = (cnt, f"{max_pid}|{dcnt}|{max_ts}")
        if sig == self._signature:
            return

        rows = conn.execute(
            """
            SELECT passage_id, doc_id, filename, page_num, paragraph_idx,
                   char_start, char_end, text, trust_level
            FROM passages
            WHERE trust_level = 'TRUSTED_CONTENT'
            ORDER BY doc_id ASC, page_num ASC, paragraph_idx ASC
            """
        ).fetchall()

        self._passages = [
            PassageRecord(
                passage_id=str(r["passage_id"]),
                doc_id=str(r["doc_id"]),
                filename=str(r["filename"]),
                page_num=int(r["page_num"]),
                paragraph_idx=int(r["paragraph_idx"]),
                char_start=int(r["char_start"]),
                char_end=int(r["char_end"]),
                text=str(r["text"]),
                trust_level="TRUSTED_CONTENT",
            )
            for r in rows
        ]
        self._id_to_idx = {p.passage_id: idx for idx, p in enumerate(self._passages)}
        self._signature = sig

        if not self._passages:
            self._word_vectorizer = None
            self._word_matrix = None
            self._char_vectorizer = None
            self._char_matrix = None
            return

        corpus_texts = [p.text for p in self._passages]

        self._word_vectorizer = TfidfVectorizer(
            lowercase=True,
            ngram_range=(1, 2),
            sublinear_tf=True,
            stop_words=sorted(STOP_WORDS),
            token_pattern=_WORD_REGEX,
        )
        try:
            self._word_matrix = self._word_vectorizer.fit_transform(corpus_texts)
        except ValueError:
            self._word_vectorizer = None
            self._word_matrix = None

        self._char_vectorizer = TfidfVectorizer(
            analyzer="char_wb",
            lowercase=True,
            ngram_range=(3, 5),
            sublinear_tf=True,
        )
        try:
            self._char_matrix = self._char_vectorizer.fit_transform(corpus_texts)
        except ValueError:
            self._char_vectorizer = None
            self._char_matrix = None

    def _query_bm25_with_conn(
        self, conn: sqlite3.Connection, fts_query: str, limit: int
    ) -> dict[str, float]:
        if not fts_query:
            return {}
        try:
            rows = conn.execute(
                """
                SELECT p.passage_id,
                       bm25(passages_fts, 0.0, 0.0, 0.2, 1.0) AS bm25_score
                FROM passages_fts
                INNER JOIN passages p ON p.passage_id = passages_fts.passage_id
                WHERE passages_fts MATCH ?
                  AND p.trust_level = 'TRUSTED_CONTENT'
                ORDER BY bm25_score ASC
                LIMIT ?
                """,
                (fts_query, limit),
            ).fetchall()
        except sqlite3.OperationalError:
            return {}

        n_passages = len(self._passages)
        scores: dict[str, float] = {}
        for row in rows:
            pid = str(row["passage_id"])
            # SQLite FTS5 bm25() returns negative values where more negative = stronger match.
            raw = max(0.0, -float(row["bm25_score"]))
            # On tiny 1-3 passage DBs, FTS5 IDF approaches 0 even on exact hits; preserve signal.
            if raw < 1e-4 and n_passages <= 3:
                raw = 3.0
            scores[pid] = raw
        return scores

    def search(self, query: str, top_k: int = 5) -> list[RetrievedCandidate]:
        """Search strictly ``TRUSTED_CONTENT`` passages and return RRF-fused top-k candidates."""
        if not query or not query.strip() or not self.db_path.is_file():
            return []

        query_terms = extract_content_tokens(query)
        fts_query = sanitize_fts5_query(query)
        if not fts_query and not query_terms:
            return []

        # Single DB session checks index freshness and runs FTS5 BM25 atomically.
        try:
            with db_session(self.db_path) as conn:
                self._ensure_index_with_conn(conn)
                n = len(self._passages)
                if n == 0:
                    return []
                bm25_map = self._query_bm25_with_conn(
                    conn, fts_query, limit=min(n, max(top_k * 8, 50))
                )
        except sqlite3.OperationalError:
            return []

        # 2. Local word (1, 2)-gram TF-IDF cosine similarity
        word_scores = np.zeros(n, dtype=np.float64)
        if self._word_vectorizer is not None and self._word_matrix is not None:
            q_word = self._word_vectorizer.transform([query])
            if q_word.nnz > 0:
                word_scores = np.asarray((q_word @ self._word_matrix.T).toarray()).ravel()

        # 3. Local char_wb (3, 5)-gram TF-IDF cosine similarity (over content tokens to avoid
        # stop-word noise while preserving Indonesian morphology & technical IDs)
        char_scores = np.zeros(n, dtype=np.float64)
        char_query_text = " ".join(query_terms) if query_terms else query
        if self._char_vectorizer is not None and self._char_matrix is not None:
            q_char = self._char_vectorizer.transform([char_query_text])
            if q_char.nnz > 0:
                char_scores = np.asarray((q_char @ self._char_matrix.T).toarray()).ravel()

        # Build 1-indexed rankings for RRF (excluding non-matching zero entries)
        bm25_ranked = sorted(
            ((pid, sc) for pid, sc in bm25_map.items() if sc > 0.0 and pid in self._id_to_idx),
            key=lambda x: (-x[1], x[0]),
        )
        bm25_ranks = {pid: rank for rank, (pid, _) in enumerate(bm25_ranked, start=1)}

        word_indices = [
            idx for idx in np.argsort(-word_scores, kind="mergesort") if word_scores[idx] > 0.0
        ]
        word_ranks = {
            self._passages[idx].passage_id: rank
            for rank, idx in enumerate(word_indices, start=1)
        }

        char_indices = [
            idx
            for idx in np.argsort(-char_scores, kind="mergesort")
            if char_scores[idx] >= CHAR_SIM_FLOOR
        ]
        char_ranks = {
            self._passages[idx].passage_id: rank
            for rank, idx in enumerate(char_indices, start=1)
        }

        candidate_ids = set(bm25_ranks) | set(word_ranks) | set(char_ranks)
        if not candidate_ids:
            return []

        bm25_scale = 3.5 + 0.75 * max(1, len(query_terms))
        candidates: list[RetrievedCandidate] = []
        for pid in candidate_ids:
            idx = self._id_to_idx[pid]
            passage = self._passages[idx]
            bm25_raw = bm25_map.get(pid, 0.0)
            bm25_norm = float(bm25_raw / (bm25_raw + bm25_scale)) if bm25_raw > 0.0 else 0.0
            w_sim = float(np.clip(word_scores[idx], 0.0, 1.0))
            c_sim = float(np.clip(char_scores[idx], 0.0, 1.0))

            rrf = 0.0
            if pid in bm25_ranks:
                rrf += 1.0 / (self.rrf_k + bm25_ranks[pid])
            if pid in word_ranks:
                rrf += 1.0 / (self.rrf_k + word_ranks[pid])
            if pid in char_ranks:
                rrf += 1.0 / (self.rrf_k + char_ranks[pid])

            coverage, top_terms = _compute_term_coverage_and_matches(query_terms, passage.text)
            phrase_hit = _compute_exact_phrase_hit(query, query_terms, passage.text)

            candidates.append(
                RetrievedCandidate(
                    passage=passage,
                    bm25_raw=bm25_raw,
                    bm25_norm=bm25_norm,
                    tfidf_word=w_sim,
                    tfidf_char=c_sim,
                    rrf_score=float(rrf),
                    term_coverage=coverage,
                    exact_phrase_hit=phrase_hit,
                    top_matching_terms=top_terms,
                )
            )

        # Deterministic sort: RRF primary, then lexical/coverage evidence strength, then passage_id.
        candidates.sort(
            key=lambda c: (
                -round(c.rrf_score, 8),
                -(c.tfidf_word + c.bm25_norm + 0.5 * c.term_coverage),
                -c.tfidf_char,
                c.passage.passage_id,
            )
        )
        return candidates[: max(1, top_k)]
