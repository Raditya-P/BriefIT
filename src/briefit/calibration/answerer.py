"""Verified Q&A answering engine with strict verbatim citation checks and abstention gate."""

from __future__ import annotations

import re
import time
from collections import OrderedDict
from pathlib import Path
from typing import Literal
from urllib.parse import urlparse

import httpx

from briefit.calibration.calibrator import ConfidenceCalibrator
from briefit.config import Settings
from briefit.models import QueryResult, ScoreBreakdown, VerifiedCitation
from briefit.retrieval.hybrid import (
    HybridRetriever,
    RetrievedCandidate,
    extract_content_tokens,
    tokenize_alnum,
)
from briefit.storage import db_session

MIN_TERM_COVERAGE = 0.22
LOCAL_OLLAMA_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})
_RETRIEVER_CACHE_MAX = 16
_RETRIEVER_CACHE: OrderedDict[Path, HybridRetriever] = OrderedDict()

_SENTENCE_SPLIT_RE = re.compile(r"(?:(?<=[.!?])\s+|\n{2,})")
_NUMERIC_TOKEN_RE = re.compile(r"\b\d+(?:[.,x-]\d+)*\b")


def _get_retriever(db_path: Path) -> HybridRetriever:
    key = Path(db_path).resolve()
    cached = _RETRIEVER_CACHE.get(key)
    if cached is not None:
        _RETRIEVER_CACHE.move_to_end(key)
        return cached
    retriever = HybridRetriever(key)
    _RETRIEVER_CACHE[key] = retriever
    if len(_RETRIEVER_CACHE) > _RETRIEVER_CACHE_MAX:
        _RETRIEVER_CACHE.popitem(last=False)
    return retriever


def validate_local_ollama_url(url: str) -> str:
    """Enforce strictly local loopback Ollama endpoints to prevent accidental cloud egress."""
    parsed = urlparse(url.strip())
    if parsed.scheme not in ("http", "https"):
        raise ValueError(
            f"Unsupported Ollama URL scheme '{parsed.scheme}'. Only local http/https is allowed."
        )
    host = (parsed.hostname or "").lower()
    if host not in LOCAL_OLLAMA_HOSTS:
        raise ValueError(
            f"Refusing non-local Ollama host '{host}'. BriefIT enforces zero cloud egress "
            f"(allowed hosts: {sorted(LOCAL_OLLAMA_HOSTS)})."
        )
    return url.strip().rstrip("/")


def _load_raw_pages(
    db_path: Path, keys: set[tuple[str, int]]
) -> dict[tuple[str, int], str]:
    if not keys:
        return {}
    result: dict[tuple[str, int], str] = {}
    with db_session(db_path) as conn:
        for doc_id, page_num in keys:
            row = conn.execute(
                "SELECT raw_text FROM pages WHERE doc_id = ? AND page_num = ?",
                (doc_id, page_num),
            ).fetchone()
            if row is not None:
                result[(doc_id, page_num)] = str(row["raw_text"])
    return result


def _build_verified_citations(
    db_path: Path,
    scored: list[tuple[RetrievedCandidate, ScoreBreakdown, float]],
) -> list[VerifiedCitation]:
    page_keys = {(cand.passage.doc_id, cand.passage.page_num) for cand, _, _ in scored}
    raw_pages = _load_raw_pages(db_path, page_keys)

    verified: list[VerifiedCitation] = []
    for cand, breakdown, _ in scored:
        p = cand.passage
        raw_page = raw_pages.get((p.doc_id, p.page_num))
        if raw_page is None:
            continue
        quote = p.text
        # Strict verbatim verification against canonical raw extracted page text.
        in_page = quote in raw_page
        exact_slice = (
            0 <= p.char_start < p.char_end <= len(raw_page)
            and raw_page[p.char_start : p.char_end] == quote
        )
        if not (in_page and exact_slice):
            continue

        verified.append(
            VerifiedCitation(
                passage_id=p.passage_id,
                doc_id=p.doc_id,
                filename=p.filename,
                page_num=p.page_num,
                char_start=p.char_start,
                char_end=p.char_end,
                quote=quote,
                verbatim_verified=True,
                scores=breakdown,
            )
        )
    return verified


def _select_best_sentences(quote: str, query_terms: set[str], max_sentences: int = 2) -> str:
    raw_units = [s.strip() for s in _SENTENCE_SPLIT_RE.split(quote.strip()) if s.strip()]
    # Prefer substantive body sentences over bare Markdown headings when both exist
    body_units = [u for u in raw_units if not u.startswith("#")]
    sentences = body_units if body_units else raw_units
    if len(sentences) <= max_sentences:
        return " ".join(" ".join(s.split()) for s in sentences)

    scored: list[tuple[float, int, str]] = []
    for idx, sent in enumerate(sentences):
        s_tokens = set(tokenize_alnum(sent))
        overlap = len(query_terms & s_tokens) / max(1, len(query_terms))
        # Slight preference for complete prose sentences over short title-only lines
        is_prose = 1.0 if (len(sent) >= 60 or sent.endswith((".", "!", "?"))) else 0.0
        scored.append((overlap + 0.05 * is_prose, -idx, sent))
    scored.sort(reverse=True)
    chosen_indices = sorted(-neg_idx for _, neg_idx, _ in scored[:max_sentences])
    return " ".join(" ".join(sentences[i].split()) for i in chosen_indices)


def _build_extractive_summary(
    query: str,
    citations: list[VerifiedCitation],
    abstain_threshold: float,
) -> str:
    """Compose a concise grounded summary verbatim from top verified passages."""
    if not citations:
        return "Insufficient verified evidence in the trusted local corpus."

    query_terms = set(extract_content_tokens(query))
    parts: list[str] = []

    top = citations[0]
    top_excerpt = _select_best_sentences(top.quote, query_terms, max_sentences=2)
    parts.append(f"{top_excerpt} [{top.filename}, p.{top.page_num}]")

    if len(citations) > 1:
        second = citations[1]
        close_score = (
            second.scores.calibrated_confidence >= abstain_threshold
            and (top.scores.calibrated_confidence - second.scores.calibrated_confidence) <= 0.12
        )
        if close_score:
            sec_excerpt = _select_best_sentences(second.quote, query_terms, max_sentences=1)
            if sec_excerpt and sec_excerpt not in top_excerpt:
                parts.append(f"{sec_excerpt} [{second.filename}, p.{second.page_num}]")

    return " ".join(parts)


def _verify_ollama_grounding(generated: str, citations: list[VerifiedCitation]) -> bool:
    """Check sentence-level lexical overlap and numeric faithfulness against verified citations."""
    text = generated.strip()
    if not text:
        return False

    cited_blob = " ".join(c.quote for c in citations)
    cited_tokens = set(extract_content_tokens(cited_blob))
    cited_numbers = set(_NUMERIC_TOKEN_RE.findall(cited_blob.lower()))

    sentences = [s.strip() for s in _SENTENCE_SPLIT_RE.split(text) if s.strip()]
    if not sentences:
        return False

    for sent in sentences:
        s_tokens = set(extract_content_tokens(sent))
        if len(s_tokens) >= 3:
            overlap = len(s_tokens & cited_tokens) / len(s_tokens)
            if overlap < 0.35:
                return False
        s_numbers = set(_NUMERIC_TOKEN_RE.findall(sent.lower()))
        if s_numbers and not s_numbers.issubset(cited_numbers):
            return False
    return True


def _try_ollama_synthesis(
    query: str,
    citations: list[VerifiedCitation],
    settings: Settings,
) -> str | None:
    """Attempt strictly local Ollama synthesis with strict grounding verification."""
    base_url = validate_local_ollama_url(settings.ollama_url)
    context_lines = [
        f"[{idx}] ({c.filename}, p.{c.page_num}): {c.quote}"
        for idx, c in enumerate(citations[:3], start=1)
    ]
    prompt = (
        "Answer the user question using ONLY facts explicitly stated in the verified passages "
        "below. Keep the answer concise (1-3 sentences), reuse exact numbers and terms from "
        "the passages, and never invent external facts.\n\n"
        "Verified passages:\n"
        + "\n".join(context_lines)
        + f"\n\nQuestion: {query}\nAnswer:"
    )
    try:
        response = httpx.post(
            f"{base_url}/api/generate",
            json={
                "model": settings.ollama_model,
                "prompt": prompt,
                "stream": False,
                "options": {"temperature": 0.0},
            },
            timeout=15.0,
        )
        response.raise_for_status()
        payload = response.json()
        generated = str(payload.get("response", "")).strip()
    except (httpx.HTTPError, ValueError):
        return None

    if _verify_ollama_grounding(generated, citations):
        return generated
    return None


def answer_query(
    db_path: Path,
    query: str,
    settings: Settings,
    calibrator: ConfidenceCalibrator | None = None,
) -> QueryResult:
    """Execute offline hybrid search, calibrate confidence, verify quotes, and gate abstention."""
    t0 = time.perf_counter()
    active_calibrator = calibrator or ConfidenceCalibrator()

    requested_mode: Literal["extractive", "ollama"] = (
        "ollama" if settings.synthesis_mode == "ollama" else "extractive"
    )
    if requested_mode == "ollama":
        # Validate localhost-only invariant upfront so non-local URLs are always rejected.
        validate_local_ollama_url(settings.ollama_url)

    if not query or not query.strip():
        return QueryResult(
            query=query,
            status="ABSTAIN_INSUFFICIENT_EVIDENCE",
            calibrated_confidence=0.0,
            abstain_threshold=settings.abstain_threshold,
            summary="Abstained: query is empty or contains no searchable terms.",
            abstention_reason="Empty or whitespace-only query cannot be grounded in evidence.",
            citations=[],
            near_miss_citations=[],
            synthesis_mode="extractive",
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
        )

    cleaned_query = query.strip()[: settings.max_query_chars]
    retriever = _get_retriever(db_path)
    candidates = retriever.search(cleaned_query, top_k=settings.top_k)

    if not candidates:
        return QueryResult(
            query=cleaned_query,
            status="ABSTAIN_INSUFFICIENT_EVIDENCE",
            calibrated_confidence=0.0,
            abstain_threshold=settings.abstain_threshold,
            summary="Insufficient verified evidence in the trusted local corpus.",
            abstention_reason="No trusted passages matched the query terms.",
            citations=[],
            near_miss_citations=[],
            synthesis_mode="extractive",
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
        )

    scored = active_calibrator.score_candidates(candidates)
    verified = _build_verified_citations(db_path, scored)

    if not verified:
        return QueryResult(
            query=cleaned_query,
            status="ABSTAIN_INSUFFICIENT_EVIDENCE",
            calibrated_confidence=0.0,
            abstain_threshold=settings.abstain_threshold,
            summary="Insufficient verified evidence in the trusted local corpus.",
            abstention_reason="Candidate passages failed verbatim verification against raw pages.",
            citations=[],
            near_miss_citations=[],
            synthesis_mode="extractive",
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
        )

    top = verified[0]
    top_conf = top.scores.calibrated_confidence
    top_cov = top.scores.term_coverage
    has_lexical_evidence = top.scores.bm25_norm > 0.0 or top.scores.tfidf_word >= 0.08

    abstain_reasons: list[str] = []
    if top_conf < settings.abstain_threshold:
        abstain_reasons.append(
            f"calibrated confidence ({top_conf:.3f}) is below threshold "
            f"({settings.abstain_threshold:.2f})"
        )
    if top_cov < MIN_TERM_COVERAGE:
        abstain_reasons.append(
            f"query term coverage ({top_cov:.3f}) is below minimum ({MIN_TERM_COVERAGE:.2f})"
        )
    if not has_lexical_evidence:
        abstain_reasons.append("no lexical BM25 or word TF-IDF match found in trusted passages")

    if abstain_reasons:
        near_misses = [
            c
            for c in verified[:2]
            if c.scores.bm25_norm > 0.0 or c.scores.tfidf_word > 0.0 or c.scores.tfidf_char > 0.05
        ]
        return QueryResult(
            query=cleaned_query,
            status="ABSTAIN_INSUFFICIENT_EVIDENCE",
            calibrated_confidence=top_conf,
            abstain_threshold=settings.abstain_threshold,
            summary=(
                "Insufficient verified evidence in the trusted local corpus to answer "
                "reliably. Review near-miss passages or ingest relevant source documents."
            ),
            abstention_reason="Abstained because " + "; ".join(abstain_reasons) + ".",
            citations=[],
            near_miss_citations=near_misses,
            synthesis_mode="extractive",
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
        )

    citations = verified[: settings.top_k]
    final_mode: Literal["extractive", "ollama"] = "extractive"
    summary: str | None = None
    if requested_mode == "ollama":
        summary = _try_ollama_synthesis(cleaned_query, citations, settings)
        if summary is not None:
            final_mode = "ollama"

    if summary is None:
        summary = _build_extractive_summary(
            cleaned_query, citations, abstain_threshold=settings.abstain_threshold
        )

    return QueryResult(
        query=cleaned_query,
        status="VERIFIED_ANSWER",
        calibrated_confidence=top_conf,
        abstain_threshold=settings.abstain_threshold,
        summary=summary,
        abstention_reason=None,
        citations=citations,
        near_miss_citations=[],
        synthesis_mode=final_mode,
        latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
    )
