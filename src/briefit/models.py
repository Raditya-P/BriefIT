"""Shared Pydantic v2 domain models for BriefIT."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

TrustLevel = Literal["TRUSTED_CONTENT", "UNTRUSTED_TAINTED"]
AnswerStatus = Literal["VERIFIED_ANSWER", "ABSTAIN_INSUFFICIENT_EVIDENCE"]


class QuarantinedSpan(BaseModel):
    doc_id: str
    filename: str
    page_num: int
    reason: str
    excerpt: str = Field(max_length=240)
    rule_id: str


class PassageRecord(BaseModel):
    passage_id: str
    doc_id: str
    filename: str
    page_num: int
    paragraph_idx: int
    char_start: int
    char_end: int
    text: str
    trust_level: TrustLevel = "TRUSTED_CONTENT"


class IngestedDocument(BaseModel):
    doc_id: str
    filename: str
    source_path: str
    sha256: str
    file_type: Literal["pdf", "md", "txt"]
    page_count: int
    passage_count: int
    quarantined_count: int
    has_pdf_js: bool = False
    ingested_at: str
    quarantined_spans: list[QuarantinedSpan] = Field(default_factory=list)


class ScoreBreakdown(BaseModel):
    bm25_norm: float
    tfidf_word: float
    tfidf_char: float
    rrf_score: float
    term_coverage: float
    exact_phrase_hit: float
    raw_margin: float
    calibrated_confidence: float
    top_matching_terms: list[str] = Field(default_factory=list)


class VerifiedCitation(BaseModel):
    passage_id: str
    doc_id: str
    filename: str
    page_num: int
    char_start: int
    char_end: int
    quote: str
    verbatim_verified: bool
    scores: ScoreBreakdown


class QueryResult(BaseModel):
    query: str
    status: AnswerStatus
    calibrated_confidence: float
    abstain_threshold: float
    summary: str
    abstention_reason: str | None = None
    citations: list[VerifiedCitation] = Field(default_factory=list)
    near_miss_citations: list[VerifiedCitation] = Field(default_factory=list)
    synthesis_mode: Literal["extractive", "ollama"] = "extractive"
    latency_ms: float


class AuditEvent(BaseModel):
    seq: int
    timestamp: str
    event_type: str
    actor: str
    payload: dict
    prev_hash: str
    entry_hash: str


class AuditVerifyResult(BaseModel):
    valid: bool
    checked_entries: int
    first_corrupted_seq: int | None = None
    error: str | None = None


class EvalMetrics(BaseModel):
    corpus_docs: int
    corpus_passages: int
    total_queries: int
    answerable_queries: int
    unanswerable_queries: int
    adversarial_queries: int
    mrr_at_5: float
    recall_at_5: float
    abstention_precision: float
    abstention_recall: float
    abstention_f1: float
    ece_before_calibration: float
    ece_after_calibration: float
    verbatim_citation_rate: float
    injection_quarantine_rate: float
    adversarial_leak_count: int
    latency_p50_ms: float
    latency_p95_ms: float
    passed_all_gates: bool
    gate_failures: list[str] = Field(default_factory=list)
