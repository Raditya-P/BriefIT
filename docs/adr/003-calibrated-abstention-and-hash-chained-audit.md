# ADR-003: Calibrated Confidence Abstention and SHA-256 Hash-Chained Audit Ledger

## Status

Accepted

## Context

Two silent failure modes undermine trust in document Q&A systems used for compliance, legal review, and security operations:

1. **Overconfident answers on unanswerable queries (OWASP LLM09):** Raw retrieval scores (BM25, TF-IDF cosine similarity, or Reciprocal Rank Fusion) are uncalibrated and domain-dependent. A system that always returns the top-ranked passage regardless of evidence sufficiency forces operators to distrust every answer—or worse, leads them to act on irrelevant excerpts presented with misleading raw percentages.
2. **Repudiation and silent audit-log tampering:** Standard application logs written as flat text files or plain database rows can be silently edited or deleted after an incident, leaving investigators unable to prove which documents were ingested, which indirect prompt injections were quarantined, which queries were answered vs. abstained, or whether a path-traversal or unauthorized MCP call occurred.

## Decision

BriefIT pairs **calibrated confidence abstention** with a **cryptographically hash-chained SQLite audit ledger**:

### 1. Calibrated Abstention Policy (`src/briefit/models.py`, `src/briefit/config.py`, `src/briefit/calibration/calibrator.py`)

- `ConfidenceCalibrator` combines six normalized retrieval signals (`bm25_norm`, `tfidf_word`, `tfidf_char`, `term_coverage`, `exact_phrase_hit`, and top-1-vs-top-2 `raw_margin`) into a linear logit and maps it via temperature-scaled sigmoid (`sigmoid(logit / T)`) to a `calibrated_confidence` probability in `[0, 1]` captured in `ScoreBreakdown`.
- Scalar temperature `T` is fit by minimizing regularized binary cross-entropy NLL via `scipy.optimize.minimize_scalar` (`fit_temperature`), and offline evaluation measures calibration honesty using leave-one-out out-of-fold probabilities (`cross_validated_temperature_probabilities`) with zero train/test leakage.
- Every query passes through a formal abstention threshold (`Settings.abstain_threshold = 0.55`, configurable via `BRIEFIT_ABSTAIN_THRESHOLD`):
  - When evidence meets the threshold and passes verbatim quote verification against stored page text (`pages.raw_text`), the system returns `status="VERIFIED_ANSWER"` with `VerifiedCitation` records.
  - Otherwise, the system explicitly returns `status="ABSTAIN_INSUFFICIENT_EVIDENCE"` with a clear `abstention_reason`, empty `citations`, and optional `near_miss_citations` clearly labeled as below threshold (`BriefITService.export_brief_markdown` in `src/briefit/service.py`).
- Calibration quality is quantified continuously via 10-bin Expected Calibration Error (`compute_ece` -> `ece_before_calibration`, `ece_after_calibration`) alongside `abstention_precision`, `abstention_recall`, and `abstention_f1` in `EvalMetrics` (`src/briefit/models.py`), gated in CI on the deterministic 28-query corpus (`16` answerable, `8` unanswerable, `4` adversarial probes in `scripts/build_eval_corpus.py`).

### 2. Append-Only SHA-256 Hash-Chained Audit Ledger (`src/briefit/audit/ledger.py`, `src/briefit/storage.py`)

- Every security-relevant action is appended to the `audit_log` table inside SQLite WAL storage:
  - `document_ingested` and `injection_quarantined` (`src/briefit/service.py`)
  - `path_traversal_blocked` (`src/briefit/service.py`)
  - `query_answered` and `query_abstained` (`src/briefit/service.py`)
  - `mcp_tool_called` and `mcp_tool_rejected` (`src/briefit/web/mcp.py`)
- `canonical_json()` deterministically serializes every event payload (`sort_keys=True, separators=(",", ":"), ensure_ascii=False`).
- `compute_entry_hash()` binds every immutable column into a SHA-256 digest:
  `SHA-256(f"{seq}|{timestamp}|{event_type}|{actor}|{payload_json}|{prev_hash}")`, anchored to `GENESIS_HASH = "0" * 64` at sequence `1`.
- `append_event()` uses an explicit SQLite `BEGIN IMMEDIATE` write transaction and checks both `audit_log` and `sqlite_sequence` to serialize concurrent writers and prevent hash-chain forks.
- `verify_chain()` walks the entire ledger in ascending `seq` order, recomputing every `entry_hash` and checking `prev_hash` linkage from genesis, exposed through `GET /api/audit/verify` and `briefit verify-audit`. Any single-byte SQL update, row deletion, or payload mutation returns `AuditVerifyResult(valid=False, first_corrupted_seq=...)`.

## Consequences

### Positive

- **Explicit uncertainty boundaries:** Out-of-scope queries and adversarial probes fail safely with `ABSTAIN_INSUFFICIENT_EVIDENCE` rather than hallucinating or surfacing weak lexical matches as verified facts.
- **Measurable calibration:** Tracking `ece_before_calibration` vs. `ece_after_calibration` in CI turns confidence calibration into an auditable engineering metric rather than an arbitrary heuristic.
- **Tamper-evident local forensics:** Any post-hoc modification to `audit_log` in `briefit.db` is detected deterministically with the exact `first_corrupted_seq`, supporting incident reconstruction and regulatory auditability (e.g., BSSN incident reporting and internal compliance review).

### Negative and Trade-offs

- **Local-only cryptographic trust root:** Because the hash chain is unkeyed SHA-256 stored inside the same local SQLite database, an attacker with full filesystem write access to `briefit.db` could theoretically rewrite the entire chain from genesis unless operators periodically snapshot or export the latest `entry_hash` externally (e.g., into an external WORM log or signed checkpoint).
- **Threshold sensitivity:** Raising `BRIEFIT_ABSTAIN_THRESHOLD` decreases false-positive answers at the cost of abstaining on more borderline answerable queries; lowering it has the inverse trade-off. Operators tuning the threshold for a new corpus should re-evaluate precision/recall/ECE against labeled queries.
- **Linear verification cost:** `verify_chain()` performs an `O(N)` full scan over `audit_log`. For typical local vaults (thousands to tens of thousands of entries), SQLite + SHA-256 completes in milliseconds; multi-million-row deployments would need periodic log rotation with anchored checkpoints.
