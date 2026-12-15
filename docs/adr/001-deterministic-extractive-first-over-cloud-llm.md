# ADR-001: Deterministic Extractive-First Architecture Over Cloud LLMs

## Status

Accepted

## Context

BriefIT is designed for confidential document search and verified question answering in regulated, privacy-sensitive, and air-gapped environments—such as Critical Information Infrastructure (IIV) operators subject to Perpres 82/2022 and Perban BSSN 1/2024, personal data controllers subject to UU PDP 27/2022, and internal compliance or engineering teams handling non-public PDFs and runbooks.

Conventional Retrieval-Augmented Generation (RAG) stacks rely on hosted cloud LLM APIs and remote embedding endpoints. That model creates four concrete operational failures in sovereign and air-gapped deployments:

1. **Data egress and sovereignty risk:** Transmitting raw document chunks or user queries to external APIs violates zero-egress network policies and expands the third-party data-processing boundary.
2. **Hallucination and unverified paraphrasing (OWASP LLM09):** Generative models can fabricate numbers, dates, statutory deadlines (e.g., confusing `1x24 jam` under Perban BSSN 1/2024 with `3x24 jam` under UU PDP Pasal 46), or attribute claims to the wrong page while presenting fluent, authoritative prose.
3. **Non-reproducibility and CI fragility:** External API behavior drifts across model updates, requires secret API keys, and cannot be executed inside `--network none` verification environments.
4. **Heavyweight local GPU footprint:** Requiring multi-gigabyte neural weights on startup precludes execution inside constrained CPU-only containers (`--memory=512m --cpus=1`).

## Decision

BriefIT adopts a **deterministic, extractive-first offline architecture** as its default runtime mode (`BRIEFIT_SYNTHESIS_MODE=extractive` in `src/briefit/config.py`):

- **Zero cloud SDKs and zero runtime downloads:** Runtime dependencies in `pyproject.toml` are strictly local libraries (`pymupdf`, `numpy`, `scipy`, `scikit-learn`, `starlette`, `uvicorn`, `pydantic`, `python-multipart`, `httpx`). No external model registries or hosted inference APIs are queried at startup or runtime.
- **Hybrid lexical and character-gram retrieval in SQLite + scikit-learn:** Documents are indexed locally in SQLite WAL mode (`src/briefit/storage.py`) using FTS5 (`passages_fts` with `tokenize='unicode61 remove_diacritics 2'`) combined with word-level and character-level TF-IDF, Reciprocal Rank Fusion (RRF), query term coverage, and exact phrase matching (`ScoreBreakdown` in `src/briefit/models.py`).
- **Verbatim extractive synthesis with provenance verification:** Answers in default mode are composed directly from top-scoring `TRUSTED_CONTENT` passages, and every `VerifiedCitation` carries `doc_id`, `filename`, `page_num`, `char_start`, `char_end`, exact `quote`, and a boolean `verbatim_verified` flag checked against stored raw page text (`pages.raw_text`).
- **Optional loopback-only local LLM synthesis:** Operators who explicitly need generative paraphrasing can opt into `BRIEFIT_SYNTHESIS_MODE=ollama`, targeting a local Ollama daemon (`BRIEFIT_OLLAMA_URL=http://127.0.0.1:11434` by default). `validate_local_ollama_url()` in `src/briefit/calibration/answerer.py` rejects any non-loopback host (`{"127.0.0.1", "localhost", "::1"}`), and `_verify_ollama_grounding()` validates sentence-level lexical overlap and strict numeric faithfulness, falling back to deterministic extractive synthesis if any ungrounded claim or number is generated.

## Consequences

### Positive

- **Verifiable zero-egress operation:** The entire application and offline evaluation corpus execute inside `docker run --network none --memory=512m --cpus=1`, enforced on every commit in `.github/workflows/ci.yml`.
- **No fabricated claims in default mode:** Every returned answer quote is verified verbatim against the extracted source page, directly mitigating OWASP LLM09 (Misinformation).
- **Bilingual Indonesian/English support without neural weights:** Combining FTS5 diacritic-folded tokenization with character n-gram TF-IDF handles Indonesian and English inflections and domain acronyms (e.g., `IIV`, `TTIS`, `UU PDP`, `TKT`, `SSDF`) on CPU in tens of milliseconds.
- **Zero API credential surface:** No cloud LLM API keys exist in environment variables, deployment configs, or CI secrets.

### Negative and Trade-offs

- **No abstract synthesis or multi-hop paraphrasing in default mode:** Extractive responses return grounded sentences and verbatim evidence cards rather than rewritten essays. Users must review the cited excerpts directly—which is intentional for auditability, though less conversational.
- **Pure synonym gap:** Queries that share no stems or character n-grams with the source document will score lower than with dense semantic embeddings and may trigger `ABSTAIN_INSUFFICIENT_EVIDENCE` rather than guessing.
- **Optional Ollama dependency outside container:** Enabling `BRIEFIT_SYNTHESIS_MODE=ollama` requires the operator to provision and harden a separate local Ollama service and model weights on loopback.
