# BriefIT Architecture & Verification Design

This document details why BriefIT is engineered beyond a standard RAG prototype, the primary technical and regulatory inputs shaping its design, the concrete modules and algorithms in the codebase, and the objective CI and air-gapped verification gates enforced on every change.

---

## 1. Beyond Toy RAG: Requirements for Regulated & Air-Gapped Environments

Most open-source document Q&A prototypes assume unrestricted internet access, hosted cloud LLM APIs, trusted input documents, and best-effort heuristic similarity scores. Those assumptions break immediately in defense, Critical Information Infrastructure (IIV), legal, and sovereign enterprise environments:

| Failure Mode in Toy RAG | BriefIT Engineering Requirement |
| --- | --- |
| Documents and queries sent to external LLM/embedding APIs | **100% offline default execution:** zero cloud SDKs, zero API keys, zero runtime model downloads, proven inside `docker run --network none --memory=512m --cpus=1`. |
| Naive `page.get_text()` extracts invisible white-on-white or micro-font injections into the index | **Ingestion-time span forensics:** inspect raw PyMuPDF span color, alpha, font size, bounding box, and PDF xref JavaScript hooks *before* indexing; isolate tainted spans into `quarantined_spans`. |
| Fluent answers fabricated for out-of-scope queries or misquoted numbers | **Calibrated abstention & verbatim verification:** enforce a formal `ABSTAIN_INSUFFICIENT_EVIDENCE` threshold (`0.55`), measure ECE before/after calibration, and check every citation quote verbatim against stored `pages.raw_text`. |
| AI agents granted shell, filesystem-write, or delete capabilities | **Fail-closed read-only MCP boundary:** `POST /mcp` allowlists only three read-only tools (`list_documents`, `search_documents`, `get_verified_passage`) and logs rejected invocations. |
| Mutable plaintext logs with no tampering evidence | **SHA-256 hash-chained SQLite audit ledger:** serialize writes via `BEGIN IMMEDIATE` and verify integrity from genesis (`0 * 64`) via CLI and HTTP API. |

---

## 2. Primary Technical & Regulatory Inputs

BriefIT's architecture is derived directly from primary technical internals and verifiable engineering standards rather than generic heuristics:

1. **PyMuPDF (`fitz`) Document & Span Internals (`src/briefit/ingest/forensics.py`):**
   - Cross-reference table scanning (`doc.xref_length()` + `doc.xref_object(xref, compressed=False)`) catches `/JavaScript`, `/JS`, `/OpenAction`, and `/AA` objects regardless of page content.
   - Structured dictionary extraction (`page.get_text("dict")`) exposes per-span RGB `color`, `alpha`, `size`, and `bbox`, enabling deterministic quarantine of near-white text (`RGB >= 0xEFEFEF` or `alpha < 16`), micro-fonts (`< 4.5pt`), and off-page spans (`> 2.0pt` outside `page.rect`).
2. **OWASP Top 10 for LLM Applications (2025) & OWASP ASVS:**
   - **LLM01 (Prompt Injection):** Hidden PDF layers, HTML comments, and bilingual English/Indonesian override directives are quarantined at ingest (`src/briefit/ingest/forensics.py`).
   - **LLM06 (Excessive Agency):** Strictly read-only JSON-RPC 2.0 MCP server (`src/briefit/web/mcp.py`).
   - **LLM08 (Vector & Embedding Weaknesses):** SHA-256 content addressing (`doc_id = sha256[:16]`), `TRUSTED_CONTENT`-only index population (`src/briefit/ingest/pipeline.py`), and exact character-offset provenance checks (`page_text[char_start:char_end] == chunk_text`).
   - **LLM09 (Misinformation & Overreliance):** Calibrated confidence scoring, Expected Calibration Error (ECE) tracking, verbatim citation verification, and formal `ABSTAIN_INSUFFICIENT_EVIDENCE` responses.
   - **OWASP ASVS:** Strict CSP (`SecurityHeadersMiddleware`), per-client token-bucket throttling (`RateLimitMiddleware`), symlink-safe vault containment (`BriefITService.resolve_contained_path`), chunked 64 KiB upload enforcement (`src/briefit/web/app.py`), and DOM-only text rendering (`src/briefit/web/static/app.js`).
3. **Indonesian Cyber Regulatory & R&D Maturity Baselines:**
   - **Perpres 82/2022 & Perban BSSN 1/2024:** Critical Information Infrastructure (IIV) governance and `1x24 jam` incident reporting to TTIS Sektoral/Nasional demand verifiable evidence trails and offline bilingual (Indonesian/English) retrieval over local policy and incident documents.
   - **UU PDP 27/2022 (Pasal 46 & 57):** Keeping confidential and personal documents strictly on-premise eliminates third-party cloud transfer risks.
   - **Permenristekdikti 42/2016 (TKT 4–6 / TRL 4–6):** Maps directly onto BriefIT's staged verification—laboratory component tests (`pytest`, TKT 4), relevant bilingual + adversarial evaluation corpus (`briefit eval`, TKT 5), and integrated demonstration under strict air-gapped resource ceilings (`--network none --memory=512m --cpus=1`, TKT 6).
4. **NIST SSDF (SP 800-218):**
   - Concrete supply-chain controls across `PO/PS/PW/RV`: reproducible dependency lockfile (`uv.lock`), pinned slim Debian runtime (`python:3.12-slim-bookworm`), non-root container user (`uid 10001`), full-history secret scanning, dual SAST, container CVE gating, and CycloneDX SBOM generation.

---

## 3. System Architecture, Methods & Tools

```text
  [.pdf / .md / .txt]
           |
           v
  +----------------------------------------------------------+
  | Ingestion & Forensics (src/briefit/ingest/)              |
  |  - SHA-256 content hash deduplication (pipeline.py)      |
  |  - PDF xref JS/OpenAction scan & span dict forensics     |
  |  - HTML comment & bilingual directive quarantine         |
  |  - Paragraph-aware chunking (180..650 chars, exact span) |
  +----------------------------+-----------------------------+
                               |
                +--------------+--------------+
                |                             |
                v                             v
   [SQLite WAL: TRUSTED_CONTENT]   [SQLite WAL: quarantined_spans]
   - documents                     - isolated forensic records
   - pages (raw_text)              - never queried by retriever
   - passages (char_start..end)    - visible via GET /api/quarantine
   - passages_fts (FTS5 unicode61)
                |
                v
  +----------------------------------------------------------+
  | Offline Hybrid Retriever (src/briefit/retrieval/hybrid.py)|
  |  1. SQLite FTS5 BM25 (sanitized OR tokens)               |
  |  2. Word (1,2)-gram TF-IDF cosine (scikit-learn)         |
  |  3. Char_wb (3,5)-gram TF-IDF cosine (scikit-learn)      |
  |  4. Reciprocal Rank Fusion (RRF, k=20)                   |
  |  5. Bilingual light_stem() coverage + phrase/tech-ID hit |
  +----------------------------+-----------------------------+
                               |
                               v
  +----------------------------------------------------------+
  | Calibration & Verification (src/briefit/calibration/)    |
  |  - Calibrated confidence + abstention gate (>= 0.55)     |
  |  - Extractive summary (default) or loopback Ollama opt-in|
  |  - Verbatim quote check against pages.raw_text           |
  +----------------------------+-----------------------------+
                               |
                               v
  +----------------------------------------------------------+
  | Service, Audit & Interfaces                              |
  |  - BriefITService + SHA-256 hash-chained audit_log       |
  |  - CLI (briefit ingest|ask|eval|verify-audit|serve)      |
  |  - Hardened Starlette API & Zero-CDN DOM UI (web/app.py) |
  |  - Read-only JSON-RPC 2.0 MCP endpoint (POST /mcp)       |
  +----------------------------------------------------------+
```

### Component Implementation Matrix

| Subsystem | Module(s) | Methods & Libraries |
| --- | --- | --- |
| Configuration & Domain Models | `src/briefit/config.py`, `src/briefit/models.py` | Frozen `Settings` dataclass, Pydantic v2 models (`IngestedDocument`, `QuarantinedSpan`, `ScoreBreakdown`, `VerifiedCitation`, `QueryResult`, `AuditEvent`, `EvalMetrics`). |
| Storage Schema | `src/briefit/storage.py` | SQLite WAL (`PRAGMA journal_mode=WAL`, `PRAGMA foreign_keys=ON`), FTS5 `unicode61 remove_diacritics 2`. |
| Forensics & Ingestion | `src/briefit/ingest/forensics.py`, `src/briefit/ingest/pipeline.py` | PyMuPDF (`fitz`) xref/dict inspection, bilingual injection regexes, deterministic SHA-256 deduplication, offset-verified chunking (`180–650` chars). |
| Hybrid Retrieval | `src/briefit/retrieval/hybrid.py` | SQLite FTS5 BM25 + `scikit-learn` word `(1,2)`-gram and `char_wb` `(3,5)`-gram `TfidfVectorizer` + RRF (`k=20`) + Indonesian/English `light_stem()`. |
| Calibration & Answering | `src/briefit/calibration/calibrator.py`, `src/briefit/calibration/answerer.py` | `ConfidenceCalibrator`, regularized temperature scaling (`scipy.optimize.minimize_scalar`), leave-one-out out-of-fold calibration (`cross_validated_temperature_probabilities`), 10-bin `compute_ece`, thresholded abstention (`0.55`), verbatim quote verification, default extractive synthesis (+ optional loopback Ollama). |
| Service & Audit Ledger | `src/briefit/service.py`, `src/briefit/audit/ledger.py` | Symlink-safe vault containment, filename sanitization, SQLite `BEGIN IMMEDIATE` SHA-256 hash chain from genesis (`0 * 64`), Markdown brief export. |
| Web UI, API & MCP | `src/briefit/web/app.py`, `middleware.py`, `mcp.py`, `static/` | Starlette (`debug=False`), Uvicorn, strict CSP & rate limiting, DOM-only vanilla JS UI (zero CDN, zero `innerHTML`), read-only 3-tool MCP JSON-RPC 2.0 server. |
| CLI & Offline Eval | `src/briefit/cli.py`, `src/briefit/eval.py`, `scripts/build_eval_corpus.py` | Deterministic 6-document, 28-query corpus (`data/eval_corpus/manifest.sha256`) covering 16 answerable, 8 unanswerable, and 4 adversarial probes. |

---

## 4. Objective Third-Party CI & Air-Gapped Verification Gates

Every push to `main` and every pull request executes three blocking jobs defined in `.github/workflows/ci.yml`:

| CI Job | Gate / Tool | Exact Enforcement Condition | Standard / Risk Addressed |
| --- | --- | --- | --- |
| `test-and-eval` | `ruff check src tests scripts` | Zero lint or security rule violations (`E, F, I, B, S`). | Code quality & Python static hygiene |
| `test-and-eval` | `pytest -v` | All unit, integration, audit-tamper, and adversarial tests pass (`tests/test_ingest_and_ml.py`, `tests/test_server_and_audit.py`, `tests/test_adversarial.py`). | Functional & security regression (TKT 4) |
| `test-and-eval` | `briefit eval --out eval_report.json` | Verifies `manifest.sha256` checksums and asserts `passed_all_gates == True` (`src/briefit/eval.py`): `recall_at_5 >= 0.85`, `mrr_at_5 >= 0.75`, `abstention_f1 >= 0.85`, `verbatim_citation_rate == 1.0`, `injection_quarantine_rate == 1.0`, `adversarial_leak_count == 0`, `latency_p95_ms < 250.0`; also reports LOO-OOF `ece_before_calibration` vs `ece_after_calibration` and uploads `eval_report.json`. | Empirical ML & LLM01/08/09 gates (TKT 5) |
| `security-gates` | `gitleaks detect --source . --verbose --redact` | Full git history (`fetch-depth: 0`) must contain zero leaked credentials or tokens. | NIST SSDF PS.1 / secret hygiene |
| `security-gates` | `bandit -r src -ll -q` | Zero Medium or High severity Python SAST findings across `src/`. | NIST SSDF PW.7 / Python SAST |
| `security-gates` | `semgrep scan --config p/python --config p/owasp-top-ten --config p/dockerfile --metrics=off --error src Dockerfile` | Zero blocking findings across Python, OWASP Top 10, and Dockerfile rulesets (no SaaS token required). | OWASP Top 10 & container hardening |
| `airgapped-container-and-sbom` | `docker build` + `--network none` verification | Confirms runtime `id -u == 10001`, runs `briefit eval` inside `docker run --network none --memory=512m --cpus=1`, then boots the live server under `--network none --memory=512m --cpus=1` and verifies `GET /healthz`, `POST /api/query` abstention (`ABSTAIN_INSUFFICIENT_EVIDENCE`), and `GET /api/audit/verify` (`valid == True`) via `docker exec`. | Zero-egress air-gapped operation (TKT 6) |
| `airgapped-container-and-sbom` | `trivy image --severity CRITICAL,HIGH --ignore-unfixed --exit-code 1 briefit:ci` | Fails build on any fixable `CRITICAL` or `HIGH` OS or Python dependency CVE. | NIST SSDF RV.1 / container vulnerability gating |
| `airgapped-container-and-sbom` | `syft briefit:ci -o cyclonedx-json=sbom.cdx.json` | Generates CycloneDX SBOM, validates `bomFormat == "CycloneDX"` and `len(components) > 0`, and uploads `sbom.cdx.json` artifact. | NIST SSDF PS.3 / software supply-chain transparency |
