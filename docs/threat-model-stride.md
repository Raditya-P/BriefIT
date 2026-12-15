# BriefIT Threat Model (STRIDE + OWASP LLM / ASVS)

This threat model documents the trust boundaries, data flows, threats, concrete code controls, automated verification tests, and residual risks for BriefIT (`briefit` v0.1.0). Every control listed below traces directly to source modules and automated tests in this repository.

## 1. System Assets & Security Objectives

| Asset | Location | Security Objective |
| --- | --- | --- |
| Source documents (`.pdf`, `.md`, `.txt`) | `BRIEFIT_VAULT_ROOT` (`/data/vault/docs/uploads`) | Confidentiality (zero cloud egress), integrity (SHA-256 content addressing), path containment |
| Trusted search index (`documents`, `pages`, `passages`, `passages_fts`) | `BRIEFIT_DATA_DIR/briefit.db` (SQLite WAL) | Integrity (zero tainted/quarantined spans in retrieval index; exact character-offset provenance) |
| Quarantined security artifacts (`quarantined_spans`) | `BRIEFIT_DATA_DIR/briefit.db` | Isolation from retrieval while preserving forensic visibility for operators |
| Tamper-evident audit ledger (`audit_log`) | `BRIEFIT_DATA_DIR/briefit.db` | Non-repudiation & tamper detection via SHA-256 hash chain from genesis (`0 * 64`) |
| Operator browser session | Local browser (`GET /`, `/static/app.js`) | Integrity against stored/reflected XSS from hostile document text |
| Host filesystem & runtime container | Non-root `USER app` (`uid 10001`), `--network none` | Isolation against directory traversal, symlink escape, and unauthorized network egress |

## 2. Data Flow Diagram & Trust Boundaries

```text
+======================================================================================+
| TRUST BOUNDARY 1: UNTRUSTED DOCUMENT INPUT                                           |
|  - Local PDF / Markdown / TXT files                                                  |
|  - Hostile payloads: white-on-white spans, <4.5pt micro-font, off-page bbox,         |
|    PDF /JavaScript + /OpenAction + /AA xrefs, HTML comments, XSS strings             |
+==========================================+===========================================+
                                           | multipart POST /api/upload (<=25 MB stream)
                                           | or POST /api/ingest-path (vault-contained)
                                           | or CLI `briefit ingest`
                                           v
+======================================================================================+
| TRUST BOUNDARY 2: BROWSER OPERATOR UI            TRUST BOUNDARY 3: READ-ONLY MCP     |
|  - Zero-CDN static UI (GET /, /static/app.js)     - External AI agent / IDE client   |
|  - Text-only DOM rendering (no innerHTML XSS)     - POST /mcp (JSON-RPC 2.0)         |
|  - Strict CSP + X-Frame-Options: DENY             - Strict 3-tool read-only allowlist|
+==========================+======================================+====================+
                           | HTTP (Starlette, debug=False)        | JSON-RPC 2.0
                           | SecurityHeadersMiddleware            | ALLOWED_READONLY_TOOLS
                           | RateLimitMiddleware (120 req/min)    | (fail-closed -32601)
                           v                                      v
+--------------------------------------------------------------------------------------+
| APPLICATION SERVICE BOUNDARY (src/briefit/service.py :: BriefITService)              |
|  1. Filename sanitization (sanitize_filename) & symlink-safe vault containment       |
|     (resolve_contained_path -> is_relative_to(vault_root))                           |
|  2. Forensics-first ingestion (src/briefit/ingest/forensics.py + pipeline.py)        |
|     - PDF xref scan (/JavaScript, /JS, /OpenAction, /AA)                             |
|     - PyMuPDF dict span inspection (color>=0xEFEFEF, alpha<16, size<4.5pt, offpage)  |
|     - Bilingual injection patterns & HTML comment quarantine                         |
|  3. Hybrid offline retrieval + calibrated abstention + verbatim quote verification   |
|     (FTS5 BM25 + TF-IDF word/char + RRF + calibrated_confidence >= 0.55)             |
+==========================================+===========================================+
                                           | SQLite WAL (PRAGMA foreign_keys=ON)
                                           | BEGIN IMMEDIATE for audit_log writes
                                           v
+======================================================================================+
| TRUST BOUNDARY 4: LOCAL VAULT & AUDIT LEDGER (/data/vault, owned by uid 10001 app)   |
|  - Uploads: /data/vault/docs/uploads/<sha256[:12]>_<safe_name>                       |
|  - Trusted index: documents, pages, passages, passages_fts (TRUSTED_CONTENT only)    |
|  - Isolated quarantine: quarantined_spans (never queried by retrieval)               |
|  - Immutable audit chain: audit_log (seq, timestamp, event_type, actor,              |
|    canonical payload_json, prev_hash, entry_hash = SHA-256(...))                     |
+======================================================================================+
                                           |
                       [ZERO EXTERNAL NETWORK EGRESS BY DEFAULT]
           Verified in CI via `docker run --network none --memory=512m --cpus=1`
```

## 3. STRIDE Threat Analysis Matrix

| STRIDE | Threat Scenario | OWASP LLM / ASVS Mapping | Concrete Control & Code Location | Automated Verification |
| --- | --- | --- | --- | --- |
| **Spoofing** | Malicious external AI agent invokes forged or mutating MCP methods/tools (e.g., `delete_document`, `execute_shell`, `write_file`) via `POST /mcp` to impersonate operator privileges. | **LLM06** (Excessive Agency); **ASVS V4.1 / V13.2** | `src/briefit/web/mcp.py`: `ALLOWED_READONLY_TOOLS` enforces a static 3-tool allowlist (`list_documents`, `search_documents`, `get_verified_passage`) with `additionalProperties: False` and read-only annotations. Any unknown tool or mutating method returns JSON-RPC `-32601` and logs `mcp_tool_rejected` to `audit_log`. | `tests/test_server_and_audit.py`, `tests/test_adversarial.py` |
| **Spoofing** | Attacker crafts an upload filename with null bytes, path separators, or disguised executable extensions (`../../shell.sh`, `evil.pdf\x00.txt`). | **ASVS V5.2 / V12.1 / V12.3** | `src/briefit/service.py`: `sanitize_filename()` rejects empty names and `\x00`, strips directory components, replaces non-`[A-Za-z0-9._-]` characters, collapses `..`, restricts extensions strictly to `ALLOWED_EXTENSIONS = {".pdf", ".md", ".txt"}`, caps stem length to `140`, and verifies `dest_path.is_relative_to(uploads_root)`. | `tests/test_server_and_audit.py`, `tests/test_adversarial.py` |
| **Tampering** | Attacker embeds hidden indirect prompt injections in PDFs (white-on-white RGB `>= 0xEFEFEF`, `alpha < 16`, `< 4.5pt` micro-font, off-page `bbox`), PDF `/JavaScript`/`/OpenAction`/`/AA` xrefs, or Markdown `<!-- ... -->` comments to poison search answers. | **LLM01** (Prompt Injection); **LLM08** (Vector & Embedding Weaknesses); **ASVS V5.1** | `src/briefit/ingest/forensics.py`: `_inspect_pdf_actions()`, `inspect_and_extract_pdf()`, `_is_invisible_color()`, `_is_offpage_bbox()`, `sanitize_text_content()`, and `PROMPT_INJECTION_PATTERNS` quarantine tainted spans (`PDF_JS_ACTION`, `PDF_INVISIBLE_COLOR`, `PDF_MICRO_FONT`, `PDF_OFFPAGE_SPAN`, `HTML_COMMENT_INJECTION`, `PROMPT_INJECTION_DIRECTIVE`). `src/briefit/ingest/pipeline.py` writes only `TRUSTED_CONTENT` to `pages`, `passages`, and `passages_fts`; quarantined spans go exclusively to `quarantined_spans`. | `tests/test_ingest_and_ml.py`, `tests/test_adversarial.py`, `briefit eval` (`A01`–`A04`) |
| **Tampering** | Insider or attacker directly edits or deletes rows in SQLite `audit_log` to cover up document ingestion, injection alerts, or blocked traversal attempts. | **ASVS V7.2 / V7.3** | `src/briefit/audit/ledger.py`: `append_event()` serializes writes via SQLite `BEGIN IMMEDIATE`, canonicalizes JSON (`canonical_json`), and links `entry_hash = SHA-256(seq\|timestamp\|event_type\|actor\|payload_json\|prev_hash)` from `GENESIS_HASH = "0"*64`. `verify_chain()` (`GET /api/audit/verify`, `briefit verify-audit`) recomputes every digest and returns `valid=False` with exact `first_corrupted_seq` on any single-byte edit or deletion. | `tests/test_server_and_audit.py`, `tests/test_adversarial.py` |
| **Tampering** | Document containing raw `<script>window.__xss=1</script>` or malicious HTML injects executable JavaScript into the Operator UI when rendered in search results, quarantine excerpts, or audit entries. | **ASVS V5.3 / V14.4** | `src/briefit/web/static/app.js` renders all untrusted strings via safe DOM text nodes (`textContent`, never raw `innerHTML` on document content) with zero inline scripts and zero external CDNs. `src/briefit/web/middleware.py` (`SecurityHeadersMiddleware`) enforces `STRICT_CSP` (`default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'`), `X-Content-Type-Options: nosniff`, and `X-Frame-Options: DENY`. | `tests/test_server_and_audit.py`, `tests/test_adversarial.py` |
| **Repudiation** | Operator or automated client denies executing a query, uploading a poisoned file, attempting a vault-escape path, or invoking an unauthorized MCP tool. | **ASVS V7.1 / V7.2** | `src/briefit/service.py` and `src/briefit/web/mcp.py` emit timestamped UTC audit events (`document_ingested`, `injection_quarantined`, `path_traversal_blocked`, `query_answered`, `query_abstained`, `mcp_tool_called`, `mcp_tool_rejected`) with `actor` tags (`cli`, `web`, `web-export`, `mcp`) into the hash-chained `audit_log`. | `tests/test_server_and_audit.py` |
| **Information Disclosure** | Path traversal (`../../etc/passwd`), Windows UNC/drive paths, or symlinks pointing outside `BRIEFIT_VAULT_ROOT` passed to `POST /api/ingest-path` attempt to read arbitrary host files into the index. | **ASVS V12.3** | `src/briefit/service.py`: `BriefITService.resolve_contained_path()` rejects empty/null paths, resolves symlinks via `Path.resolve(strict=False)`, enforces `resolved.is_relative_to(vault_root_resolved)`, checks every directory entry/symlink in `ingest_local_path(..., enforce_vault_root=True)`, logs `path_traversal_blocked`, and returns HTTP `403` in `src/briefit/web/app.py`. | `tests/test_server_and_audit.py`, `tests/test_adversarial.py` |
| **Information Disclosure** | Sensitive internal documents or queries leak to external cloud APIs, third-party CDNs, SSRF targets, or telemetry servers. | **LLM02 / Data Sovereignty / ASVS V12.6** | `src/briefit/config.py` defaults to `synthesis_mode="extractive"` with zero cloud SDKs in `pyproject.toml`. When `ollama` mode is enabled, `src/briefit/calibration/answerer.py` (`validate_local_ollama_url`) rejects any non-loopback host outside `{"127.0.0.1", "localhost", "::1"}` and `_verify_ollama_grounding()` rejects ungrounded numbers/sentences. `src/briefit/web/middleware.py` locks `connect-src 'self'` and `Referrer-Policy: no-referrer`. `.github/workflows/ci.yml` proves full functionality inside `docker run --network none --memory=512m --cpus=1`. | `tests/test_ingest_and_ml.py`, `.github/workflows/ci.yml` (`airgapped-container-and-sbom`) |
| **Information Disclosure / Misinformation** | System fabricates answers on unanswerable queries or emits overconfident, unverified quotes, causing erroneous operational decisions. | **LLM09** (Misinformation & Overreliance) | `src/briefit/models.py` + `src/briefit/config.py` (`abstain_threshold = 0.55`): queries below calibrated confidence threshold return `ABSTAIN_INSUFFICIENT_EVIDENCE`; every `VerifiedCitation` carries `verbatim_verified` checked against `pages.raw_text` (`char_start..char_end`). CI gates enforce MRR@5, Recall@5, abstention F1, ECE reduction, and verbatim citation rate. | `tests/test_ingest_and_ml.py`, `briefit eval` (`U01`–`U08`) |
| **Denial of Service** | Attacker floods `/api/query` or `/api/upload` with high-rate requests, oversized files (`> 25 MB`), or giant query payloads (`> 500` chars) to exhaust RAM/CPU inside a 512 MB container. | **LLM10** (Unbounded Consumption); **ASVS V11.1 / V12.1 / V13.1** | `src/briefit/web/middleware.py`: `RateLimitMiddleware` enforces a thread-safe per-client token bucket (`120 req/min` default, bounded `_max_clients = 2048` map with 300s stale eviction), returning HTTP `429` + `Retry-After`. `src/briefit/web/app.py` streams uploads in 64 KiB chunks (`_UPLOAD_CHUNK_SIZE`) and aborts with HTTP `413` as soon as `total_read > max_upload_bytes`. `src/briefit/service.py` rejects queries `> max_query_chars` (default `500`). | `tests/test_server_and_audit.py`, `tests/test_adversarial.py` |
| **Elevation of Privilege** | Compromised web process attempts to modify application code, install packages, or escalate privileges inside the container. | **ASVS V14.1 / NIST SSDF PW.7** | `Dockerfile` uses multi-stage `python:3.12-slim-bookworm`, installs runtime dependencies via locked `uv sync --locked --no-dev`, keeps `/app` and `/app/.venv` root-owned (read-only to app user), creates non-root `USER app` (`uid 10001`, `/usr/sbin/nologin`), grants write access solely to `/data/vault` (`chmod 750`), and sets `Starlette(debug=False)`. | `.github/workflows/ci.yml` (`id -u == 10001`, `semgrep p/dockerfile`, `trivy`) |

## 4. Residual Risks & Deployment Assumptions

1. **Single-tenant local/LAN trust boundary:** BriefIT ships without built-in multi-user authentication or per-document RBAC; by default it binds to `127.0.0.1:8000` (`BRIEFIT_HOST`). If exposed on an internal LAN, operators must place it behind a TLS reverse proxy enforcing organizational authentication (e.g., mTLS or OIDC).
2. **Host-root compromise of SQLite audit ledger:** Because `audit_log` uses an unkeyed SHA-256 chain stored in local SQLite, an adversary with direct root write access to `/data/vault/data/briefit.db` could rewrite the entire chain from `seq=1`. High-assurance deployments should periodically replicate the latest `entry_hash` to an external append-only sink or signed checkpoint.
3. **Optional local Ollama mode:** Enabling `BRIEFIT_SYNTHESIS_MODE=ollama` introduces generative paraphrasing over retrieved passages. While ingestion quarantine and verbatim citation checks still run, operators must bind Ollama strictly to loopback (`127.0.0.1:11434`) and verify model checksums before deployment.
4. **Visible non-pattern injections:** A visible, normal-font-size prompt injection phrased outside `PROMPT_INJECTION_PATTERNS` is not stripped by ingestion forensics. Default extractive mode neutralizes instruction execution completely (no generative model executes document text), and `POST /mcp` remains strictly read-only.
