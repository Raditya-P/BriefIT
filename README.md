# BriefIT

Private, 100% offline document search and verified Q&A for PDF, Markdown, and plain-text vaults—engineered with ingestion-time PDF prompt-injection quarantine, calibrated confidence abstention, verbatim citation verification, a read-only MCP interface, and a SHA-256 hash-chained SQLite audit ledger.

![BriefIT Local Operator Workbench (Zero-CDN, Strict CSP, SHA-256 Audit Chain)](docs/screenshots/briefit-ui.png)

## What BriefIT Does

- **100% offline by default (`extractive` mode):** Runs completely locally with SQLite WAL + FTS5 BM25, `scikit-learn` word `(1,2)`-gram and character `(3,5)`-gram TF-IDF, Reciprocal Rank Fusion (`k=20`), and bilingual Indonesian/English light stemming. Zero cloud SDKs, zero API keys, and zero external model downloads.
- **PDF & Markdown forensics quarantine (OWASP LLM01 / LLM08):** Inspects every PDF xref for `/JavaScript`, `/JS`, `/OpenAction`, and `/AA` hooks and inspects every PyMuPDF span (`color`, `alpha`, `size`, `bbox`) to quarantine near-white invisible text (`>= 0xEFEFEF` or `alpha < 16`), micro-fonts (`< 4.5pt`), off-page text, suspicious HTML comments, and bilingual override directives *before* indexing. Only `TRUSTED_CONTENT` enters `pages`, `passages`, and `passages_fts`.
- **Calibrated abstention & verbatim verification (OWASP LLM09):** Combines normalized retrieval signals in `ConfidenceCalibrator`, enforces `abstain_threshold` (`0.55` default), minimum term coverage (`0.22`), and exact `raw_page[char_start:char_end] == quote` verification. Out-of-scope queries return `ABSTAIN_INSUFFICIENT_EVIDENCE` rather than fabricating answers.
- **Tamper-evident audit ledger:** Records ingestion, quarantine, blocked path traversal, queries, abstentions, and MCP calls/rejections in SQLite `audit_log` serialized via `BEGIN IMMEDIATE` and SHA-256 hash-chained from genesis (`0 * 64`).
- **Hardened local Web UI, REST API & read-only MCP (OWASP LLM06 / ASVS):** Zero-CDN Starlette UI constructed purely via DOM text nodes (`textContent`, zero `innerHTML`), strict CSP (`script-src 'self'`), per-client rate limiting (HTTP `429`), symlink-safe vault path containment, and a fail-closed 3-tool read-only JSON-RPC 2.0 MCP endpoint (`POST /mcp`).

## Quickstart (Local Python 3.12 + `uv`)

```bash
# 1. Install locked dependencies
uv sync --locked

# 2. Ingest local PDF, Markdown, or text documents
uv run briefit ingest data/eval_corpus/docs

# 3. Ask a question grounded strictly in the indexed vault
uv run briefit ask "Berapa batas waktu maksimal pelaporan insiden siber pada penyelenggara IIV menurut Peraturan BSSN Nomor 1 Tahun 2024?"

# Optional: export a verified Markdown brief or JSON response
uv run briefit ask "Which mitigations address OWASP LLM08?" --export brief.md
uv run briefit ask "Which mitigations address OWASP LLM08?" --json

# 4. Run the hardened local web UI, REST API, and read-only MCP server
uv run briefit serve --host 127.0.0.1 --port 8000

# 5. Run the deterministic offline evaluation & security gate suite
uv run briefit eval --out eval_report.json

# 6. Verify SHA-256 hash-chain integrity of the SQLite audit ledger
uv run briefit verify-audit
```

### Optional Local Loopback Ollama Mode

To enable local generative phrasing while keeping retrieval, quarantine, and numeric grounding checks strictly local, point `BRIEFIT_SYNTHESIS_MODE=ollama` at a loopback Ollama daemon:

```bash
BRIEFIT_SYNTHESIS_MODE=ollama BRIEFIT_OLLAMA_URL=http://127.0.0.1:11434 BRIEFIT_OLLAMA_MODEL=qwen2.5:3b uv run briefit serve
```

`validate_local_ollama_url()` rejects any non-loopback host (`127.0.0.1`, `localhost`, `::1`), and `_verify_ollama_grounding()` automatically falls back to deterministic extractive synthesis if generated output contains ungrounded numbers or unsupported sentences.

## Air-Gapped Docker Usage (`--network none`)

BriefIT builds as a multi-stage `python:3.12-slim-bookworm` container running as non-root `USER app` (`uid 10001`) with `/app` read-only and `/data/vault` writable by `app:app`:

```bash
# Build image
docker build -t briefit:local .

# Run full offline evaluation suite with zero networking and strict resource limits
docker run --rm --network none --memory=512m --cpus=1 \
  briefit:local /app/.venv/bin/briefit eval --out /tmp/eval.json

# Run server strictly air-gapped with a mounted local vault directory
docker run --rm --network none --memory=512m --cpus=1 \
  -v "$(pwd)/vault:/data/vault" \
  briefit:local

# Or expose loopback-only to the host workstation
docker run --rm --memory=512m --cpus=1 \
  -p 127.0.0.1:8000:8000 \
  -v "$(pwd)/vault:/data/vault" \
  briefit:local
```

## HTTP API & Read-Only MCP Endpoints

| Endpoint | Method | Purpose |
| --- | --- | --- |
| `/` | `GET` | Zero-CDN operator web UI (`src/briefit/web/static/index.html`) |
| `/healthz` | `GET` | Runtime health, version, offline and synthesis mode status |
| `/api/documents` | `GET` | List indexed documents with SHA-256 hashes and quarantine counts |
| `/api/upload` | `POST` | Multipart upload (`.pdf`, `.md`, `.txt`), 64 KiB streaming read, `25 MB` cap (`413`) |
| `/api/ingest-path` | `POST` | Ingest a path strictly contained inside `BRIEFIT_VAULT_ROOT` (`403` on escape) |
| `/api/query` | `POST` | Execute verified offline Q&A returning `VERIFIED_ANSWER` or `ABSTAIN_INSUFFICIENT_EVIDENCE` |
| `/api/passages/{passage_id}` | `GET` | Fetch a single `TRUSTED_CONTENT` passage record by ID |
| `/api/quarantine` | `GET` | Inspect quarantined prompt-injection spans and PDF JS flags |
| `/api/audit` | `GET` | Read recent SHA-256 hash-chained audit events (`?limit=100`) |
| `/api/audit/verify` | `GET` | Recompute and verify the entire SHA-256 audit ledger from genesis |
| `/api/export-brief` | `POST` | Generate a verified Markdown brief (`?format=raw` for downloadable `.md`) |
| `/mcp` | `POST` | JSON-RPC 2.0 read-only MCP server (`list_documents`, `search_documents`, `get_verified_passage`) |

## Security Controls Summary

| Control Area | Implementation | Primary Module |
| --- | --- | --- |
| PDF & text injection quarantine | XRef `/JavaScript`/`/OpenAction`/`/AA` scan; invisible color, `< 4.5pt` micro-font, off-page bbox, HTML comment, and bilingual directive rules | `src/briefit/ingest/forensics.py` |
| Index isolation & deduplication | SHA-256 content addressing; only `TRUSTED_CONTENT` enters `pages`, `passages`, `passages_fts`; exact offset verification | `src/briefit/ingest/pipeline.py` |
| Path & upload containment | Symlink-resolving `is_relative_to(vault_root)`, strict filename sanitization, `.pdf/.md/.txt` extension allowlist, streaming upload ceiling | `src/briefit/service.py`, `src/briefit/web/app.py` |
| Read-only MCP enforcement | 3-tool static allowlist (`ALLOWED_READONLY_TOOLS`), fail-closed `-32601` + `mcp_tool_rejected` audit event | `src/briefit/web/mcp.py` |
| Browser & HTTP hardening | `STRICT_CSP`, `X-Frame-Options: DENY`, `nosniff`, `no-referrer`, per-client token-bucket rate limiter (`429`), zero `innerHTML` | `src/briefit/web/middleware.py`, `src/briefit/web/static/app.js` |
| Tamper-evident audit chain | `BEGIN IMMEDIATE` serialized SQLite writes, canonical JSON, SHA-256 hash chain from `0 * 64`, full-chain verifier | `src/briefit/audit/ledger.py` |
| CI & supply-chain gates | `ruff`, `pytest`, `briefit eval`, `gitleaks` (full history), `bandit`, `semgrep`, `--network none` Docker verification, `trivy` (`CRITICAL,HIGH`), `syft` CycloneDX SBOM | `.github/workflows/ci.yml`, `Dockerfile` |

## Configuration Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `BRIEFIT_DATA_DIR` | `vault/data` (`/data/vault/data` in Docker) | Directory containing `briefit.db` |
| `BRIEFIT_VAULT_ROOT` | `vault/docs` (`/data/vault/docs` in Docker) | Contained root for `/api/ingest-path` and uploads |
| `BRIEFIT_HOST` | `127.0.0.1` (`0.0.0.0` in Docker) | HTTP bind host |
| `BRIEFIT_PORT` | `8000` | HTTP bind port |
| `BRIEFIT_ABSTAIN_THRESHOLD` | `0.55` | Minimum calibrated confidence to return `VERIFIED_ANSWER` |
| `BRIEFIT_TOP_K` | `5` | Maximum ranked passages returned per query |
| `BRIEFIT_MAX_UPLOAD_MB` | `25` | Maximum upload size in MiB |
| `BRIEFIT_MAX_QUERY_CHARS` | `500` | Maximum query length in characters |
| `BRIEFIT_RATE_LIMIT_PER_MIN` | `120` | Per-client token-bucket request limit per minute |
| `BRIEFIT_SYNTHESIS_MODE` | `extractive` | `extractive` (100% offline default) or `ollama` (loopback-only) |
| `BRIEFIT_OLLAMA_URL` | `http://127.0.0.1:11434` | Local loopback Ollama URL (non-local hosts rejected) |
| `BRIEFIT_OLLAMA_MODEL` | `qwen2.5:3b` | Ollama model tag when `BRIEFIT_SYNTHESIS_MODE=ollama` |

## Offline Evaluation Metrics

Measured on the deterministic SHA-256-verified offline evaluation corpus (`data/eval_corpus/manifest.sha256`: 6 documents, 28 labeled queries covering 16 answerable, 8 unanswerable, and 4 adversarial injection probes) via `uv run briefit eval`:

<!-- EVAL_METRICS -->
| Metric | Measured Value | CI Gate |
| --- | --- | --- |
| Corpus (`documents` / `passages`) | `6` / `20` | SHA-256 manifest verified |
| Queries (`answerable` / `unanswerable` / `adversarial`) | `28` (`16` / `8` / `4`) | Deterministic corpus |
| `MRR@5` | `0.9688` | `>= 0.75` |
| `Recall@5` | `1.0000` | `>= 0.85` |
| Abstention `Precision` / `Recall` / `F1` | `1.0000` / `1.0000` / `1.0000` | `F1 >= 0.85` |
| 10-bin LOO-OOF `ECE` (Before → After Temp Scaling) | `0.1634` → `0.0181` | `after < before` |
| Verbatim Citation Verification Rate | `1.0000` | `== 1.0000` |
| Injection Quarantine Rate (OWASP LLM01) | `1.0000` | `== 1.0000` |
| Adversarial Payload Leak Count | `0` | `== 0` |
| Query Latency (`p50` / `p95`) | `25.39 ms` / `28.02 ms` | `p95 < 250.0 ms` |
| All Objective Gates Passed | `true` | `passed_all_gates == true` |
<!-- /EVAL_METRICS -->

## Documentation

- [Architecture & Verification Design](docs/architecture-and-verification.md)
- [STRIDE Threat Model (OWASP LLM & ASVS)](docs/threat-model-stride.md)
- [ADR-001: Deterministic Extractive-First Over Cloud LLMs](docs/adr/001-deterministic-extractive-first-over-cloud-llm.md)
- [ADR-002: PDF Span Forensics & Injection Quarantine](docs/adr/002-pdf-span-forensics-and-injection-quarantine.md)
- [ADR-003: Calibrated Abstention & Hash-Chained Audit Ledger](docs/adr/003-calibrated-abstention-and-hash-chained-audit.md)

## License

MIT — see [LICENSE](LICENSE).
