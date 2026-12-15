# BriefIT

BriefIT is a local search and question-answering tool for your own PDF, Markdown, and text files. It runs completely offline on your computer, cites exact passages with page numbers, tells you when your files do not contain an answer, and blocks hidden instructions inside your documents.

![BriefIT local web interface showing document search, page quotes, and activity log verification](docs/screenshots/briefit-ui.png)

## What it does

- Runs completely offline on your computer using a local SQLite database, with no cloud accounts, API keys, or external AI models required. Search works on both Indonesian and English files.
- Backs every answer with an exact quote and page number from the original document, checked character for character against the saved page. When your files do not contain enough evidence, BriefIT returns `ABSTAIN_INSUFFICIENT_EVIDENCE` and shows the closest related passages instead of guessing.
- Scans files before indexing to block hidden instructions. In PDFs, it catches embedded scripts (`/JavaScript`, `/JS`, `/OpenAction`, `/AA`), near-white invisible text, tiny fonts under 4.5pt, and text placed outside the page area. In Markdown and text files, it catches suspicious HTML comments, and across all supported formats it flags English or Indonesian override phrases. Flagged text moves to quarantine and stays out of search results.
- Records every file import, quarantine alert, blocked path, query, and tool request in a local activity log. Each entry stores a SHA-256 hash linked to the entry before it, so editing or deleting an older record breaks verification.
- Provides a local browser interface, an HTTP API, and a read-only MCP endpoint (`POST /mcp`) for connecting AI assistants. The web page loads no external scripts or stylesheets and blocks file access outside your document folder. Connected assistants can only list documents, search them, or read a verified passage.

## Quick start

Requires Python 3.12 and `uv`. These commands install dependencies, add the sample documents, run sample searches, start the local web server, run the built-in test suite, and check the activity log:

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

After step 4, open `http://127.0.0.1:8000` in your browser to upload files, ask questions, inspect quarantined text, and check the activity log.

### Using Ollama for short summaries (optional)

By default, BriefIT answers with direct quotes from your files and does not need a language model. If you already run Ollama on the same computer, you can turn on local summary generation while keeping search, screening, and fact checks offline:

```bash
BRIEFIT_SYNTHESIS_MODE=ollama BRIEFIT_OLLAMA_URL=http://127.0.0.1:11434 BRIEFIT_OLLAMA_MODEL=qwen2.5:3b uv run briefit serve
```

BriefIT only accepts Ollama addresses on your local machine (`127.0.0.1`, `localhost`, or `::1`). If the model outputs numbers or statements that are not supported by the retrieved quotes, BriefIT falls back to showing the direct quotes instead.

## Running with Docker (offline)

You can also build and run BriefIT inside a Docker container with networking turned off (`--network none`). The container uses `python:3.12-slim-bookworm`, runs as a non-root user (`app`, uid `10001`), keeps `/app` read-only, and allows writes only in `/data/vault`:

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

## Test results

BriefIT includes a built-in test set of 6 sample documents and 28 questions (16 answerable, 8 with no answer in the files, and 4 hidden-instruction attacks), verified by SHA-256 checksums in `data/eval_corpus/manifest.sha256`. Running `uv run briefit eval` measures whether BriefIT finds the right passages, refuses unanswerable questions, blocks hidden attacks, and stays fast:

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

In plain terms, the test run found the right source in the top 5 results for all 16 answerable questions (`Recall@5` = 1.0000), refused all 12 unanswerable and attack queries without wrongly refusing answerable ones (`Abstention F1` = 1.0000), quarantined 100% of hidden-instruction attacks with 0 leaks, and answered 95% of queries in 28.02 ms or less. The lower `ECE` score (`0.1634` down to `0.0181`) means the confidence score more closely reflects how often answers are right.

## Technical reference

Expand the sections below for API routes, security module mappings, and environment variables.

<details>
<summary>HTTP API and read-only MCP endpoints</summary>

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

</details>

<details>
<summary>Security controls and source modules</summary>

| Control Area | Implementation | Primary Module |
| --- | --- | --- |
| PDF & text injection quarantine | XRef `/JavaScript`/`/OpenAction`/`/AA` scan; invisible color, `< 4.5pt` micro-font, off-page bbox, HTML comment, and bilingual directive rules | `src/briefit/ingest/forensics.py` |
| Index isolation & deduplication | SHA-256 content addressing; only `TRUSTED_CONTENT` enters `pages`, `passages`, `passages_fts`; exact offset verification | `src/briefit/ingest/pipeline.py` |
| Path & upload containment | Symlink-resolving `is_relative_to(vault_root)`, strict filename sanitization, `.pdf/.md/.txt` extension allowlist, streaming upload ceiling | `src/briefit/service.py`, `src/briefit/web/app.py` |
| Read-only MCP enforcement | 3-tool static allowlist (`ALLOWED_READONLY_TOOLS`), fail-closed `-32601` + `mcp_tool_rejected` audit event | `src/briefit/web/mcp.py` |
| Browser & HTTP hardening | `STRICT_CSP`, `X-Frame-Options: DENY`, `nosniff`, `no-referrer`, per-client token-bucket rate limiter (`429`), zero `innerHTML` | `src/briefit/web/middleware.py`, `src/briefit/web/static/app.js` |
| Tamper-evident audit chain | `BEGIN IMMEDIATE` serialized SQLite writes, canonical JSON, SHA-256 hash chain from `0 * 64`, full-chain verifier | `src/briefit/audit/ledger.py` |
| CI & supply-chain gates | `ruff`, `pytest`, `briefit eval`, `gitleaks` (full history), `bandit`, `semgrep`, `--network none` Docker verification, `trivy` (`CRITICAL,HIGH`), `syft` CycloneDX SBOM | `.github/workflows/ci.yml`, `Dockerfile` |

</details>

<details>
<summary>Environment variables</summary>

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

</details>

## Further reading

- [Architecture and verification design](docs/architecture-and-verification.md)
- [STRIDE threat model (OWASP LLM and ASVS)](docs/threat-model-stride.md)
- [ADR-001: Why BriefIT defaults to direct quotes instead of cloud LLMs](docs/adr/001-deterministic-extractive-first-over-cloud-llm.md)
- [ADR-002: How PDF scanning and quarantine work](docs/adr/002-pdf-span-forensics-and-injection-quarantine.md)
- [ADR-003: Confidence scoring and the hash-chained audit log](docs/adr/003-calibrated-abstention-and-hash-chained-audit.md)

## License

MIT. See [LICENSE](LICENSE).
