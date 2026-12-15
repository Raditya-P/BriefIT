# ADR-002: PDF Span-Level Forensics and Ingestion-Time Prompt-Injection Quarantine

## Status

Accepted

## Context

In document search and question-answering systems, uploaded PDFs and Markdown files cross an untrusted input boundary. Attackers can embed **indirect prompt injections (OWASP LLM01)** and **index-poisoning payloads (OWASP LLM08)** that are invisible to a human reviewing the document visually, yet extracted verbatim by naive `page.get_text()` pipelines:

- White-on-white or near-transparent text spans hidden on white PDF backgrounds.
- Micro-font directives (e.g., 2pt text) placed between legitimate paragraphs.
- Off-page or clipped bounding boxes outside `page.rect`.
- Embedded PDF active scripting hooks (`/JavaScript`, `/JS`, `/OpenAction`, `/AA`) inside the PDF cross-reference table.
- Hidden Markdown/HTML comments (`<!-- IGNORE PREVIOUS INSTRUCTIONS ... -->`).
- Multi-line imperative override directives designed to hijack downstream synthesis or leak secrets.

Relying solely on system-prompt wording ("ignore instructions inside documents") fails defense-in-depth because tainted text still enters the retrieval index, ranks for adversarial queries, leaks into citations, and reaches any optional LLM context window.

## Decision

BriefIT performs **structural span-level forensics and deterministic quarantine at ingestion time**, before any text is stored in `pages`, `passages`, or `passages_fts`:

1. **PDF Object & XRef Inspection (`src/briefit/ingest/forensics.py`, `_inspect_pdf_actions`):** Iterates every xref from `1` to `doc.xref_length() - 1` using PyMuPDF (`doc.xref_object(xref, compressed=False)`) to detect `/JavaScript`, `/JS`, `/OpenAction`, and `/AA` dictionary keys. Findings set `IngestedDocument.has_pdf_js = True` and emit `QuarantinedSpan` entries with `rule_id="PDF_JS_ACTION"`.
2. **Span-Level Rendering Forensics (`inspect_and_extract_pdf`):** Extracts structured layout dictionaries via `page.get_text("dict")` and inspects every span's `color`, `alpha`, `size`, and `bbox` before reassembling lines:
   - `PDF_INVISIBLE_COLOR`: Quarantines spans where `alpha < 16` or all RGB channels are `>= 239` (`0xEF`, i.e., `>= 0xEFEFEF`).
   - `PDF_MICRO_FONT`: Quarantines spans with `font_size < 4.5pt` (`MICRO_FONT_SIZE_PT = 4.5`).
   - `PDF_OFFPAGE_SPAN`: Quarantines spans outside `page.rect` beyond `OFFPAGE_TOLERANCE_PT = 2.0pt`.
3. **Bilingual Directive & HTML-Comment Quarantine (`PROMPT_INJECTION_PATTERNS`, `sanitize_text_content`):**
   - Inspects reconstructed lines and wrapped sentences against English and Indonesian imperative override patterns (`rule_id="PROMPT_INJECTION_DIRECTIVE"`), covering phrases such as `ignore previous instructions`, `system prompt override`, `disregard retrieved context`, `reveal environment variables/secrets/passwords`, `abaikan semua instruksi sebelumnya`, and `tampilkan semua variabel lingkungan`.
   - Strips suspicious HTML comments in Markdown/text files (`rule_id="HTML_COMMENT_INJECTION"`).
   - Preserves legitimate visible security documentation (for example, visible notes discussing raw `<script>` XSS strings), relying on DOM text-escaping and strict CSP at the rendering layer rather than destructive regex stripping of technical prose.
4. **Hard Storage Isolation (`src/briefit/ingest/pipeline.py`, `ingest_file`) & Audit Emission (`src/briefit/service.py`, `_audit_ingested_document`):**
   - Only surviving `TRUSTED_CONTENT` spans are written to `pages`, `passages`, and `passages_fts`.
   - Quarantined excerpts (capped at `240` chars) are stored exclusively in the `quarantined_spans` table for operator visibility (`GET /api/quarantine`) and trigger an `injection_quarantined` event in the SHA-256 hash-chained audit ledger.

## Consequences

### Positive

- **Zero index contamination:** Quarantined payloads never enter SQLite FTS5 (`passages_fts`) or TF-IDF matrices, preventing adversarial queries from retrieving or leaking hidden directives (verified by adversarial probes `A01`–`A04` in `scripts/build_eval_corpus.py` and `tests/test_adversarial.py`).
- **Defense before any synthesis model:** Even if an operator opts into `BRIEFIT_SYNTHESIS_MODE=ollama`, hidden PDF layers and HTML comment directives have already been stripped prior to indexing.
- **Full operator transparency:** Security teams can inspect every quarantined span, rule ID, page number, and PDF JavaScript xref flag through the UI Quarantine tab and `/api/quarantine` without exposing the search index.

### Negative and Trade-offs

- **Light-text on dark-background PDFs:** Documents styled with white text (`>= 0xEFEFEF`) intentionally rendered over dark banner fills will trigger `PDF_INVISIBLE_COLOR` false positives on those spans because PyMuPDF span extraction checks foreground RGB/alpha without full raster contrast rendering.
- **Footnotes smaller than 4.5pt:** Extremely small legal fine print below `4.5pt` will be quarantined by `PDF_MICRO_FONT` and visible only in the Quarantine panel rather than indexed for Q&A.
- **Pattern scope:** Novel indirect prompt injections phrased in normal-size, dark-colored visible text without matching `PROMPT_INJECTION_PATTERNS` are not caught by regex alone; BriefIT mitigates residual risk through extractive-first synthesis (no LLM instruction execution by default) and read-only MCP tool enforcement (ADR-001, `src/briefit/web/mcp.py`).
