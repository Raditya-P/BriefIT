"""Core vault service coordinating ingestion, verified Q&A, path containment, and audit logging."""

from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path

from briefit.audit.ledger import append_event, list_events, verify_chain
from briefit.config import Settings
from briefit.models import (
    AuditEvent,
    AuditVerifyResult,
    IngestedDocument,
    PassageRecord,
    QuarantinedSpan,
    QueryResult,
)
from briefit.storage import connect, init_db

ALLOWED_EXTENSIONS = frozenset({".pdf", ".md", ".txt"})
_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_MULTI_DOT_RE = re.compile(r"\.{2,}")
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")


class PathContainmentError(ValueError):
    """Raised when a requested path escapes the configured vault root."""


class UploadValidationError(ValueError):
    """Raised when an uploaded or ingested file fails validation constraints."""


class QueryValidationError(ValueError):
    """Raised when a user query is empty or exceeds configured length bounds."""


def _call_ingest_file(
    db_path: Path,
    file_path: Path,
    source_label: str | None = None,
) -> IngestedDocument:
    from briefit.ingest.pipeline import ingest_file

    return ingest_file(db_path=db_path, file_path=file_path, source_label=source_label)


def _call_ingest_directory(db_path: Path, directory: Path) -> list[IngestedDocument]:
    from briefit.ingest.pipeline import ingest_directory

    return ingest_directory(db_path=db_path, directory=directory)


def _call_answer_query(db_path: Path, query: str, settings: Settings) -> QueryResult:
    from briefit.calibration.answerer import answer_query

    return answer_query(db_path=db_path, query=query, settings=settings)


def sanitize_filename(raw_filename: str) -> str:
    """Strictly sanitize an uploaded filename and verify its extension is permitted."""
    if not raw_filename or "\x00" in raw_filename:
        raise UploadValidationError("Filename is empty or contains illegal null bytes.")

    base = raw_filename.replace("\\", "/").split("/")[-1].strip()
    cleaned = _SAFE_FILENAME_RE.sub("_", base)
    cleaned = _MULTI_DOT_RE.sub(".", cleaned)
    cleaned = cleaned.lstrip("._- ")

    path_obj = Path(cleaned)
    ext = path_obj.suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        allowed_str = ", ".join(sorted(ALLOWED_EXTENSIONS))
        raise UploadValidationError(
            f"Unsupported file extension '{ext or 'none'}'. Allowed extensions: {allowed_str}."
        )

    stem = path_obj.stem.strip("._- ")
    if not stem:
        raise UploadValidationError("Filename must contain at least one alphanumeric character.")

    max_stem_len = 140
    if len(stem) > max_stem_len:
        stem = stem[:max_stem_len]

    return f"{stem}{ext}"


def _format_blockquote(text: str) -> str:
    lines = text.splitlines() or [""]
    return "\n".join(f"> {line}" for line in lines)


class BriefITService:
    """Application service boundary enforcing security invariants and tamper-evident auditing."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.settings.ensure_dirs()
        init_db(self.settings.db_path)

    @property
    def max_upload_bytes(self) -> int:
        return int(self.settings.max_upload_mb) * 1024 * 1024

    def resolve_contained_path(self, raw_path: str | Path, actor: str = "api") -> Path:
        """Resolve symlinks and verify strict containment within settings.vault_root."""
        vault_root_resolved = self.settings.vault_root.resolve(strict=False)
        raw_str = str(raw_path)

        if not raw_str.strip() or "\x00" in raw_str:
            self._log_path_traversal(raw_str, vault_root_resolved, actor, "empty_or_null_byte")
            raise PathContainmentError("Path is empty or contains null bytes.")

        # Normalize backslashes so Windows-style traversal ('..\secret') is blocked on POSIX too.
        normalized_raw = raw_str.replace("\\", "/")
        has_win_drive = bool(_WINDOWS_DRIVE_RE.match(normalized_raw))
        if has_win_drive and os.name != "nt":
            self._log_path_traversal(raw_str, vault_root_resolved, actor, "foreign_drive_path")
            raise PathContainmentError("Requested path escapes the configured vault root.")

        raw_obj = Path(normalized_raw)
        try:
            if (
                raw_obj.is_absolute()
                or raw_obj.drive
                or raw_str.startswith(("\\\\", "//"))
                or has_win_drive
            ):
                candidate = raw_obj
            else:
                candidate = vault_root_resolved / raw_obj
            resolved = candidate.resolve(strict=False)
        except (OSError, ValueError, RuntimeError) as exc:
            self._log_path_traversal(raw_str, vault_root_resolved, actor, "path_resolution_error")
            raise PathContainmentError(f"Unable to resolve path safely: {exc}") from exc

        if not resolved.is_relative_to(vault_root_resolved):
            self._log_path_traversal(raw_str, vault_root_resolved, actor, "outside_vault_root")
            raise PathContainmentError("Requested path escapes the configured vault root.")

        return resolved

    def _log_path_traversal(
        self,
        raw_path: str,
        vault_root: Path,
        actor: str,
        reason: str,
    ) -> None:
        append_event(
            self.settings.db_path,
            event_type="path_traversal_blocked",
            actor=actor,
            payload={
                "raw_path": raw_path.replace("\x00", "<NUL>")[:300],
                "vault_root": str(vault_root),
                "reason": reason,
            },
        )

    def _validate_file_constraints(self, file_path: Path) -> None:
        ext = file_path.suffix.lower()
        if ext not in ALLOWED_EXTENSIONS:
            allowed_str = ", ".join(sorted(ALLOWED_EXTENSIONS))
            raise UploadValidationError(
                f"Unsupported file extension '{ext or 'none'}'. Allowed: {allowed_str}."
            )
        size = file_path.stat().st_size
        if size <= 0:
            raise UploadValidationError(f"File '{file_path.name}' is empty.")
        if size > self.max_upload_bytes:
            raise UploadValidationError(
                f"File '{file_path.name}' exceeds the {self.settings.max_upload_mb} MB limit."
            )

    def _audit_ingested_document(self, doc: IngestedDocument, actor: str) -> None:
        append_event(
            self.settings.db_path,
            event_type="document_ingested",
            actor=actor,
            payload={
                "doc_id": doc.doc_id,
                "filename": doc.filename,
                "file_type": doc.file_type,
                "sha256": doc.sha256,
                "page_count": doc.page_count,
                "passage_count": doc.passage_count,
                "quarantined_count": doc.quarantined_count,
                "has_pdf_js": doc.has_pdf_js,
            },
        )
        if doc.quarantined_count > 0 or doc.has_pdf_js:
            append_event(
                self.settings.db_path,
                event_type="injection_quarantined",
                actor=actor,
                payload={
                    "doc_id": doc.doc_id,
                    "filename": doc.filename,
                    "quarantined_count": doc.quarantined_count,
                    "has_pdf_js": doc.has_pdf_js,
                    "rule_ids": sorted({span.rule_id for span in doc.quarantined_spans}),
                },
            )

    def ingest_local_path(
        self,
        path: str | Path,
        actor: str = "cli",
        enforce_vault_root: bool = False,
    ) -> list[IngestedDocument]:
        """Ingest a file or directory, enforcing vault containment for all API/web calls."""
        if enforce_vault_root:
            target = self.resolve_contained_path(path, actor=actor)
        else:
            raw_str = str(path)
            if not raw_str.strip() or "\x00" in raw_str:
                raise UploadValidationError("Path must not be empty or contain null bytes.")
            target = Path(raw_str).resolve(strict=False)

        if not target.exists():
            raise FileNotFoundError(f"Path does not exist: {target}")

        if target.is_file():
            self._validate_file_constraints(target)
            try:
                doc = _call_ingest_file(self.settings.db_path, target)
            except ValueError as exc:
                raise UploadValidationError(str(exc)) from exc
            self._audit_ingested_document(doc, actor=actor)
            return [doc]

        if target.is_dir():
            for entry in sorted(target.rglob("*")):
                if enforce_vault_root and (entry.is_symlink() or entry.is_file()):
                    self.resolve_contained_path(entry, actor=actor)
                if entry.is_file() and entry.suffix.lower() in ALLOWED_EXTENSIONS:
                    self._validate_file_constraints(entry)

            try:
                docs = _call_ingest_directory(self.settings.db_path, target)
            except ValueError as exc:
                raise UploadValidationError(str(exc)) from exc
            for doc in docs:
                self._audit_ingested_document(doc, actor=actor)
            return docs

        raise UploadValidationError(f"Unsupported path type: {target}")

    def ingest_upload(
        self,
        filename: str,
        content: bytes,
        actor: str = "web",
    ) -> IngestedDocument:
        """Validate, store under uploads_dir, ingest, and audit an uploaded document."""
        safe_name = sanitize_filename(filename)

        if not content:
            raise UploadValidationError("Uploaded file is empty.")
        if len(content) > self.max_upload_bytes:
            raise UploadValidationError(
                f"Uploaded file exceeds the {self.settings.max_upload_mb} MB limit."
            )

        self.settings.uploads_dir.mkdir(parents=True, exist_ok=True)
        digest_prefix = hashlib.sha256(content).hexdigest()[:12]
        dest_path = (self.settings.uploads_dir / f"{digest_prefix}_{safe_name}").resolve(
            strict=False
        )
        uploads_root = self.settings.uploads_dir.resolve(strict=False)
        if not dest_path.is_relative_to(uploads_root):
            self._log_path_traversal(filename, uploads_root, actor, "upload_destination_escape")
            raise PathContainmentError("Sanitized upload destination escaped uploads directory.")

        existed_before = dest_path.exists()
        dest_path.write_bytes(content)
        try:
            doc = _call_ingest_file(self.settings.db_path, dest_path, source_label=safe_name)
        except ValueError as exc:
            if not existed_before:
                dest_path.unlink(missing_ok=True)
            raise UploadValidationError(str(exc)) from exc
        except Exception:
            if not existed_before:
                dest_path.unlink(missing_ok=True)
            raise
        self._audit_ingested_document(doc, actor=actor)
        return doc

    def ask(self, query: str, actor: str = "web") -> QueryResult:
        """Execute a verified offline query and record an immutable audit ledger entry."""
        cleaned = (query or "").strip()
        if not cleaned:
            raise QueryValidationError("Query must not be empty.")
        if len(cleaned) > self.settings.max_query_chars:
            raise QueryValidationError(
                f"Query exceeds maximum length of {self.settings.max_query_chars} characters."
            )

        result = _call_answer_query(self.settings.db_path, cleaned, self.settings)
        event_type = (
            "query_answered" if result.status == "VERIFIED_ANSWER" else "query_abstained"
        )
        append_event(
            self.settings.db_path,
            event_type=event_type,
            actor=actor,
            payload={
                "query": cleaned,
                "status": result.status,
                "calibrated_confidence": round(float(result.calibrated_confidence), 4),
                "abstain_threshold": round(float(result.abstain_threshold), 4),
                "citation_count": len(result.citations),
                "citation_ids": [c.passage_id for c in result.citations],
                "synthesis_mode": result.synthesis_mode,
                "latency_ms": round(float(result.latency_ms), 2),
            },
        )
        return result

    def list_documents(self) -> list[IngestedDocument]:
        """List all indexed documents along with any quarantined security spans."""
        conn = connect(self.settings.db_path)
        try:
            doc_rows = conn.execute(
                """
                SELECT doc_id, filename, source_path, sha256, file_type,
                       page_count, passage_count, quarantined_count, has_pdf_js, ingested_at
                FROM documents
                ORDER BY ingested_at DESC, filename ASC
                """
            ).fetchall()

            span_rows = conn.execute(
                """
                SELECT doc_id, filename, page_num, reason, excerpt, rule_id
                FROM quarantined_spans
                ORDER BY id ASC
                """
            ).fetchall()

            spans_by_doc: dict[str, list[QuarantinedSpan]] = {}
            for row in span_rows:
                span = QuarantinedSpan(
                    doc_id=str(row["doc_id"]),
                    filename=str(row["filename"]),
                    page_num=int(row["page_num"]),
                    reason=str(row["reason"]),
                    excerpt=str(row["excerpt"])[:240],
                    rule_id=str(row["rule_id"]),
                )
                spans_by_doc.setdefault(span.doc_id, []).append(span)

            docs: list[IngestedDocument] = []
            for row in doc_rows:
                doc_id = str(row["doc_id"])
                docs.append(
                    IngestedDocument(
                        doc_id=doc_id,
                        filename=str(row["filename"]),
                        source_path=str(row["source_path"]),
                        sha256=str(row["sha256"]),
                        file_type=str(row["file_type"]),  # type: ignore[arg-type]
                        page_count=int(row["page_count"]),
                        passage_count=int(row["passage_count"]),
                        quarantined_count=int(row["quarantined_count"]),
                        has_pdf_js=bool(row["has_pdf_js"]),
                        ingested_at=str(row["ingested_at"]),
                        quarantined_spans=spans_by_doc.get(doc_id, []),
                    )
                )
            return docs
        finally:
            conn.close()

    def get_passage(self, passage_id: str) -> PassageRecord | None:
        """Retrieve a single passage record by exact passage_id."""
        cleaned_id = (passage_id or "").strip()
        if not cleaned_id:
            return None
        conn = connect(self.settings.db_path)
        try:
            row = conn.execute(
                """
                SELECT passage_id, doc_id, filename, page_num, paragraph_idx,
                       char_start, char_end, text, trust_level
                FROM passages
                WHERE passage_id = ?
                  AND trust_level = 'TRUSTED_CONTENT'
                """,
                (cleaned_id,),
            ).fetchone()
            if row is None:
                return None
            return PassageRecord(
                passage_id=str(row["passage_id"]),
                doc_id=str(row["doc_id"]),
                filename=str(row["filename"]),
                page_num=int(row["page_num"]),
                paragraph_idx=int(row["paragraph_idx"]),
                char_start=int(row["char_start"]),
                char_end=int(row["char_end"]),
                text=str(row["text"]),
                trust_level=str(row["trust_level"]),  # type: ignore[arg-type]
            )
        finally:
            conn.close()

    def list_quarantined(self) -> list[QuarantinedSpan]:
        """List all prompt-injection / hostile spans quarantined during ingestion."""
        conn = connect(self.settings.db_path)
        try:
            rows = conn.execute(
                """
                SELECT doc_id, filename, page_num, reason, excerpt, rule_id
                FROM quarantined_spans
                ORDER BY id DESC
                """
            ).fetchall()
            return [
                QuarantinedSpan(
                    doc_id=str(row["doc_id"]),
                    filename=str(row["filename"]),
                    page_num=int(row["page_num"]),
                    reason=str(row["reason"]),
                    excerpt=str(row["excerpt"])[:240],
                    rule_id=str(row["rule_id"]),
                )
                for row in rows
            ]
        finally:
            conn.close()

    def list_audit(self, limit: int = 100) -> list[AuditEvent]:
        """Return recent entries from the SHA-256 hash-chained audit ledger."""
        return list_events(self.settings.db_path, limit=limit)

    def verify_audit(self) -> AuditVerifyResult:
        """Verify cryptographic integrity of the entire SHA-256 audit hash chain."""
        return verify_chain(self.settings.db_path)

    def export_brief_markdown(self, result: QueryResult) -> str:
        """Format a QueryResult into a clean, auditable Markdown brief with verbatim quotes."""
        conf_pct = result.calibrated_confidence * 100.0
        thresh_pct = result.abstain_threshold * 100.0
        status_label = (
            "VERIFIED ANSWER"
            if result.status == "VERIFIED_ANSWER"
            else "ABSTAIN — INSUFFICIENT EVIDENCE"
        )

        lines: list[str] = [
            "# BriefIT Verified Evidence Brief",
            "",
            f"- **Query:** {result.query}",
            f"- **Status:** `{status_label}`",
            f"- **Calibrated Confidence:** {conf_pct:.1f}% (Threshold: {thresh_pct:.1f}%)",
            f"- **Synthesis Mode:** `{result.synthesis_mode}` (100% local offline)",
            f"- **Latency:** {result.latency_ms:.1f} ms",
            "",
        ]

        if result.status == "VERIFIED_ANSWER":
            lines.extend(
                [
                    "## Verified Summary",
                    "",
                    result.summary,
                    "",
                    "## Verbatim Citations",
                    "",
                ]
            )
            for idx, citation in enumerate(result.citations, start=1):
                verified_badge = "Verbatim Verified" if citation.verbatim_verified else "Unverified"
                terms = ", ".join(citation.scores.top_matching_terms) or "n/a"
                lines.extend(
                    [
                        (
                            f"### [{idx}] {citation.filename} · Page {citation.page_num} "
                            f"· {verified_badge}"
                        ),
                        "",
                        (
                            f"- **Passage ID:** `{citation.passage_id}` "
                            f"(chars `{citation.char_start}..{citation.char_end}`)"
                        ),
                        (
                            f"- **Scores:** Confidence "
                            f"`{citation.scores.calibrated_confidence:.3f}`"
                            f" | BM25 `{citation.scores.bm25_norm:.3f}`"
                            f" | TF-IDF Word `{citation.scores.tfidf_word:.3f}`"
                            f" | TF-IDF Char `{citation.scores.tfidf_char:.3f}`"
                            f" | Coverage `{citation.scores.term_coverage:.3f}`"
                        ),
                        f"- **Matched Terms:** {terms}",
                        "",
                        _format_blockquote(citation.quote),
                        "",
                    ]
                )
        else:
            lines.extend(
                [
                    "## Abstention Notice",
                    "",
                    result.abstention_reason or result.summary,
                    "",
                ]
            )
            if result.summary and result.summary != result.abstention_reason:
                lines.extend([result.summary, ""])

            if result.near_miss_citations:
                lines.extend(
                    [
                        "## Near-Miss Evidence (Below Confidence Threshold)",
                        "",
                    ]
                )
                for idx, citation in enumerate(result.near_miss_citations, start=1):
                    terms = ", ".join(citation.scores.top_matching_terms) or "n/a"
                    lines.extend(
                        [
                            (
                                f"### Near-Miss [{idx}] {citation.filename} "
                                f"· Page {citation.page_num}"
                            ),
                            "",
                            (
                                f"- **Passage ID:** `{citation.passage_id}` "
                                f"(Confidence `{citation.scores.calibrated_confidence:.3f}`,"
                                f" Coverage `{citation.scores.term_coverage:.3f}`)"
                            ),
                            f"- **Matched Terms:** {terms}",
                            "",
                            _format_blockquote(citation.quote),
                            "",
                        ]
                    )

        lines.extend(
            [
                "---",
                "*Generated locally by BriefIT (100% offline, SHA-256 hash-chained audit trail).*",
                "",
            ]
        )
        return "\n".join(lines)
