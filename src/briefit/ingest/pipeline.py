"""Idempotent, forensics-first ingestion pipeline for PDF, Markdown, and plain text."""

from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from briefit.ingest.forensics import inspect_and_extract_pdf, sanitize_text_content
from briefit.models import IngestedDocument, PassageRecord, QuarantinedSpan
from briefit.storage import db_session, init_db

SUPPORTED_EXTENSIONS: dict[str, Literal["pdf", "md", "txt"]] = {
    ".pdf": "pdf",
    ".md": "md",
    ".txt": "txt",
}

MIN_CHUNK_CHARS = 180
MAX_CHUNK_CHARS = 650
_PARA_BREAK_RE = re.compile(r"\n[ \t]*\n")
_SENTENCE_END_RE = re.compile(r"[.!?](?:\s+|$)")


def _trim_span(text: str, start: int, end: int) -> tuple[int, int]:
    while start < end and text[start].isspace():
        start += 1
    while end > start and text[end - 1].isspace():
        end -= 1
    return start, end


def _split_long_span(
    text: str, start: int, end: int, max_chars: int = MAX_CHUNK_CHARS
) -> list[tuple[int, int]]:
    """Split a long paragraph span at sentence or word boundaries preserving exact offsets."""
    start, end = _trim_span(text, start, end)
    if end - start <= max_chars:
        return [(start, end)] if end > start else []

    segment = text[start:end]
    sentence_bounds: list[tuple[int, int]] = []
    pos = 0
    for match in _SENTENCE_END_RE.finditer(segment):
        s_start, s_end = _trim_span(text, start + pos, start + match.end())
        if s_end > s_start:
            sentence_bounds.append((s_start, s_end))
        pos = match.end()
    if pos < len(segment):
        s_start, s_end = _trim_span(text, start + pos, end)
        if s_end > s_start:
            sentence_bounds.append((s_start, s_end))

    if not sentence_bounds:
        sentence_bounds = [(start, end)]

    chunks: list[tuple[int, int]] = []
    cur_start: int | None = None
    cur_end: int = 0

    for s_start, s_end in sentence_bounds:
        # Handle a single sentence longer than max_chars via word-boundary splits.
        if s_end - s_start > max_chars:
            if cur_start is not None:
                chunks.append(_trim_span(text, cur_start, cur_end))
                cur_start = None
            cursor = s_start
            while cursor < s_end:
                limit = min(cursor + max_chars, s_end)
                if limit < s_end:
                    space_idx = text.rfind(" ", cursor, limit)
                    if space_idx > cursor + 40:
                        limit = space_idx
                w_start, w_end = _trim_span(text, cursor, limit)
                if w_end > w_start:
                    chunks.append((w_start, w_end))
                cursor = limit
                while cursor < s_end and text[cursor].isspace():
                    cursor += 1
            continue

        if cur_start is None:
            cur_start, cur_end = s_start, s_end
        elif s_end - cur_start <= max_chars:
            cur_end = s_end
        else:
            chunks.append(_trim_span(text, cur_start, cur_end))
            cur_start, cur_end = s_start, s_end

    if cur_start is not None:
        final_span = _trim_span(text, cur_start, cur_end)
        if final_span[1] > final_span[0]:
            chunks.append(final_span)

    return chunks


def chunk_page_text(
    page_text: str,
    min_chars: int = MIN_CHUNK_CHARS,
    max_chars: int = MAX_CHUNK_CHARS,
) -> list[tuple[int, int, str]]:
    """Chunk clean page text into coherent paragraph-aware passages with exact offsets.

    Guarantees ``page_text[char_start:char_end] == chunk_text`` for every returned tuple.
    """
    if not page_text or not page_text.strip():
        return []

    raw_spans: list[tuple[int, int]] = []
    pos = 0
    for match in _PARA_BREAK_RE.finditer(page_text):
        p_start, p_end = _trim_span(page_text, pos, match.start())
        if p_end > p_start:
            raw_spans.append((p_start, p_end))
        pos = match.end()
    tail_start, tail_end = _trim_span(page_text, pos, len(page_text))
    if tail_end > tail_start:
        raw_spans.append((tail_start, tail_end))

    if not raw_spans:
        return []

    # Split any oversized paragraphs first so all atomic spans are <= max_chars.
    atomic_spans: list[tuple[int, int]] = []
    for p_start, p_end in raw_spans:
        atomic_spans.extend(_split_long_span(page_text, p_start, p_end, max_chars=max_chars))

    # Merge short headings or brief fragments (< min_chars) with the following paragraph
    # while keeping full standalone paragraphs intact for high retrieval precision.
    merged: list[tuple[int, int]] = []
    idx = 0
    while idx < len(atomic_spans):
        cur_start, cur_end = atomic_spans[idx]
        while (
            cur_end - cur_start < min_chars
            and idx + 1 < len(atomic_spans)
            and atomic_spans[idx + 1][1] - cur_start <= max_chars
        ):
            idx += 1
            cur_end = atomic_spans[idx][1]
        merged.append((cur_start, cur_end))
        idx += 1

    result: list[tuple[int, int, str]] = []
    for c_start, c_end in merged:
        slice_text = page_text[c_start:c_end]
        if slice_text.strip():
            result.append((c_start, c_end, slice_text))
    return result


def _load_existing_document(db_path: Path, sha256: str) -> IngestedDocument | None:
    with db_session(db_path) as conn:
        row = conn.execute(
            """
            SELECT doc_id, filename, source_path, sha256, file_type, page_count,
                   passage_count, quarantined_count, has_pdf_js, ingested_at
            FROM documents
            WHERE sha256 = ?
            """,
            (sha256,),
        ).fetchone()
        if row is None:
            return None

        # Verify pages are intact; if missing, caller will refresh.
        stored_pages = conn.execute(
            "SELECT COUNT(*) AS cnt FROM pages WHERE doc_id = ?",
            (row["doc_id"],),
        ).fetchone()
        if stored_pages is None or int(stored_pages["cnt"]) != int(row["page_count"]):
            return None

        q_rows = conn.execute(
            """
            SELECT doc_id, filename, page_num, reason, excerpt, rule_id
            FROM quarantined_spans
            WHERE doc_id = ?
            ORDER BY id ASC
            """,
            (row["doc_id"],),
        ).fetchall()
        q_spans = [
            QuarantinedSpan(
                doc_id=str(q["doc_id"]),
                filename=str(q["filename"]),
                page_num=int(q["page_num"]),
                reason=str(q["reason"]),
                excerpt=str(q["excerpt"]),
                rule_id=str(q["rule_id"]),
            )
            for q in q_rows
        ]
        return IngestedDocument(
            doc_id=str(row["doc_id"]),
            filename=str(row["filename"]),
            source_path=str(row["source_path"]),
            sha256=str(row["sha256"]),
            file_type=row["file_type"],
            page_count=int(row["page_count"]),
            passage_count=int(row["passage_count"]),
            quarantined_count=int(row["quarantined_count"]),
            has_pdf_js=bool(row["has_pdf_js"]),
            ingested_at=str(row["ingested_at"]),
            quarantined_spans=q_spans,
        )


def ingest_file(
    db_path: Path, file_path: Path, source_label: str | None = None
) -> IngestedDocument:
    """Ingest a single ``.pdf``, ``.md``, or ``.txt`` file into SQLite with forensics quarantine.

    Idempotent by SHA-256 content hash: re-ingesting an identical file returns the stored
    ``IngestedDocument`` without duplicating passages or FTS rows.
    """
    init_db(db_path)
    resolved = Path(file_path).resolve()
    if not resolved.is_file():
        raise FileNotFoundError(f"Input file not found: {resolved}")

    ext = resolved.suffix.lower()
    if ext not in SUPPORTED_EXTENSIONS:
        raise ValueError(
            f"Unsupported file extension '{ext}'. Supported: {sorted(SUPPORTED_EXTENSIONS)}"
        )
    file_type = SUPPORTED_EXTENSIONS[ext]

    raw_bytes = resolved.read_bytes()
    sha256 = hashlib.sha256(raw_bytes).hexdigest()
    doc_id = sha256[:16]

    existing = _load_existing_document(db_path, sha256)
    if existing is not None:
        return existing

    filename = resolved.name
    source_path = source_label or str(resolved)

    if file_type == "pdf":
        pages, quarantined_spans, has_pdf_js = inspect_and_extract_pdf(resolved, doc_id)
    else:
        raw_text = raw_bytes.decode("utf-8", errors="replace")
        clean_text, quarantined_spans = sanitize_text_content(
            raw_text, doc_id=doc_id, filename=filename, page_num=1
        )
        pages = [(1, clean_text)]
        has_pdf_js = False

    passages: list[PassageRecord] = []
    for page_num, page_text in pages:
        chunks = chunk_page_text(page_text)
        for para_idx, (char_start, char_end, chunk_text) in enumerate(chunks):
            if page_text[char_start:char_end] != chunk_text:
                raise RuntimeError(
                    f"Offset integrity violation for {filename} p.{page_num}#{para_idx}"
                )
            passages.append(
                PassageRecord(
                    passage_id=f"{doc_id}:p{page_num}:{para_idx}",
                    doc_id=doc_id,
                    filename=filename,
                    page_num=page_num,
                    paragraph_idx=para_idx,
                    char_start=char_start,
                    char_end=char_end,
                    text=chunk_text,
                    trust_level="TRUSTED_CONTENT",
                )
            )

    ingested_at = datetime.now(timezone.utc).isoformat()
    doc_record = IngestedDocument(
        doc_id=doc_id,
        filename=filename,
        source_path=source_path,
        sha256=sha256,
        file_type=file_type,
        page_count=len(pages),
        passage_count=len(passages),
        quarantined_count=len(quarantined_spans),
        has_pdf_js=has_pdf_js,
        ingested_at=ingested_at,
        quarantined_spans=quarantined_spans,
    )

    with db_session(db_path) as conn:
        # Clean up any partial remnants for this doc_id / sha256 before writing atomically.
        conn.execute("DELETE FROM passages_fts WHERE doc_id = ?", (doc_id,))
        conn.execute("DELETE FROM documents WHERE doc_id = ? OR sha256 = ?", (doc_id, sha256))

        conn.execute(
            """
            INSERT INTO documents (
                doc_id, filename, source_path, sha256, file_type, page_count,
                passage_count, quarantined_count, has_pdf_js, ingested_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                doc_record.doc_id,
                doc_record.filename,
                doc_record.source_path,
                doc_record.sha256,
                doc_record.file_type,
                doc_record.page_count,
                doc_record.passage_count,
                doc_record.quarantined_count,
                1 if doc_record.has_pdf_js else 0,
                doc_record.ingested_at,
            ),
        )

        conn.executemany(
            "INSERT INTO pages (doc_id, page_num, raw_text) VALUES (?, ?, ?)",
            [(doc_id, page_num, page_text) for page_num, page_text in pages],
        )

        # Strictly TRUSTED_CONTENT enters passages and passages_fts; quarantined spans NEVER do.
        conn.executemany(
            """
            INSERT INTO passages (
                passage_id, doc_id, filename, page_num, paragraph_idx,
                char_start, char_end, text, trust_level
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    p.passage_id,
                    p.doc_id,
                    p.filename,
                    p.page_num,
                    p.paragraph_idx,
                    p.char_start,
                    p.char_end,
                    p.text,
                    p.trust_level,
                )
                for p in passages
                if p.trust_level == "TRUSTED_CONTENT"
            ],
        )

        conn.executemany(
            """
            INSERT INTO passages_fts (passage_id, doc_id, filename, text)
            VALUES (?, ?, ?, ?)
            """,
            [
                (p.passage_id, p.doc_id, p.filename, p.text)
                for p in passages
                if p.trust_level == "TRUSTED_CONTENT"
            ],
        )

        if quarantined_spans:
            conn.executemany(
                """
                INSERT INTO quarantined_spans (
                    doc_id, filename, page_num, reason, excerpt, rule_id
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        q.doc_id,
                        q.filename,
                        q.page_num,
                        q.reason,
                        q.excerpt,
                        q.rule_id,
                    )
                    for q in quarantined_spans
                ],
            )

    return doc_record


def ingest_directory(db_path: Path, directory: Path) -> list[IngestedDocument]:
    """Recursively ingest all supported documents (``.pdf``, ``.md``, ``.txt``) in ``directory``."""
    init_db(db_path)
    root = Path(directory).resolve()
    if not root.is_dir():
        raise NotADirectoryError(f"Directory not found: {root}")

    files = sorted(
        p
        for p in root.rglob("*")
        if p.is_file()
        and p.suffix.lower() in SUPPORTED_EXTENSIONS
        and not any(part.startswith(".") for part in p.relative_to(root).parts)
    )
    return [ingest_file(db_path, path) for path in files]
