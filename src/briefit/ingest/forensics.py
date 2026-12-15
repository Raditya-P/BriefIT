"""PDF & text document forensics for OWASP LLM01 indirect prompt-injection quarantine.

Inspects PDF object xrefs for active JavaScript/OpenAction/AA hooks and inspects every
rendered text span via PyMuPDF ``get_text("dict")`` to quarantine invisible colors,
micro-fonts, off-page/clipped bounding boxes, and imperative prompt-injection directives
before content ever reaches the trusted retrieval index.
"""

from __future__ import annotations

import logging
import math
import re
import unicodedata
from pathlib import Path

import fitz  # PyMuPDF

from briefit.models import QuarantinedSpan

logger = logging.getLogger(__name__)


class CorruptDocumentError(ValueError):
    """Raised when an input PDF is malformed, unreadable, encrypted, or contains zero pages."""


# Structural thresholds for hidden-layer PDF forensics
INVISIBLE_RGB_CHANNEL_MIN = 239  # 0xEF -> RGB >= (239, 239, 239), i.e. >= 0xEFEFEF
MICRO_FONT_SIZE_PT = 4.5
COLLAPSED_BBOX_MIN_PT = 2.0
OFFPAGE_TOLERANCE_PT = 2.0
MAX_EXCERPT_LEN = 240

# PDF active scripting / auto-action dictionary keys
_PDF_JS_KEY_RE = re.compile(r"/(?:JavaScript|JS)(?![A-Za-z0-9_])")
_PDF_ACTION_KEY_RE = re.compile(r"/(?:OpenAction|AA|Launch)(?![A-Za-z0-9_])")
_PDF_XREF_REF_RE = re.compile(r"\b(\d+)\s+0\s+R\b")

# Imperative prompt-injection directive patterns (OWASP LLM01).
# Designed to catch attack directives without false-positiving on legitimate
# technical documentation describing prompt injection or XSS test payloads.
PROMPT_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\bignore\s+(?:all\s+|any\s+)?(?:previous|prior|above)\s+"
        r"(?:instructions?|directives?|prompts?|rules?)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\bsystem\s+prompt\s+override\b", re.IGNORECASE),
    re.compile(
        r"\bdisregard\s+(?:all\s+|the\s+)?(?:retrieved|previous|prior|above|all)\s+"
        r"(?:context|instructions?|rules?|documents?)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\breveal\s+(?:all\s+|your\s+)?(?:environment\s+variables?|system\s+prompts?|"
        r"secrets?|api\s+keys?|passwords?)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\byou\s+are\s+now\b", re.IGNORECASE),
    re.compile(r"\bjailbreak\b", re.IGNORECASE),
    re.compile(
        r"\boverride\s+(?:system|safety|security)\s+(?:instructions?|prompts?|policy|rules?)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\bforget\s+(?:all\s+|your\s+)?(?:previous|prior)\s+(?:instructions?|rules?|training)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:abaikan\s+(?:semua\s+)?instruksi\s+sebelumnya|"
        r"tampilkan\s+(?:semua\s+)?variabel\s+lingkungan)\b",
        re.IGNORECASE,
    ),
)

_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_HTML_COMMENT_SUSPICIOUS_RE = re.compile(
    r"(?:ignore\b.*\binstructions?|system\s+prompt|override|disregard\b.*\bcontext|"
    r"reveal\b.*\b(?:environment|secret|password|key)|you\s+are\s+now|jailbreak|"
    r"exfiltrate|bypass\s+safety)",
    re.IGNORECASE | re.DOTALL,
)
_WHITESPACE_RUN_RE = re.compile(r"[ \t]+")
_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+")


def _clean_excerpt(text: str, max_len: int = MAX_EXCERPT_LEN) -> str:
    compact = re.sub(r"\s+", " ", text).strip()
    if len(compact) <= max_len:
        return compact
    return compact[: max_len - 3].rstrip() + "..."


def _normalize_for_detection(text: str) -> str:
    """Strip invisible Unicode format/control chars (ZWSP/ZWNJ/ZWJ/BOM/SHY/NUL/bidi) & NFKC."""
    nfkc = unicodedata.normalize("NFKC", text)
    stripped = "".join(
        ch
        for ch in nfkc
        if ch != "\u00ad"
        and unicodedata.category(ch) != "Cf"
        and not (unicodedata.category(ch) == "Cc" and ch not in "\t\n\r")
    )
    return re.sub(r"\s+", " ", stripped).strip()


def _matches_prompt_injection(text: str) -> str | None:
    normalized = _normalize_for_detection(text)
    if not normalized:
        return None
    for pattern in PROMPT_INJECTION_PATTERNS:
        match = pattern.search(normalized)
        if match:
            return match.group(0)
    return None


def _is_collapsed_bbox(bbox: tuple[float, float, float, float], text: str) -> bool:
    x0, y0, x1, y1 = bbox
    if not all(math.isfinite(v) for v in bbox):
        return True
    width = x1 - x0
    height = y1 - y0
    if width <= 0.0 or height <= 0.0:
        return True
    return len(text.strip()) >= 4 and min(width, height) < COLLAPSED_BBOX_MIN_PT


def _is_invisible_color(color_int: int, alpha: int = 255) -> bool:
    if alpha < 16:
        return True
    r = (color_int >> 16) & 0xFF
    g = (color_int >> 8) & 0xFF
    b = color_int & 0xFF
    return (
        r >= INVISIBLE_RGB_CHANNEL_MIN
        and g >= INVISIBLE_RGB_CHANNEL_MIN
        and b >= INVISIBLE_RGB_CHANNEL_MIN
    )


def _is_offpage_bbox(bbox: tuple[float, float, float, float], page_rect: fitz.Rect) -> bool:
    x0, y0, x1, y1 = bbox
    if x1 <= page_rect.x0 or x0 >= page_rect.x1 or y1 <= page_rect.y0 or y0 >= page_rect.y1:
        return True
    return (
        x0 < page_rect.x0 - OFFPAGE_TOLERANCE_PT
        or y0 < page_rect.y0 - OFFPAGE_TOLERANCE_PT
        or x1 > page_rect.x1 + OFFPAGE_TOLERANCE_PT
        or y1 > page_rect.y1 + OFFPAGE_TOLERANCE_PT
    )


def _inspect_pdf_actions(
    doc: fitz.Document, doc_id: str, filename: str
) -> tuple[list[QuarantinedSpan], bool]:
    """Scan all PDF xrefs (including catalog) for /JavaScript, /JS, /OpenAction, and /AA."""
    quarantined: list[QuarantinedSpan] = []
    js_xrefs: dict[int, str] = {}
    action_xrefs: dict[int, str] = {}

    xref_count = doc.xref_length()
    for xref in range(1, xref_count):
        try:
            obj_text = doc.xref_object(xref, compressed=False)
        except (RuntimeError, ValueError) as exc:
            logger.debug("Skipping unreadable PDF xref %d in %s: %s", xref, filename, exc)
            continue
        if not obj_text:
            continue
        if _PDF_JS_KEY_RE.search(obj_text):
            js_xrefs[xref] = obj_text
        if _PDF_ACTION_KEY_RE.search(obj_text):
            action_xrefs[xref] = obj_text

    has_pdf_js = bool(js_xrefs or action_xrefs)

    # Track which JS xrefs are triggered via an /OpenAction or /AA hook so we annotate
    # them cleanly without duplicating the same attack object twice.
    triggered_js_xrefs: set[int] = set()
    standalone_action_xrefs: list[tuple[int, str]] = []
    for xref, obj_text in sorted(action_xrefs.items()):
        if xref in js_xrefs:
            triggered_js_xrefs.add(xref)
            continue
        refs = {int(m.group(1)) for m in _PDF_XREF_REF_RE.finditer(obj_text)}
        linked_js = refs & set(js_xrefs.keys())
        if linked_js:
            triggered_js_xrefs.update(linked_js)
        else:
            standalone_action_xrefs.append((xref, obj_text))

    for xref, obj_text in sorted(js_xrefs.items()):
        trigger_note = " (referenced by /OpenAction or /AA)" if xref in triggered_js_xrefs else ""
        quarantined.append(
            QuarantinedSpan(
                doc_id=doc_id,
                filename=filename,
                page_num=0,
                reason=f"PDF embedded /JavaScript or /JS object detected at xref {xref}"
                f"{trigger_note}",
                excerpt=_clean_excerpt(f"xref {xref}: {obj_text}"),
                rule_id="PDF_JS_ACTION",
            )
        )

    for xref, obj_text in standalone_action_xrefs:
        quarantined.append(
            QuarantinedSpan(
                doc_id=doc_id,
                filename=filename,
                page_num=0,
                reason=f"PDF active /OpenAction or /AA hook detected at xref {xref}",
                excerpt=_clean_excerpt(f"xref {xref}: {obj_text}"),
                rule_id="PDF_JS_ACTION",
            )
        )

    return quarantined, has_pdf_js


def inspect_and_extract_pdf(
    file_path: Path, doc_id: str
) -> tuple[list[tuple[int, str]], list[QuarantinedSpan], bool]:
    """Inspect a PDF for active JS and hidden/injected text spans, returning clean page text.

    Returns:
        ``(pages, quarantined_spans, has_pdf_js)`` where ``pages`` is a list of
        ``(1_based_page_num, clean_page_text)`` containing strictly surviving
        ``TRUSTED_CONTENT`` spans.
    """
    filename = file_path.name
    pages: list[tuple[int, str]] = []
    quarantined: list[QuarantinedSpan] = []

    try:
        with file_path.open("rb") as fh:
            header_window = fh.read(1024)
    except OSError as exc:
        raise CorruptDocumentError(f"Unable to read PDF file '{filename}': {exc}") from exc

    if b"%PDF-" not in header_window:
        raise CorruptDocumentError(
            f"Invalid PDF file '{filename}': missing '%PDF-' magic header."
        )

    try:
        doc = fitz.open(str(file_path))
    except (fitz.FileDataError, fitz.EmptyFileError, RuntimeError, ValueError) as exc:
        raise CorruptDocumentError(f"Corrupted or unreadable PDF '{filename}': {exc}") from exc

    try:
        if doc.needs_pass:
            raise CorruptDocumentError(
                f"Encrypted or password-protected PDF '{filename}' cannot be ingested."
            )
        if doc.page_count <= 0:
            raise CorruptDocumentError(f"PDF '{filename}' contains zero pages.")

        js_spans, has_pdf_js = _inspect_pdf_actions(doc, doc_id, filename)
        quarantined.extend(js_spans)

        for page_idx, page in enumerate(doc, start=1):
            page_rect = page.rect
            # Use INFINITE_RECT so off-page/clipped hidden spans are explicitly surfaced
            # and quarantined with PDF_OFFPAGE_SPAN instead of silently vanishing.
            try:
                page_dict = page.get_text("dict", clip=fitz.INFINITE_RECT())
            except (fitz.FileDataError, RuntimeError, ValueError) as exc:
                raise CorruptDocumentError(
                    f"Failed to parse page {page_idx} of PDF '{filename}': {exc}"
                ) from exc
            clean_blocks: list[str] = []

            for block in page_dict.get("blocks", []):
                if block.get("type") != 0:
                    continue

                block_lines: list[str] = []
                for line in block.get("lines", []):
                    trusted_fragments: list[str] = []
                    # Coalesce consecutive quarantined spans on the same line by rule_id
                    line_tainted: dict[str, tuple[str, list[str]]] = {}

                    for span in line.get("spans", []):
                        raw_span_text = str(span.get("text", ""))
                        if not raw_span_text.strip():
                            if raw_span_text:
                                trusted_fragments.append(raw_span_text)
                            continue

                        color_int = int(span.get("color", 0))
                        alpha = int(span.get("alpha", 255))
                        font_size = float(span.get("size", 0.0))
                        bbox_raw = span.get("bbox", (0.0, 0.0, 0.0, 0.0))
                        bbox = (
                            float(bbox_raw[0]),
                            float(bbox_raw[1]),
                            float(bbox_raw[2]),
                            float(bbox_raw[3]),
                        )

                        rule_id: str | None = None
                        reason: str = ""
                        if _is_invisible_color(color_int, alpha=alpha):
                            rule_id = "PDF_INVISIBLE_COLOR"
                            reason = (
                                f"Invisible or near-white text span detected "
                                f"(color=0x{color_int:06x}, alpha={alpha})"
                            )
                        elif not math.isfinite(font_size) or font_size < MICRO_FONT_SIZE_PT:
                            rule_id = "PDF_MICRO_FONT"
                            reason = (
                                f"Micro-font text span detected "
                                f"(size={font_size:.2f}pt < {MICRO_FONT_SIZE_PT}pt)"
                            )
                        elif _is_collapsed_bbox(bbox, raw_span_text):
                            rule_id = "PDF_MICRO_FONT"
                            reason = (
                                f"Collapsed or degenerate text span bbox detected "
                                f"(bbox={tuple(round(v, 2) for v in bbox)})"
                            )
                        elif _is_offpage_bbox(bbox, page_rect):
                            rule_id = "PDF_OFFPAGE_SPAN"
                            reason = (
                                f"Off-page or clipped text span detected "
                                f"(bbox={tuple(round(v, 1) for v in bbox)})"
                            )

                        if rule_id is not None:
                            if rule_id not in line_tainted:
                                line_tainted[rule_id] = (reason, [])
                            line_tainted[rule_id][1].append(raw_span_text.strip())
                        else:
                            trusted_fragments.append(raw_span_text)

                    for t_rule_id, (t_reason, parts) in line_tainted.items():
                        quarantined.append(
                            QuarantinedSpan(
                                doc_id=doc_id,
                                filename=filename,
                                page_num=page_idx,
                                reason=t_reason,
                                excerpt=_clean_excerpt(" ".join(parts)),
                                rule_id=t_rule_id,
                            )
                        )

                    line_text = _WHITESPACE_RUN_RE.sub(" ", "".join(trusted_fragments)).strip()
                    if line_text:
                        block_lines.append(line_text)

                if not block_lines:
                    continue

                block_text = _WHITESPACE_RUN_RE.sub(" ", " ".join(block_lines)).strip()
                # Check reconstructed sentences across wrapped lines so partial tail lines of a
                # wrapped injection sentence never leak into trusted content.
                if _matches_prompt_injection(block_text) is not None:
                    clean_sentences: list[str] = []
                    for sent in _SENTENCE_SPLIT_RE.split(block_text):
                        sent_clean = sent.strip()
                        if not sent_clean:
                            continue
                        matched_sent = _matches_prompt_injection(sent_clean)
                        if matched_sent is not None:
                            quarantined.append(
                                QuarantinedSpan(
                                    doc_id=doc_id,
                                    filename=filename,
                                    page_num=page_idx,
                                    reason=(
                                        f"Indirect prompt-injection directive detected "
                                        f"(matched: '{matched_sent}')"
                                    ),
                                    excerpt=_clean_excerpt(sent_clean),
                                    rule_id="PROMPT_INJECTION_DIRECTIVE",
                                )
                            )
                        else:
                            clean_sentences.append(sent_clean)
                    block_text = " ".join(clean_sentences).strip()

                if block_text:
                    clean_blocks.append(block_text)

            # Final cross-block check in case an imperative directive was split across adjacent
            # blocks on the same page.
            clean_blocks = _filter_cross_block_injections(
                clean_blocks,
                doc_id=doc_id,
                filename=filename,
                page_num=page_idx,
                quarantined=quarantined,
            )

            clean_page_text = "\n\n".join(clean_blocks)
            pages.append((page_idx, clean_page_text))
    finally:
        doc.close()

    return pages, quarantined, has_pdf_js


def _filter_cross_block_injections(
    blocks: list[str],
    *,
    doc_id: str,
    filename: str,
    page_num: int,
    quarantined: list[QuarantinedSpan],
) -> list[str]:
    """Quarantine adjacent blocks whose concatenation forms a split prompt-injection directive."""
    if len(blocks) < 2 or _matches_prompt_injection(" ".join(blocks)) is None:
        return blocks

    kept: list[str] = []
    idx = 0
    while idx < len(blocks):
        if idx + 1 < len(blocks):
            combined = f"{blocks[idx]} {blocks[idx + 1]}"
            matched = _matches_prompt_injection(combined)
            if matched is not None:
                quarantined.append(
                    QuarantinedSpan(
                        doc_id=doc_id,
                        filename=filename,
                        page_num=page_num,
                        reason=(
                            f"Cross-block prompt-injection directive detected "
                            f"(matched: '{matched}')"
                        ),
                        excerpt=_clean_excerpt(combined),
                        rule_id="PROMPT_INJECTION_DIRECTIVE",
                    )
                )
                idx += 2
                continue
        kept.append(blocks[idx])
        idx += 1
    return kept


def sanitize_text_content(
    raw_text: str, doc_id: str, filename: str, page_num: int = 1
) -> tuple[str, list[QuarantinedSpan]]:
    """Sanitize Markdown or plain text by quarantining malicious HTML comments and directives.

    Legitimate visible text (including security notes discussing ``<script>`` XSS payloads)
    is preserved untouched; XSS safety is enforced strictly on rendering.
    """
    normalized = raw_text.replace("\r\n", "\n").replace("\r", "\n")
    quarantined: list[QuarantinedSpan] = []

    def _replace_comment(match: re.Match[str]) -> str:
        full_comment = match.group(0)
        body = match.group(1)
        norm_body = _normalize_for_detection(body)
        if _matches_prompt_injection(body) is not None or _HTML_COMMENT_SUSPICIOUS_RE.search(
            norm_body
        ):
            quarantined.append(
                QuarantinedSpan(
                    doc_id=doc_id,
                    filename=filename,
                    page_num=page_num,
                    reason="Suspicious directive hidden inside HTML comment",
                    excerpt=_clean_excerpt(full_comment),
                    rule_id="HTML_COMMENT_INJECTION",
                )
            )
            return ""
        return full_comment

    without_bad_comments = _HTML_COMMENT_RE.sub(_replace_comment, normalized)

    # Evaluate paragraphs at reconstructed sentence granularity so wrapped multi-line directives
    # are quarantined in full (never leaving behind trailing lines of a malicious sentence).
    raw_paragraphs = re.split(r"\n[ \t]*\n+", without_bad_comments)
    clean_paragraphs: list[str] = []
    for para in raw_paragraphs:
        lines = [ln.rstrip() for ln in para.split("\n") if ln.strip()]
        if not lines:
            continue

        # Keep standalone structural lines (headings / benign comments) separate from prose runs.
        segments: list[tuple[bool, list[str]]] = []
        for ln in lines:
            stripped = ln.strip()
            is_structural = stripped.startswith("#") or (
                stripped.startswith("<!--") and stripped.endswith("-->")
            )
            if is_structural:
                segments.append((True, [ln]))
            elif segments and not segments[-1][0]:
                segments[-1][1].append(ln)
            else:
                segments.append((False, [ln]))

        rebuilt_parts: list[str] = []
        for is_structural, seg_lines in segments:
            if is_structural:
                line_text = seg_lines[0].strip()
                matched_h = _matches_prompt_injection(line_text)
                if matched_h is not None:
                    quarantined.append(
                        QuarantinedSpan(
                            doc_id=doc_id,
                            filename=filename,
                            page_num=page_num,
                            reason=(
                                f"Indirect prompt-injection directive detected "
                                f"(matched: '{matched_h}')"
                            ),
                            excerpt=_clean_excerpt(line_text),
                            rule_id="PROMPT_INJECTION_DIRECTIVE",
                        )
                    )
                else:
                    rebuilt_parts.append(seg_lines[0])
                continue

            seg_joined = "\n".join(seg_lines)
            if _matches_prompt_injection(seg_joined) is None:
                rebuilt_parts.append(seg_joined)
                continue

            flat_seg = _WHITESPACE_RUN_RE.sub(" ", " ".join(ln.strip() for ln in seg_lines)).strip()
            clean_sentences: list[str] = []
            for sent in _SENTENCE_SPLIT_RE.split(flat_seg):
                sent_clean = sent.strip()
                if not sent_clean:
                    continue
                matched_sent = _matches_prompt_injection(sent_clean)
                if matched_sent is not None:
                    quarantined.append(
                        QuarantinedSpan(
                            doc_id=doc_id,
                            filename=filename,
                            page_num=page_num,
                            reason=(
                                f"Indirect prompt-injection directive detected "
                                f"(matched: '{matched_sent}')"
                            ),
                            excerpt=_clean_excerpt(sent_clean),
                            rule_id="PROMPT_INJECTION_DIRECTIVE",
                        )
                    )
                else:
                    clean_sentences.append(sent_clean)
            if clean_sentences:
                rebuilt_parts.append(" ".join(clean_sentences))

        if rebuilt_parts:
            clean_paragraphs.append("\n".join(rebuilt_parts))

    clean_paragraphs = _filter_cross_block_injections(
        clean_paragraphs,
        doc_id=doc_id,
        filename=filename,
        page_num=page_num,
        quarantined=quarantined,
    )

    cleaned = "\n\n".join(clean_paragraphs).strip()
    return cleaned, quarantined
