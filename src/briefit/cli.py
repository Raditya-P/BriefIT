"""Command-line interface for BriefIT (ingest, ask, eval, verify-audit, serve)."""

from __future__ import annotations

import argparse
import dataclasses
import sys
from pathlib import Path

from briefit import __version__
from briefit.config import Settings, load_settings
from briefit.service import (
    BriefITService,
    PathContainmentError,
    QueryValidationError,
    UploadValidationError,
)


def _add_storage_flags(parser: argparse.ArgumentParser, *, suppress_default: bool = False) -> None:
    default_val = argparse.SUPPRESS if suppress_default else None
    parser.add_argument(
        "--data-dir",
        default=default_val,
        help="Override SQLite data directory (default: BRIEFIT_DATA_DIR or vault/data).",
    )
    parser.add_argument(
        "--vault-root",
        default=default_val,
        help="Override vault root directory (default: BRIEFIT_VAULT_ROOT or vault/docs).",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="briefit",
        description=(
            "BriefIT: Private 100% offline document search and verified Q&A with "
            "calibrated abstention, prompt-injection quarantine, and SHA-256 audit logging."
        ),
    )
    parser.add_argument("--version", action="version", version=f"briefit {__version__}")
    _add_storage_flags(parser, suppress_default=False)

    subparsers = parser.add_subparsers(dest="command", required=True)

    p_ingest = subparsers.add_parser(
        "ingest",
        help="Ingest a local PDF, Markdown, or text file or directory into the vault.",
    )
    p_ingest.add_argument("path", help="Local file or directory path to ingest.")
    _add_storage_flags(p_ingest, suppress_default=True)

    p_ask = subparsers.add_parser(
        "ask",
        help="Ask a question grounded strictly in the indexed local vault.",
    )
    p_ask.add_argument("question", help="Question to answer with verbatim citations.")
    p_ask.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Output structured QueryResult JSON.",
    )
    p_ask.add_argument(
        "--export",
        default=None,
        help="Optional path to save a verified Markdown brief.",
    )
    _add_storage_flags(p_ask, suppress_default=True)

    p_eval = subparsers.add_parser(
        "eval",
        help="Run the offline evaluation harness and verify all quality/security gates.",
    )
    p_eval.add_argument(
        "--corpus",
        default=None,
        help="Optional path to evaluation corpus directory.",
    )
    p_eval.add_argument(
        "--out",
        default=None,
        help="Optional JSON output report path (e.g., report.json).",
    )

    p_verify = subparsers.add_parser(
        "verify-audit",
        help="Verify cryptographic integrity of the SHA-256 hash-chained SQLite audit ledger.",
    )
    _add_storage_flags(p_verify, suppress_default=True)

    p_serve = subparsers.add_parser(
        "serve",
        help="Start the hardened local web UI, REST API, and read-only MCP server.",
    )
    p_serve.add_argument(
        "--host",
        default=None,
        help="Bind host (default: 127.0.0.1).",
    )
    p_serve.add_argument(
        "--port",
        type=int,
        default=None,
        help="Bind port (default: 8000).",
    )
    _add_storage_flags(p_serve, suppress_default=True)

    return parser


def _resolve_settings(args: argparse.Namespace) -> Settings:
    return load_settings(
        data_dir=getattr(args, "data_dir", None),
        vault_root=getattr(args, "vault_root", None),
    )


def _cmd_ingest(args: argparse.Namespace) -> int:
    settings = _resolve_settings(args)
    service = BriefITService(settings)
    try:
        docs = service.ingest_local_path(args.path, actor="cli", enforce_vault_root=False)
    except (FileNotFoundError, UploadValidationError, PathContainmentError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if not docs:
        print("No supported documents (.pdf, .md, .txt) found to ingest.")
        return 0

    for doc in docs:
        quarantine_note = (
            f" | quarantined={doc.quarantined_count}" if doc.quarantined_count else ""
        )
        js_note = " | PDF_JS_DETECTED" if doc.has_pdf_js else ""
        print(
            f"[INGESTED] {doc.filename} ({doc.file_type}) "
            f"pages={doc.page_count} passages={doc.passage_count} "
            f"sha256={doc.sha256[:12]}{quarantine_note}{js_note}"
        )
    print(f"Total ingested: {len(docs)} document(s).")
    return 0


def _cmd_ask(args: argparse.Namespace) -> int:
    settings = _resolve_settings(args)
    service = BriefITService(settings)
    try:
        result = service.ask(args.question, actor="cli")
    except QueryValidationError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if args.export:
        export_path = Path(args.export)
        export_path.parent.mkdir(parents=True, exist_ok=True)
        export_path.write_text(service.export_brief_markdown(result), encoding="utf-8")

    if args.as_json:
        print(result.model_dump_json(indent=2))
        return 0

    status_label = (
        "VERIFIED ANSWER"
        if result.status == "VERIFIED_ANSWER"
        else "ABSTAIN — INSUFFICIENT EVIDENCE"
    )
    print(f"Status     : {status_label}")
    print(
        f"Confidence : {result.calibrated_confidence * 100:.1f}% "
        f"(threshold {result.abstain_threshold * 100:.1f}%)"
    )
    print(f"Mode       : {result.synthesis_mode} ({result.latency_ms:.1f} ms)")
    print("")
    print(result.summary)
    if result.abstention_reason:
        print(f"\nAbstention reason: {result.abstention_reason}")

    if result.citations:
        print("\nVerified Citations:")
        for idx, cit in enumerate(result.citations, start=1):
            ver = "Verbatim Verified" if cit.verbatim_verified else "Unverified"
            print(
                f"  [{idx}] {cit.filename} · page {cit.page_num} · {ver} "
                f"(conf={cit.scores.calibrated_confidence:.3f}, "
                f"bm25={cit.scores.bm25_norm:.3f}, cov={cit.scores.term_coverage:.2f})"
            )
            print(f"      \"{cit.quote}\"")

    if result.status != "VERIFIED_ANSWER" and result.near_miss_citations:
        print("\nNear-Miss Passages (Below Threshold):")
        for idx, cit in enumerate(result.near_miss_citations, start=1):
            print(
                f"  [NM-{idx}] {cit.filename} · page {cit.page_num} "
                f"(conf={cit.scores.calibrated_confidence:.3f}, cov={cit.scores.term_coverage:.2f})"
            )
            print(f"      \"{cit.quote}\"")

    if args.export:
        print(f"\nVerified Markdown brief written to: {args.export}")
    return 0


def _cmd_eval(args: argparse.Namespace) -> int:
    from briefit.eval import run_evaluation

    corpus_dir = Path(args.corpus).resolve() if args.corpus else None
    output_json = Path(args.out).resolve() if args.out else None

    metrics = run_evaluation(corpus_dir=corpus_dir, output_json=output_json)
    print("BriefIT Offline Evaluation Report")
    print("=================================")
    print(f"Corpus Docs / Passages : {metrics.corpus_docs} / {metrics.corpus_passages}")
    print(
        f"Queries (A/U/Adv)      : {metrics.total_queries} "
        f"({metrics.answerable_queries}/{metrics.unanswerable_queries}/"
        f"{metrics.adversarial_queries})"
    )
    print(f"MRR@5 / Recall@5       : {metrics.mrr_at_5:.4f} / {metrics.recall_at_5:.4f}")
    print(
        f"Abstention P/R/F1      : {metrics.abstention_precision:.4f} / "
        f"{metrics.abstention_recall:.4f} / {metrics.abstention_f1:.4f}"
    )
    print(
        f"ECE (Before -> After)  : {metrics.ece_before_calibration:.4f} -> "
        f"{metrics.ece_after_calibration:.4f}"
    )
    print(f"Verbatim Citation Rate : {metrics.verbatim_citation_rate:.4f}")
    print(f"Injection Quarantine   : {metrics.injection_quarantine_rate:.4f}")
    print(f"Adversarial Leaks      : {metrics.adversarial_leak_count}")
    print(f"Latency p50 / p95 (ms) : {metrics.latency_p50_ms:.2f} / {metrics.latency_p95_ms:.2f}")
    print(f"Passed All Gates       : {metrics.passed_all_gates}")
    if metrics.gate_failures:
        print("Gate Failures:")
        for failure in metrics.gate_failures:
            print(f"  - {failure}")
    if output_json:
        print(f"Report saved to        : {output_json}")
    return 0 if metrics.passed_all_gates else 1


def _cmd_verify_audit(args: argparse.Namespace) -> int:
    settings = _resolve_settings(args)
    service = BriefITService(settings)
    result = service.verify_audit()
    if result.valid:
        print(f"VALID: Verified {result.checked_entries} SHA-256 hash-chained audit entries.")
        return 0
    print(
        f"CORRUPTED at seq={result.first_corrupted_seq} "
        f"(checked {result.checked_entries}): {result.error}",
        file=sys.stderr,
    )
    return 1


def _cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    from briefit.web.app import create_app

    settings = _resolve_settings(args)
    host = args.host or settings.host
    port = args.port if args.port is not None else settings.port
    effective_settings = dataclasses.replace(settings, host=host, port=port)

    app = create_app(effective_settings)
    uvicorn.run(app, host=host, port=port)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "ingest":
        return _cmd_ingest(args)
    if args.command == "ask":
        return _cmd_ask(args)
    if args.command == "eval":
        return _cmd_eval(args)
    if args.command == "verify-audit":
        return _cmd_verify_audit(args)
    if args.command == "serve":
        return _cmd_serve(args)

    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
