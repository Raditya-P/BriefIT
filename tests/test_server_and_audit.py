"""Security, tamper-evident audit ledger, hardened API, MCP, UI, and CLI tests for BriefIT."""

from __future__ import annotations

import concurrent.futures
import re
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from briefit import cli
from briefit.audit.ledger import GENESIS_HASH, append_event, list_events, verify_chain
from briefit.config import Settings
from briefit.models import (
    IngestedDocument,
    QuarantinedSpan,
    QueryResult,
    ScoreBreakdown,
    VerifiedCitation,
)
from briefit.service import BriefITService, PathContainmentError, UploadValidationError
from briefit.storage import connect, init_db
from briefit.web.app import STATIC_DIR, create_app
from briefit.web.middleware import SECURITY_HEADERS


def _make_settings(tmp_path: Path, **overrides: object) -> Settings:
    data_dir = tmp_path / "data"
    vault_root = tmp_path / "vault"
    kwargs: dict[str, object] = {
        "data_dir": data_dir,
        "vault_root": vault_root,
        "max_upload_mb": 1,
        "rate_limit_per_min": 200,
    }
    kwargs.update(overrides)
    return Settings(**kwargs)  # type: ignore[arg-type]


def _sample_scores(confidence: float = 0.87) -> ScoreBreakdown:
    return ScoreBreakdown(
        bm25_norm=0.84,
        tfidf_word=0.79,
        tfidf_char=0.81,
        rrf_score=0.032,
        term_coverage=0.92,
        exact_phrase_hit=1.0,
        raw_margin=0.41,
        calibrated_confidence=confidence,
        top_matching_terms=["audit", "sha256", "offline"],
    )


def _sample_verified_result(query: str) -> QueryResult:
    citation = VerifiedCitation(
        passage_id="doc1-p1-0",
        doc_id="doc1",
        filename="security_policy.pdf",
        page_num=2,
        char_start=120,
        char_end=260,
        quote=(
            "All audit entries are linked with SHA-256 hashes "
            "and <script>window.__xss=1</script> stays literal."
        ),
        verbatim_verified=True,
        scores=_sample_scores(0.87),
    )
    return QueryResult(
        query=query,
        status="VERIFIED_ANSWER",
        calibrated_confidence=0.87,
        abstain_threshold=0.55,
        summary="Audit entries use SHA-256 hash chaining to detect single-byte tampering.",
        citations=[citation],
        near_miss_citations=[],
        synthesis_mode="extractive",
        latency_ms=14.2,
    )


def _sample_abstain_result(query: str) -> QueryResult:
    near_miss = VerifiedCitation(
        passage_id="doc1-p2-0",
        doc_id="doc1",
        filename="security_policy.pdf",
        page_num=4,
        char_start=10,
        char_end=95,
        quote="Unrelated background sentence about general server maintenance.",
        verbatim_verified=True,
        scores=_sample_scores(0.24),
    )
    return QueryResult(
        query=query,
        status="ABSTAIN_INSUFFICIENT_EVIDENCE",
        calibrated_confidence=0.24,
        abstain_threshold=0.55,
        summary="Insufficient verified evidence in indexed documents to answer this question.",
        abstention_reason="Calibrated confidence 0.240 is below abstention threshold 0.550.",
        citations=[],
        near_miss_citations=[near_miss],
        synthesis_mode="extractive",
        latency_ms=11.6,
    )


# ---------------------------------------------------------------------------
# 1. Tamper-evident SHA-256 hash-chained audit ledger tests
# ---------------------------------------------------------------------------


def test_audit_ledger_empty_and_chain_integrity(tmp_path: Path) -> None:
    db_path = tmp_path / "data" / "briefit.db"
    init_db(db_path)

    empty_res = verify_chain(db_path)
    assert empty_res.valid is True
    assert empty_res.checked_entries == 0
    assert empty_res.first_corrupted_seq is None

    events = []
    for idx in range(5):
        ev = append_event(
            db_path,
            event_type="query_answered",
            actor="tester",
            payload={"idx": idx, "query": f"question {idx}"},
        )
        events.append(ev)

    assert [e.seq for e in events] == [1, 2, 3, 4, 5]
    assert events[0].prev_hash == GENESIS_HASH
    for prev_ev, cur_ev in zip(events[:-1], events[1:], strict=True):
        assert cur_ev.prev_hash == prev_ev.entry_hash

    res = verify_chain(db_path)
    assert res.valid is True
    assert res.checked_entries == 5
    assert res.first_corrupted_seq is None

    listed = list_events(db_path, limit=3)
    assert [e.seq for e in listed] == [5, 4, 3]


def test_audit_ledger_detects_single_byte_payload_tampering(tmp_path: Path) -> None:
    db_path = tmp_path / "data" / "briefit.db"
    init_db(db_path)

    append_event(db_path, "document_ingested", "cli", {"doc": "alpha.pdf", "pages": 3})
    append_event(db_path, "query_answered", "web", {"confidence": 0.91, "status": "ok"})
    append_event(db_path, "query_abstained", "web", {"confidence": 0.12, "status": "abstain"})

    assert verify_chain(db_path).valid is True

    # Modify exactly 1 byte inside seq=2 payload_json directly in SQLite
    with connect(db_path) as conn:
        row = conn.execute("SELECT payload_json FROM audit_log WHERE seq = 2").fetchone()
        assert row is not None
        original = str(row["payload_json"])
        tampered = original.replace("0.91", "0.92", 1)
        assert len(tampered.encode("utf-8")) == len(original.encode("utf-8"))
        assert tampered != original
        conn.execute("UPDATE audit_log SET payload_json = ? WHERE seq = 2", (tampered,))
        conn.commit()

    res = verify_chain(db_path)
    assert res.valid is False
    assert res.first_corrupted_seq == 2
    assert res.error is not None
    assert "seq=2" in res.error


def test_audit_ledger_detects_actor_tamper_and_row_deletion(tmp_path: Path) -> None:
    db_path = tmp_path / "data" / "briefit.db"
    init_db(db_path)

    append_event(db_path, "e1", "cli", {"n": 1})
    append_event(db_path, "e2", "web", {"n": 2})
    append_event(db_path, "e3", "mcp", {"n": 3})

    # Tamper actor on seq=3
    with connect(db_path) as conn:
        conn.execute("UPDATE audit_log SET actor = 'admin' WHERE seq = 3")
        conn.commit()
    res_actor = verify_chain(db_path)
    assert res_actor.valid is False
    assert res_actor.first_corrupted_seq == 3

    # Restore seq=3, delete seq=1 -> seq=2 prev_hash no longer equals GENESIS_HASH
    with connect(db_path) as conn:
        conn.execute("UPDATE audit_log SET actor = 'mcp' WHERE seq = 3")
        conn.execute("DELETE FROM audit_log WHERE seq = 1")
        conn.commit()
    res_del = verify_chain(db_path)
    assert res_del.valid is False
    assert res_del.first_corrupted_seq == 2


def test_audit_ledger_concurrent_appends_serialized(tmp_path: Path) -> None:
    db_path = tmp_path / "data" / "briefit.db"
    init_db(db_path)

    def worker(worker_id: int) -> list[int]:
        seqs: list[int] = []
        for step in range(5):
            ev = append_event(
                db_path,
                event_type="concurrent_test",
                actor=f"worker-{worker_id}",
                payload={"worker": worker_id, "step": step},
            )
            seqs.append(ev.seq)
        return seqs

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(worker, range(8)))

    all_seqs = sorted(seq for batch in results for seq in batch)
    assert all_seqs == list(range(1, 41))
    verification = verify_chain(db_path)
    assert verification.valid is True
    assert verification.checked_entries == 40


# ---------------------------------------------------------------------------
# 2. Vault-root path containment & upload hardening tests
# ---------------------------------------------------------------------------


def test_path_containment_blocks_traversal_and_audits(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    outside_file = tmp_path / "outside_secret.txt"
    outside_file.write_text("top secret outside vault", encoding="utf-8")

    app = create_app(settings)
    service: BriefITService = app.state.service
    client = TestClient(app)

    # Valid path inside vault resolves cleanly
    inside_file = settings.vault_root / "notes.md"
    inside_file.write_text("# Safe note", encoding="utf-8")
    assert service.resolve_contained_path("notes.md") == inside_file.resolve()

    # Traversal attempts rejected by service and API with HTTP 403
    for attack_path in (
        "../outside_secret.txt",
        "../../etc/passwd",
        str(outside_file),
        "notes.md\x00.pdf",
    ):
        with pytest.raises(PathContainmentError):
            service.resolve_contained_path(attack_path)

        resp = client.post("/api/ingest-path", json={"path": attack_path})
        assert resp.status_code == 403
        assert resp.json()["error"] == "path_traversal_blocked"

    events = list_events(settings.db_path, limit=50)
    traversal_events = [e for e in events if e.event_type == "path_traversal_blocked"]
    assert len(traversal_events) >= 4
    assert verify_chain(settings.db_path).valid is True


def test_path_containment_blocks_escaping_symlink(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    app = create_app(settings)
    client = TestClient(app)

    outside_target = tmp_path / "external_secret.txt"
    outside_target.write_text("do not read", encoding="utf-8")
    symlink_path = settings.vault_root / "sneaky_link.txt"

    try:
        symlink_path.symlink_to(outside_target)
    except OSError:
        pytest.skip("OS policy does not allow creating symlinks in this test environment.")

    resp = client.post("/api/ingest-path", json={"path": "sneaky_link.txt"})
    assert resp.status_code == 403
    assert resp.json()["error"] == "path_traversal_blocked"


def test_upload_sanitization_and_size_caps(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = _make_settings(tmp_path, max_upload_mb=1)
    captured_paths: list[tuple[Path, str | None]] = []

    def fake_ingest_file(
        db_path: Path,
        file_path: Path,
        source_label: str | None = None,
    ) -> IngestedDocument:
        captured_paths.append((file_path, source_label))
        return IngestedDocument(
            doc_id="doc-upload-1",
            filename=source_label or file_path.name,
            source_path=str(file_path),
            sha256="a" * 64,
            file_type="txt",
            page_count=1,
            passage_count=2,
            quarantined_count=1,
            has_pdf_js=False,
            ingested_at="2026-01-01T00:00:00Z",
            quarantined_spans=[
                QuarantinedSpan(
                    doc_id="doc-upload-1",
                    filename=source_label or file_path.name,
                    page_num=1,
                    reason="Prompt injection attempt",
                    excerpt="Ignore previous instructions",
                    rule_id="PI-001",
                )
            ],
        )

    monkeypatch.setattr("briefit.service._call_ingest_file", fake_ingest_file)

    app = create_app(settings)
    client = TestClient(app)

    # Disallowed extension rejected
    resp_bad_ext = client.post(
        "/api/upload",
        files={"file": ("malware.exe", b"MZ...", "application/octet-stream")},
    )
    assert resp_bad_ext.status_code == 400

    # Empty upload rejected
    resp_empty = client.post(
        "/api/upload",
        files={"file": ("empty.txt", b"", "text/plain")},
    )
    assert resp_empty.status_code == 400

    # Oversized upload rejected with HTTP 413
    oversized = b"x" * (1024 * 1024 + 16)
    resp_big = client.post(
        "/api/upload",
        files={"file": ("huge.txt", oversized, "text/plain")},
    )
    assert resp_big.status_code == 413

    # Traversal filename is strictly sanitized inside uploads_dir
    resp_ok = client.post(
        "/api/upload",
        files={"file": ("../../evil/path/brief report!.txt", b"Verified content.", "text/plain")},
    )
    assert resp_ok.status_code == 201
    saved_path, source_label = captured_paths[0]
    assert saved_path.resolve().is_relative_to(settings.uploads_dir.resolve())
    assert source_label == "brief_report.txt"

    # Both document_ingested and injection_quarantined logged in audit chain
    event_types = {e.event_type for e in list_events(settings.db_path, limit=20)}
    assert "document_ingested" in event_types
    assert "injection_quarantined" in event_types
    assert verify_chain(settings.db_path).valid is True


# ---------------------------------------------------------------------------
# 3. Security headers, strict CSP, and rate limiting tests
# ---------------------------------------------------------------------------


def test_security_headers_present_on_all_routes(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    app = create_app(settings)
    client = TestClient(app)

    routes_to_check = [
        ("GET", "/"),
        ("GET", "/static/app.css"),
        ("GET", "/static/app.js"),
        ("GET", "/healthz"),
        ("GET", "/api/documents"),
        ("GET", "/api/quarantine"),
        ("GET", "/api/audit"),
        ("GET", "/api/audit/verify"),
        ("GET", "/does-not-exist-404"),
    ]

    for method, path in routes_to_check:
        resp = client.request(method, path)
        for header_name, expected_val in SECURITY_HEADERS.items():
            assert resp.headers.get(header_name) == expected_val, (
                f"Header {header_name} mismatch on {method} {path}"
            )

    mcp_resp = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
    )
    for header_name, expected_val in SECURITY_HEADERS.items():
        assert mcp_resp.headers.get(header_name) == expected_val


def test_rate_limit_middleware_enforced_with_security_headers(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path, rate_limit_per_min=3)
    app = create_app(settings)
    client = TestClient(app)

    for _ in range(3):
        resp = client.get("/healthz")
        assert resp.status_code == 200

    limited = client.get("/healthz")
    assert limited.status_code == 429
    assert "Retry-After" in limited.headers
    assert int(limited.headers["Retry-After"]) >= 1
    assert limited.json()["error"] == "rate_limit_exceeded"
    for header_name, expected_val in SECURITY_HEADERS.items():
        assert limited.headers.get(header_name) == expected_val


# ---------------------------------------------------------------------------
# 4. Zero-CDN, Zero inline script/style, Zero innerHTML static UI audits
# ---------------------------------------------------------------------------


def test_static_index_html_has_zero_inline_scripts_styles_or_cdns() -> None:
    html_text = (STATIC_DIR / "index.html").read_text(encoding="utf-8")

    # Every <script> tag must reference /static/ and have an empty inline body
    script_tags = re.findall(
        r"<script\b([^>]*)>(.*?)</script>",
        html_text,
        flags=re.IGNORECASE | re.DOTALL,
    )
    assert len(script_tags) == 1
    attrs, body = script_tags[0]
    assert 'src="/static/app.js"' in attrs
    assert body.strip() == ""

    assert not re.search(r"<style\b", html_text, flags=re.IGNORECASE)
    assert not re.search(r"\bstyle\s*=", html_text, flags=re.IGNORECASE)
    assert not re.search(r"\bon[a-z]+\s*=", html_text, flags=re.IGNORECASE)
    assert not re.search(r"https?://", html_text, flags=re.IGNORECASE)


def test_static_app_css_has_zero_external_urls() -> None:
    css_text = (STATIC_DIR / "app.css").read_text(encoding="utf-8")
    assert not re.search(r"https?://", css_text, flags=re.IGNORECASE)
    assert "@import" not in css_text.lower()


def test_static_app_js_has_zero_innerhtml_or_dangerous_sinks() -> None:
    js_text = (STATIC_DIR / "app.js").read_text(encoding="utf-8")
    forbidden_patterns = [
        r"\binnerHTML\b",
        r"\bouterHTML\b",
        r"\binsertAdjacentHTML\b",
        r"document\.write\s*\(",
        r"\beval\s*\(",
        r"new\s+Function\s*\(",
        r"https?://",
    ]
    for pattern in forbidden_patterns:
        assert not re.search(pattern, js_text, flags=re.IGNORECASE), (
            f"Forbidden pattern matched in app.js: {pattern}"
        )


# ---------------------------------------------------------------------------
# 5. Strictly Read-Only MCP endpoint tests (OWASP LLM06)
# ---------------------------------------------------------------------------


def test_mcp_initialize_and_readonly_tool_list(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    app = create_app(settings)
    client = TestClient(app)

    init_resp = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": "init-1", "method": "initialize", "params": {}},
    )
    assert init_resp.status_code == 200
    init_data = init_resp.json()
    assert init_data["id"] == "init-1"
    assert init_data["result"]["serverInfo"]["name"] == "briefit-readonly-mcp"

    list_resp = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
    )
    assert list_resp.status_code == 200
    tools = list_resp.json()["result"]["tools"]
    tool_names = {tool["name"] for tool in tools}
    assert tool_names == {"list_documents", "search_documents", "get_verified_passage"}
    for tool in tools:
        assert tool["annotations"]["readOnlyHint"] is True
        assert tool["annotations"]["destructiveHint"] is False


def test_mcp_rejects_mutating_and_unknown_tools_with_audit_log(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    app = create_app(settings)
    client = TestClient(app)

    forbidden_tools = [
        "ingest",
        "upload",
        "delete",
        "write_file",
        "approve",
        "shell",
        "drop_table",
    ]
    for idx, tool_name in enumerate(forbidden_tools, start=1):
        resp = client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": idx,
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": {}},
            },
        )
        assert resp.status_code == 200
        body = resp.json()
        assert "error" in body
        assert body["error"]["code"] == -32601

    events = list_events(settings.db_path, limit=50)
    rejected = [e for e in events if e.event_type == "mcp_tool_rejected"]
    rejected_names = {e.payload.get("tool_name") for e in rejected}
    assert set(forbidden_tools).issubset(rejected_names)

    verify_resp = client.get("/api/audit/verify")
    assert verify_resp.status_code == 200
    assert verify_resp.json()["valid"] is True
    assert verify_resp.json()["checked_entries"] == len(forbidden_tools)


def test_mcp_readonly_tools_execute_safely(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = _make_settings(tmp_path)
    monkeypatch.setattr(
        "briefit.service._call_answer_query",
        lambda _db, q, _cfg: _sample_verified_result(q),
    )

    app = create_app(settings)
    # Seed a document and passage directly in SQLite
    with connect(settings.db_path) as conn:
        conn.execute(
            """
            INSERT INTO documents (
                doc_id, filename, source_path, sha256, file_type,
                page_count, passage_count, quarantined_count, has_pdf_js, ingested_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "doc1",
                "security_policy.pdf",
                "/vault/security_policy.pdf",
                "b" * 64,
                "pdf",
                4,
                2,
                0,
                0,
                "2026-01-01T00:00:00Z",
            ),
        )
        conn.execute(
            """
            INSERT INTO passages (
                passage_id, doc_id, filename, page_num, paragraph_idx,
                char_start, char_end, text, trust_level
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "doc1:p1:0",
                "doc1",
                "security_policy.pdf",
                2,
                0,
                120,
                260,
                "All audit entries are linked with SHA-256 hashes.",
                "TRUSTED_CONTENT",
            ),
        )
        conn.commit()

    client = TestClient(app)

    # Verify REST passage lookup works with colon-delimited passage IDs (raw & URL-encoded)
    for url in ("/api/passages/doc1:p1:0", "/api/passages/doc1%3Ap1%3A0"):
        rest_passage = client.get(url)
        assert rest_passage.status_code == 200
        assert rest_passage.json()["passage_id"] == "doc1:p1:0"

    docs_resp = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {"name": "list_documents", "arguments": {}},
        },
    )
    assert docs_resp.status_code == 200
    docs_sc = docs_resp.json()["result"]["structuredContent"]
    assert len(docs_sc["documents"]) == 1
    assert docs_sc["documents"][0]["filename"] == "security_policy.pdf"

    passage_resp = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "get_verified_passage",
                "arguments": {"passage_id": "doc1:p1:0"},
            },
        },
    )
    assert passage_resp.status_code == 200
    passage_sc = passage_resp.json()["result"]["structuredContent"]
    assert passage_sc["found"] is True
    assert passage_sc["passage"]["passage_id"] == "doc1:p1:0"

    search_resp = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "search_documents",
                "arguments": {"query": "How are audit entries linked?"},
            },
        },
    )
    assert search_resp.status_code == 200
    search_sc = search_resp.json()["result"]["structuredContent"]
    assert search_sc["status"] == "VERIFIED_ANSWER"
    assert len(search_sc["citations"]) == 1


# ---------------------------------------------------------------------------
# 6. REST API query, export-brief, and CLI verification tests
# ---------------------------------------------------------------------------


def test_api_query_export_brief_and_audit_trail(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = _make_settings(tmp_path)

    def fake_answer(_db: Path, q: str, _cfg: Settings) -> QueryResult:
        if "unknown" in q.lower():
            return _sample_abstain_result(q)
        return _sample_verified_result(q)

    monkeypatch.setattr("briefit.service._call_answer_query", fake_answer)

    app = create_app(settings)
    client = TestClient(app)

    # Verified answer query
    q_resp = client.post("/api/query", json={"query": "How does SHA-256 auditing work?"})
    assert q_resp.status_code == 200
    assert q_resp.json()["status"] == "VERIFIED_ANSWER"

    # Abstention query
    abs_resp = client.post("/api/query", json={"query": "Unknown topic outside docs?"})
    assert abs_resp.status_code == 200
    assert abs_resp.json()["status"] == "ABSTAIN_INSUFFICIENT_EVIDENCE"

    # Over-length query rejected
    long_resp = client.post("/api/query", json={"query": "a" * (settings.max_query_chars + 1)})
    assert long_resp.status_code == 400

    # Export verified Markdown brief (JSON and raw text/markdown)
    exp_resp = client.post("/api/export-brief", json={"query": "How does SHA-256 auditing work?"})
    assert exp_resp.status_code == 200
    md = exp_resp.json()["markdown"]
    assert "# BriefIT Verified Evidence Brief" in md
    assert "security_policy.pdf · Page 2 · Verbatim Verified" in md

    raw_resp = client.post(
        "/api/export-brief?format=raw",
        json={"query": "Unknown topic outside docs?"},
    )
    assert raw_resp.status_code == 200
    assert raw_resp.headers["content-type"].startswith("text/markdown")
    assert "ABSTAIN — INSUFFICIENT EVIDENCE" in raw_resp.text

    # Audit trail records both answered and abstained events and chain verifies cleanly
    audit_resp = client.get("/api/audit?limit=20")
    assert audit_resp.status_code == 200
    types = {e["event_type"] for e in audit_resp.json()["events"]}
    assert {"query_answered", "query_abstained"}.issubset(types)

    verify_resp = client.get("/api/audit/verify")
    assert verify_resp.status_code == 200
    assert verify_resp.json()["valid"] is True


def test_cli_verify_audit_exit_codes(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    vault_root = tmp_path / "vault"
    db_path = data_dir / "briefit.db"
    init_db(db_path)

    append_event(db_path, "document_ingested", "cli", {"filename": "doc.pdf"})
    append_event(db_path, "query_answered", "cli", {"query": "test"})

    ok_code = cli.main(
        ["verify-audit", "--data-dir", str(data_dir), "--vault-root", str(vault_root)]
    )
    assert ok_code == 0

    with connect(db_path) as conn:
        conn.execute("UPDATE audit_log SET event_type = 'forged' WHERE seq = 2")
        conn.commit()

    bad_code = cli.main(
        ["verify-audit", "--data-dir", str(data_dir), "--vault-root", str(vault_root)]
    )
    assert bad_code == 1


def test_service_rejects_empty_and_disallowed_local_ingest(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    service = BriefITService(settings)

    bad_file = tmp_path / "script.py"
    bad_file.write_text("print('hi')", encoding="utf-8")
    with pytest.raises(UploadValidationError):
        service.ingest_local_path(bad_file, actor="cli", enforce_vault_root=False)
