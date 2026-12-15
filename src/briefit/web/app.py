"""Hardened Starlette web API, static zero-CDN UI host, and read-only MCP server for BriefIT."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from starlette.applications import Starlette
from starlette.datastructures import UploadFile
from starlette.middleware import Middleware
from starlette.requests import Request
from starlette.responses import FileResponse, JSONResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

from briefit import __version__
from briefit.config import Settings, load_settings
from briefit.service import (
    BriefITService,
    PathContainmentError,
    QueryValidationError,
    UploadValidationError,
)
from briefit.web.mcp import handle_mcp_request
from briefit.web.middleware import (
    SECURITY_HEADERS,
    RateLimitMiddleware,
    SecurityHeadersMiddleware,
)

STATIC_DIR = Path(__file__).resolve().parent / "static"
_UPLOAD_CHUNK_SIZE = 64 * 1024


async def _parse_json_object(request: Request) -> tuple[dict[str, Any] | None, JSONResponse | None]:
    try:
        data = await request.json()
    except (json.JSONDecodeError, ValueError):
        return None, JSONResponse(
            {"error": "invalid_json", "detail": "Request body must be valid JSON."},
            status_code=400,
        )
    if not isinstance(data, dict):
        return None, JSONResponse(
            {"error": "invalid_json", "detail": "Request body must be a JSON object."},
            status_code=400,
        )
    return data, None


def create_app(settings: Settings | None = None) -> Starlette:
    """Build and configure the hardened BriefIT Starlette application."""
    cfg = settings or load_settings()
    service = BriefITService(cfg)

    async def index(_request: Request) -> Response:
        index_path = STATIC_DIR / "index.html"
        return FileResponse(str(index_path), media_type="text/html; charset=utf-8")

    async def healthz(_request: Request) -> JSONResponse:
        return JSONResponse(
            {
                "status": "ok",
                "version": __version__,
                "offline_mode": True,
                "synthesis_mode": cfg.synthesis_mode,
            }
        )

    async def api_documents(_request: Request) -> JSONResponse:
        docs = service.list_documents()
        return JSONResponse({"documents": [doc.model_dump() for doc in docs]})

    async def api_upload(request: Request) -> JSONResponse:
        try:
            form = await request.form()
        except Exception:
            return JSONResponse(
                {"error": "invalid_form", "detail": "Expected multipart/form-data upload."},
                status_code=400,
            )

        upload = form.get("file")
        if not isinstance(upload, UploadFile):
            return JSONResponse(
                {"error": "missing_file", "detail": "Multipart field 'file' is required."},
                status_code=400,
            )

        max_bytes = service.max_upload_bytes
        chunks: list[bytes] = []
        total_read = 0
        try:
            while True:
                chunk = await upload.read(_UPLOAD_CHUNK_SIZE)
                if not chunk:
                    break
                total_read += len(chunk)
                if total_read > max_bytes:
                    return JSONResponse(
                        {
                            "error": "upload_too_large",
                            "detail": (
                                f"Uploaded file exceeds the {cfg.max_upload_mb} MB limit."
                            ),
                        },
                        status_code=413,
                    )
                chunks.append(chunk)
        finally:
            await upload.close()

        content = b"".join(chunks)
        try:
            doc = service.ingest_upload(
                filename=upload.filename or "",
                content=content,
                actor="web",
            )
        except UploadValidationError as exc:
            status = 413 if "exceeds" in str(exc).lower() else 400
            return JSONResponse({"error": "upload_invalid", "detail": str(exc)}, status_code=status)
        except PathContainmentError as exc:
            return JSONResponse(
                {"error": "path_traversal_blocked", "detail": str(exc)},
                status_code=403,
            )
        except ValueError as exc:
            return JSONResponse({"error": "ingest_failed", "detail": str(exc)}, status_code=400)

        return JSONResponse({"document": doc.model_dump()}, status_code=201)

    async def api_ingest_path(request: Request) -> JSONResponse:
        body, err = await _parse_json_object(request)
        if err is not None or body is None:
            return err or JSONResponse(
                {"error": "invalid_json", "detail": "Request body must be a JSON object."},
                status_code=400,
            )

        raw_path = body.get("path")
        if not isinstance(raw_path, str) or not raw_path.strip():
            return JSONResponse(
                {"error": "invalid_path", "detail": "Field 'path' must be a non-empty string."},
                status_code=400,
            )

        try:
            docs = service.ingest_local_path(raw_path, actor="web", enforce_vault_root=True)
        except PathContainmentError as exc:
            return JSONResponse(
                {"error": "path_traversal_blocked", "detail": str(exc)},
                status_code=403,
            )
        except FileNotFoundError:
            return JSONResponse(
                {
                    "error": "not_found",
                    "detail": "Requested path does not exist inside the vault.",
                },
                status_code=404,
            )
        except UploadValidationError as exc:
            return JSONResponse(
                {"error": "validation_error", "detail": str(exc)},
                status_code=400,
            )

        return JSONResponse(
            {
                "ingested_count": len(docs),
                "documents": [doc.model_dump() for doc in docs],
            }
        )

    async def api_query(request: Request) -> JSONResponse:
        body, err = await _parse_json_object(request)
        if err is not None or body is None:
            return err or JSONResponse(
                {"error": "invalid_json", "detail": "Request body must be a JSON object."},
                status_code=400,
            )

        query = body.get("query")
        if not isinstance(query, str):
            return JSONResponse(
                {"error": "invalid_query", "detail": "Field 'query' must be a string."},
                status_code=400,
            )

        try:
            result = service.ask(query, actor="web")
        except QueryValidationError as exc:
            return JSONResponse({"error": "invalid_query", "detail": str(exc)}, status_code=400)

        return JSONResponse(result.model_dump())

    async def api_passage(request: Request) -> JSONResponse:
        passage_id = request.path_params.get("passage_id", "")
        passage = service.get_passage(passage_id)
        if passage is None:
            return JSONResponse(
                {"error": "passage_not_found", "passage_id": passage_id},
                status_code=404,
            )
        return JSONResponse(passage.model_dump())

    async def api_quarantine(_request: Request) -> JSONResponse:
        spans = service.list_quarantined()
        return JSONResponse({"quarantined_spans": [span.model_dump() for span in spans]})

    async def api_audit(request: Request) -> JSONResponse:
        raw_limit = request.query_params.get("limit", "100")
        try:
            limit = int(raw_limit)
        except ValueError:
            limit = 100
        events = service.list_audit(limit=limit)
        return JSONResponse({"events": [event.model_dump() for event in events]})

    async def api_audit_verify(_request: Request) -> JSONResponse:
        verification = service.verify_audit()
        return JSONResponse(verification.model_dump())

    async def api_export_brief(request: Request) -> Response:
        body, err = await _parse_json_object(request)
        if err is not None or body is None:
            return err or JSONResponse(
                {"error": "invalid_json", "detail": "Request body must be a JSON object."},
                status_code=400,
            )

        query = body.get("query")
        if not isinstance(query, str):
            return JSONResponse(
                {"error": "invalid_query", "detail": "Field 'query' must be a string."},
                status_code=400,
            )

        try:
            result = service.ask(query, actor="web-export")
        except QueryValidationError as exc:
            return JSONResponse({"error": "invalid_query", "detail": str(exc)}, status_code=400)

        markdown = service.export_brief_markdown(result)
        wants_raw = (
            request.query_params.get("format", "").lower() == "raw"
            or "text/markdown" in request.headers.get("accept", "").lower()
        )
        if wants_raw:
            return Response(
                content=markdown,
                media_type="text/markdown; charset=utf-8",
                headers={"Content-Disposition": 'attachment; filename="briefit-verified-brief.md"'},
            )
        return JSONResponse(
            {
                "markdown": markdown,
                "filename": "briefit-verified-brief.md",
                "result": result.model_dump(),
            }
        )

    async def mcp_endpoint(request: Request) -> JSONResponse:
        return await handle_mcp_request(request, service)

    STATIC_DIR.mkdir(parents=True, exist_ok=True)

    routes = [
        Route("/", index, methods=["GET"]),
        Route("/healthz", healthz, methods=["GET"]),
        Route("/api/documents", api_documents, methods=["GET"]),
        Route("/api/upload", api_upload, methods=["POST"]),
        Route("/api/ingest-path", api_ingest_path, methods=["POST"]),
        Route("/api/query", api_query, methods=["POST"]),
        Route("/api/passages/{passage_id:str}", api_passage, methods=["GET"]),
        Route("/api/quarantine", api_quarantine, methods=["GET"]),
        Route("/api/audit", api_audit, methods=["GET"]),
        Route("/api/audit/verify", api_audit_verify, methods=["GET"]),
        Route("/api/export-brief", api_export_brief, methods=["POST"]),
        Route("/mcp", mcp_endpoint, methods=["POST"]),
        Mount("/static", app=StaticFiles(directory=str(STATIC_DIR)), name="static"),
    ]

    middleware = [
        Middleware(SecurityHeadersMiddleware),
        Middleware(RateLimitMiddleware, per_minute=cfg.rate_limit_per_min),
    ]

    async def _server_error_handler(_request: Request, _exc: Exception) -> JSONResponse:
        return JSONResponse(
            {
                "error": "internal_server_error",
                "detail": "An unexpected internal error occurred.",
            },
            status_code=500,
            headers=SECURITY_HEADERS,
        )

    app = Starlette(
        debug=False,
        routes=routes,
        middleware=middleware,
        exception_handlers={500: _server_error_handler},
    )
    app.state.settings = cfg
    app.state.service = service
    return app
