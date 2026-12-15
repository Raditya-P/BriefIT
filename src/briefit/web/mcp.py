"""Strictly read-only JSON-RPC 2.0 MCP endpoint for BriefIT (OWASP LLM06 fail-closed)."""

from __future__ import annotations

import json
from typing import Any

from starlette.requests import Request
from starlette.responses import JSONResponse

from briefit import __version__
from briefit.audit.ledger import append_event
from briefit.service import BriefITService, QueryValidationError

MCP_PROTOCOL_VERSION = "2024-11-05"

READONLY_TOOL_DEFINITIONS: tuple[dict[str, Any], ...] = (
    {
        "name": "list_documents",
        "description": "List all indexed documents in the local BriefIT vault (read-only).",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "search_documents",
        "description": (
            "Search the local BriefIT vault and return verified verbatim citations or "
            "calibrated abstention (read-only)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "Natural-language question to answer from indexed documents.",
                    "minLength": 1,
                    "maxLength": 500,
                }
            },
            "required": ["query"],
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "get_verified_passage",
        "description": (
            "Fetch a single verified passage record by exact passage_id from the local "
            "BriefIT vault (read-only)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "passage_id": {
                    "type": "string",
                    "description": "Exact passage identifier returned in a search citation.",
                    "minLength": 1,
                }
            },
            "required": ["passage_id"],
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
)

ALLOWED_READONLY_TOOLS: frozenset[str] = frozenset(
    tool["name"] for tool in READONLY_TOOL_DEFINITIONS
)


def _rpc_result(req_id: Any, result: dict[str, Any], status_code: int = 200) -> JSONResponse:
    return JSONResponse(
        {"jsonrpc": "2.0", "id": req_id, "result": result},
        status_code=status_code,
    )


def _rpc_error(
    req_id: Any,
    code: int,
    message: str,
    status_code: int = 200,
) -> JSONResponse:
    return JSONResponse(
        {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": code, "message": message},
        },
        status_code=status_code,
    )


def _tool_result(
    req_id: Any,
    structured: dict[str, Any],
    *,
    is_error: bool = False,
) -> JSONResponse:
    return _rpc_result(
        req_id,
        {
            "content": [
                {
                    "type": "text",
                    "text": json.dumps(structured, ensure_ascii=False),
                }
            ],
            "structuredContent": structured,
            "isError": is_error,
        },
    )


def _reject_tool_call(
    req_id: Any,
    service: BriefITService,
    tool_name: str,
    code: int,
    message: str,
    reason: str,
) -> JSONResponse:
    append_event(
        service.settings.db_path,
        event_type="mcp_tool_rejected",
        actor="mcp",
        payload={
            "tool_name": tool_name[:120],
            "reason": reason,
        },
    )
    return _rpc_error(req_id, code, message)


def _handle_tool_call(
    req_id: Any,
    params: dict[str, Any],
    service: BriefITService,
) -> JSONResponse:
    tool_name = params.get("name")
    arguments = params.get("arguments", {})

    if not isinstance(tool_name, str) or tool_name not in ALLOWED_READONLY_TOOLS:
        safe_name = str(tool_name)[:120] if tool_name is not None else "<missing>"
        return _reject_tool_call(
            req_id,
            service,
            safe_name,
            -32601,
            (
                f"Tool '{safe_name}' is not allowed or does not exist. "
                "BriefIT MCP enforces a strict read-only tool allowlist."
            ),
            "readonly_policy_violation_or_unknown_tool",
        )

    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        return _reject_tool_call(
            req_id,
            service,
            tool_name,
            -32602,
            "Tool 'arguments' must be a JSON object.",
            "invalid_arguments_type",
        )

    if tool_name == "list_documents":
        if arguments:
            return _reject_tool_call(
                req_id,
                service,
                tool_name,
                -32602,
                "Tool 'list_documents' accepts no arguments.",
                "unexpected_additional_properties",
            )
        docs = service.list_documents()
        append_event(
            service.settings.db_path,
            event_type="mcp_tool_called",
            actor="mcp",
            payload={"tool_name": "list_documents", "document_count": len(docs)},
        )
        # Never expose raw quarantined prompt-injection excerpts or host filesystem paths to MCP.
        return _tool_result(
            req_id,
            {
                "documents": [
                    doc.model_dump(exclude={"quarantined_spans", "source_path"})
                    for doc in docs
                ]
            },
        )

    if tool_name == "search_documents":
        extra_keys = set(arguments.keys()) - {"query"}
        if extra_keys:
            return _reject_tool_call(
                req_id,
                service,
                tool_name,
                -32602,
                f"Unexpected arguments for 'search_documents': {sorted(extra_keys)}",
                "unexpected_additional_properties",
            )
        query = arguments.get("query")
        if not isinstance(query, str) or not query.strip():
            return _reject_tool_call(
                req_id,
                service,
                tool_name,
                -32602,
                "Argument 'query' must be a non-empty string.",
                "invalid_query_argument",
            )
        try:
            result = service.ask(query, actor="mcp")
        except QueryValidationError as exc:
            return _reject_tool_call(
                req_id,
                service,
                tool_name,
                -32602,
                str(exc),
                "query_validation_failed",
            )
        return _tool_result(req_id, result.model_dump())

    if tool_name == "get_verified_passage":
        extra_keys = set(arguments.keys()) - {"passage_id"}
        if extra_keys:
            return _reject_tool_call(
                req_id,
                service,
                tool_name,
                -32602,
                f"Unexpected arguments for 'get_verified_passage': {sorted(extra_keys)}",
                "unexpected_additional_properties",
            )
        passage_id = arguments.get("passage_id")
        if not isinstance(passage_id, str) or not passage_id.strip() or len(passage_id) > 128:
            return _reject_tool_call(
                req_id,
                service,
                tool_name,
                -32602,
                "Argument 'passage_id' must be a non-empty string (<= 128 chars).",
                "invalid_passage_id_argument",
            )
        passage = service.get_passage(passage_id)
        append_event(
            service.settings.db_path,
            event_type="mcp_tool_called",
            actor="mcp",
            payload={
                "tool_name": "get_verified_passage",
                "passage_id": passage_id.strip()[:120],
                "found": passage is not None,
            },
        )
        if passage is None:
            return _tool_result(
                req_id,
                {"found": False, "passage_id": passage_id.strip(), "passage": None},
                is_error=True,
            )
        return _tool_result(
            req_id,
            {"found": True, "passage": passage.model_dump()},
        )

    return _reject_tool_call(
        req_id,
        service,
        str(tool_name),
        -32601,
        f"Unknown tool: {tool_name}",
        "unknown_tool",
    )


async def handle_mcp_request(request: Request, service: BriefITService) -> JSONResponse:
    """Handle JSON-RPC 2.0 read-only MCP requests on POST /mcp."""
    try:
        body = await request.json()
    except (json.JSONDecodeError, ValueError):
        return _rpc_error(None, -32700, "Parse error: invalid JSON payload.", status_code=400)

    if not isinstance(body, dict):
        return _rpc_error(None, -32600, "Invalid Request: expected JSON object.", status_code=400)

    req_id = body.get("id")
    if body.get("jsonrpc") != "2.0":
        return _rpc_error(
            req_id,
            -32600,
            "Invalid Request: 'jsonrpc' must be '2.0'.",
            status_code=400,
        )

    method = body.get("method")
    if not isinstance(method, str) or not method.strip():
        return _rpc_error(req_id, -32600, "Invalid Request: missing 'method'.", status_code=400)

    params = body.get("params")
    if params is not None and not isinstance(params, dict):
        return _rpc_error(req_id, -32602, "Invalid params: expected JSON object.")

    if method == "initialize":
        return _rpc_result(
            req_id,
            {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {
                    "name": "briefit-readonly-mcp",
                    "version": __version__,
                },
            },
        )

    if method == "notifications/initialized":
        return _rpc_result(req_id, {"acknowledged": True})

    if method == "ping":
        return _rpc_result(req_id, {})

    if method == "tools/list":
        return _rpc_result(req_id, {"tools": list(READONLY_TOOL_DEFINITIONS)})

    if method == "tools/call":
        return _handle_tool_call(req_id, params or {}, service)

    append_event(
        service.settings.db_path,
        event_type="mcp_tool_rejected",
        actor="mcp",
        payload={
            "method": method[:120],
            "reason": "unsupported_or_mutating_mcp_method",
        },
    )
    return _rpc_error(req_id, -32601, f"Method not found: '{method}'.")
