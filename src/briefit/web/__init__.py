"""Hardened web API, zero-CDN UI, and read-only MCP package for BriefIT."""

from briefit.web.app import create_app

__all__ = ["create_app"]
