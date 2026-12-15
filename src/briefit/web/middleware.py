"""Security headers and per-client token-bucket rate limiting middleware for BriefIT."""

from __future__ import annotations

import math
import threading
import time
from dataclasses import dataclass

from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.types import ASGIApp

STRICT_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "frame-ancestors 'none'; "
    "base-uri 'none'; "
    "form-action 'self'"
)

SECURITY_HEADERS: dict[str, str] = {
    "Content-Security-Policy": STRICT_CSP,
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Enforce strict CSP and defense-in-depth HTTP security headers on every response."""

    async def dispatch(
        self,
        request: Request,
        call_next: RequestResponseEndpoint,
    ) -> Response:
        response = await call_next(request)
        for header_name, header_value in SECURITY_HEADERS.items():
            response.headers[header_name] = header_value
        return response


@dataclass
class _TokenBucket:
    tokens: float
    last_refill: float


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Per-client in-memory token bucket rate limiter returning HTTP 429 with Retry-After."""

    def __init__(self, app: ASGIApp, per_minute: int = 120) -> None:
        super().__init__(app)
        self.per_minute = max(1, int(per_minute))
        self.capacity = float(self.per_minute)
        self.refill_rate = self.capacity / 60.0
        self._buckets: dict[str, _TokenBucket] = {}
        self._lock = threading.Lock()
        self._max_clients = 2048

    def _consume(self, client_key: str) -> tuple[bool, int]:
        now = time.monotonic()
        with self._lock:
            if len(self._buckets) > self._max_clients:
                cutoff = now - 300.0
                stale_keys = [
                    k for k, bucket in self._buckets.items() if bucket.last_refill < cutoff
                ]
                for key in stale_keys:
                    self._buckets.pop(key, None)

            bucket = self._buckets.get(client_key)
            if bucket is None:
                bucket = _TokenBucket(tokens=self.capacity, last_refill=now)
                self._buckets[client_key] = bucket
            else:
                elapsed = max(0.0, now - bucket.last_refill)
                bucket.tokens = min(self.capacity, bucket.tokens + elapsed * self.refill_rate)
                bucket.last_refill = now

            if bucket.tokens >= 1.0:
                bucket.tokens -= 1.0
                return True, 0

            deficit = 1.0 - bucket.tokens
            retry_after = max(1, math.ceil(deficit / self.refill_rate))
            return False, retry_after

    async def dispatch(
        self,
        request: Request,
        call_next: RequestResponseEndpoint,
    ) -> Response:
        client_key = request.client.host if request.client and request.client.host else "local"
        allowed, retry_after = self._consume(client_key)
        if not allowed:
            return JSONResponse(
                {
                    "error": "rate_limit_exceeded",
                    "detail": "Rate limit exceeded. Please retry later.",
                    "retry_after_seconds": retry_after,
                },
                status_code=429,
                headers={"Retry-After": str(retry_after)},
            )
        return await call_next(request)
