"""Hardened security middleware, timing-safe auth, rate limiting, and filename sanitization."""

from __future__ import annotations

import hmac
import re
import time
from collections import deque

from fastapi import HTTPException, Request, Response
from starlette.middleware.base import BaseHTTPMiddleware

SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]")


def sanitize_filename(raw_name: str | None) -> str:
    """Strip path traversal sequences and control characters from untrusted filenames."""
    if not raw_name:
        return "uploaded_payload"
    # Handle both POSIX and Windows separators before stripping traversal sequences
    base = raw_name.replace("\\", "/").split("/")[-1]
    base = base.replace("..", "")
    cleaned = SAFE_FILENAME_RE.sub("_", base).strip("._")
    return (cleaned or "uploaded_payload")[:128]


def verify_gateway_auth(request: Request, configured_key: str | None, environment: str) -> None:
    """Optional defense-in-depth API key check on top of Cloud Run IAM OIDC (<GoogleIDToken>).

    - When GATEWAY_API_KEY is configured, enforces constant-time comparison via X-Gateway-Key.
    - When GATEWAY_API_KEY is unset, Cloud Run `--no-allow-unauthenticated` IAM enforces OIDC.
    - Never logs presented or expected credentials.
    """
    if not configured_key:
        # TODO(security): Cloud Run IAM (`--no-allow-unauthenticated` + Apigee `<GoogleIDToken>`)
        # is the primary authentication layer when GATEWAY_API_KEY is not separately enabled.
        return
    presented = request.headers.get("X-Gateway-Key") or ""
    if not presented or not hmac.compare_digest(presented.encode("utf-8"), configured_key.encode("utf-8")):
        raise HTTPException(status_code=401, detail="Unauthorized gateway request.")


class TokenBucketRateLimiter:
    """Bounded in-memory per-caller sliding-window rate limiter."""

    def __init__(self, max_per_minute: int = 180, max_tracked_keys: int = 2048) -> None:
        self.max_per_minute = max(1, max_per_minute)
        self.max_tracked_keys = max_tracked_keys
        self._buckets: dict[str, deque[float]] = {}

    def check(self, key: str) -> None:
        now = time.monotonic()
        cutoff = now - 60.0
        if len(self._buckets) >= self.max_tracked_keys and key not in self._buckets:
            # Evict oldest idle caller to guarantee bounded RAM
            oldest_key = next(iter(self._buckets))
            del self._buckets[oldest_key]

        q = self._buckets.setdefault(key, deque())
        while q and q[0] < cutoff:
            q.popleft()
        if len(q) >= self.max_per_minute:
            raise HTTPException(
                status_code=429,
                detail="Gateway rate limit exceeded. Retry later.",
            )
        q.append(now)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Enforce strict banking-grade HTTP security headers on every response."""

    async def dispatch(self, request: Request, call_next) -> Response:
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
        response.headers["Pragma"] = "no-cache"
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        return response
