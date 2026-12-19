"""
Rate limiting middleware using a token-bucket algorithm.

Two independent limiters:
1. API rate limiter  — applied to all /api/* requests (protects the server itself)
2. Scan rate limiter — applied per-assessment to outbound HTTP scanner requests

The API limiter is a simple sliding-window counter keyed by client IP.
The scan rate limiter is an asyncio-based token bucket shared by all scanner
adapters for a given assessment.
"""

import asyncio
import logging
import time
from collections import defaultdict, deque

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.types import ASGIApp

from backend.core.logging_config import request_id

logger = logging.getLogger("Vulnivity.core.rate_limiter")


# ---------------------------------------------------------------------------
# API rate limiter middleware
# ---------------------------------------------------------------------------

class RateLimitMiddleware(BaseHTTPMiddleware):
    """
    Sliding-window rate limiter for the FastAPI application.
    Default: 200 requests per 60 seconds per IP.
    Only applies to /api/* paths — static assets are excluded.
    """

    def __init__(
        self,
        app: ASGIApp,
        requests_per_window: int = 200,
        window_seconds: int = 60,
    ) -> None:
        super().__init__(app)
        self._limit = requests_per_window
        self._window = window_seconds
        # ip → deque of request timestamps
        self._windows: dict[str, deque] = defaultdict(deque)
        self._lock = asyncio.Lock()

    async def dispatch(self, request: Request, call_next) -> Response:
        # Only rate-limit API calls
        if not request.url.path.startswith("/api"):
            return await call_next(request)

        client_ip = request.client.host if request.client else "unknown"
        now = time.monotonic()

        async with self._lock:
            window = self._windows[client_ip]
            cutoff = now - self._window

            # Evict old timestamps
            while window and window[0] < cutoff:
                window.popleft()

            if len(window) >= self._limit:
                logger.warning(
                    "Rate limit exceeded for IP %s (%d requests in %ds)",
                    client_ip, len(window), self._window,
                )
                return JSONResponse(
                    status_code=429,
                    headers={"X-Error-Code": "API-429"},
                    content={
                        "error_code": "API-429", "request_id": request_id.get(),
                        "detail": f"Rate limit exceeded. Max {self._limit} requests "
                                  f"per {self._window} seconds."
                    },
                )

            window.append(now)

        return await call_next(request)


# ---------------------------------------------------------------------------
# Scanner / outbound request rate limiter (token bucket)
# ---------------------------------------------------------------------------

class ScanRateLimiter:
    """
    Token-bucket rate limiter for outbound scanner requests within one assessment.

    Usage:
        limiter = ScanRateLimiter(rate=10)   # 10 requests/second
        await limiter.acquire()              # blocks until a token is available
    """

    def __init__(self, rate: float) -> None:
        """
        Args:
            rate: Maximum requests per second (tokens added per second).
        """
        self._rate = max(rate, 0.1)   # floor at 0.1 req/s to prevent zero-division
        self._tokens = self._rate     # start full
        self._last_check = time.monotonic()
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        """Block until a token is available, then consume one."""
        while True:
            async with self._lock:
                now = time.monotonic()
                elapsed = now - self._last_check
                self._tokens = min(
                    self._rate,
                    self._tokens + elapsed * self._rate,
                )
                self._last_check = now

                if self._tokens >= 1.0:
                    self._tokens -= 1.0
                    return

                # Calculate wait time for next token
                wait = (1.0 - self._tokens) / self._rate

            await asyncio.sleep(wait)

    @property
    def rate(self) -> float:
        return self._rate


# ---------------------------------------------------------------------------
# Per-assessment limiter registry
# ---------------------------------------------------------------------------

class ScanRateLimiterRegistry:
    """
    Maintains one ScanRateLimiter per active assessment_id.
    Cleaned up when the assessment finishes.
    """

    def __init__(self) -> None:
        self._limiters: dict[str, ScanRateLimiter] = {}
        self._lock = asyncio.Lock()

    async def get(self, assessment_id: str, rate: float) -> ScanRateLimiter:
        async with self._lock:
            if assessment_id not in self._limiters:
                self._limiters[assessment_id] = ScanRateLimiter(rate)
                logger.debug(
                    "Created scan rate limiter for assessment %s (%.1f req/s)",
                    assessment_id, rate,
                )
            return self._limiters[assessment_id]

    async def release(self, assessment_id: str) -> None:
        async with self._lock:
            self._limiters.pop(assessment_id, None)
            logger.debug("Released scan rate limiter for assessment %s", assessment_id)


_scan_limiter_registry = ScanRateLimiterRegistry()


def get_scan_limiter_registry() -> ScanRateLimiterRegistry:
    return _scan_limiter_registry
