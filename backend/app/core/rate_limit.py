"""Sliding-window rate limiter for sensitive endpoints.

Phase 01 keeps counters in process memory, which is correct for a single backend
process. Phase 02 moves the counters to Redis so limits hold across replicas.
"""

import math
import threading
import time
from collections import deque

from fastapi import Request, status

from app.core.config import get_settings
from app.core.errors import AppError


class SlidingWindowRateLimiter:
    """Allows at most `limit` hits per key in any rolling `window_seconds` period."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._hits: dict[str, deque[float]] = {}

    def hit(self, key: str, limit: int, window_seconds: int) -> int | None:
        """Register a hit. Returns seconds to wait if the limit is exceeded, else None."""
        now = time.monotonic()
        with self._lock:
            hits = self._hits.setdefault(key, deque())
            while hits and hits[0] <= now - window_seconds:
                hits.popleft()
            if len(hits) >= limit:
                return max(1, math.ceil(hits[0] + window_seconds - now))
            hits.append(now)
            if len(self._hits) > 100_000:  # bound memory: drop idle keys
                self._hits = {k: v for k, v in self._hits.items() if v}
        return None

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


limiter = SlidingWindowRateLimiter()


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def auth_rate_limit(request: Request) -> None:
    settings = get_settings()
    retry_after = limiter.hit(
        f"{client_ip(request)}:{request.url.path}",
        settings.auth_rate_limit_requests,
        settings.auth_rate_limit_window_seconds,
    )
    if retry_after is not None:
        raise AppError(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "rate_limited",
            "Too many requests. Try again later.",
            {"Retry-After": str(retry_after)},
        )
