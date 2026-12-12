"""Sliding-window rate limiting for sensitive endpoints.

With `SENTINEL_REDIS_URL` set, counters live in Redis (sorted sets) so limits hold across
backend processes. Without Redis, counters are kept in process memory (single process only).
"""

import math
import threading
import time
import uuid
from collections import deque
from functools import lru_cache

import redis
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


class RedisRateLimiter:
    """Same contract as SlidingWindowRateLimiter, backed by Redis sorted sets."""

    def __init__(self, client: redis.Redis) -> None:
        self._redis = client

    def hit(self, key: str, limit: int, window_seconds: int) -> int | None:
        now = time.time()
        rkey = f"sentinel:rl:{key}"
        pipe = self._redis.pipeline()
        pipe.zremrangebyscore(rkey, 0, now - window_seconds)
        pipe.zcard(rkey)
        pipe.zrange(rkey, 0, 0, withscores=True)
        _, count, oldest = pipe.execute()
        if count >= limit:
            first = oldest[0][1] if oldest else now
            return max(1, math.ceil(first + window_seconds - now))
        pipe = self._redis.pipeline()
        pipe.zadd(rkey, {uuid.uuid4().hex: now})
        pipe.expire(rkey, window_seconds + 1)
        pipe.execute()
        return None

    def reset(self) -> None:
        for key in self._redis.scan_iter("sentinel:rl:*"):
            self._redis.delete(key)


@lru_cache
def redis_client() -> redis.Redis | None:
    url = get_settings().redis_url
    return redis.Redis.from_url(url, socket_timeout=2, decode_responses=True) if url else None


class _Limiter:
    """Chooses Redis when configured, otherwise in-memory. Fails open to memory if Redis errors."""

    def __init__(self) -> None:
        self._memory = SlidingWindowRateLimiter()

    def _backend(self) -> SlidingWindowRateLimiter | RedisRateLimiter:
        client = redis_client()
        return RedisRateLimiter(client) if client is not None else self._memory

    def hit(self, key: str, limit: int, window_seconds: int) -> int | None:
        try:
            return self._backend().hit(key, limit, window_seconds)
        except redis.RedisError:
            return self._memory.hit(key, limit, window_seconds)

    def reset(self) -> None:
        self._memory.reset()
        client = redis_client()
        if client is not None:
            RedisRateLimiter(client).reset()


limiter = _Limiter()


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
