"""Redis-backed rate limiter against a real Redis (skipped when Redis is unreachable)."""

import os
import uuid

import pytest
import redis

from app.core.rate_limit import RedisRateLimiter, SlidingWindowRateLimiter


@pytest.fixture
def redis_client():
    client = redis.Redis.from_url(
        os.environ.get("SENTINEL_TEST_REDIS_URL", "redis://localhost:6379/15"),
        decode_responses=True, socket_timeout=1,
    )  # fmt: skip
    try:
        client.ping()
    except redis.RedisError:
        if os.environ.get("SENTINEL_REQUIRE_REDIS") == "1":
            pytest.fail("Redis is not reachable")
        pytest.skip("Redis is not reachable (start it with docker compose up -d redis)")
    yield client
    client.flushdb()


@pytest.mark.parametrize("backend", ["memory", "redis"])
def test_sliding_window_limits(backend, request):
    limiter = (
        SlidingWindowRateLimiter()
        if backend == "memory"
        else RedisRateLimiter(request.getfixturevalue("redis_client"))
    )
    key = f"test:{uuid.uuid4().hex}"
    results = [limiter.hit(key, 3, 60) for _ in range(4)]
    assert results[:3] == [None, None, None]
    assert isinstance(results[3], int) and 1 <= results[3] <= 60
    assert limiter.hit(f"other:{uuid.uuid4().hex}", 3, 60) is None


def test_redis_limits_are_shared_between_instances(redis_client):
    a, b = RedisRateLimiter(redis_client), RedisRateLimiter(redis_client)
    key = f"shared:{uuid.uuid4().hex}"
    assert a.hit(key, 2, 60) is None
    assert b.hit(key, 2, 60) is None
    assert a.hit(key, 2, 60) is not None
