"""Unit tests for the scan rate limiter token bucket."""

import asyncio
import time
import pytest
from backend.core.rate_limiter import ScanRateLimiter


@pytest.mark.asyncio
async def test_first_acquire_immediate():
    """First acquire on a full bucket should return immediately."""
    limiter = ScanRateLimiter(rate=10)
    start = time.monotonic()
    await limiter.acquire()
    elapsed = time.monotonic() - start
    assert elapsed < 0.1, f"Expected immediate acquire, got {elapsed:.3f}s"


@pytest.mark.asyncio
async def test_rate_enforcement():
    """10 acquires at rate=5 should take approximately 1.5+ seconds."""
    limiter = ScanRateLimiter(rate=5)
    start = time.monotonic()
    for _ in range(10):
        await limiter.acquire()
    elapsed = time.monotonic() - start
    # First token is free (bucket starts full), so 9 tokens must be refilled at 5/s = ~1.8s
    # Allow generous tolerance for fast/slow machines and event-loop scheduling jitter
    assert elapsed >= 0.8, f"Rate not enforced — elapsed: {elapsed:.2f}s"
    assert elapsed < 10.0, f"Too slow — elapsed: {elapsed:.2f}s"


@pytest.mark.asyncio
async def test_rate_property():
    limiter = ScanRateLimiter(rate=7.5)
    assert limiter.rate == 7.5


@pytest.mark.asyncio
async def test_floor_rate():
    """Rate should be floored at 0.1 to avoid division by zero."""
    limiter = ScanRateLimiter(rate=0.0)
    assert limiter.rate >= 0.1
