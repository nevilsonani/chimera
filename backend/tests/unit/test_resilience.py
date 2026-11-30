"""Resilience primitives under a frozen clock -- no real sleeping."""

from __future__ import annotations

import asyncio

import pytest

from chimera.core.clock import FrozenClock
from chimera.core.errors import CircuitOpenError, ProviderError, RateLimitedError
from chimera.core.resilience import (
    Bulkhead,
    CircuitBreaker,
    CircuitBreakerConfig,
    Deadline,
    RetryPolicy,
    TokenBucket,
    gather_bounded,
    retry_async,
)


async def test_retry_succeeds_after_transient_failures():
    attempts = {"n": 0}
    sleeps: list[float] = []

    async def _sleep(d):
        sleeps.append(d)

    async def op(attempt):
        attempts["n"] += 1
        if attempt < 3:
            raise ProviderError("transient")
        return "ok"

    result = await retry_async(op, policy=RetryPolicy(max_attempts=5, jitter=False), sleep=_sleep)
    assert result == "ok"
    assert attempts["n"] == 3
    assert len(sleeps) == 2  # slept between the two failures


async def test_retry_does_not_retry_non_retryable():
    from chimera.core.errors import ValidationError

    calls = {"n": 0}

    async def op(attempt):
        calls["n"] += 1
        raise ValidationError("bad input")

    async def _sleep(d):
        return None

    with pytest.raises(ValidationError):
        await retry_async(op, policy=RetryPolicy(max_attempts=5), sleep=_sleep)
    assert calls["n"] == 1


async def test_retry_honours_retry_after_hint():
    sleeps: list[float] = []

    async def _sleep(d):
        sleeps.append(d)

    async def op(attempt):
        if attempt == 1:
            raise RateLimitedError("slow down", retry_after=7.0)
        return "ok"

    await retry_async(op, policy=RetryPolicy(max_attempts=2, base_delay=0.1, jitter=False), sleep=_sleep)
    assert sleeps[0] >= 7.0


async def test_circuit_breaker_opens_and_rejects():
    clock = FrozenClock()
    breaker = CircuitBreaker("t", CircuitBreakerConfig(failure_ratio=0.5, minimum_calls=4, open_seconds=30), clock=clock)

    async def failing():
        raise ProviderError("down")

    for _ in range(4):
        with pytest.raises(ProviderError):
            await breaker.call(failing)
    with pytest.raises(CircuitOpenError):
        await breaker.call(failing)


async def test_circuit_breaker_recovers_via_half_open():
    clock = FrozenClock()
    breaker = CircuitBreaker("t", CircuitBreakerConfig(failure_ratio=0.5, minimum_calls=4, open_seconds=30, half_open_successes_to_close=1), clock=clock)

    async def failing():
        raise ProviderError("down")

    async def ok():
        return "ok"

    for _ in range(4):
        with pytest.raises(ProviderError):
            await breaker.call(failing)
    clock.advance(31)  # past the open window
    assert await breaker.call(ok) == "ok"  # half-open probe succeeds -> closes


async def test_token_bucket_grants_then_throttles():
    clock = FrozenClock()
    bucket = TokenBucket("t", rate_per_second=1.0, capacity=2.0, clock=clock)
    assert await bucket.try_acquire() == 0.0
    assert await bucket.try_acquire() == 0.0
    wait = await bucket.try_acquire()
    assert wait > 0  # third request must wait
    clock.advance(1.0)
    assert await bucket.try_acquire() == 0.0  # refilled


async def test_deadline_shrinks_and_expires():
    clock = FrozenClock()
    d = Deadline(10.0, clock)
    assert d.slice(5.0) == 5.0
    clock.advance(8.0)
    assert d.remaining() == 2.0
    assert d.slice(5.0) == 2.0  # cannot exceed what remains
    clock.advance(3.0)
    assert d.expired()


async def test_bulkhead_rejects_when_saturated():
    bulkhead = Bulkhead("t", limit=1, acquire_timeout=0.05)
    started = asyncio.Event()

    async def slow():
        started.set()
        await asyncio.sleep(0.5)
        return "done"

    task = asyncio.create_task(bulkhead.run(slow))
    await started.wait()
    with pytest.raises(RateLimitedError):
        await bulkhead.run(lambda: asyncio.sleep(0))
    task.cancel()


async def test_gather_bounded_preserves_order_and_isolates_errors():
    async def mk(i):
        if i == 2:
            raise ValueError("boom")
        return i * 10

    results = await gather_bounded([lambda i=i: mk(i) for i in range(4)], limit=2)
    assert results[0] == 0 and results[1] == 10 and results[3] == 30
    assert isinstance(results[2], ValueError)
