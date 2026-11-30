"""Cache ports plus in-memory and Redis-backed implementations.

Two caches with different jobs share the same port so the gateway and the
scheduler don't care which is wired in:

* a TTL **response cache** for model completions;
* a generic **KV store** used for the inbound rate limiter and distributed
  locks when Redis is present.

The in-memory implementations make single-node dev and the whole test suite
work with no broker; the Redis ones give correct cross-process semantics in a
multi-worker deployment. Selection is config-driven in ``bootstrap``.
"""

from __future__ import annotations

import asyncio
import time
from collections import OrderedDict
from typing import Protocol

from chimera.infrastructure.llm.base import LLMResponse


class ResponseCache(Protocol):
    async def get(self, key: str) -> LLMResponse | None: ...
    async def set(self, key: str, value: LLMResponse, ttl_seconds: int = 86_400) -> None: ...
    async def aclose(self) -> None: ...


class InMemoryResponseCache:
    """LRU + TTL. Bounded so a long scan cannot grow memory without limit."""

    def __init__(self, max_entries: int = 10_000) -> None:
        self._data: OrderedDict[str, tuple[float, LLMResponse]] = OrderedDict()
        self._max = max_entries
        self._lock = asyncio.Lock()

    async def get(self, key: str) -> LLMResponse | None:
        async with self._lock:
            found = self._data.get(key)
            if found is None:
                return None
            expires_at, value = found
            if expires_at < time.monotonic():
                self._data.pop(key, None)
                return None
            self._data.move_to_end(key)
            return value

    async def set(self, key: str, value: LLMResponse, ttl_seconds: int = 86_400) -> None:
        async with self._lock:
            self._data[key] = (time.monotonic() + ttl_seconds, value)
            self._data.move_to_end(key)
            while len(self._data) > self._max:
                self._data.popitem(last=False)

    async def aclose(self) -> None:
        self._data.clear()


class RedisResponseCache:  # pragma: no cover - exercised only with a live Redis
    def __init__(self, client, namespace: str = "chimera:llm") -> None:
        self._redis = client
        self._ns = namespace

    def _key(self, key: str) -> str:
        return f"{self._ns}:{key}"

    async def get(self, key: str) -> LLMResponse | None:
        import json

        raw = await self._redis.get(self._key(key))
        if raw is None:
            return None
        from chimera.domain.common import Money, TokenUsage

        payload = json.loads(raw)
        return LLMResponse(
            text=payload["text"],
            model=payload["model"],
            usage=TokenUsage(**payload["usage"]),
            cost=Money(payload.get("cost_micros", 0)),
            stop_reason=payload.get("stop_reason", "end_turn"),
            cached=True,
        )

    async def set(self, key: str, value: LLMResponse, ttl_seconds: int = 86_400) -> None:
        import json

        payload = json.dumps(
            {
                "text": value.text,
                "model": value.model,
                "usage": {
                    "input_tokens": value.usage.input_tokens,
                    "output_tokens": value.usage.output_tokens,
                    "cache_read_tokens": value.usage.cache_read_tokens,
                    "cache_write_tokens": value.usage.cache_write_tokens,
                },
                "cost_micros": value.cost.micros,
                "stop_reason": value.stop_reason,
            }
        )
        await self._redis.set(self._key(key), payload, ex=ttl_seconds)

    async def aclose(self) -> None:
        await self._redis.aclose()


class KeyValueStore(Protocol):
    async def incr_with_ttl(self, key: str, ttl_seconds: int) -> int: ...
    async def get_int(self, key: str) -> int | None: ...
    async def acquire_lock(self, key: str, ttl_seconds: int, token: str) -> bool: ...
    async def release_lock(self, key: str, token: str) -> bool: ...
    async def aclose(self) -> None: ...


class InMemoryKeyValueStore:
    def __init__(self) -> None:
        self._counters: dict[str, tuple[float, int]] = {}
        self._locks: dict[str, tuple[float, str]] = {}
        self._lock = asyncio.Lock()

    async def incr_with_ttl(self, key: str, ttl_seconds: int) -> int:
        async with self._lock:
            now = time.monotonic()
            expires, count = self._counters.get(key, (now + ttl_seconds, 0))
            if expires < now:
                expires, count = now + ttl_seconds, 0
            count += 1
            self._counters[key] = (expires, count)
            return count

    async def get_int(self, key: str) -> int | None:
        async with self._lock:
            found = self._counters.get(key)
            if not found or found[0] < time.monotonic():
                return None
            return found[1]

    async def acquire_lock(self, key: str, ttl_seconds: int, token: str) -> bool:
        async with self._lock:
            now = time.monotonic()
            held = self._locks.get(key)
            if held is not None and held[0] > now and held[1] != token:
                return False
            self._locks[key] = (now + ttl_seconds, token)
            return True

    async def release_lock(self, key: str, token: str) -> bool:
        async with self._lock:
            held = self._locks.get(key)
            if held is not None and held[1] == token:
                self._locks.pop(key, None)
                return True
            return False

    async def aclose(self) -> None:
        self._counters.clear()
        self._locks.clear()
