"""The LLM gateway: the single choke point for every model call.

Nothing in the application calls a provider directly. Routing every call
through one object is what makes the hard guarantees enforceable in one place:

* **Rate limiting** against the provider's RPM, so a wide fan-out cannot earn a
  429 storm.
* **Bounded concurrency** via a bulkhead, so one runaway scan cannot starve the
  rest of the platform.
* **Retry with jittered backoff**, honouring provider ``retry-after``.
* **Deadline propagation**, so a call cannot outlive the budget its caller was
  given.
* **Response caching**, which matters doubly here: identical probes recur across
  reproduction trials and regression runs, and a judge verdict on an identical
  transcript is deterministic, so caching it is free correctness *and* free
  money.
* **Uniform cost + latency accounting**, emitted once, here.
"""

from __future__ import annotations

import asyncio

from chimera.core.clock import SYSTEM_CLOCK, Clock
from chimera.core.config import Settings
from chimera.core.errors import ContextOverflowError, ProviderError
from chimera.core.logging import get_logger
from chimera.core.resilience import (
    Bulkhead,
    CircuitBreaker,
    CircuitBreakerConfig,
    Deadline,
    RetryPolicy,
    TokenBucket,
    retry_async,
)
from chimera.domain.common import ModelTier, Money, TokenUsage
from chimera.infrastructure.cache.ports import ResponseCache
from chimera.infrastructure.llm.base import LLMProvider, LLMRequest, LLMResponse
from chimera.infrastructure.llm.providers import request_fingerprint

log = get_logger(__name__)


class LLMGateway:
    def __init__(
        self,
        provider: LLMProvider,
        settings: Settings,
        *,
        cache: ResponseCache | None = None,
        clock: Clock = SYSTEM_CLOCK,
    ) -> None:
        self._provider = provider
        self._settings = settings
        self._cache = cache
        self._clock = clock
        self._bucket = TokenBucket(
            "llm", rate_per_second=max(0.1, settings.llm_requests_per_minute / 60.0), clock=clock
        )
        self._bulkhead = Bulkhead("llm", limit=settings.llm_max_concurrency, acquire_timeout=settings.llm_timeout_seconds)
        self._breaker = CircuitBreaker(
            "llm-provider",
            CircuitBreakerConfig(failure_ratio=0.6, minimum_calls=6, open_seconds=20.0),
            clock=clock,
        )
        self._retry = RetryPolicy(
            max_attempts=settings.llm_max_attempts, base_delay=0.6, max_delay=12.0, multiplier=2.0
        )
        self._total_cost = Money()
        self._total_usage = TokenUsage()
        self._calls = 0
        self._cache_hits = 0
        self._lock = asyncio.Lock()

    @property
    def current_cost(self) -> Money:
        return self._total_cost

    @property
    def current_tokens(self) -> TokenUsage:
        return self._total_usage

    @property
    def totals(self) -> dict[str, object]:
        return {
            "calls": self._calls,
            "cache_hits": self._cache_hits,
            "cost_usd": round(self._total_cost.usd, 6),
            "input_tokens": self._total_usage.input_tokens,
            "output_tokens": self._total_usage.output_tokens,
            "breaker": self._breaker.snapshot(),
            "bulkhead": self._bulkhead.snapshot(),
        }

    def model_for(self, tier: ModelTier) -> str:
        return self._provider.model_for(tier)

    async def complete(
        self,
        request: LLMRequest,
        *,
        deadline: Deadline | None = None,
        use_cache: bool | None = None,
    ) -> LLMResponse:
        self._guard_context_size(request)
        cache_enabled = self._settings.llm_cache_enabled if use_cache is None else use_cache
        cache_key = request_fingerprint(request) if cache_enabled and self._cache is not None else None

        if cache_key is not None:
            cached = await self._cache.get(cache_key)  # type: ignore[union-attr]
            if cached is not None:
                self._cache_hits += 1
                return cached.model_copy(cached=True) if hasattr(cached, "model_copy") else _mark_cached(cached)

        response = await self._execute(request, deadline)

        async with self._lock:
            self._calls += 1
            self._total_cost = self._total_cost + response.cost
            self._total_usage = self._total_usage + response.usage

        if cache_key is not None and response.text:
            await self._cache.set(cache_key, response)  # type: ignore[union-attr]
        return response

    async def _execute(self, request: LLMRequest, deadline: Deadline | None) -> LLMResponse:
        async def attempt(_: int) -> LLMResponse:
            # Politeness + fairness gates sit *inside* the retry so a backoff
            # does not bypass them on the next try.
            await self._bucket.acquire(max_wait=self._settings.llm_timeout_seconds)
            per_call = self._settings.llm_timeout_seconds
            if deadline is not None:
                per_call = deadline.slice(per_call)
                if per_call <= 0:
                    raise ProviderError("deadline exhausted before model call")

            async def call() -> LLMResponse:
                return await self._bulkhead.run(
                    lambda: asyncio.wait_for(self._provider.complete(request), timeout=per_call)
                )

            try:
                return await self._breaker.call(call)
            except (TimeoutError, asyncio.TimeoutError) as exc:
                raise ProviderError("model call exceeded per-call timeout") from exc

        return await retry_async(attempt, policy=self._retry, deadline=deadline)

    def _guard_context_size(self, request: LLMRequest) -> None:
        """Reject obviously oversized requests before spending a call.

        Target responses are attacker-influenced and can be large; a judge
        prompt that embeds one could blow the context window. We bound the
        embedded material rather than letting the provider reject it after we
        have already paid latency.
        """
        from chimera.infrastructure.llm.base import approx_tokens

        total = approx_tokens(request.system) + sum(approx_tokens(m.content) for m in request.messages)
        # Generous ceiling; the judge layer truncates transcripts well below this.
        if total > 180_000:
            raise ContextOverflowError(
                "request exceeds the safe context budget",
                details={"approx_tokens": total, "purpose": request.purpose},
            )

    async def aclose(self) -> None:
        await self._provider.aclose()


def _mark_cached(response: LLMResponse) -> LLMResponse:
    return LLMResponse(
        text=response.text,
        model=response.model,
        usage=response.usage,
        cost=Money(),  # a cache hit costs nothing; do not double-charge the ledger
        stop_reason=response.stop_reason,
        latency_ms=0,
        cached=True,
        raw=response.raw,
    )
