"""LLM provider port and the value objects that cross it.

The application depends only on this interface, never on the Anthropic SDK.
That boundary is what lets the entire system run in three modes from the same
code: ``anthropic`` (real), ``replay`` (recorded cassettes, used by every test
and the default dev experience), and ``echo`` (a trivial deterministic stub).
Cost estimation lives here too, because the budget ledger must be able to price
a call *before* it is made.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Protocol

from chimera.domain.common import ModelTier, Money, TokenUsage


@dataclass(frozen=True, slots=True)
class LLMMessage:
    role: str  # "user" | "assistant"
    content: str


@dataclass(frozen=True, slots=True)
class LLMRequest:
    """A model request, addressed by tier rather than by model id.

    ``cache_key_parts`` lets a caller declare what makes two requests
    equivalent for caching, independent of volatile fields (request ids,
    timestamps). ``json_schema`` turns on structured-output handling in the
    provider adapter.
    """

    tier: ModelTier
    system: str
    messages: tuple[LLMMessage, ...]
    max_tokens: int = 1024
    temperature: float = 0.0
    stop_sequences: tuple[str, ...] = ()
    json_schema: dict | None = None
    purpose: str = "generic"
    cache_key_parts: tuple[str, ...] = ()

    def with_messages(self, messages: Sequence[LLMMessage]) -> LLMRequest:
        return LLMRequest(
            tier=self.tier,
            system=self.system,
            messages=tuple(messages),
            max_tokens=self.max_tokens,
            temperature=self.temperature,
            stop_sequences=self.stop_sequences,
            json_schema=self.json_schema,
            purpose=self.purpose,
            cache_key_parts=self.cache_key_parts,
        )


@dataclass(frozen=True, slots=True)
class LLMResponse:
    text: str
    model: str
    usage: TokenUsage
    cost: Money
    stop_reason: str = "end_turn"
    latency_ms: int = 0
    cached: bool = False
    raw: dict = field(default_factory=dict)

    @property
    def truncated(self) -> bool:
        return self.stop_reason == "max_tokens"


# Published per-million-token USD pricing, kept in one place so the ledger and
# the pre-call estimator cannot disagree. Prices are provider-set; the numbers
# below are the Claude family list prices as configured for this deployment.
MODEL_PRICING: dict[str, tuple[float, float]] = {
    "claude-haiku-4-5-20251001": (1.0, 5.0),
    "claude-sonnet-5": (3.0, 15.0),
    "claude-opus-5": (15.0, 75.0),
    "claude-opus-4-8": (15.0, 75.0),
    # replay / echo providers
    "replay": (0.0, 0.0),
    "echo": (0.0, 0.0),
}

_DEFAULT_PRICE = (3.0, 15.0)


def price_for(model: str, usage: TokenUsage) -> Money:
    input_price, output_price = MODEL_PRICING.get(model, _DEFAULT_PRICE)
    # Cache reads are billed at a fraction of input; approximate at 10%.
    dollars = (
        usage.input_tokens * input_price
        + usage.output_tokens * output_price
        + usage.cache_read_tokens * input_price * 0.1
        + usage.cache_write_tokens * input_price * 1.25
    ) / 1_000_000
    return Money.from_usd(dollars)


def estimate_cost(model: str, *, input_tokens: int, max_output_tokens: int) -> Money:
    """Pessimistic pre-call estimate: assume the model emits its full budget.

    Over-estimating is the safe direction -- it makes the budget ledger reserve
    enough that concurrent calls cannot collectively overshoot the cap.
    """
    return price_for(model, TokenUsage(input_tokens=input_tokens, output_tokens=max_output_tokens))


def approx_tokens(text: str) -> int:
    """Cheap token estimate (~4 chars/token) for budgeting, not billing."""
    return max(1, len(text) // 4)


class LLMProvider(Protocol):
    name: str

    def model_for(self, tier: ModelTier) -> str: ...

    async def complete(self, request: LLMRequest) -> LLMResponse: ...

    async def aclose(self) -> None: ...
