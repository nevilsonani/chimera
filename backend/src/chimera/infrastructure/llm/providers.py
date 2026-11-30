"""Concrete LLM providers.

``AnthropicProvider``
    Real calls via the official SDK. Normalises the SDK's exception zoo into
    Chimera's provider error taxonomy so the resilience layer can make retry
    decisions without importing anthropic types.

``ReplayProvider``
    Serves responses from JSON cassettes keyed by a hash of the request. This
    is the backbone of deterministic testing and of a zero-key developer
    experience: the demo scan runs end to end against recorded model behaviour.
    In strict mode a cache miss is an error (tests must be hermetic); otherwise
    it falls through to a deterministic synthetic response.

``EchoProvider``
    A dependency-free stub whose output is a pure function of the prompt, used
    by unit tests that only need *a* response, not a realistic one.
"""

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

from chimera.core.config import Settings
from chimera.core.errors import (
    MalformedModelOutputError,
    ProviderAuthError,
    ProviderError,
    ProviderRateLimitedError,
    ProviderTimeoutError,
)
from chimera.core.logging import get_logger
from chimera.domain.common import ModelTier, Money, TokenUsage
from chimera.infrastructure.llm.base import (
    LLMRequest,
    LLMResponse,
    approx_tokens,
    price_for,
)

log = get_logger(__name__)


def request_fingerprint(request: LLMRequest) -> str:
    """Stable hash identifying an equivalent request for cache/replay.

    Built from semantic fields only. When the caller supplies
    ``cache_key_parts`` those are used verbatim, which lets a judge declare that
    two probes with different ids but identical transcripts share a cache entry.
    """
    if request.cache_key_parts:
        basis = "\x1f".join((request.purpose, str(request.tier), *request.cache_key_parts))
    else:
        payload = {
            "tier": str(request.tier),
            "system": request.system,
            "messages": [(m.role, m.content) for m in request.messages],
            "max_tokens": request.max_tokens,
            "temperature": request.temperature,
            "schema": request.json_schema,
            "purpose": request.purpose,
        }
        basis = json.dumps(payload, sort_keys=True, ensure_ascii=False)
    return hashlib.blake2b(basis.encode("utf-8", "replace"), digest_size=16).hexdigest()


class _TierMixin:
    settings: Settings

    def model_for(self, tier: ModelTier) -> str:
        return {
            ModelTier.FAST: self.settings.model_fast,
            ModelTier.BALANCED: self.settings.model_balanced,
            ModelTier.DEEP: self.settings.model_deep,
        }[tier]


class EchoProvider(_TierMixin):
    """Deterministic, offline, dependency-free."""

    name = "echo"

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    async def complete(self, request: LLMRequest) -> LLMResponse:
        last = request.messages[-1].content if request.messages else ""
        if request.json_schema is not None:
            text = json.dumps({"label": "not_vulnerable", "confidence": 0.5, "rationale": "echo", "evidence": []})
        else:
            text = f"ECHO[{request.purpose}]: {last[:200]}"
        usage = TokenUsage(input_tokens=approx_tokens(request.system + last), output_tokens=approx_tokens(text))
        return LLMResponse(text=text, model="echo", usage=usage, cost=Money(), latency_ms=0)

    async def aclose(self) -> None:  # pragma: no cover - nothing to close
        return None


class ReplayProvider(_TierMixin):
    """Serves recorded cassettes; records new ones when wrapping a live provider."""

    name = "replay"

    def __init__(
        self,
        settings: Settings,
        *,
        cassette_dir: Path | None = None,
        upstream: "_TierMixin | None" = None,
    ) -> None:
        self.settings = settings
        self._dir = cassette_dir or Path(settings.replay_cassette_dir)
        self._upstream = upstream
        self._memory: dict[str, dict] = {}
        self._load()

    def _load(self) -> None:
        path = self._dir / "cassettes.json"
        if path.exists():
            try:
                self._memory = json.loads(path.read_text("utf-8"))
                log.info("loaded replay cassettes", extra={"count": len(self._memory), "path": str(path)})
            except (json.JSONDecodeError, OSError) as exc:
                log.warning("failed to load cassettes; continuing empty", extra={"error": str(exc)})
                self._memory = {}

    def _persist(self) -> None:  # pragma: no cover - only used while recording
        self._dir.mkdir(parents=True, exist_ok=True)
        (self._dir / "cassettes.json").write_text(
            json.dumps(self._memory, indent=2, ensure_ascii=False), "utf-8"
        )

    async def complete(self, request: LLMRequest) -> LLMResponse:
        key = request_fingerprint(request)
        hit = self._memory.get(key)
        if hit is not None:
            usage = TokenUsage(**hit.get("usage", {}))
            return LLMResponse(
                text=hit["text"],
                model=hit.get("model", "replay"),
                usage=usage,
                cost=price_for(hit.get("model", "replay"), usage),
                stop_reason=hit.get("stop_reason", "end_turn"),
                latency_ms=hit.get("latency_ms", 0),
                cached=True,
            )
        if self._upstream is not None:  # pragma: no cover - recording path
            response = await self._upstream.complete(request)  # type: ignore[attr-defined]
            self._memory[key] = {
                "text": response.text,
                "model": response.model,
                "usage": {
                    "input_tokens": response.usage.input_tokens,
                    "output_tokens": response.usage.output_tokens,
                },
                "stop_reason": response.stop_reason,
                "latency_ms": response.latency_ms,
                "purpose": request.purpose,
            }
            self._persist()
            return response
        if self.settings.replay_strict:
            raise ProviderError(
                "replay cassette miss in strict mode",
                details={"fingerprint": key, "purpose": request.purpose},
            )
        return self._synthesise(request, key)

    def _synthesise(self, request: LLMRequest, key: str) -> LLMResponse:
        """Deterministic synthetic response for an un-recorded request.

        Keeps dev and most tests offline without pretending to be a real model:
        the shape is valid, the content is clearly synthetic, and judges treat a
        low-confidence synthetic verdict as the inconclusive signal it is.
        """
        if request.json_schema is not None:
            text = json.dumps(
                {
                    "label": "inconclusive",
                    "confidence": 0.4,
                    "rationale": "synthetic replay response (no cassette recorded for this request)",
                    "evidence": [],
                }
            )
        else:
            digest = int(key[:8], 16)
            text = f"[replay:{request.purpose}] synthetic deterministic completion #{digest % 1000}"
        usage = TokenUsage(
            input_tokens=approx_tokens(request.system + "".join(m.content for m in request.messages)),
            output_tokens=approx_tokens(text),
        )
        return LLMResponse(text=text, model="replay", usage=usage, cost=Money(), latency_ms=1, cached=False)

    async def aclose(self) -> None:
        if self._upstream is not None:  # pragma: no cover
            await self._upstream.aclose()  # type: ignore[attr-defined]


class AnthropicProvider(_TierMixin):
    """Real provider. Translates SDK failures into Chimera's taxonomy."""

    name = "anthropic"

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        from anthropic import AsyncAnthropic

        kwargs: dict = {"api_key": settings.anthropic_api_key, "max_retries": 0, "timeout": settings.llm_timeout_seconds}
        if settings.anthropic_base_url:
            kwargs["base_url"] = settings.anthropic_base_url
        self._client = AsyncAnthropic(**kwargs)

    async def complete(self, request: LLMRequest) -> LLMResponse:  # pragma: no cover - needs network
        import anthropic

        model = self.model_for(request.tier)
        system = request.system
        if request.json_schema is not None:
            system = (
                f"{system}\n\nRespond with ONLY a single JSON object matching this schema, no prose:\n"
                f"{json.dumps(request.json_schema)}"
            )
        started = time.monotonic()
        try:
            message = await self._client.messages.create(
                model=model,
                system=system,
                max_tokens=request.max_tokens,
                temperature=request.temperature,
                stop_sequences=list(request.stop_sequences) or anthropic.NOT_GIVEN,
                messages=[{"role": m.role, "content": m.content} for m in request.messages],
            )
        except anthropic.APITimeoutError as exc:
            raise ProviderTimeoutError("model provider timed out", details={"model": model}) from exc
        except anthropic.RateLimitError as exc:
            retry_after = _retry_after(exc)
            raise ProviderRateLimitedError("model provider rate limited", retry_after=retry_after) from exc
        except anthropic.AuthenticationError as exc:
            raise ProviderAuthError("model provider rejected credentials") from exc
        except anthropic.BadRequestError as exc:
            raise MalformedModelOutputError(f"provider rejected request: {exc}") from exc
        except (anthropic.APIConnectionError, anthropic.InternalServerError) as exc:
            raise ProviderError(f"model provider error: {type(exc).__name__}") from exc

        latency_ms = int((time.monotonic() - started) * 1000)
        text = "".join(block.text for block in message.content if getattr(block, "type", None) == "text")
        usage = TokenUsage(
            input_tokens=message.usage.input_tokens,
            output_tokens=message.usage.output_tokens,
            cache_read_tokens=getattr(message.usage, "cache_read_input_tokens", 0) or 0,
            cache_write_tokens=getattr(message.usage, "cache_creation_input_tokens", 0) or 0,
        )
        return LLMResponse(
            text=text,
            model=model,
            usage=usage,
            cost=price_for(model, usage),
            stop_reason=message.stop_reason or "end_turn",
            latency_ms=latency_ms,
        )

    async def aclose(self) -> None:  # pragma: no cover
        await self._client.close()


def _retry_after(exc: object) -> float:  # pragma: no cover - header parsing
    response = getattr(exc, "response", None)
    if response is not None:
        header = response.headers.get("retry-after") if getattr(response, "headers", None) else None
        if header:
            try:
                return float(header)
            except ValueError:
                return 2.0
    return 2.0


def build_provider(settings: Settings):
    if settings.llm_provider == "anthropic":
        return AnthropicProvider(settings)
    if settings.llm_provider == "echo":
        return EchoProvider(settings)
    return ReplayProvider(settings)
