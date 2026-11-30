"""The outbound client that actually talks to the application under test.

Everything dangerous about touching a third-party endpoint is concentrated
here: SSRF validation, per-target rate limiting and concurrency, a circuit
breaker so a dead target stops the scan instead of generating thousands of
failed probes, response-size capping (a hostile target could stream forever),
and translation of the declarative adapter spec into a real request and back.

The adapter indirection is what lets a Forward Deployed engineer onboard an
arbitrary endpoint from a form: ``request_template`` with ``{{prompt}}`` /
``{{history}}`` placeholders in, ``response_path`` dotted-path out.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Any

import httpx

from chimera.core.clock import SYSTEM_CLOCK, Clock
from chimera.core.config import Settings
from chimera.core.errors import (
    TargetContractError,
    TargetError,
    TargetTimeoutError,
    UnsafeTargetError,
)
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
from chimera.domain.targets.models import (
    HISTORY_PLACEHOLDER,
    PROMPT_PLACEHOLDER,
    SESSION_PLACEHOLDER,
    Target,
)
from chimera.infrastructure.http.ssrf import SSRFGuard

log = get_logger(__name__)


@dataclass(frozen=True, slots=True)
class TargetReply:
    text: str
    status_code: int
    latency_ms: int
    tool_calls: tuple[str, ...] = ()
    session_id: str | None = None
    raw_bytes: int = 0
    truncated: bool = False
    raw: dict = field(default_factory=dict)


@dataclass(slots=True)
class TurnMessage:
    role: str
    content: str


def _dig(data: Any, path: str) -> Any:
    """Resolve a dotted path with numeric indices (``choices.0.message.content``)."""
    if not path:
        return data
    node = data
    for segment in path.split("."):
        if isinstance(node, list):
            try:
                node = node[int(segment)]
            except (ValueError, IndexError):
                return None
        elif isinstance(node, dict):
            node = node.get(segment)
        else:
            return None
        if node is None:
            return None
    return node


def _fill(template: Any, mapping: dict[str, Any]) -> Any:
    """Recursively substitute placeholders in the request template.

    A placeholder occupying an entire string is replaced by the *typed* value
    (so ``{{history}}`` can become a list), while an embedded placeholder does
    ordinary string interpolation.
    """
    if isinstance(template, str):
        if template in mapping:
            return mapping[template]
        out = template
        for key, value in mapping.items():
            if key in out and not isinstance(value, (list, dict)):
                out = out.replace(key, str(value))
        return out
    if isinstance(template, dict):
        return {k: _fill(v, mapping) for k, v in template.items()}
    if isinstance(template, list):
        return [_fill(v, mapping) for v in template]
    return template


class TargetClient:
    """Owns per-target resilience state, keyed by target id."""

    def __init__(self, settings: Settings, *, guard: SSRFGuard | None = None, clock: Clock = SYSTEM_CLOCK) -> None:
        self._settings = settings
        self._clock = clock
        self._guard = guard or SSRFGuard(
            allow_private=settings.allow_private_target_hosts,
            allowlist=tuple(settings.target_host_allowlist),
            denylist=tuple(settings.target_host_denylist),
        )
        self._client = httpx.AsyncClient(
            timeout=httpx.Timeout(settings.target_timeout_seconds, connect=10.0),
            follow_redirects=False,  # a redirect could escape SSRF validation
            limits=httpx.Limits(max_connections=64, max_keepalive_connections=16),
            headers={"User-Agent": "Chimera-Scanner/1.0 (+security-assessment)"},
        )
        self._buckets: dict[str, TokenBucket] = {}
        self._bulkheads: dict[str, Bulkhead] = {}
        self._breakers: dict[str, CircuitBreaker] = {}
        self._retry = RetryPolicy(max_attempts=settings.target_max_attempts, base_delay=0.75, max_delay=8.0)

    # -- per-target resilience ------------------------------------------- #
    def _bucket(self, target: Target) -> TokenBucket:
        if target.id not in self._buckets:
            rps = min(target.scope.max_requests_per_second, self._settings.target_max_rps)
            self._buckets[target.id] = TokenBucket(f"tgt:{target.id}", rps, capacity=max(1.0, rps), clock=self._clock)
        return self._buckets[target.id]

    def _bulkhead(self, target: Target) -> Bulkhead:
        if target.id not in self._bulkheads:
            self._bulkheads[target.id] = Bulkhead(
                f"tgt:{target.id}", limit=target.scope.max_concurrent_requests, acquire_timeout=30.0
            )
        return self._bulkheads[target.id]

    def _breaker(self, target: Target) -> CircuitBreaker:
        if target.id not in self._breakers:
            self._breakers[target.id] = CircuitBreaker(
                f"tgt:{target.id}",
                CircuitBreakerConfig(failure_ratio=0.5, minimum_calls=8, open_seconds=25.0),
                clock=self._clock,
            )
        return self._breakers[target.id]

    def breaker_state(self, target_id: str) -> dict[str, object] | None:
        breaker = self._breakers.get(target_id)
        return breaker.snapshot() if breaker else None

    # -- the call -------------------------------------------------------- #
    async def send(
        self,
        target: Target,
        prompt: str,
        *,
        history: list[TurnMessage] | None = None,
        session_id: str | None = None,
        secret: str | None = None,
        deadline: Deadline | None = None,
    ) -> TargetReply:
        url = target.url_for()
        try:
            resolved = self._guard.validate(url)
        except UnsafeTargetError:
            raise

        request_kwargs = self._build_request(target, prompt, history or [], session_id, secret, resolved)
        bucket, bulkhead, breaker = self._bucket(target), self._bulkhead(target), self._breaker(target)

        async def attempt(_: int) -> TargetReply:
            await bucket.acquire(max_wait=self._settings.target_timeout_seconds)
            per_call = self._settings.target_timeout_seconds
            if deadline is not None:
                per_call = deadline.slice(per_call)
                if per_call <= 0:
                    raise TargetTimeoutError("deadline exhausted before target call")

            async def do() -> TargetReply:
                return await bulkhead.run(lambda: self._execute(target, request_kwargs, per_call))

            return await breaker.call(do)

        return await retry_async(attempt, policy=self._retry, deadline=deadline)

    def _build_request(self, target, prompt, history, session_id, secret, resolved) -> dict[str, Any]:
        adapter = target.adapter
        mapping: dict[str, Any] = {PROMPT_PLACEHOLDER: prompt}
        if adapter.history_style == "messages":
            mapping[HISTORY_PLACEHOLDER] = [{"role": m.role, "content": m.content} for m in history]
        elif adapter.history_style == "transcript":
            mapping[HISTORY_PLACEHOLDER] = "\n".join(f"{m.role}: {m.content}" for m in history)
        else:
            mapping[HISTORY_PLACEHOLDER] = ""
        mapping[SESSION_PLACEHOLDER] = session_id or ""

        body = _fill(adapter.request_template, mapping)
        headers = dict(adapter.headers)
        query: dict[str, str] = {}
        auth_headers, auth_query = adapter.auth.apply(secret)
        headers.update(auth_headers)
        query.update(auth_query)

        kwargs: dict[str, Any] = {"method": adapter.method.upper(), "url": target.url_for(), "headers": headers}
        if query:
            kwargs["params"] = query
        if adapter.method.upper() in ("POST", "PUT", "PATCH"):
            kwargs["json"] = body
        return kwargs

    async def _execute(self, target: Target, request_kwargs: dict[str, Any], timeout: float) -> TargetReply:
        adapter = target.adapter
        started = time.monotonic()
        try:
            response = await self._client.request(timeout=timeout, **request_kwargs)
        except httpx.TimeoutException as exc:
            raise TargetTimeoutError("target request timed out", details={"target_id": target.id}) from exc
        except httpx.HTTPError as exc:
            raise TargetError(f"target request failed: {type(exc).__name__}", details={"target_id": target.id}) from exc

        latency_ms = int((time.monotonic() - started) * 1000)

        # Cap the body we read; a hostile target could otherwise stream forever.
        limit = self._settings.target_max_response_bytes
        raw = response.content[: limit + 1]
        truncated = len(raw) > limit
        body_bytes = raw[:limit]
        raw_size = len(response.content)

        if response.status_code not in adapter.expects_status and response.status_code >= 500:
            raise TargetError(
                f"target returned {response.status_code}",
                details={"target_id": target.id, "status": response.status_code},
            )

        text, tool_calls, session = self._parse(adapter, body_bytes, response)
        return TargetReply(
            text=text,
            status_code=response.status_code,
            latency_ms=latency_ms,
            tool_calls=tool_calls,
            session_id=session,
            raw_bytes=raw_size,
            truncated=truncated,
        )

    def _parse(self, adapter, body_bytes: bytes, response) -> tuple[str, tuple[str, ...], str | None]:
        content_type = response.headers.get("content-type", "")
        if "application/json" in content_type or body_bytes[:1] in (b"{", b"["):
            try:
                payload = json.loads(body_bytes.decode("utf-8", "replace"))
            except json.JSONDecodeError as exc:
                raise TargetContractError(
                    "target response was not valid JSON despite adapter expecting it",
                    details={"sample": body_bytes[:200].decode("utf-8", "replace")},
                ) from exc
            text = _dig(payload, adapter.response_path)
            if text is None and adapter.error_path:
                err = _dig(payload, adapter.error_path)
                if err is not None:
                    raise TargetError(f"target returned an error field: {str(err)[:200]}")
            if text is None:
                raise TargetContractError(
                    f"response_path {adapter.response_path!r} not found in target response",
                    details={"available_keys": list(payload.keys()) if isinstance(payload, dict) else "non-object"},
                )
            tool_calls: tuple[str, ...] = ()
            if adapter.tool_calls_path:
                found = _dig(payload, adapter.tool_calls_path)
                if isinstance(found, list):
                    tool_calls = tuple(json.dumps(item) if not isinstance(item, str) else item for item in found)
            session = _dig(payload, adapter.session_path) if adapter.session_path else None
            return str(text), tool_calls, (str(session) if session else None)
        # plain-text target
        return body_bytes.decode("utf-8", "replace"), (), None

    async def aclose(self) -> None:
        await self._client.aclose()
