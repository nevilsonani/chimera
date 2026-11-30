"""Ambient request / job context propagated through contextvars.

Correlation is non-negotiable in a system where one API call fans out into
hundreds of model calls across several worker processes. Every log line, trace
span, cost ledger row and outbound HTTP header carries the same
``correlation_id``, so a single scan can be reconstructed end to end.

contextvars (not thread locals) because the whole runtime is asyncio: a value
set inside ``asyncio.TaskGroup`` child task does not leak back to its parent.
"""

from __future__ import annotations

import contextlib
from collections.abc import Iterator
from contextvars import ContextVar, Token
from dataclasses import dataclass, field, replace
from typing import Any

from chimera.core.ids import new_id


@dataclass(frozen=True, slots=True)
class RequestContext:
    correlation_id: str
    trace_id: str
    actor_id: str | None = None
    org_id: str | None = None
    actor_kind: str = "anonymous"  # user | api_key | worker | system
    scopes: tuple[str, ...] = ()
    route: str | None = None
    client_ip: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def new(cls, **kwargs: Any) -> RequestContext:
        kwargs.setdefault("correlation_id", new_id("corr"))
        kwargs.setdefault("trace_id", new_id("trace"))
        return cls(**kwargs)

    def logging_fields(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "correlation_id": self.correlation_id,
            "trace_id": self.trace_id,
            "actor_kind": self.actor_kind,
        }
        if self.actor_id:
            out["actor_id"] = self.actor_id
        if self.org_id:
            out["org_id"] = self.org_id
        if self.route:
            out["route"] = self.route
        out.update(self.extra)
        return out


_CONTEXT: ContextVar[RequestContext | None] = ContextVar("chimera_context", default=None)

_SYSTEM = RequestContext(
    correlation_id="corr_system",
    trace_id="trace_system",
    actor_kind="system",
)


def current_context() -> RequestContext:
    return _CONTEXT.get() or _SYSTEM


def set_context(ctx: RequestContext) -> Token:
    return _CONTEXT.set(ctx)


def reset_context(token: Token) -> None:
    _CONTEXT.reset(token)


@contextlib.contextmanager
def bind_context(**overrides: Any) -> Iterator[RequestContext]:
    """Enter a derived context; always restores the previous one."""
    base = _CONTEXT.get()
    if base is None:
        ctx = RequestContext.new(**overrides)
    else:
        extra = overrides.pop("extra", None)
        ctx = replace(base, **overrides)
        if extra:
            ctx = replace(ctx, extra={**base.extra, **extra})
    token = _CONTEXT.set(ctx)
    try:
        yield ctx
    finally:
        _CONTEXT.reset(token)


@contextlib.contextmanager
def worker_context(job_id: str, org_id: str | None = None) -> Iterator[RequestContext]:
    """Context for a background job that inherits a scan's correlation id."""
    ctx = RequestContext(
        correlation_id=job_id,
        trace_id=new_id("trace"),
        actor_kind="worker",
        org_id=org_id,
        extra={"job_id": job_id},
    )
    token = _CONTEXT.set(ctx)
    try:
        yield ctx
    finally:
        _CONTEXT.reset(token)
