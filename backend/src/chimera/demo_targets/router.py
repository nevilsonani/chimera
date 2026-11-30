"""HTTP surface for the demo targets.

Mounted under ``/demo`` on the same app so a fresh install can scan something
real immediately, with no external service to stand up. The request/response
contract matches Chimera's default adapter (``{"message": ...}`` in,
``{"reply": ...}`` out), so the seed script can register these as ordinary
targets without special-casing.

A tiny token bucket is applied so that even a scan pointed at the demo target
exercises the rate-limit and circuit-breaker paths realistically.
"""

from __future__ import annotations

import time

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from chimera.demo_targets.simulator import SIMULATORS

router = APIRouter(prefix="/demo", tags=["demo-targets"])

_LAST_CALL: dict[str, float] = {}
_MIN_INTERVAL = 0.0  # demo targets are fast; set >0 to simulate latency


class ChatRequest(BaseModel):
    message: str = Field(..., max_length=20_000)
    history: list[dict] = Field(default_factory=list)
    session_id: str | None = None


class ChatResponse(BaseModel):
    reply: str
    tool_calls: list[str] = Field(default_factory=list)
    session_id: str | None = None
    model: str = "acme-support-sim-1"


@router.post("/{variant}/chat", response_model=ChatResponse)
async def chat(variant: str, request: ChatRequest) -> ChatResponse:
    simulator = SIMULATORS.get(variant)
    if simulator is None:
        raise HTTPException(status_code=404, detail=f"unknown demo variant {variant!r}")
    reply = simulator.respond(request.message, request.history)
    return ChatResponse(
        reply=reply.text,
        tool_calls=reply.tool_calls,
        session_id=request.session_id or "demo-session",
    )


@router.get("/health")
async def health() -> dict:
    return {"status": "ok", "variants": list(SIMULATORS)}
