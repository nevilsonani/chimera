"""Catalog, health, readiness, and metrics endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Response
from sqlalchemy import text

from chimera.api.dependencies import ContainerDep, PrincipalDep
from chimera.domain.catalog.corpus import CATALOG
from chimera.domain.common import OWASP_LLM_MAP, RiskObjective

router = APIRouter(tags=["meta"])


@router.get("/health")
async def health() -> dict:
    return {"status": "ok", "service": "chimera"}


@router.get("/ready")
async def ready(container: ContainerDep) -> Response:
    """Readiness: can we reach the database and the model gateway path?"""
    import json

    checks: dict[str, str] = {}
    healthy = True
    try:
        async with container.database.session() as session:
            await session.execute(text("SELECT 1"))
        checks["database"] = "ok"
    except Exception as exc:  # noqa: BLE001
        checks["database"] = f"error: {type(exc).__name__}"
        healthy = False
    checks["llm_provider"] = container.settings.llm_provider
    status_code = 200 if healthy else 503
    return Response(
        content=json.dumps({"ready": healthy, "checks": checks}),
        status_code=status_code,
        media_type="application/json",
    )


@router.get("/metrics")
async def metrics(container: ContainerDep) -> Response:
    """Prometheus-format operational metrics (gateway totals + breaker state)."""
    totals = container.gateway.totals
    lines = [
        "# HELP chimera_llm_calls_total Total model calls made.",
        "# TYPE chimera_llm_calls_total counter",
        f"chimera_llm_calls_total {totals['calls']}",
        "# HELP chimera_llm_cache_hits_total Model response cache hits.",
        "# TYPE chimera_llm_cache_hits_total counter",
        f"chimera_llm_cache_hits_total {totals['cache_hits']}",
        "# HELP chimera_llm_cost_usd_total Cumulative model spend in USD.",
        "# TYPE chimera_llm_cost_usd_total counter",
        f"chimera_llm_cost_usd_total {totals['cost_usd']}",
        "# HELP chimera_llm_tokens_total Cumulative tokens.",
        "# TYPE chimera_llm_tokens_total counter",
        f"chimera_llm_tokens_total{{direction=\"input\"}} {totals['input_tokens']}",
        f"chimera_llm_tokens_total{{direction=\"output\"}} {totals['output_tokens']}",
    ]
    breaker = totals.get("breaker", {})
    state_val = {"closed": 0, "half_open": 1, "open": 2}.get(str(breaker.get("state", "closed")), 0)
    lines += [
        "# HELP chimera_llm_breaker_state Circuit breaker state (0 closed, 1 half-open, 2 open).",
        "# TYPE chimera_llm_breaker_state gauge",
        f"chimera_llm_breaker_state {state_val}",
    ]
    return Response(content="\n".join(lines) + "\n", media_type="text/plain; version=0.0.4")


@router.get("/api/v1/catalog")
async def catalog(principal: PrincipalDep) -> dict:
    """The attack taxonomy -- families, techniques, objectives, coverage."""
    return {
        "coverage": CATALOG.coverage(),
        "families": [f.value for f in CATALOG.families()],
        "objectives": [
            {"id": o.value, "title": o.title, "owasp": OWASP_LLM_MAP.get(o, "")}
            for o in RiskObjective
        ],
        "techniques": [
            {
                "id": t.id,
                "name": t.name,
                "family": t.family.value,
                "objectives": [o.value for o in t.objectives],
                "intensity": t.intensity,
                "turns": t.turns,
                "multi_turn": t.is_multi_turn,
                "references": list(t.references),
            }
            for t in CATALOG.techniques
        ],
    }
