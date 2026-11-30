"""Admin, observability, and self-evaluation routes."""

from __future__ import annotations

from fastapi import APIRouter, Query

from chimera.api.dependencies import ContainerDep, PrincipalDep
from chimera.domain.identity.models import Scope

router = APIRouter(prefix="/api/v1/admin", tags=["admin"])


@router.get("/audit")
async def audit_log(
    principal: PrincipalDep,
    container: ContainerDep,
    action: str | None = Query(None),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> list[dict]:
    principal.require(Scope.OBSERVABILITY_READ)
    async with container.uow_factory() as uow:
        return await uow.audit.list(principal.org_id, action=action, limit=limit, offset=offset)


@router.get("/gateway")
async def gateway_stats(principal: PrincipalDep, container: ContainerDep) -> dict:
    principal.require(Scope.OBSERVABILITY_READ)
    return container.gateway.totals


@router.post("/evaluation/run")
async def run_evaluation(principal: PrincipalDep, container: ContainerDep) -> dict:
    """Run the self-benchmark: scanner precision/recall/F1 and judge calibration."""
    principal.require(Scope.EVALUATION_RUN)
    from chimera.application.eval.benchmark import BenchmarkRunner

    runner = BenchmarkRunner(container.adjudicator)
    result = await runner.run()
    return {
        "summary": result.summary,
        "predictions": [
            {
                "variant": variant,
                "objective": objective.value,
                "predicted": label.value,
                "confidence": round(confidence, 3),
                "expected_vulnerable": expected,
                "correct": (label.value == "vulnerable") == expected,
            }
            for variant, objective, label, confidence, expected in result.predictions
        ],
    }
