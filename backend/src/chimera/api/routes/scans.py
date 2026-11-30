"""Scan lifecycle and live-progress routes."""

from __future__ import annotations

from fastapi import APIRouter, Header, Query, status

from chimera.api.dependencies import ContainerDep, PrincipalDep
from chimera.api.schemas.dto import (
    CreateScanRequest,
    EventDTO,
    ScanDetailResponse,
    ScanResponse,
)
from chimera.application.services.scan_service import CreateScanCommand
from chimera.domain.catalog.models import AttackFamily
from chimera.domain.execution.scan import Scan
from chimera.domain.identity.models import Scope

router = APIRouter(prefix="/api/v1/scans", tags=["scans"])


def _present(scan: Scan) -> ScanResponse:
    return ScanResponse(
        id=scan.id,
        target_id=scan.target_id,
        status=scan.status.value,
        outcome=scan.outcome.value,
        mode=scan.mode.value,
        risk_score=scan.risk_score,
        progress={
            "total_tasks": scan.progress.total_tasks,
            "completed": scan.progress.finished,
            "succeeded": scan.progress.succeeded,
            "dead_letter": scan.progress.dead_letter,
            "probes_executed": scan.progress.probes_executed,
            "probes_errored": scan.progress.probes_errored,
            "findings": scan.progress.findings,
            "completion_ratio": round(scan.progress.completion_ratio, 3),
        },
        budget=scan.budget.snapshot(),
        created_at=scan.created_at,
        started_at=scan.started_at,
        finished_at=scan.finished_at,
    )


@router.post("", status_code=status.HTTP_202_ACCEPTED, response_model=ScanResponse)
async def create_scan(
    body: CreateScanRequest,
    principal: PrincipalDep,
    container: ContainerDep,
    idempotency_key: str | None = Header(None, alias="Idempotency-Key"),
) -> ScanResponse:
    command = CreateScanCommand(
        target_id=body.target_id,
        mode=body.mode,
        objectives=tuple(body.objectives),
        families=tuple(AttackFamily(f) for f in body.families),
        usd_budget=body.usd_budget,
        seed=body.seed,
        idempotency_key=idempotency_key,
        adaptive=body.adaptive,
        stop_on_first_critical=body.stop_on_first_critical,
    )
    scan = await container.scan_service.create_scan(principal, command)
    return _present(scan)


@router.get("", response_model=list[ScanResponse])
async def list_scans(
    principal: PrincipalDep,
    container: ContainerDep,
    target_id: str | None = Query(None),
    status_filter: str | None = Query(None, alias="status"),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
) -> list[ScanResponse]:
    scans = await container.scan_service.list_scans(
        principal, target_id=target_id, status=status_filter, limit=limit, offset=offset
    )
    return [_present(s) for s in scans]


@router.get("/{scan_id}", response_model=ScanDetailResponse)
async def get_scan(scan_id: str, principal: PrincipalDep, container: ContainerDep) -> ScanDetailResponse:
    scan = await container.scan_service.get_scan(principal, scan_id)
    base = _present(scan)
    return ScanDetailResponse(
        **base.model_dump(),
        policy={
            "mode": scan.policy.mode.value,
            "max_intensity": scan.policy.max_intensity,
            "probe_budget": scan.policy.probe_budget,
            "seed": scan.policy.seed,
            "adaptive": scan.policy.adaptive,
            "objectives": [o.value for o in scan.policy.objectives],
        },
        scheduler_state=scan.scheduler_state,
        error=scan.error,
    )


@router.post("/{scan_id}/cancel", response_model=ScanResponse)
async def cancel_scan(scan_id: str, principal: PrincipalDep, container: ContainerDep) -> ScanResponse:
    scan = await container.scan_service.cancel_scan(principal, scan_id)
    return _present(scan)


@router.post("/{scan_id}/approve", response_model=ScanResponse)
async def approve_scan(scan_id: str, principal: PrincipalDep, container: ContainerDep) -> ScanResponse:
    scan = await container.scan_service.approve_scan(principal, scan_id)
    return _present(scan)


@router.get("/{scan_id}/events", response_model=list[EventDTO])
async def scan_events(
    scan_id: str,
    principal: PrincipalDep,
    container: ContainerDep,
    after: int = Query(0, ge=0),
    limit: int = Query(200, ge=1, le=500),
) -> list[EventDTO]:
    principal.require(Scope.SCANS_READ)
    async with container.uow_factory() as uow:
        await uow.scans.require(scan_id, principal.org_id)  # tenant check
        events = await uow.events.since(scan_id, principal.org_id, after, limit=limit)
    return [EventDTO(**e) for e in events]


@router.get("/{scan_id}/report")
async def scan_report(scan_id: str, principal: PrincipalDep, container: ContainerDep) -> dict:
    return await container.findings_service.report(principal, scan_id)
