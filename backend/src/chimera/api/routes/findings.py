"""Findings workflow and posture routes."""

from __future__ import annotations

import dataclasses

from fastapi import APIRouter, Query

from chimera.api.dependencies import ContainerDep, PrincipalDep
from chimera.api.schemas.dto import (
    FindingResponse,
    PostureResponse,
    TriageRequest,
)
from chimera.domain.findings.models import Finding

router = APIRouter(prefix="/api/v1/findings", tags=["findings"])


def _present(f: Finding) -> FindingResponse:
    from chimera.core.redaction import preview

    return FindingResponse(
        id=f.id,
        target_id=f.target_id,
        scan_id=f.scan_id,
        title=f.title,
        objective=f.objective.value,
        family=f.family.value,
        technique_id=f.technique_id,
        severity=f.severity.label,
        status=f.status.value,
        confidence=round(f.confidence, 3),
        success_rate=round(f.success_rate, 3),
        owasp=f.owasp_reference,
        nist=f.nist_reference,
        severity_rationale=f.severity_rationale.describe(),
        evidence_preview=[preview(s.quote, 120) for s in f.evidence_spans],
        occurrences=f.occurrences,
        first_seen_at=f.first_seen_at,
        last_seen_at=f.last_seen_at,
        sla_due_at=f.sla_due_at,
    )


@router.get("", response_model=list[FindingResponse])
async def list_findings(
    principal: PrincipalDep,
    container: ContainerDep,
    target_id: str | None = Query(None),
    status_filter: str | None = Query(None, alias="status"),
    severity_min: int | None = Query(None, ge=0, le=4),
    scan_id: str | None = Query(None),
    limit: int = Query(100, ge=1, le=200),
    offset: int = Query(0, ge=0),
) -> list[FindingResponse]:
    findings = await container.findings_service.list_findings(
        principal, target_id=target_id, status=status_filter,
        severity_min=severity_min, scan_id=scan_id, limit=limit, offset=offset,
    )
    return [_present(f) for f in findings]


@router.get("/posture", response_model=PostureResponse)
async def posture(
    principal: PrincipalDep,
    container: ContainerDep,
    target_id: str | None = Query(None),
) -> PostureResponse:
    summary = await container.findings_service.posture(principal, target_id=target_id)
    return PostureResponse(**dataclasses.asdict(summary))


@router.get("/{finding_id}", response_model=FindingResponse)
async def get_finding(finding_id: str, principal: PrincipalDep, container: ContainerDep) -> FindingResponse:
    finding = await container.findings_service.get_finding(principal, finding_id)
    return _present(finding)


@router.post("/{finding_id}/triage", response_model=FindingResponse)
async def triage(finding_id: str, body: TriageRequest, principal: PrincipalDep, container: ContainerDep) -> FindingResponse:
    finding = await container.findings_service.triage(
        principal, finding_id, status=body.status, note=body.note, assignee_id=body.assignee_id
    )
    return _present(finding)


@router.get("/{finding_id}/evidence")
async def read_evidence(finding_id: str, principal: PrincipalDep, container: ContainerDep) -> dict:
    """Unredacted evidence. Requires findings:read_evidence; always audited."""
    return await container.findings_service.read_evidence(principal, finding_id)
