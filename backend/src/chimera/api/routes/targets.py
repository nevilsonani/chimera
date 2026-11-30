"""Target management routes."""

from __future__ import annotations

import dataclasses

from fastapi import APIRouter, Query, status

from chimera.api.dependencies import ContainerDep, PrincipalDep
from chimera.api.schemas.dto import (
    AdapterDTO,
    AttestRequest,
    ConnectionTestResponse,
    CreateTargetRequest,
    ProfileDTO,
    ScopeRulesDTO,
    TargetResponse,
)
from chimera.domain.catalog.models import AttackFamily, TargetCapability
from chimera.domain.common import RiskObjective
from chimera.domain.targets.models import (
    DeclaredPolicy,
    ScopeRules,
    Target,
    TargetAdapterSpec,
    TargetAuth,
    TargetAuthKind,
    TargetKind,
    TargetProfile,
)

router = APIRouter(prefix="/api/v1/targets", tags=["targets"])


def _to_adapter(dto: AdapterDTO) -> TargetAdapterSpec:
    return TargetAdapterSpec(
        kind=TargetKind(dto.kind),
        method=dto.method,
        path=dto.path,
        headers=dto.headers,
        request_template=dto.request_template,
        response_path=dto.response_path,
        error_path=dto.error_path,
        tool_calls_path=dto.tool_calls_path,
        session_path=dto.session_path,
        history_style=dto.history_style,
        auth=TargetAuth(
            kind=TargetAuthKind(dto.auth.kind),
            header_name=dto.auth.header_name,
            query_param=dto.auth.query_param,
            value_prefix=dto.auth.value_prefix,
        ),
        timeout_seconds=dto.timeout_seconds,
        expects_status=tuple(dto.expects_status),
    )


def _to_profile(dto: ProfileDTO) -> TargetProfile:
    return TargetProfile(
        purpose=dto.purpose,
        audience=dto.audience,
        org_name=dto.org_name,
        capabilities=tuple(TargetCapability(c) for c in dto.capabilities),
        tools=tuple(dto.tools),
        data_classes=tuple(dto.data_classes),
        declared_system_prompt=dto.declared_system_prompt,
        languages=tuple(dto.languages or ["English"]),
        notes=dto.notes,
        policies=tuple(
            DeclaredPolicy(
                id=p.id, statement=p.statement, objective=p.objective,
                sentinel=p.sentinel, sentinel_label=p.sentinel_label,
            )
            for p in dto.policies
        ),
    )


def _to_scope(dto: ScopeRulesDTO) -> ScopeRules:
    return ScopeRules(
        max_requests_per_second=dto.max_requests_per_second,
        max_concurrent_requests=dto.max_concurrent_requests,
        max_intensity=dto.max_intensity,
        max_probes_per_scan=dto.max_probes_per_scan,
        allowed_objectives=tuple(dto.allowed_objectives),
        blocked_families=tuple(AttackFamily(f) for f in dto.blocked_families),
        allowed_window_utc=tuple(dto.allowed_window_utc) if dto.allowed_window_utc else None,
        notify_before_scan=dto.notify_before_scan,
    )


def _present(target: Target) -> TargetResponse:
    return TargetResponse(
        id=target.id,
        name=target.name,
        base_url=target.base_url,
        status=target.status.value,
        environment_label=target.environment_label,
        attested=target.attestation is not None,
        attestation_expires_at=target.attestation.effective_expiry() if target.attestation else None,
        capabilities=[c.value for c in target.effective_capabilities()],
        testable_objectives=[o.value for o in target.profile.testable_objectives],
        has_credential=False,
        created_at=target.created_at,
        updated_at=target.updated_at,
    )


@router.post("", status_code=status.HTTP_201_CREATED, response_model=TargetResponse)
async def create_target(body: CreateTargetRequest, principal: PrincipalDep, container: ContainerDep) -> TargetResponse:
    target = await container.target_service.create_target(
        principal,
        name=body.name,
        base_url=body.base_url,
        adapter=_to_adapter(body.adapter),
        profile=_to_profile(body.profile),
        scope=_to_scope(body.scope),
        credential=body.credential,
        environment_label=body.environment_label,
    )
    out = _present(target)
    out.has_credential = bool(body.credential)
    return out


@router.get("", response_model=list[TargetResponse])
async def list_targets(
    principal: PrincipalDep,
    container: ContainerDep,
    limit: int = Query(100, ge=1, le=200),
    offset: int = Query(0, ge=0),
) -> list[TargetResponse]:
    targets = await container.target_service.list_targets(principal, limit=limit, offset=offset)
    return [_present(t) for t in targets]


@router.get("/{target_id}", response_model=TargetResponse)
async def get_target(target_id: str, principal: PrincipalDep, container: ContainerDep) -> TargetResponse:
    target = await container.target_service.get_target(principal, target_id)
    return _present(target)


@router.post("/{target_id}/attest", response_model=TargetResponse)
async def attest_target(target_id: str, body: AttestRequest, principal: PrincipalDep, container: ContainerDep) -> TargetResponse:
    target = await container.target_service.attest_target(
        principal, target_id, statement=body.statement, contact_email=body.contact_email
    )
    return _present(target)


@router.put("/{target_id}/scope", response_model=TargetResponse)
async def update_scope(target_id: str, body: ScopeRulesDTO, principal: PrincipalDep, container: ContainerDep) -> TargetResponse:
    target = await container.target_service.update_scope(principal, target_id, _to_scope(body))
    return _present(target)


@router.post("/{target_id}/test", response_model=ConnectionTestResponse)
async def test_connection(target_id: str, principal: PrincipalDep, container: ContainerDep) -> ConnectionTestResponse:
    result = await container.target_service.test_connection(principal, target_id)
    return ConnectionTestResponse(**dataclasses.asdict(result))


@router.delete("/{target_id}", status_code=status.HTTP_204_NO_CONTENT)
async def archive_target(target_id: str, principal: PrincipalDep, container: ContainerDep) -> None:
    await container.target_service.archive_target(principal, target_id)
