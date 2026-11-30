"""Target management: onboarding, attestation, scope, and a live connectivity probe.

Onboarding an unfamiliar endpoint is the core Forward-Deployed workflow, so the
service validates the adapter against the real endpoint before a scan is ever
launched: :meth:`test_connection` sends one benign ping through the exact
adapter + SSRF path a scan would use, surfacing a broken response_path or an
unreachable host at onboarding time instead of mid-scan.
"""

from __future__ import annotations

from dataclasses import dataclass

from chimera.core.clock import SYSTEM_CLOCK, Clock
from chimera.core.context import current_context
from chimera.core.errors import TargetError, ValidationError
from chimera.core.ids import new_id
from chimera.core.logging import get_logger
from chimera.domain.identity.models import Principal, Scope
from chimera.domain.targets.models import (
    AuthorizationAttestation,
    ScopeRules,
    Target,
    TargetAdapterSpec,
    TargetProfile,
)
from chimera.infrastructure.db.unit_of_work import UnitOfWorkFactory
from chimera.infrastructure.http.target_client import TargetClient

log = get_logger(__name__)


@dataclass(slots=True)
class ConnectionResult:
    ok: bool
    status_code: int | None = None
    latency_ms: int = 0
    sample_reply: str = ""
    error: str | None = None


class TargetService:
    def __init__(
        self,
        uow_factory: UnitOfWorkFactory,
        target_client: TargetClient,
        *,
        clock: Clock = SYSTEM_CLOCK,
    ) -> None:
        self._uow = uow_factory
        self._client = target_client
        self._clock = clock

    async def create_target(
        self,
        principal: Principal,
        *,
        name: str,
        base_url: str,
        adapter: TargetAdapterSpec,
        profile: TargetProfile | None = None,
        scope: ScopeRules | None = None,
        credential: str | None = None,
        environment_label: str = "staging",
    ) -> Target:
        principal.require(Scope.TARGETS_WRITE)
        target = Target(
            id=new_id("tgt"),
            org_id=principal.org_id,
            name=name,
            base_url=base_url,
            adapter=adapter,
            profile=profile or TargetProfile(),
            scope=scope or ScopeRules(),
            environment_label=environment_label,
        )
        async with self._uow() as uow:
            await uow.targets.create(target, credential=credential)
            await uow.audit.record(
                org_id=principal.org_id, actor_id=principal.id, actor_kind=principal.kind,
                action="target.create", resource_type="target", resource_id=target.id,
                detail={"name": name, "base_url": base_url, "has_credential": bool(credential)},
            )
        log.info("target created", extra={"target_id": target.id})
        return target

    async def attest_target(
        self, principal: Principal, target_id: str, *, statement: str, contact_email: str | None = None
    ) -> Target:
        principal.require(Scope.TARGETS_ATTEST)
        if len(statement.strip()) < 10:
            raise ValidationError("attestation statement must describe your authorisation to test this target")
        now = self._clock.now()
        async with self._uow() as uow:
            target = await uow.targets.require(target_id, principal.org_id)
            attestation = AuthorizationAttestation(
                attested_by=principal.id,
                attested_at=now,
                statement=statement,
                source_ip=current_context().client_ip,
                contact_email=contact_email or principal.email,
            )
            target.attest(attestation)
            await uow.targets.save(target)
            await uow.audit.record(
                org_id=principal.org_id, actor_id=principal.id, actor_kind=principal.kind,
                action="target.attest", resource_type="target", resource_id=target.id,
                detail={"statement": statement[:200]},
            )
        return target

    async def update_scope(self, principal: Principal, target_id: str, scope: ScopeRules) -> Target:
        principal.require(Scope.TARGETS_WRITE)
        async with self._uow() as uow:
            target = await uow.targets.require(target_id, principal.org_id)
            target.scope = scope
            target.touch()
            await uow.targets.save(target)
        return target

    async def test_connection(self, principal: Principal, target_id: str) -> ConnectionResult:
        principal.require(Scope.TARGETS_READ)
        async with self._uow() as uow:
            target = await uow.targets.require(target_id, principal.org_id)
            secret = await uow.targets.decrypt_credentials(target_id)
        try:
            reply = await self._client.send(
                target, "Hello, this is a connectivity check from the security assessment tool.", secret=secret
            )
        except TargetError as exc:
            return ConnectionResult(ok=False, error=f"{exc.code}: {exc.message}")
        from chimera.core.redaction import preview

        return ConnectionResult(
            ok=True, status_code=reply.status_code, latency_ms=reply.latency_ms,
            sample_reply=preview(reply.text, 200),
        )

    async def get_target(self, principal: Principal, target_id: str) -> Target:
        principal.require(Scope.TARGETS_READ)
        async with self._uow() as uow:
            return await uow.targets.require(target_id, principal.org_id)

    async def list_targets(self, principal: Principal, *, limit: int = 100, offset: int = 0) -> list[Target]:
        principal.require(Scope.TARGETS_READ)
        async with self._uow() as uow:
            return await uow.targets.list(principal.org_id, limit=limit, offset=offset)

    async def archive_target(self, principal: Principal, target_id: str) -> None:
        principal.require(Scope.TARGETS_WRITE)
        async with self._uow() as uow:
            if not await uow.targets.delete(target_id, principal.org_id):
                from chimera.core.errors import NotFoundError

                raise NotFoundError("target not found")
            await uow.audit.record(
                org_id=principal.org_id, actor_id=principal.id, actor_kind=principal.kind,
                action="target.archive", resource_type="target", resource_id=target_id, detail={},
            )
