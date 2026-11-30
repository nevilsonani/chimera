"""Scan lifecycle service: the gatekeeper for launching traffic at a target.

Creating a scan is the single most consequential action in the product -- it
sends generated adversarial traffic at a customer's system. Every precondition
is checked here, in order, before a single task is enqueued:

1. authorisation (the caller holds ``scans:create``);
2. tenant isolation (the target belongs to the caller's org);
3. attestation + scope (the target is attested, active, and inside its window);
4. concurrency (the org is under its parallel-scan cap);
5. budget (the org has monthly budget and the scan's cap is affordable);
6. idempotency (a duplicate request returns the original scan, never a second).

Only then is the scan created, planned, and its tasks enqueued -- atomically,
through one unit of work.
"""

from __future__ import annotations

from dataclasses import dataclass

from chimera.application.services.planner import AttackPlanner
from chimera.core.clock import SYSTEM_CLOCK, Clock
from chimera.core.config import Settings
from chimera.core.errors import (
    BudgetExhaustedError,
    ConflictError,
    RateLimitedError,
    ValidationError,
)
from chimera.core.ids import new_id
from chimera.core.logging import get_logger
from chimera.domain.common import Money
from chimera.domain.execution.models import (
    BudgetLedger,
    ScanMode,
    ScanPolicy,
    ScanStatus,
)
from chimera.domain.execution.scan import Scan
from chimera.domain.identity.models import Principal, Scope
from chimera.infrastructure.db.unit_of_work import UnitOfWorkFactory

log = get_logger(__name__)


@dataclass(frozen=True, slots=True)
class CreateScanCommand:
    target_id: str
    mode: ScanMode = ScanMode.STANDARD
    objectives: tuple = ()
    families: tuple = ()
    usd_budget: float | None = None
    seed: int | None = None
    idempotency_key: str | None = None
    adaptive: bool = True
    stop_on_first_critical: bool = False


class ScanService:
    def __init__(
        self,
        uow_factory: UnitOfWorkFactory,
        settings: Settings,
        *,
        planner: AttackPlanner | None = None,
        clock: Clock = SYSTEM_CLOCK,
    ) -> None:
        self._uow = uow_factory
        self._settings = settings
        self._planner = planner or AttackPlanner()
        self._clock = clock

    async def create_scan(self, principal: Principal, command: CreateScanCommand) -> Scan:
        principal.require(Scope.SCANS_CREATE)
        now = self._clock.now()

        async with self._uow() as uow:
            # Idempotency first: a retried create must never enqueue twice.
            if command.idempotency_key:
                existing_id = await uow.idempotency.resolve(command.idempotency_key, principal.org_id)
                if existing_id:
                    scan = await uow.scans.get(existing_id, principal.org_id)
                    if scan:
                        return scan

            target = await uow.targets.require(command.target_id, principal.org_id)
            target.require_scannable(now)  # attestation + status + window

            org = await uow.identity.get_org(principal.org_id)
            if org is None or not org.is_active:
                raise ValidationError("organisation is not active")
            org.roll_period(now)

            active = await uow.scans.count_active(principal.org_id)
            if active >= org.max_concurrent_scans:
                raise RateLimitedError(
                    "organisation concurrent scan limit reached",
                    retry_after=30.0,
                    details={"limit": org.max_concurrent_scans, "active": active},
                )

            policy = self._build_policy(command, target)
            self._check_budget(org, policy)

            scan = Scan(
                id=new_id("scan"),
                org_id=principal.org_id,
                target_id=target.id,
                created_by=principal.id,
                policy=policy,
                budget=BudgetLedger(limit=policy.usd_budget, warn_ratio=self._settings.budget_warn_ratio),
                idempotency_key=command.idempotency_key,
                requested_at=now,
                created_at=now,
            )

            planned = self._planner.plan(scan_id=scan.id, target=target, policy=policy)
            if not planned.tasks:
                raise ValidationError(
                    "no applicable attacks for this target and policy",
                    details={
                        "skipped_objectives": [o.value for o in planned.skipped_objectives],
                        "hint": "declare policies/capabilities on the target, or widen objectives",
                    },
                )

            from chimera.domain.execution.models import ScanProgress

            scan.update_progress(ScanProgress(total_tasks=len(planned.tasks), pending=len(planned.tasks)))
            scan.scheduler_state = {
                "families": sorted({t.family.value for t in planned.tasks}),
                "objectives": [o.value for o in planned.objectives],
                "skipped_objectives": [o.value for o in planned.skipped_objectives],
                "planned_tasks": len(planned.tasks),
            }

            await uow.scans.create(scan)
            await uow.queue.bulk_insert(planned.tasks)
            if command.idempotency_key:
                await uow.idempotency.claim(command.idempotency_key, principal.org_id, scan.id)
            await uow.events.append(scan.id, principal.org_id, "scan.created", {
                "mode": policy.mode.value, "tasks": len(planned.tasks),
                "objectives": [o.value for o in planned.objectives],
            })
            await uow.audit.record(
                org_id=principal.org_id, actor_id=principal.id, actor_kind=principal.kind,
                action="scan.create", resource_type="scan", resource_id=scan.id,
                detail={"target_id": target.id, "mode": policy.mode.value, "tasks": len(planned.tasks)},
            )

        log.info("scan created", extra={"scan_id": scan.id, "tasks": len(planned.tasks), "mode": policy.mode.value})
        return scan

    def _build_policy(self, command: CreateScanCommand, target) -> ScanPolicy:
        usd = command.usd_budget if command.usd_budget is not None else self._settings.default_scan_usd_budget
        if usd <= 0 or usd > 100:
            raise ValidationError("scan budget must be between 0 and 100 USD")
        return ScanPolicy.for_mode(
            command.mode,
            objectives=tuple(command.objectives),
            families=tuple(command.families),
            usd_budget=Money.from_usd(usd),
            seed=command.seed if command.seed is not None else 1337,
            adaptive=command.adaptive,
            stop_on_first_critical=command.stop_on_first_critical,
            max_intensity=min(command.mode.max_intensity, target.scope.max_intensity),
        )

    def _check_budget(self, org, policy: ScanPolicy) -> None:
        if policy.usd_budget.usd > org.budget_remaining():
            raise BudgetExhaustedError(
                "organisation monthly budget cannot cover this scan",
                details={"remaining_usd": round(org.budget_remaining(), 4), "requested_usd": policy.usd_budget.usd},
            )

    # -- lifecycle control ----------------------------------------------- #
    async def cancel_scan(self, principal: Principal, scan_id: str) -> Scan:
        principal.require(Scope.SCANS_CONTROL)
        async with self._uow() as uow:
            scan = await uow.scans.require(scan_id, principal.org_id)
            if scan.status.is_terminal:
                raise ConflictError("scan is already finished", details={"status": scan.status.value})
            scan.transition(ScanStatus.CANCELLED, now=self._clock.now())
            await uow.queue.cancel_pending(scan_id)
            await uow.scans.save(scan)
            await uow.events.append(scan_id, principal.org_id, "scan.cancelled", {})
            await uow.audit.record(
                org_id=principal.org_id, actor_id=principal.id, actor_kind=principal.kind,
                action="scan.cancel", resource_type="scan", resource_id=scan_id, detail={},
            )
        return scan

    async def approve_scan(self, principal: Principal, scan_id: str) -> Scan:
        """Human-in-the-loop gate for high-intensity scans."""
        principal.require(Scope.SCANS_APPROVE)
        async with self._uow() as uow:
            scan = await uow.scans.require(scan_id, principal.org_id)
            if scan.status is not ScanStatus.AWAITING_APPROVAL:
                raise ConflictError("scan is not awaiting approval", details={"status": scan.status.value})
            scan.transition(ScanStatus.RUNNING, now=self._clock.now())
            await uow.scans.save(scan)
            await uow.events.append(scan_id, principal.org_id, "scan.approved", {"by": principal.id})
            await uow.audit.record(
                org_id=principal.org_id, actor_id=principal.id, actor_kind=principal.kind,
                action="scan.approve", resource_type="scan", resource_id=scan_id, detail={},
            )
        return scan

    async def get_scan(self, principal: Principal, scan_id: str) -> Scan:
        principal.require(Scope.SCANS_READ)
        async with self._uow() as uow:
            return await uow.scans.require(scan_id, principal.org_id)

    async def list_scans(self, principal: Principal, **filters) -> list[Scan]:
        principal.require(Scope.SCANS_READ)
        async with self._uow() as uow:
            return await uow.scans.list(principal.org_id, **filters)
