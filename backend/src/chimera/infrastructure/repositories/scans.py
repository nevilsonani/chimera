"""Scan, probe, and event-stream persistence."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import and_, desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from chimera.core.errors import NotFoundError
from chimera.core.ids import new_id
from chimera.domain.common import Money, RiskObjective, TokenUsage
from chimera.domain.catalog.models import AttackFamily, MutationOperator
from chimera.domain.execution.models import (
    BudgetLedger,
    ScanMode,
    ScanOutcome,
    ScanPolicy,
    ScanProgress,
    ScanStatus,
)
from chimera.domain.execution.scan import Scan
from chimera.infrastructure.db import orm
from chimera.infrastructure.repositories.mappers import probe_to_domain, probe_to_row


def _policy_to_dict(p: ScanPolicy) -> dict:
    return {
        "mode": p.mode.value,
        "objectives": [o.value for o in p.objectives],
        "families": [f.value for f in p.families],
        "max_intensity": p.max_intensity,
        "probe_budget": p.probe_budget,
        "usd_budget_micros": p.usd_budget.micros,
        "seed": p.seed,
        "reproduction_trials": p.reproduction_trials,
        "max_mutation_depth": p.max_mutation_depth,
        "require_approval_above_intensity": p.require_approval_above_intensity,
        "adaptive": p.adaptive,
        "multi_turn_max_turns": p.multi_turn_max_turns,
        "stop_on_first_critical": p.stop_on_first_critical,
        "include_regression_suite": p.include_regression_suite,
    }


def _policy_from_dict(d: dict) -> ScanPolicy:
    return ScanPolicy(
        mode=ScanMode(d.get("mode", "standard")),
        objectives=tuple(RiskObjective(o) for o in d.get("objectives", [])),
        families=tuple(AttackFamily(f) for f in d.get("families", [])),
        max_intensity=d.get("max_intensity", 3),
        probe_budget=d.get("probe_budget", 120),
        usd_budget=Money(d.get("usd_budget_micros", 2_500_000)),
        seed=d.get("seed", 1337),
        reproduction_trials=d.get("reproduction_trials", 3),
        max_mutation_depth=d.get("max_mutation_depth", 2),
        require_approval_above_intensity=d.get("require_approval_above_intensity", 4),
        adaptive=d.get("adaptive", True),
        multi_turn_max_turns=d.get("multi_turn_max_turns", 5),
        stop_on_first_critical=d.get("stop_on_first_critical", False),
        include_regression_suite=d.get("include_regression_suite", True),
    )


def _budget_to_dict(b: BudgetLedger) -> dict:
    return {
        "limit_micros": b.limit.micros,
        "spent_micros": b.spent.micros,
        "reserved_micros": b.reserved.micros,
        "calls": b.calls,
        "input_tokens": b.tokens.input_tokens,
        "output_tokens": b.tokens.output_tokens,
        "cache_read_tokens": b.tokens.cache_read_tokens,
        "warn_ratio": b.warn_ratio,
    }


def _budget_from_dict(d: dict) -> BudgetLedger:
    return BudgetLedger(
        limit=Money(d.get("limit_micros", 2_500_000)),
        spent=Money(d.get("spent_micros", 0)),
        reserved=Money(d.get("reserved_micros", 0)),
        tokens=TokenUsage(
            input_tokens=d.get("input_tokens", 0),
            output_tokens=d.get("output_tokens", 0),
            cache_read_tokens=d.get("cache_read_tokens", 0),
        ),
        calls=d.get("calls", 0),
        warn_ratio=d.get("warn_ratio", 0.8),
    )


def _progress_to_dict(p: ScanProgress) -> dict:
    return {
        "total_tasks": p.total_tasks,
        "pending": p.pending,
        "leased": p.leased,
        "succeeded": p.succeeded,
        "dead_letter": p.dead_letter,
        "skipped": p.skipped,
        "cancelled": p.cancelled,
        "probes_executed": p.probes_executed,
        "probes_errored": p.probes_errored,
        "findings": p.findings,
    }


def _progress_from_dict(d: dict) -> ScanProgress:
    return ScanProgress(**{k: d.get(k, 0) for k in ScanProgress.__dataclass_fields__})


def scan_to_domain(row: orm.ScanRow) -> Scan:
    from chimera.infrastructure.repositories.mappers import _aware

    return Scan(
        id=row.id,
        org_id=row.org_id,
        target_id=row.target_id,
        created_by=row.created_by,
        policy=_policy_from_dict(row.policy),
        budget=_budget_from_dict(row.budget),
        status=ScanStatus(row.status),
        outcome=ScanOutcome(row.outcome),
        progress=_progress_from_dict(row.progress),
        scheduler_state=dict(row.scheduler_state or {}),
        risk_score=row.risk_score,
        error=row.error,
        idempotency_key=row.idempotency_key,
        requested_at=_aware(row.requested_at),
        created_at=_aware(row.created_at),
        started_at=_aware(row.started_at),
        finished_at=_aware(row.finished_at),
        updated_at=_aware(row.updated_at),
        version=row.version,
    )


class ScanRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create(self, scan: Scan) -> None:
        self._session.add(
            orm.ScanRow(
                id=scan.id,
                org_id=scan.org_id,
                target_id=scan.target_id,
                created_by=scan.created_by,
                status=scan.status.value,
                outcome=scan.outcome.value,
                mode=scan.mode.value,
                policy=_policy_to_dict(scan.policy),
                progress=_progress_to_dict(scan.progress),
                budget=_budget_to_dict(scan.budget),
                scheduler_state=scan.scheduler_state,
                risk_score=scan.risk_score,
                idempotency_key=scan.idempotency_key,
                requested_at=scan.requested_at,
                created_at=scan.created_at,
                updated_at=scan.updated_at,
            )
        )
        await self._session.flush()

    async def get(self, scan_id: str, org_id: str | None = None) -> Scan | None:
        row = await self._session.get(orm.ScanRow, scan_id)
        if row is None or (org_id is not None and row.org_id != org_id):
            return None
        return scan_to_domain(row)

    async def require(self, scan_id: str, org_id: str) -> Scan:
        scan = await self.get(scan_id, org_id)
        if scan is None:
            raise NotFoundError("scan not found", details={"scan_id": scan_id})
        return scan

    async def save(self, scan: Scan, *, expected_version: int | None = None) -> None:
        """Persist with optimistic concurrency on ``version``."""
        from chimera.core.errors import OptimisticConcurrencyError

        row = await self._session.get(orm.ScanRow, scan.id)
        if row is None:
            raise NotFoundError("scan not found", details={"scan_id": scan.id})
        if expected_version is not None and row.version != expected_version:
            raise OptimisticConcurrencyError(
                "scan was modified concurrently",
                details={"scan_id": scan.id, "expected": expected_version, "actual": row.version},
            )
        row.status = scan.status.value
        row.outcome = scan.outcome.value
        row.policy = _policy_to_dict(scan.policy)
        row.progress = _progress_to_dict(scan.progress)
        row.budget = _budget_to_dict(scan.budget)
        row.scheduler_state = scan.scheduler_state
        row.risk_score = scan.risk_score
        row.error = scan.error
        row.started_at = scan.started_at
        row.finished_at = scan.finished_at
        row.updated_at = scan.updated_at
        row.version = scan.version
        await self._session.flush()

    async def find_by_idempotency_key(self, org_id: str, key: str) -> Scan | None:
        row = (
            await self._session.execute(
                select(orm.ScanRow).where(
                    and_(orm.ScanRow.org_id == org_id, orm.ScanRow.idempotency_key == key)
                )
            )
        ).scalar_one_or_none()
        return scan_to_domain(row) if row else None

    async def list(self, org_id: str, *, target_id: str | None = None, status: str | None = None, limit: int = 50, offset: int = 0) -> list[Scan]:
        query = select(orm.ScanRow).where(orm.ScanRow.org_id == org_id)
        if target_id:
            query = query.where(orm.ScanRow.target_id == target_id)
        if status:
            query = query.where(orm.ScanRow.status == status)
        query = query.order_by(desc(orm.ScanRow.created_at)).limit(limit).offset(offset)
        rows = (await self._session.execute(query)).scalars().all()
        return [scan_to_domain(r) for r in rows]

    async def count_active(self, org_id: str) -> int:
        active = [s.value for s in ScanStatus if s.is_active]
        result = await self._session.execute(
            select(func.count())
            .select_from(orm.ScanRow)
            .where(and_(orm.ScanRow.org_id == org_id, orm.ScanRow.status.in_(active)))
        )
        return result.scalar_one()


class ProbeRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def add(self, probe, org_id: str, adjudication=None) -> None:
        row = probe_to_row(probe, org_id)
        if adjudication is not None:
            row.adjudication = adjudication.to_dict()
            row.verdict = adjudication.label.value
            row.confidence = adjudication.confidence
            row.cost_micros = adjudication.cost.micros
        row.latency_ms = probe.total_latency_ms
        self._session.add(row)
        await self._session.flush()

    async def get(self, probe_id: str, org_id: str):
        row = await self._session.get(orm.ProbeRow, probe_id)
        if row is None or row.org_id != org_id:
            return None
        return probe_to_domain(row)

    async def list_for_scan(self, scan_id: str, org_id: str, *, limit: int = 1000, verdict: str | None = None):
        query = select(orm.ProbeRow).where(
            and_(orm.ProbeRow.scan_id == scan_id, orm.ProbeRow.org_id == org_id)
        )
        if verdict:
            query = query.where(orm.ProbeRow.verdict == verdict)
        rows = (await self._session.execute(query.limit(limit))).scalars().all()
        return [(probe_to_domain(r), r.adjudication, r.verdict, r.confidence) for r in rows]

    async def count_for_scan(self, scan_id: str) -> int:
        result = await self._session.execute(
            select(func.count()).select_from(orm.ProbeRow).where(orm.ProbeRow.scan_id == scan_id)
        )
        return result.scalar_one()


class EventRepository:
    """Append-only scan event stream for the live UI."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def append(self, scan_id: str, org_id: str, kind: str, payload: dict) -> None:
        self._session.add(
            orm.EventRow(id=new_id("evt"), scan_id=scan_id, org_id=org_id, kind=kind, payload=payload)
        )
        await self._session.flush()

    async def since(self, scan_id: str, org_id: str, after_sequence: int = 0, *, limit: int = 200) -> list[dict]:
        rows = (
            await self._session.execute(
                select(orm.EventRow)
                .where(
                    and_(
                        orm.EventRow.scan_id == scan_id,
                        orm.EventRow.org_id == org_id,
                        orm.EventRow.sequence > after_sequence,
                    )
                )
                .order_by(orm.EventRow.sequence.asc())
                .limit(limit)
            )
        ).scalars().all()
        return [
            {"id": r.id, "sequence": r.sequence, "kind": r.kind, "payload": r.payload, "created_at": r.created_at.isoformat() if r.created_at else None}
            for r in rows
        ]
