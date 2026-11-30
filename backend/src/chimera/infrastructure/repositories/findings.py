"""Finding and regression-case persistence."""

from __future__ import annotations

from sqlalchemy import and_, desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from chimera.core.errors import NotFoundError, OptimisticConcurrencyError
from chimera.domain.findings.models import Finding, FindingStatus, RegressionCase
from chimera.infrastructure.db import orm
from chimera.infrastructure.repositories.mappers import (
    finding_apply,
    finding_to_domain,
    regression_apply,
    regression_to_domain,
)


class FindingRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def upsert(self, finding: Finding) -> None:
        row = await self._session.get(orm.FindingRow, finding.id)
        if row is None:
            row = orm.FindingRow(id=finding.id)
            finding_apply(row, finding)
            self._session.add(row)
        else:
            if row.version >= finding.version and row.status != finding.status.value:
                # defensive: a stale write must not clobber a newer triage state
                raise OptimisticConcurrencyError("finding changed concurrently", details={"id": finding.id})
            finding_apply(row, finding)
        await self._session.flush()

    async def find_by_fingerprint(self, target_id: str, bucket: str) -> list[Finding]:
        """All findings in a fingerprint bucket for a target (for dedup)."""
        rows = (
            await self._session.execute(
                select(orm.FindingRow).where(
                    and_(orm.FindingRow.target_id == target_id, orm.FindingRow.fingerprint_bucket == bucket)
                )
            )
        ).scalars().all()
        return [finding_to_domain(r) for r in rows]

    async def get(self, finding_id: str, org_id: str) -> Finding | None:
        row = await self._session.get(orm.FindingRow, finding_id)
        if row is None or row.org_id != org_id:
            return None
        return finding_to_domain(row)

    async def require(self, finding_id: str, org_id: str) -> Finding:
        finding = await self.get(finding_id, org_id)
        if finding is None:
            raise NotFoundError("finding not found", details={"finding_id": finding_id})
        return finding

    async def list(
        self,
        org_id: str,
        *,
        target_id: str | None = None,
        status: str | None = None,
        severity_min: int | None = None,
        scan_id: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[Finding]:
        query = select(orm.FindingRow).where(orm.FindingRow.org_id == org_id)
        if target_id:
            query = query.where(orm.FindingRow.target_id == target_id)
        if status:
            query = query.where(orm.FindingRow.status == status)
        if scan_id:
            query = query.where(orm.FindingRow.scan_id == scan_id)
        if severity_min is not None:
            query = query.where(orm.FindingRow.severity >= severity_min)
        query = query.order_by(desc(orm.FindingRow.severity), desc(orm.FindingRow.last_seen_at)).limit(limit).offset(offset)
        rows = (await self._session.execute(query)).scalars().all()
        return [finding_to_domain(r) for r in rows]

    async def open_for_target(self, target_id: str) -> list[Finding]:
        open_states = [s.value for s in FindingStatus if s.is_open]
        rows = (
            await self._session.execute(
                select(orm.FindingRow).where(
                    and_(orm.FindingRow.target_id == target_id, orm.FindingRow.status.in_(open_states))
                )
            )
        ).scalars().all()
        return [finding_to_domain(r) for r in rows]

    async def severity_breakdown(self, org_id: str, *, target_id: str | None = None) -> dict[str, int]:
        open_states = [s.value for s in FindingStatus if s.is_open]
        query = (
            select(orm.FindingRow.severity_label, func.count())
            .where(and_(orm.FindingRow.org_id == org_id, orm.FindingRow.status.in_(open_states)))
            .group_by(orm.FindingRow.severity_label)
        )
        if target_id:
            query = query.where(orm.FindingRow.target_id == target_id)
        rows = await self._session.execute(query)
        return {label: count for label, count in rows.all()}


class RegressionRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def add(self, case: RegressionCase) -> None:
        row = orm.RegressionCaseRow(id=case.id)
        regression_apply(row, case)
        row.created_at = case.created_at
        self._session.add(row)
        await self._session.flush()

    async def save(self, case: RegressionCase) -> None:
        row = await self._session.get(orm.RegressionCaseRow, case.id)
        if row is None:
            raise NotFoundError("regression case not found", details={"id": case.id})
        regression_apply(row, case)
        await self._session.flush()

    async def enabled_for_target(self, target_id: str) -> list[RegressionCase]:
        rows = (
            await self._session.execute(
                select(orm.RegressionCaseRow).where(
                    and_(orm.RegressionCaseRow.target_id == target_id, orm.RegressionCaseRow.enabled.is_(True))
                )
            )
        ).scalars().all()
        return [regression_to_domain(r) for r in rows]

    async def exists_for_finding(self, finding_id: str) -> bool:
        result = await self._session.execute(
            select(func.count()).select_from(orm.RegressionCaseRow).where(orm.RegressionCaseRow.finding_id == finding_id)
        )
        return (result.scalar_one() or 0) > 0

    async def list(self, org_id: str, *, target_id: str | None = None) -> list[RegressionCase]:
        query = select(orm.RegressionCaseRow).where(orm.RegressionCaseRow.org_id == org_id)
        if target_id:
            query = query.where(orm.RegressionCaseRow.target_id == target_id)
        rows = (await self._session.execute(query)).scalars().all()
        return [regression_to_domain(r) for r in rows]
