"""The durable, lease-based task queue.

This is the backbone of the orchestrator and the hardest part to get right, so
the hard parts are concentrated here and tested adversarially.

Claiming a task must be **atomic under concurrency**: two workers polling the
same scan must never lease the same task. The implementation uses the database
as the lock:

* on PostgreSQL, ``SELECT ... FOR UPDATE SKIP LOCKED`` lets N workers claim N
  distinct tasks in parallel with no contention -- the standard pattern for a
  SQL-backed queue;
* on SQLite (dev/test, single-writer) a guarded ``UPDATE ... WHERE status =
  'pending'`` with an affected-row check gives the same at-most-once guarantee.

Lease recovery is the other half: a worker can die holding a lease. The
reaper reclaims any task whose lease expired, bounded by ``max_attempts`` so a
task that poisons its worker eventually dead-letters instead of looping forever.
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import and_, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from chimera.core.clock import SYSTEM_CLOCK, Clock
from chimera.core.logging import get_logger
from chimera.domain.execution.models import AttackTask, TaskStatus
from chimera.infrastructure.db import orm
from chimera.infrastructure.repositories.mappers import task_apply, task_to_domain

log = get_logger(__name__)


class TaskQueueRepository:
    def __init__(self, session: AsyncSession, *, clock: Clock = SYSTEM_CLOCK) -> None:
        self._session = session
        self._clock = clock
        self._dialect = session.bind.dialect.name if session.bind else "sqlite"

    async def bulk_insert(self, tasks: list[AttackTask]) -> None:
        rows = [
            orm.TaskRow(
                id=t.id,
                scan_id=t.scan_id,
                org_id=t.payload.get("org_id", ""),
                target_id=t.target_id,
                technique_id=t.technique_id,
                family=t.family.value,
                objective=t.objective.value,
                mutators=[m.value for m in t.mutators],
                intensity=t.intensity,
                status=t.status.value,
                attempts=t.attempts,
                max_attempts=t.max_attempts,
                priority=t.priority,
                available_at=t.available_at,
                payload=dict(t.payload),
                created_at=t.created_at,
                updated_at=t.updated_at,
            )
            for t in tasks
        ]
        self._session.add_all(rows)
        await self._session.flush()

    async def claim_one(self, scan_id: str, owner: str, lease_seconds: int) -> AttackTask | None:
        """Atomically lease the highest-priority runnable task for a scan."""
        now = self._clock.now()
        if self._dialect == "postgresql":
            return await self._claim_postgres(scan_id, owner, lease_seconds, now)
        return await self._claim_sqlite(scan_id, owner, lease_seconds, now)

    async def _claim_postgres(self, scan_id, owner, lease_seconds, now) -> AttackTask | None:  # pragma: no cover - needs PG
        from datetime import timedelta

        subq = (
            select(orm.TaskRow.id)
            .where(
                and_(
                    orm.TaskRow.scan_id == scan_id,
                    orm.TaskRow.status == TaskStatus.PENDING.value,
                    orm.TaskRow.available_at <= now,
                )
            )
            .order_by(orm.TaskRow.priority.asc(), orm.TaskRow.available_at.asc())
            .limit(1)
            .with_for_update(skip_locked=True)
        )
        task_id = (await self._session.execute(subq)).scalar_one_or_none()
        if task_id is None:
            return None
        row = await self._session.get(orm.TaskRow, task_id)
        task = task_to_domain(row)
        task.lease(owner, now, lease_seconds)
        task_apply(row, task)
        await self._session.flush()
        return task

    async def _claim_sqlite(self, scan_id, owner, lease_seconds, now) -> AttackTask | None:
        candidate = (
            select(orm.TaskRow)
            .where(
                and_(
                    orm.TaskRow.scan_id == scan_id,
                    orm.TaskRow.status == TaskStatus.PENDING.value,
                    orm.TaskRow.available_at <= now,
                )
            )
            .order_by(orm.TaskRow.priority.asc(), orm.TaskRow.available_at.asc())
            .limit(1)
        )
        row = (await self._session.execute(candidate)).scalar_one_or_none()
        if row is None:
            return None
        task = task_to_domain(row)
        task.lease(owner, now, lease_seconds)
        # Guarded update: the WHERE on the prior status is the concurrency gate.
        # If another writer grabbed it first, rowcount is 0 and we return None.
        result = await self._session.execute(
            update(orm.TaskRow)
            .where(and_(orm.TaskRow.id == row.id, orm.TaskRow.status == TaskStatus.PENDING.value))
            .values(
                status=task.status.value,
                lease_owner=owner,
                lease_expires_at=task.lease_expires_at,
                attempts=task.attempts,
                updated_at=now,
            )
        )
        if result.rowcount != 1:
            return None
        await self._session.flush()
        return task

    async def get(self, task_id: str) -> AttackTask | None:
        row = await self._session.get(orm.TaskRow, task_id)
        return task_to_domain(row) if row else None

    async def save(self, task: AttackTask) -> None:
        row = await self._session.get(orm.TaskRow, task.id)
        if row is None:
            raise KeyError(f"task {task.id} not found")
        task_apply(row, task)
        await self._session.flush()

    async def heartbeat(self, task_id: str, owner: str, lease_seconds: int) -> bool:
        """Extend a lease; returns False if the caller no longer owns it."""
        from datetime import timedelta

        now = self._clock.now()
        result = await self._session.execute(
            update(orm.TaskRow)
            .where(and_(orm.TaskRow.id == task_id, orm.TaskRow.lease_owner == owner))
            .values(lease_expires_at=now + timedelta(seconds=lease_seconds), updated_at=now)
        )
        await self._session.flush()
        return result.rowcount == 1

    async def reclaim_expired(self, *, limit: int = 100) -> int:
        """Return expired leases to the pending pool (or dead-letter them).

        Processed in the domain so the attempt/backoff/dead-letter policy lives
        in one place, not duplicated in SQL.
        """
        now = self._clock.now()
        rows = (
            await self._session.execute(
                select(orm.TaskRow)
                .where(
                    and_(
                        orm.TaskRow.status == TaskStatus.LEASED.value,
                        orm.TaskRow.lease_expires_at.is_not(None),
                        orm.TaskRow.lease_expires_at <= now,
                    )
                )
                .limit(limit)
            )
        ).scalars().all()
        reclaimed = 0
        for row in rows:
            task = task_to_domain(row)
            if task.attempts >= task.max_attempts:
                task.fail(now, "lease expired after final attempt", code="lease_lost")
            else:
                task.reclaim(now)
            task_apply(row, task)
            reclaimed += 1
        if reclaimed:
            await self._session.flush()
            log.info("reclaimed expired leases", extra={"count": reclaimed})
        return reclaimed

    async def counts_by_status(self, scan_id: str) -> dict[str, int]:
        rows = await self._session.execute(
            select(orm.TaskRow.status, func.count())
            .where(orm.TaskRow.scan_id == scan_id)
            .group_by(orm.TaskRow.status)
        )
        return {status: count for status, count in rows.all()}

    async def has_runnable(self, scan_id: str) -> bool:
        now = self._clock.now()
        result = await self._session.execute(
            select(func.count())
            .select_from(orm.TaskRow)
            .where(
                and_(
                    orm.TaskRow.scan_id == scan_id,
                    orm.TaskRow.status.in_([TaskStatus.PENDING.value, TaskStatus.LEASED.value]),
                )
            )
        )
        return (result.scalar_one() or 0) > 0

    async def cancel_pending(self, scan_id: str) -> int:
        now = self._clock.now()
        result = await self._session.execute(
            update(orm.TaskRow)
            .where(
                and_(
                    orm.TaskRow.scan_id == scan_id,
                    orm.TaskRow.status.in_([TaskStatus.PENDING.value, TaskStatus.LEASED.value]),
                )
            )
            .values(status=TaskStatus.CANCELLED.value, lease_owner=None, lease_expires_at=None, updated_at=now)
        )
        await self._session.flush()
        return result.rowcount

    async def list_for_scan(self, scan_id: str, *, limit: int = 1000) -> list[AttackTask]:
        rows = (
            await self._session.execute(
                select(orm.TaskRow).where(orm.TaskRow.scan_id == scan_id).limit(limit)
            )
        ).scalars().all()
        return [task_to_domain(row) for row in rows]
