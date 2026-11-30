"""Audit log and idempotency-key persistence.

The audit log is append-only and is the authoritative record of every
security-relevant action: who launched a scan, who read raw evidence, who
attested a target. It is written in the same transaction as the action it
records, so an action can never be committed without its audit trail.
"""

from __future__ import annotations

from sqlalchemy import and_, desc, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from chimera.core.context import current_context
from chimera.core.ids import new_id
from chimera.core.redaction import scrub
from chimera.infrastructure.db import orm


class AuditRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def record(
        self,
        *,
        org_id: str,
        actor_id: str,
        actor_kind: str,
        action: str,
        resource_type: str,
        resource_id: str,
        detail: dict | None = None,
    ) -> None:
        ctx = current_context()
        self._session.add(
            orm.AuditLogRow(
                id=new_id("audit"),
                org_id=org_id,
                actor_id=actor_id,
                actor_kind=actor_kind,
                action=action,
                resource_type=resource_type,
                resource_id=resource_id,
                correlation_id=ctx.correlation_id,
                client_ip=ctx.client_ip,
                detail=scrub(detail or {}),
            )
        )
        await self._session.flush()

    async def list(self, org_id: str, *, action: str | None = None, limit: int = 100, offset: int = 0) -> list[dict]:
        query = select(orm.AuditLogRow).where(orm.AuditLogRow.org_id == org_id)
        if action:
            query = query.where(orm.AuditLogRow.action == action)
        query = query.order_by(desc(orm.AuditLogRow.created_at)).limit(limit).offset(offset)
        rows = (await self._session.execute(query)).scalars().all()
        return [
            {
                "id": r.id,
                "actor_id": r.actor_id,
                "actor_kind": r.actor_kind,
                "action": r.action,
                "resource_type": r.resource_type,
                "resource_id": r.resource_id,
                "correlation_id": r.correlation_id,
                "client_ip": r.client_ip,
                "detail": r.detail,
                "created_at": r.created_at.isoformat() if r.created_at else None,
            }
            for r in rows
        ]


class IdempotencyRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def claim(self, key: str, org_id: str, resource_id: str) -> bool:
        """Insert-or-fail. ``True`` means this caller won the race for the key.

        The unique PK on ``key`` makes the race atomic at the database; a
        duplicate request loses the insert and is told to look up the existing
        resource instead of creating a second scan.
        """
        self._session.add(orm.IdempotencyRow(key=key, org_id=org_id, resource_id=resource_id))
        try:
            await self._session.flush()
            return True
        except IntegrityError:
            await self._session.rollback()
            return False

    async def resolve(self, key: str, org_id: str) -> str | None:
        row = (
            await self._session.execute(
                select(orm.IdempotencyRow).where(
                    and_(orm.IdempotencyRow.key == key, orm.IdempotencyRow.org_id == org_id)
                )
            )
        ).scalar_one_or_none()
        return row.resource_id if row else None
