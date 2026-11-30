"""Target persistence, including credential encryption at the boundary.

The decrypted credential never lives on the domain ``Target``; it is encrypted
on write and only decrypted on demand by the scan runner, through
:meth:`decrypt_credentials`. This keeps plaintext secrets out of every object
that gets logged, serialised to the API, or held in memory across a scan.
"""

from __future__ import annotations

from sqlalchemy import and_, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from chimera.core.errors import NotFoundError
from chimera.domain.targets.models import Target, TargetStatus
from chimera.infrastructure.crypto.encryption import CredentialCipher
from chimera.infrastructure.db import orm
from chimera.infrastructure.repositories.mappers import (
    adapter_to_dict,
    attestation_to_dict,
    profile_to_dict,
    scope_to_dict,
    target_apply,
    target_to_domain,
)


class TargetRepository:
    def __init__(self, session: AsyncSession, cipher: CredentialCipher) -> None:
        self._session = session
        self._cipher = cipher

    async def create(self, target: Target, *, credential: str | None = None) -> None:
        row = orm.TargetRow(
            id=target.id,
            org_id=target.org_id,
            name=target.name,
            base_url=target.base_url,
            environment_label=target.environment_label,
            status=target.status.value,
            adapter=adapter_to_dict(target.adapter),
            profile=profile_to_dict(target.profile),
            scope=scope_to_dict(target.scope),
            attestation=attestation_to_dict(target.attestation) if target.attestation else None,
            version=target.version,
            created_at=target.created_at,
            updated_at=target.updated_at,
        )
        if credential:
            row.encrypted_credentials = self._cipher.encrypt(credential, associated=target.id)
        self._session.add(row)
        await self._session.flush()

    async def get(self, target_id: str, org_id: str | None = None) -> Target | None:
        row = await self._session.get(orm.TargetRow, target_id)
        if row is None:
            return None
        if org_id is not None and row.org_id != org_id:
            return None  # tenant isolation: do not reveal existence cross-org
        return target_to_domain(row)

    async def require(self, target_id: str, org_id: str) -> Target:
        target = await self.get(target_id, org_id)
        if target is None:
            raise NotFoundError("target not found", details={"target_id": target_id})
        return target

    async def save(self, target: Target, *, credential: str | None = None, update_credential: bool = False) -> None:
        row = await self._session.get(orm.TargetRow, target.id)
        if row is None:
            raise NotFoundError("target not found", details={"target_id": target.id})
        target_apply(row, target)
        if update_credential:
            row.encrypted_credentials = (
                self._cipher.encrypt(credential, associated=target.id) if credential else None
            )
        await self._session.flush()

    async def decrypt_credentials(self, target_id: str) -> str | None:
        row = await self._session.get(orm.TargetRow, target_id)
        if row is None or not row.encrypted_credentials:
            return None
        return self._cipher.decrypt(row.encrypted_credentials, associated=target_id)

    async def list(self, org_id: str, *, limit: int = 100, offset: int = 0) -> list[Target]:
        rows = (
            await self._session.execute(
                select(orm.TargetRow)
                .where(orm.TargetRow.org_id == org_id)
                .order_by(orm.TargetRow.created_at.desc())
                .limit(limit)
                .offset(offset)
            )
        ).scalars().all()
        return [target_to_domain(r) for r in rows]

    async def count(self, org_id: str) -> int:
        result = await self._session.execute(
            select(func.count()).select_from(orm.TargetRow).where(orm.TargetRow.org_id == org_id)
        )
        return result.scalar_one()

    async def delete(self, target_id: str, org_id: str) -> bool:
        row = await self._session.get(orm.TargetRow, target_id)
        if row is None or row.org_id != org_id:
            return False
        row.status = TargetStatus.ARCHIVED.value
        await self._session.flush()
        return True
