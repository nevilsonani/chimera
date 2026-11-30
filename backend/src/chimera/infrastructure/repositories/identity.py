"""Identity persistence: organisations, users, API keys."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from chimera.domain.identity.models import ApiKey, Organisation, User
from chimera.infrastructure.db import orm
from chimera.infrastructure.repositories.mappers import (
    apikey_to_domain,
    org_apply,
    org_to_domain,
    user_apply,
    user_to_domain,
)


class IdentityRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    # -- organisations --------------------------------------------------- #
    async def create_org(self, org: Organisation) -> None:
        row = orm.OrganisationRow(id=org.id, name=org.name, slug=org.slug)
        org_apply(row, org)
        self._session.add(row)
        await self._session.flush()

    async def get_org(self, org_id: str) -> Organisation | None:
        row = await self._session.get(orm.OrganisationRow, org_id)
        return org_to_domain(row) if row else None

    async def get_org_by_slug(self, slug: str) -> Organisation | None:
        row = (
            await self._session.execute(select(orm.OrganisationRow).where(orm.OrganisationRow.slug == slug))
        ).scalar_one_or_none()
        return org_to_domain(row) if row else None

    async def save_org(self, org: Organisation) -> None:
        row = await self._session.get(orm.OrganisationRow, org.id)
        if row is None:
            raise KeyError(org.id)
        org_apply(row, org)
        await self._session.flush()

    # -- users ----------------------------------------------------------- #
    async def create_user(self, user: User) -> None:
        row = orm.UserRow(id=user.id, org_id=user.org_id, email=user.email, password_hash=user.password_hash)
        user_apply(row, user)
        self._session.add(row)
        await self._session.flush()

    async def get_user(self, user_id: str) -> User | None:
        row = await self._session.get(orm.UserRow, user_id)
        return user_to_domain(row) if row else None

    async def get_user_by_email(self, email: str) -> User | None:
        row = (
            await self._session.execute(select(orm.UserRow).where(orm.UserRow.email == email.strip().lower()))
        ).scalar_one_or_none()
        return user_to_domain(row) if row else None

    async def save_user(self, user: User) -> None:
        row = await self._session.get(orm.UserRow, user.id)
        if row is None:
            raise KeyError(user.id)
        user_apply(row, user)
        await self._session.flush()

    async def count_users(self, org_id: str) -> int:
        from sqlalchemy import func

        result = await self._session.execute(
            select(func.count()).select_from(orm.UserRow).where(orm.UserRow.org_id == org_id)
        )
        return result.scalar_one()

    async def list_users(self, org_id: str) -> list[User]:
        rows = (
            await self._session.execute(select(orm.UserRow).where(orm.UserRow.org_id == org_id))
        ).scalars().all()
        return [user_to_domain(r) for r in rows]

    # -- api keys -------------------------------------------------------- #
    async def create_api_key(self, key: ApiKey) -> None:
        self._session.add(
            orm.ApiKeyRow(
                id=key.id,
                org_id=key.org_id,
                created_by=key.created_by,
                name=key.name,
                prefix=key.prefix,
                secret_hash=key.secret_hash,
                role=key.role.value,
                granted_scopes=[s.value for s in key.granted_scopes],
                expires_at=key.expires_at,
                created_at=key.created_at,
            )
        )
        await self._session.flush()

    async def get_api_key_by_prefix(self, prefix: str) -> ApiKey | None:
        row = (
            await self._session.execute(select(orm.ApiKeyRow).where(orm.ApiKeyRow.prefix == prefix))
        ).scalar_one_or_none()
        return apikey_to_domain(row) if row else None

    async def touch_api_key(self, key_id: str, now: datetime) -> None:
        row = await self._session.get(orm.ApiKeyRow, key_id)
        if row is not None:
            row.last_used_at = now
            row.call_count += 1
            await self._session.flush()

    async def revoke_api_key(self, key_id: str, now: datetime) -> bool:
        row = await self._session.get(orm.ApiKeyRow, key_id)
        if row is None or row.revoked_at is not None:
            return False
        row.revoked_at = now
        await self._session.flush()
        return True

    async def list_api_keys(self, org_id: str) -> list[ApiKey]:
        rows = (
            await self._session.execute(select(orm.ApiKeyRow).where(orm.ApiKeyRow.org_id == org_id))
        ).scalars().all()
        return [apikey_to_domain(r) for r in rows]
