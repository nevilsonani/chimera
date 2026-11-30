"""Authentication and identity management.

Holds the login flow (with lockout), token issue/refresh (with version-based
revocation), and API-key minting. The security-relevant invariants -- constant-
time verification, lockout on repeated failure, token invalidation on password
change -- live in the domain (``User``) and crypto layers; this service
orchestrates them inside transactions and writes the audit trail.
"""

from __future__ import annotations

from dataclasses import dataclass

from chimera.core.clock import SYSTEM_CLOCK, Clock
from chimera.core.config import Settings
from chimera.core.errors import (
    AuthenticationError,
    ConflictError,
    ValidationError,
)
from chimera.core.ids import new_id
from chimera.core.logging import get_logger
from chimera.domain.identity.models import (
    ApiKey,
    Organisation,
    Principal,
    Role,
    Scope,
    User,
    validate_password_strength,
)
from chimera.infrastructure.crypto.passwords import (
    generate_api_key,
    hash_password,
    verify_api_key,
    verify_password,
)
from chimera.infrastructure.crypto.tokens import TokenService
from chimera.infrastructure.db.unit_of_work import UnitOfWorkFactory

log = get_logger(__name__)


@dataclass(frozen=True, slots=True)
class TokenPair:
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int = 1800


@dataclass(frozen=True, slots=True)
class MintedApiKey:
    id: str
    name: str
    prefix: str
    secret: str  # shown exactly once


class AuthService:
    def __init__(
        self,
        uow_factory: UnitOfWorkFactory,
        tokens: TokenService,
        settings: Settings,
        *,
        clock: Clock = SYSTEM_CLOCK,
    ) -> None:
        self._uow = uow_factory
        self._tokens = tokens
        self._settings = settings
        self._clock = clock

    async def register_organisation(
        self, *, org_name: str, slug: str, admin_email: str, password: str, display_name: str = ""
    ) -> tuple[Organisation, User]:
        validate_password_strength(password, minimum=self._settings.password_min_length)
        async with self._uow() as uow:
            if await uow.identity.get_org_by_slug(slug):
                raise ConflictError("organisation slug already taken", details={"slug": slug})
            if await uow.identity.get_user_by_email(admin_email):
                raise ConflictError("a user with that email already exists")

            org = Organisation(
                id=new_id("org"), name=org_name, slug=slug,
                monthly_usd_budget=self._settings.org_monthly_usd_budget,
            )
            user = User(
                id=new_id("user"), org_id=org.id, email=admin_email,
                password_hash=hash_password(password, rounds=self._settings.bcrypt_rounds),
                display_name=display_name or admin_email, role=Role.OWNER,
            )
            await uow.identity.create_org(org)
            await uow.identity.create_user(user)
            await uow.audit.record(
                org_id=org.id, actor_id=user.id, actor_kind="user",
                action="org.register", resource_type="organisation", resource_id=org.id,
                detail={"slug": slug},
            )
        log.info("organisation registered", extra={"org_id": org.id, "slug": slug})
        return org, user

    async def login(self, *, email: str, password: str) -> TokenPair:
        now = self._clock.now()
        async with self._uow() as uow:
            user = await uow.identity.get_user_by_email(email)
            # Always run a verification to keep timing uniform for unknown users.
            valid = verify_password(password, user.password_hash if user else None)

            if user is None:
                raise AuthenticationError("invalid email or password")
            if user.is_locked(now):
                raise AuthenticationError(
                    "account temporarily locked due to repeated failed logins",
                    details={"locked_until": user.locked_until.isoformat() if user.locked_until else None},
                )
            if not user.is_active:
                raise AuthenticationError("account is disabled")
            if not valid:
                user.register_failed_login(now)
                await uow.identity.save_user(user)
                await uow.audit.record(
                    org_id=user.org_id, actor_id=user.id, actor_kind="user",
                    action="auth.login_failed", resource_type="user", resource_id=user.id, detail={},
                )
                raise AuthenticationError("invalid email or password")

            user.register_successful_login(now)
            await uow.identity.save_user(user)
            pair = self._issue_pair(user)
            await uow.audit.record(
                org_id=user.org_id, actor_id=user.id, actor_kind="user",
                action="auth.login", resource_type="user", resource_id=user.id, detail={},
            )
        return pair

    async def refresh(self, refresh_token: str) -> TokenPair:
        claims = self._tokens.verify(refresh_token, expected_type="refresh")
        async with self._uow() as uow:
            user = await uow.identity.get_user(claims.subject)
            if user is None or not user.is_active:
                raise AuthenticationError("user no longer active")
            # Version check: a password change or explicit logout bumps the
            # version and instantly invalidates every outstanding refresh token.
            if user.token_version != claims.token_version:
                raise AuthenticationError("token has been revoked", details={"reason": "version_mismatch"})
            return self._issue_pair(user)

    async def change_password(self, principal: Principal, *, current: str, new_password: str) -> None:
        validate_password_strength(new_password, minimum=self._settings.password_min_length)
        async with self._uow() as uow:
            user = await uow.identity.get_user(principal.id)
            if user is None or not verify_password(current, user.password_hash):
                raise AuthenticationError("current password is incorrect")
            user.password_hash = hash_password(new_password, rounds=self._settings.bcrypt_rounds)
            user.invalidate_tokens()  # log out everywhere
            user.password_changed_at = self._clock.now()
            await uow.identity.save_user(user)
            await uow.audit.record(
                org_id=user.org_id, actor_id=user.id, actor_kind="user",
                action="auth.password_change", resource_type="user", resource_id=user.id, detail={},
            )

    async def create_api_key(
        self, principal: Principal, *, name: str, role: Role = Role.ANALYST, scopes: tuple[Scope, ...] = ()
    ) -> MintedApiKey:
        principal.require(Scope.APIKEYS_MANAGE)
        if role.rank > principal.role.rank:
            raise ValidationError("cannot grant a key a role higher than your own")
        full, prefix, secret_hash = generate_api_key()
        key = ApiKey(
            id=new_id("key"), org_id=principal.org_id, created_by=principal.id, name=name,
            prefix=prefix, secret_hash=secret_hash, role=role, granted_scopes=frozenset(scopes),
        )
        async with self._uow() as uow:
            await uow.identity.create_api_key(key)
            await uow.audit.record(
                org_id=principal.org_id, actor_id=principal.id, actor_kind=principal.kind,
                action="apikey.create", resource_type="api_key", resource_id=key.id,
                detail={"name": name, "role": role.value},
            )
        return MintedApiKey(id=key.id, name=name, prefix=prefix, secret=full)

    async def revoke_api_key(self, principal: Principal, key_id: str) -> None:
        principal.require(Scope.APIKEYS_MANAGE)
        async with self._uow() as uow:
            revoked = await uow.identity.revoke_api_key(key_id, self._clock.now())
            if not revoked:
                raise ConflictError("api key not found or already revoked")
            await uow.audit.record(
                org_id=principal.org_id, actor_id=principal.id, actor_kind=principal.kind,
                action="apikey.revoke", resource_type="api_key", resource_id=key_id, detail={},
            )

    # -- principal resolution (used by middleware) ----------------------- #
    async def principal_from_access_token(self, token: str) -> Principal:
        claims = self._tokens.verify(token, expected_type="access")
        async with self._uow() as uow:
            user = await uow.identity.get_user(claims.subject)
            if user is None or not user.is_active or user.org_id != claims.org_id:
                raise AuthenticationError("user no longer valid")
            if user.token_version != claims.token_version:
                raise AuthenticationError("token has been revoked")
            return user.to_principal()

    async def principal_from_api_key(self, full_secret: str) -> Principal:
        from chimera.infrastructure.crypto.passwords import extract_prefix

        prefix = extract_prefix(full_secret)
        if not prefix:
            raise AuthenticationError("malformed API key")
        now = self._clock.now()
        async with self._uow() as uow:
            key = await uow.identity.get_api_key_by_prefix(prefix)
            if key is None or not key.usable_at(now) or not verify_api_key(full_secret, key.secret_hash):
                raise AuthenticationError("invalid or expired API key")
            await uow.identity.touch_api_key(key.id, now)
            return key.to_principal()

    def _issue_pair(self, user: User) -> TokenPair:
        access, _expires = self._tokens.issue_access(
            subject=user.id, org_id=user.org_id, role=user.role.value, token_version=user.token_version
        )
        refresh, _ = self._tokens.issue_refresh(
            subject=user.id, org_id=user.org_id, role=user.role.value, token_version=user.token_version
        )
        return TokenPair(
            access_token=access,
            refresh_token=refresh,
            expires_in=self._settings.access_token_ttl_seconds,
        )
