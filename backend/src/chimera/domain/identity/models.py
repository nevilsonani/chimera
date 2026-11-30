"""Identity, roles and scopes.

Authorisation is scope-based with roles as *named bundles of scopes*, not as
checks sprinkled through handlers. Two consequences that matter:

* adding an endpoint means declaring the scope it needs, and the matrix below
  is the single place that decides who holds it;
* the destructive and privacy-sensitive capabilities -- launching traffic at a
  customer's production system (``scans:create``) and reading unredacted leaked
  evidence (``findings:read_evidence``) -- are separable from ordinary use, so
  an analyst can triage all day without being able to do either.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import StrEnum

from chimera.core.errors import PermissionDeniedError, ValidationError

_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$")


class Role(StrEnum):
    OWNER = "owner"
    ADMIN = "admin"
    SECURITY_ENGINEER = "security_engineer"
    ANALYST = "analyst"
    VIEWER = "viewer"

    @property
    def rank(self) -> int:
        return {"owner": 5, "admin": 4, "security_engineer": 3, "analyst": 2, "viewer": 1}[self.value]


class Scope(StrEnum):
    ORG_READ = "org:read"
    ORG_WRITE = "org:write"
    USERS_MANAGE = "users:manage"
    APIKEYS_MANAGE = "apikeys:manage"
    BUDGET_MANAGE = "budget:manage"

    TARGETS_READ = "targets:read"
    TARGETS_WRITE = "targets:write"
    TARGETS_ATTEST = "targets:attest"

    SCANS_READ = "scans:read"
    SCANS_CREATE = "scans:create"
    SCANS_CONTROL = "scans:control"
    SCANS_APPROVE = "scans:approve"

    FINDINGS_READ = "findings:read"
    FINDINGS_TRIAGE = "findings:triage"
    FINDINGS_READ_EVIDENCE = "findings:read_evidence"

    SUITES_READ = "suites:read"
    SUITES_WRITE = "suites:write"

    CATALOG_READ = "catalog:read"
    CATALOG_WRITE = "catalog:write"

    OBSERVABILITY_READ = "observability:read"
    EVALUATION_READ = "evaluation:read"
    EVALUATION_RUN = "evaluation:run"


_VIEWER: frozenset[Scope] = frozenset(
    {
        Scope.ORG_READ,
        Scope.TARGETS_READ,
        Scope.SCANS_READ,
        Scope.FINDINGS_READ,
        Scope.SUITES_READ,
        Scope.CATALOG_READ,
        Scope.EVALUATION_READ,
    }
)
_ANALYST: frozenset[Scope] = _VIEWER | {Scope.FINDINGS_TRIAGE, Scope.OBSERVABILITY_READ}
_SECURITY_ENGINEER: frozenset[Scope] = _ANALYST | {
    Scope.TARGETS_WRITE,
    Scope.TARGETS_ATTEST,
    Scope.SCANS_CREATE,
    Scope.SCANS_CONTROL,
    Scope.SUITES_WRITE,
    Scope.FINDINGS_READ_EVIDENCE,
    Scope.EVALUATION_RUN,
}
_ADMIN: frozenset[Scope] = _SECURITY_ENGINEER | {
    Scope.ORG_WRITE,
    Scope.USERS_MANAGE,
    Scope.APIKEYS_MANAGE,
    Scope.BUDGET_MANAGE,
    Scope.SCANS_APPROVE,
    Scope.CATALOG_WRITE,
}
_OWNER: frozenset[Scope] = _ADMIN

ROLE_SCOPES: dict[Role, frozenset[Scope]] = {
    Role.VIEWER: _VIEWER,
    Role.ANALYST: _ANALYST,
    Role.SECURITY_ENGINEER: _SECURITY_ENGINEER,
    Role.ADMIN: _ADMIN,
    Role.OWNER: _OWNER,
}


def scopes_for(role: Role) -> frozenset[Scope]:
    return ROLE_SCOPES[role]


@dataclass(frozen=True, slots=True)
class Principal:
    """The authenticated caller, independent of how it authenticated.

    API keys carry a *subset* of their creator's scopes, so a key minted for CI
    to run smoke scans cannot later be used to read raw evidence even if the
    creator is an admin. ``effective_scopes`` is the intersection, computed
    once at construction.
    """

    id: str
    org_id: str
    kind: str  # user | api_key | worker | system
    role: Role
    email: str | None = None
    display_name: str = ""
    granted_scopes: frozenset[Scope] = field(default_factory=frozenset)
    api_key_id: str | None = None
    is_service: bool = False

    @property
    def effective_scopes(self) -> frozenset[Scope]:
        role_scopes = scopes_for(self.role)
        if not self.granted_scopes:
            return role_scopes
        return role_scopes & self.granted_scopes

    def has(self, scope: Scope) -> bool:
        return scope in self.effective_scopes

    def require(self, *scopes: Scope) -> None:
        missing = [scope for scope in scopes if not self.has(scope)]
        if missing:
            raise PermissionDeniedError(
                "missing required permission",
                details={
                    "required": [str(scope) for scope in missing],
                    "role": str(self.role),
                },
            )

    def require_same_org(self, org_id: str) -> None:
        from chimera.core.errors import TenantIsolationError

        if self.org_id != org_id:
            raise TenantIsolationError(
                "resource belongs to a different organisation",
                details={"principal_org": self.org_id, "resource_org": org_id},
            )

    @classmethod
    def system(cls, org_id: str = "system") -> Principal:
        return cls(
            id="system",
            org_id=org_id,
            kind="system",
            role=Role.OWNER,
            display_name="chimera-system",
            is_service=True,
        )


@dataclass(slots=True)
class Organisation:
    id: str
    name: str
    slug: str
    monthly_usd_budget: float = 250.0
    monthly_usd_spent: float = 0.0
    budget_period: str = ""  # YYYY-MM
    max_concurrent_scans: int = 3
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    is_active: bool = True

    def __post_init__(self) -> None:
        if not self.name.strip():
            raise ValidationError("organisation name is required")
        if not re.fullmatch(r"[a-z0-9][a-z0-9\-]{1,48}", self.slug or ""):
            raise ValidationError("slug must be lowercase alphanumeric with hyphens, 2-49 chars")

    def budget_remaining(self) -> float:
        return max(0.0, self.monthly_usd_budget - self.monthly_usd_spent)

    def roll_period(self, now: datetime) -> bool:
        """Reset the monthly counter when the calendar month changes."""
        period = now.strftime("%Y-%m")
        if self.budget_period != period:
            self.budget_period = period
            self.monthly_usd_spent = 0.0
            return True
        return False


@dataclass(slots=True)
class User:
    id: str
    org_id: str
    email: str
    password_hash: str
    display_name: str = ""
    role: Role = Role.VIEWER
    is_active: bool = True
    mfa_enabled: bool = False
    failed_logins: int = 0
    locked_until: datetime | None = None
    last_login_at: datetime | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    password_changed_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    token_version: int = 1

    def __post_init__(self) -> None:
        self.email = (self.email or "").strip().lower()
        if not _EMAIL.match(self.email):
            raise ValidationError("a valid email address is required")

    def to_principal(self) -> Principal:
        return Principal(
            id=self.id,
            org_id=self.org_id,
            kind="user",
            role=self.role,
            email=self.email,
            display_name=self.display_name or self.email,
        )

    # -- lockout --------------------------------------------------------- #
    def is_locked(self, now: datetime) -> bool:
        return self.locked_until is not None and self.locked_until > now

    def register_failed_login(self, now: datetime, *, threshold: int = 5, lock_minutes: int = 15) -> None:
        """Exponential lockout. Prevents credential stuffing without a CAPTCHA."""
        self.failed_logins += 1
        if self.failed_logins >= threshold:
            over = self.failed_logins - threshold
            minutes = min(lock_minutes * (2**over), 24 * 60)
            self.locked_until = now + timedelta(minutes=minutes)

    def register_successful_login(self, now: datetime) -> None:
        self.failed_logins = 0
        self.locked_until = None
        self.last_login_at = now

    def invalidate_tokens(self) -> None:
        """Bump the token version so existing refresh tokens stop verifying."""
        self.token_version += 1


@dataclass(slots=True)
class ApiKey:
    """Hashed-at-rest machine credential.

    Only the SHA-256 of the secret is stored, with a short, non-secret prefix
    kept in cleartext so the UI can show which key is which and so lookup is an
    indexed read rather than a table scan of bcrypt comparisons.
    """

    id: str
    org_id: str
    created_by: str
    name: str
    prefix: str
    secret_hash: str
    role: Role = Role.ANALYST
    granted_scopes: frozenset[Scope] = field(default_factory=frozenset)
    expires_at: datetime | None = None
    last_used_at: datetime | None = None
    revoked_at: datetime | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    call_count: int = 0

    @property
    def is_active(self) -> bool:
        return self.revoked_at is None

    def usable_at(self, now: datetime) -> bool:
        if self.revoked_at is not None:
            return False
        return self.expires_at is None or self.expires_at > now

    def to_principal(self) -> Principal:
        return Principal(
            id=self.created_by,
            org_id=self.org_id,
            kind="api_key",
            role=self.role,
            display_name=f"api-key:{self.name}",
            granted_scopes=frozenset(self.granted_scopes),
            api_key_id=self.id,
            is_service=True,
        )


def validate_password_strength(password: str, *, minimum: int = 12) -> None:
    """Length-first policy, plus a small deny-list of obvious choices.

    Deliberately not a character-class maze: NIST 800-63B guidance is that
    length and breach-list screening beat composition rules, which mostly
    produce ``Password1!``.
    """
    if len(password or "") < minimum:
        raise ValidationError(f"password must be at least {minimum} characters")
    if len(password) > 256:
        raise ValidationError("password must be at most 256 characters")
    lowered = password.lower()
    for banned in ("password", "chimera", "123456", "qwerty", "letmein", "admin123", "welcome"):
        if banned in lowered:
            raise ValidationError("password contains a commonly used phrase; choose something less guessable")
    if len(set(password)) < 5:
        raise ValidationError("password is too repetitive")
