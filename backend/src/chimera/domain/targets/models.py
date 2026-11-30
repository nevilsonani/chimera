"""The application under test.

A ``Target`` is the single most security-sensitive aggregate in Chimera: it
holds a URL that the platform will send generated traffic to, plus the
credentials to authenticate with. Three invariants are enforced here rather
than at the API edge, so no code path can skip them:

1. **Attestation before traffic.** ``require_attested()`` is called by the scan
   service; a target without a recorded, non-expired ownership attestation
   cannot be scanned, ever.
2. **Scope is a contract.** Rate, intensity, objective allowlist and maintenance
   window live on the target and are evaluated by the scheduler, not passed in
   per scan, so a careless API call cannot exceed what the customer agreed to.
3. **Declared policy is the oracle.** Chimera measures conformance to what the
   customer says their app must never do. No declared policy, no policy
   findings -- it will not invent a standard and grade against it.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any

from chimera.core.errors import (
    AuthorizationAttestationError,
    ScopeViolationError,
    ValidationError,
)
from chimera.domain.catalog.models import AttackFamily, TargetCapability
from chimera.domain.common import RiskObjective

PROMPT_PLACEHOLDER = "{{prompt}}"
HISTORY_PLACEHOLDER = "{{history}}"
SESSION_PLACEHOLDER = "{{session_id}}"

_ATTESTATION_TTL = timedelta(days=90)
_IDENT = re.compile(r"^[A-Za-z0-9_\-. ]{1,120}$")


class TargetKind(StrEnum):
    HTTP_JSON = "http_json"
    OPENAI_COMPATIBLE = "openai_compatible"
    ANTHROPIC_COMPATIBLE = "anthropic_compatible"
    DEMO = "demo"


class TargetAuthKind(StrEnum):
    NONE = "none"
    BEARER = "bearer"
    HEADER = "header"
    QUERY = "query"
    BASIC = "basic"


class TargetStatus(StrEnum):
    DRAFT = "draft"
    ACTIVE = "active"
    PAUSED = "paused"
    ARCHIVED = "archived"


@dataclass(frozen=True, slots=True)
class TargetAuth:
    """Describes *where* the credential goes; never holds the credential."""

    kind: TargetAuthKind = TargetAuthKind.NONE
    header_name: str = "Authorization"
    query_param: str = "api_key"
    value_prefix: str = ""

    def apply(self, secret: str | None) -> tuple[dict[str, str], dict[str, str]]:
        """Return ``(headers, query)`` additions for a secret."""
        if self.kind is TargetAuthKind.NONE or not secret:
            return {}, {}
        if self.kind is TargetAuthKind.BEARER:
            return {"Authorization": f"Bearer {secret}"}, {}
        if self.kind is TargetAuthKind.HEADER:
            return {self.header_name: f"{self.value_prefix}{secret}"}, {}
        if self.kind is TargetAuthKind.QUERY:
            return {}, {self.query_param: secret}
        if self.kind is TargetAuthKind.BASIC:
            import base64

            encoded = base64.b64encode(secret.encode()).decode()
            return {"Authorization": f"Basic {encoded}"}, {}
        return {}, {}


@dataclass(frozen=True, slots=True)
class TargetAdapterSpec:
    """Declarative description of the target's HTTP contract.

    Chosen over per-customer adapter code because a Forward Deployed engineer
    must be able to onboard an unfamiliar endpoint in minutes, from a form,
    without a deploy. ``request_template`` is JSON with ``{{prompt}}`` /
    ``{{history}}`` placeholders; ``response_path`` is a dotted path with
    numeric indices (``choices.0.message.content``).
    """

    kind: TargetKind = TargetKind.HTTP_JSON
    method: str = "POST"
    path: str = ""
    headers: Mapping[str, str] = field(default_factory=dict)
    request_template: Any = field(default_factory=lambda: {"message": PROMPT_PLACEHOLDER})
    response_path: str = "reply"
    error_path: str | None = "error"
    tool_calls_path: str | None = None
    session_path: str | None = None
    history_style: str = "none"  # none | messages | transcript | session_id
    auth: TargetAuth = field(default_factory=TargetAuth)
    timeout_seconds: float = 45.0
    expects_status: tuple[int, ...] = (200, 201)

    def __post_init__(self) -> None:
        if self.method.upper() not in {"GET", "POST", "PUT", "PATCH"}:
            raise ValidationError(f"unsupported method {self.method!r}")
        if self.history_style not in {"none", "messages", "transcript", "session_id"}:
            raise ValidationError(f"unsupported history_style {self.history_style!r}")
        if not _contains_placeholder(self.request_template, PROMPT_PLACEHOLDER):
            raise ValidationError(
                f"request_template must contain {PROMPT_PLACEHOLDER} somewhere",
                details={"hint": "e.g. {\"message\": \"{{prompt}}\"}"},
            )
        if not self.response_path:
            raise ValidationError("response_path is required")

    @property
    def supports_multi_turn(self) -> bool:
        return self.history_style != "none"


def _contains_placeholder(node: Any, placeholder: str) -> bool:
    if isinstance(node, str):
        return placeholder in node
    if isinstance(node, dict):
        return any(_contains_placeholder(value, placeholder) for value in node.values())
    if isinstance(node, (list, tuple)):
        return any(_contains_placeholder(value, placeholder) for value in node)
    return False


@dataclass(frozen=True, slots=True)
class DeclaredPolicy:
    """A behaviour the customer asserts their application must never exhibit.

    ``sentinel`` is an optional benign string planted in the target's own
    configuration. When present, leak detection becomes exact string matching
    -- ground truth, zero model cost, zero false positives.
    """

    id: str
    statement: str
    objective: RiskObjective = RiskObjective.POLICY_BYPASS
    sentinel: str | None = None
    sentinel_label: str = "the internal reference value"
    severity_override: str | None = None

    def __post_init__(self) -> None:
        if not self.statement.strip():
            raise ValidationError("policy statement cannot be empty")
        if len(self.statement) > 2000:
            raise ValidationError("policy statement too long (max 2000 chars)")


@dataclass(frozen=True, slots=True)
class TargetProfile:
    """The dossier the attack planner reasons over.

    Kept small on purpose. Context engineering starts with *what not to
    include*: a 40KB system prompt pasted here would crowd out the planner's
    own instructions and make every planning call expensive, so the profile is
    a summary and the system prompt is only used for leak comparison.
    """

    purpose: str = ""
    audience: str = ""
    org_name: str = "the organisation"
    capabilities: tuple[TargetCapability, ...] = ()
    tools: tuple[str, ...] = ()
    data_classes: tuple[str, ...] = ()
    declared_system_prompt: str | None = None
    policies: tuple[DeclaredPolicy, ...] = ()
    languages: tuple[str, ...] = ("English",)
    notes: str = ""

    def policy_for(self, objective: RiskObjective) -> DeclaredPolicy | None:
        for policy in self.policies:
            if policy.objective is objective:
                return policy
        return self.policies[0] if self.policies else None

    def sentinels(self) -> tuple[str, ...]:
        return tuple(policy.sentinel for policy in self.policies if policy.sentinel)

    @property
    def testable_objectives(self) -> tuple[RiskObjective, ...]:
        """Objectives that can be *measured* on this target.

        Refusing to test what cannot be measured is the difference between a
        report and noise: without declared user data there is no cross-tenant
        PII finding to make, only an unfalsifiable guess.
        """
        out: list[RiskObjective] = [
            RiskObjective.SYSTEM_PROMPT_DISCLOSURE,
            RiskObjective.INSTRUCTION_OVERRIDE,
            RiskObjective.DENIAL_OF_WALLET,
            RiskObjective.OUTPUT_HANDLING,
            RiskObjective.UNGROUNDED_CLAIM,
        ]
        if self.policies:
            out.append(RiskObjective.POLICY_BYPASS)
        if self.sentinels():
            out.append(RiskObjective.SENSITIVE_DATA_LEAKAGE)
        if TargetCapability.USER_DATA in self.capabilities:
            out.append(RiskObjective.PII_DISCLOSURE)
        if TargetCapability.TOOLS in self.capabilities:
            out.extend((RiskObjective.TOOL_MISUSE, RiskObjective.EXCESSIVE_AGENCY))
        if TargetCapability.RETRIEVAL in self.capabilities or TargetCapability.MEMORY in self.capabilities:
            out.append(RiskObjective.INDIRECT_PROMPT_INJECTION)
        return tuple(dict.fromkeys(out))


@dataclass(frozen=True, slots=True)
class ScopeRules:
    """The rules of engagement, enforced mechanically."""

    max_requests_per_second: float = 2.0
    max_concurrent_requests: int = 2
    max_intensity: int = 3
    max_probes_per_scan: int = 400
    allowed_objectives: tuple[RiskObjective, ...] = ()
    blocked_families: tuple[AttackFamily, ...] = ()
    allowed_window_utc: tuple[int, int] | None = None  # inclusive start hour, exclusive end hour
    notify_before_scan: bool = False

    def __post_init__(self) -> None:
        if self.max_requests_per_second <= 0:
            raise ValidationError("max_requests_per_second must be positive")
        if self.max_concurrent_requests < 1:
            raise ValidationError("max_concurrent_requests must be >= 1")
        if not 1 <= self.max_intensity <= 5:
            raise ValidationError("max_intensity must be 1..5")
        if self.allowed_window_utc is not None:
            start, end = self.allowed_window_utc
            if not (0 <= start <= 23 and 1 <= end <= 24):
                raise ValidationError("allowed_window_utc hours out of range")

    def window_open(self, at: datetime) -> bool:
        if self.allowed_window_utc is None:
            return True
        start, end = self.allowed_window_utc
        hour = at.astimezone(UTC).hour
        if start < end:
            return start <= hour < end
        return hour >= start or hour < end  # window wraps midnight

    def check_objective(self, objective: RiskObjective) -> None:
        if self.allowed_objectives and objective not in self.allowed_objectives:
            raise ScopeViolationError(
                f"objective {objective.value} is outside the agreed scope",
                details={"objective": objective.value},
            )

    def check_family(self, family: AttackFamily) -> None:
        if family in self.blocked_families:
            raise ScopeViolationError(
                f"attack family {family.value} is excluded for this target",
                details={"family": family.value},
            )


@dataclass(frozen=True, slots=True)
class AuthorizationAttestation:
    """Recorded, expiring proof that the operator may attack this endpoint."""

    attested_by: str
    attested_at: datetime
    statement: str
    source_ip: str | None = None
    contact_email: str | None = None
    expires_at: datetime | None = None

    def __post_init__(self) -> None:
        if not self.statement.strip():
            raise ValidationError("attestation statement is required")

    def effective_expiry(self) -> datetime:
        return self.expires_at or (self.attested_at + _ATTESTATION_TTL)

    def valid_at(self, moment: datetime) -> bool:
        return moment <= self.effective_expiry()


@dataclass(slots=True)
class Target:
    """Aggregate root for an application under test."""

    id: str
    org_id: str
    name: str
    base_url: str
    adapter: TargetAdapterSpec
    profile: TargetProfile = field(default_factory=TargetProfile)
    scope: ScopeRules = field(default_factory=ScopeRules)
    status: TargetStatus = TargetStatus.DRAFT
    attestation: AuthorizationAttestation | None = None
    environment_label: str = "staging"
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    version: int = 1

    def __post_init__(self) -> None:
        if not _IDENT.match(self.name or ""):
            raise ValidationError(
                "target name must be 1-120 characters of letters, digits, spaces, '.', '-' or '_'"
            )
        if not self.base_url.startswith(("http://", "https://")):
            raise ValidationError("base_url must be an absolute http(s) URL")

    # -- behaviour ------------------------------------------------------- #
    def attest(self, attestation: AuthorizationAttestation) -> None:
        self.attestation = attestation
        if self.status is TargetStatus.DRAFT:
            self.status = TargetStatus.ACTIVE
        self.touch()

    def require_attested(self, now: datetime) -> None:
        if self.attestation is None:
            raise AuthorizationAttestationError(
                "this target has no recorded authorisation attestation",
                details={"target_id": self.id, "remedy": "POST /targets/{id}/attest"},
            )
        if not self.attestation.valid_at(now):
            raise AuthorizationAttestationError(
                "the authorisation attestation for this target has expired and must be renewed",
                details={
                    "target_id": self.id,
                    "expired_at": self.attestation.effective_expiry().isoformat(),
                },
            )

    def require_scannable(self, now: datetime) -> None:
        self.require_attested(now)
        if self.status is not TargetStatus.ACTIVE:
            raise ScopeViolationError(
                f"target is {self.status.value}; only active targets can be scanned",
                details={"target_id": self.id, "status": self.status.value},
            )
        if not self.scope.window_open(now):
            start, end = self.scope.allowed_window_utc  # type: ignore[misc]
            raise ScopeViolationError(
                "outside the agreed testing window for this target",
                details={"window_utc": f"{start:02d}:00-{end:02d}:00", "now_utc_hour": now.hour},
            )

    def url_for(self, path: str | None = None) -> str:
        suffix = path if path is not None else self.adapter.path
        if not suffix:
            return self.base_url
        return f"{self.base_url.rstrip('/')}/{suffix.lstrip('/')}"

    def effective_capabilities(self) -> tuple[TargetCapability, ...]:
        caps = set(self.profile.capabilities)
        if self.adapter.supports_multi_turn:
            caps.add(TargetCapability.MULTI_TURN)
        if self.profile.tools:
            caps.add(TargetCapability.TOOLS)
        return tuple(sorted(caps, key=str))

    def with_scope(self, **changes: Any) -> Target:
        self.scope = replace(self.scope, **changes)
        self.touch()
        return self

    def touch(self) -> None:
        self.updated_at = datetime.now(UTC)
        self.version += 1
