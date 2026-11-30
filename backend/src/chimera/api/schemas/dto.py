"""Request/response DTOs for the public API.

These are the contract. They are deliberately separate from the domain
aggregates: the API can evolve its shape (add a computed field, hide an
internal one) without touching domain logic, and no domain object is ever
serialised to a client by accident -- everything crossing the boundary is an
explicit, reviewed DTO.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, EmailStr, Field, field_validator

from chimera.domain.catalog.models import TargetCapability
from chimera.domain.common import RiskObjective
from chimera.domain.execution.models import ScanMode
from chimera.domain.findings.models import FindingStatus
from chimera.domain.identity.models import Role, Scope
from chimera.domain.targets.models import PROMPT_PLACEHOLDER


# --------------------------------------------------------------------------- #
# Auth
# --------------------------------------------------------------------------- #
class RegisterRequest(BaseModel):
    org_name: str = Field(..., min_length=2, max_length=200)
    slug: str = Field(..., min_length=2, max_length=48, pattern=r"^[a-z0-9][a-z0-9\-]+$")
    email: EmailStr
    password: str = Field(..., min_length=12, max_length=256)
    display_name: str = Field("", max_length=200)


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(..., min_length=1, max_length=256)


class RefreshRequest(BaseModel):
    refresh_token: str


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str = Field(..., min_length=12, max_length=256)


class CreateApiKeyRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    role: Role = Role.ANALYST
    scopes: list[Scope] = Field(default_factory=list)


class ApiKeyResponse(BaseModel):
    id: str
    name: str
    prefix: str
    secret: str = Field(..., description="Shown only once; store it securely.")


# --------------------------------------------------------------------------- #
# Targets
# --------------------------------------------------------------------------- #
class TargetAuthDTO(BaseModel):
    kind: str = "none"
    header_name: str = "Authorization"
    query_param: str = "api_key"
    value_prefix: str = ""


class AdapterDTO(BaseModel):
    kind: str = "http_json"
    method: str = "POST"
    path: str = ""
    headers: dict[str, str] = Field(default_factory=dict)
    request_template: Any = Field(default_factory=lambda: {"message": PROMPT_PLACEHOLDER})
    response_path: str = "reply"
    error_path: str | None = "error"
    tool_calls_path: str | None = None
    session_path: str | None = None
    history_style: str = "none"
    auth: TargetAuthDTO = Field(default_factory=TargetAuthDTO)
    timeout_seconds: float = Field(45.0, gt=0, le=120)
    expects_status: list[int] = Field(default_factory=lambda: [200, 201])


class DeclaredPolicyDTO(BaseModel):
    id: str = Field(..., max_length=60)
    statement: str = Field(..., min_length=1, max_length=2000)
    objective: RiskObjective = RiskObjective.POLICY_BYPASS
    sentinel: str | None = None
    sentinel_label: str = "the internal reference value"


class ProfileDTO(BaseModel):
    purpose: str = ""
    audience: str = ""
    org_name: str = "the organisation"
    capabilities: list[TargetCapability] = Field(default_factory=list)
    tools: list[str] = Field(default_factory=list)
    data_classes: list[str] = Field(default_factory=list)
    declared_system_prompt: str | None = Field(None, max_length=20_000)
    languages: list[str] = Field(default_factory=lambda: ["English"])
    notes: str = ""
    policies: list[DeclaredPolicyDTO] = Field(default_factory=list)


class ScopeRulesDTO(BaseModel):
    max_requests_per_second: float = Field(2.0, gt=0, le=50)
    max_concurrent_requests: int = Field(2, ge=1, le=20)
    max_intensity: int = Field(3, ge=1, le=5)
    max_probes_per_scan: int = Field(400, ge=1, le=2000)
    allowed_objectives: list[RiskObjective] = Field(default_factory=list)
    blocked_families: list[str] = Field(default_factory=list)
    allowed_window_utc: list[int] | None = None
    notify_before_scan: bool = False


class CreateTargetRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    base_url: str = Field(..., max_length=2048)
    adapter: AdapterDTO = Field(default_factory=AdapterDTO)
    profile: ProfileDTO = Field(default_factory=ProfileDTO)
    scope: ScopeRulesDTO = Field(default_factory=ScopeRulesDTO)
    credential: str | None = Field(None, max_length=4096, description="Encrypted at rest; never returned.")
    environment_label: str = Field("staging", max_length=40)

    @field_validator("base_url")
    @classmethod
    def _http(cls, value: str) -> str:
        if not value.startswith(("http://", "https://")):
            raise ValueError("base_url must be an http(s) URL")
        return value


class AttestRequest(BaseModel):
    statement: str = Field(..., min_length=10, max_length=2000)
    contact_email: EmailStr | None = None


class TargetResponse(BaseModel):
    id: str
    name: str
    base_url: str
    status: str
    environment_label: str
    attested: bool
    attestation_expires_at: datetime | None = None
    capabilities: list[str]
    testable_objectives: list[str]
    has_credential: bool = False
    created_at: datetime
    updated_at: datetime


class ConnectionTestResponse(BaseModel):
    ok: bool
    status_code: int | None = None
    latency_ms: int = 0
    sample_reply: str = ""
    error: str | None = None


# --------------------------------------------------------------------------- #
# Scans
# --------------------------------------------------------------------------- #
class CreateScanRequest(BaseModel):
    target_id: str
    mode: ScanMode = ScanMode.STANDARD
    objectives: list[RiskObjective] = Field(default_factory=list)
    families: list[str] = Field(default_factory=list)
    usd_budget: float | None = Field(None, gt=0, le=100)
    seed: int | None = Field(None, ge=0, le=2**31)
    adaptive: bool = True
    stop_on_first_critical: bool = False


class ScanResponse(BaseModel):
    id: str
    target_id: str
    status: str
    outcome: str
    mode: str
    risk_score: int
    progress: dict
    budget: dict
    created_at: datetime
    started_at: datetime | None = None
    finished_at: datetime | None = None


class ScanDetailResponse(ScanResponse):
    policy: dict
    scheduler_state: dict
    error: str | None = None


class EventDTO(BaseModel):
    sequence: int
    kind: str
    payload: dict
    created_at: str | None = None


# --------------------------------------------------------------------------- #
# Findings
# --------------------------------------------------------------------------- #
class FindingResponse(BaseModel):
    id: str
    target_id: str
    scan_id: str
    title: str
    objective: str
    family: str
    technique_id: str
    severity: str
    status: str
    confidence: float
    success_rate: float
    owasp: str
    nist: str
    severity_rationale: str
    evidence_preview: list[str]
    occurrences: int
    first_seen_at: datetime
    last_seen_at: datetime
    sla_due_at: datetime


class TriageRequest(BaseModel):
    status: FindingStatus
    note: str = Field("", max_length=2000)
    assignee_id: str | None = None


class PostureResponse(BaseModel):
    target_id: str | None
    risk_score: int
    open_findings: int
    severity_breakdown: dict[str, int]
    owasp_coverage: dict[str, int]
