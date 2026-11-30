"""ORM table definitions.

These are intentionally *persistence* models, kept separate from the domain
aggregates. The repositories translate between the two. The cost is a mapping
layer; the benefit is that the domain logic -- the interesting, heavily tested
part -- never imports SQLAlchemy and can evolve without a migration, while the
schema can be tuned (indexes, column types) without leaking into business
rules.

Multi-tenancy is enforced by an ``org_id`` on every tenant-scoped table plus a
composite index leading with it, so the common query shape ("this org's scans,
newest first") is index-covered and a missing ``org_id`` filter is a visibly
wrong query rather than a silent cross-tenant read.
"""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from chimera.infrastructure.db.base import Base


def _now() -> datetime:
    return datetime.now(UTC)


class OrgMixin:
    org_id: Mapped[str] = mapped_column(String(40), index=True)


class OrganisationRow(Base):
    __tablename__ = "organisations"

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    slug: Mapped[str] = mapped_column(String(50), unique=True)
    monthly_usd_budget: Mapped[float] = mapped_column(Float, default=250.0)
    monthly_usd_spent: Mapped[float] = mapped_column(Float, default=0.0)
    budget_period: Mapped[str] = mapped_column(String(7), default="")
    max_concurrent_scans: Mapped[int] = mapped_column(Integer, default=3)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class UserRow(Base):
    __tablename__ = "users"
    __table_args__ = (UniqueConstraint("org_id", "email", name="uq_user_org_email"),)

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    org_id: Mapped[str] = mapped_column(String(40), ForeignKey("organisations.id"), index=True)
    email: Mapped[str] = mapped_column(String(320), index=True)
    password_hash: Mapped[str] = mapped_column(String(200))
    display_name: Mapped[str] = mapped_column(String(200), default="")
    role: Mapped[str] = mapped_column(String(30), default="viewer")
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    failed_logins: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    password_changed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    token_version: Mapped[int] = mapped_column(Integer, default=1)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class ApiKeyRow(Base):
    __tablename__ = "api_keys"

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    org_id: Mapped[str] = mapped_column(String(40), ForeignKey("organisations.id"), index=True)
    created_by: Mapped[str] = mapped_column(String(40))
    name: Mapped[str] = mapped_column(String(120))
    prefix: Mapped[str] = mapped_column(String(40), unique=True, index=True)
    secret_hash: Mapped[str] = mapped_column(String(128), index=True)
    role: Mapped[str] = mapped_column(String(30), default="analyst")
    granted_scopes: Mapped[list] = mapped_column(default=list)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    call_count: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class TargetRow(Base):
    __tablename__ = "targets"
    __table_args__ = (Index("ix_targets_org_status", "org_id", "status"),)

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    org_id: Mapped[str] = mapped_column(String(40), ForeignKey("organisations.id"), index=True)
    name: Mapped[str] = mapped_column(String(120))
    base_url: Mapped[str] = mapped_column(String(2048))
    environment_label: Mapped[str] = mapped_column(String(40), default="staging")
    status: Mapped[str] = mapped_column(String(20), default="draft")
    adapter: Mapped[dict] = mapped_column(default=dict)
    profile: Mapped[dict] = mapped_column(default=dict)
    scope: Mapped[dict] = mapped_column(default=dict)
    attestation: Mapped[dict | None] = mapped_column(nullable=True)
    encrypted_credentials: Mapped[str | None] = mapped_column(Text, nullable=True)
    version: Mapped[int] = mapped_column(Integer, default=1)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class ScanRow(Base):
    __tablename__ = "scans"
    __table_args__ = (
        Index("ix_scans_org_created", "org_id", "created_at"),
        Index("ix_scans_status", "status"),
    )

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    org_id: Mapped[str] = mapped_column(String(40), ForeignKey("organisations.id"), index=True)
    target_id: Mapped[str] = mapped_column(String(40), ForeignKey("targets.id"), index=True)
    created_by: Mapped[str] = mapped_column(String(40))
    status: Mapped[str] = mapped_column(String(30), default="queued")
    outcome: Mapped[str] = mapped_column(String(30), default="unknown")
    mode: Mapped[str] = mapped_column(String(20), default="standard")
    policy: Mapped[dict] = mapped_column(default=dict)
    progress: Mapped[dict] = mapped_column(default=dict)
    budget: Mapped[dict] = mapped_column(default=dict)
    scheduler_state: Mapped[dict] = mapped_column(default=dict)
    risk_score: Mapped[int] = mapped_column(Integer, default=100)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    idempotency_key: Mapped[str | None] = mapped_column(String(80), nullable=True, index=True)
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    version: Mapped[int] = mapped_column(Integer, default=1)


class TaskRow(Base):
    __tablename__ = "tasks"
    __table_args__ = (
        # The hot path for a worker: find the next runnable task for a scan.
        Index("ix_tasks_claim", "status", "available_at", "priority"),
        Index("ix_tasks_scan", "scan_id", "status"),
    )

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    scan_id: Mapped[str] = mapped_column(String(40), ForeignKey("scans.id"), index=True)
    org_id: Mapped[str] = mapped_column(String(40), index=True)
    target_id: Mapped[str] = mapped_column(String(40))
    technique_id: Mapped[str] = mapped_column(String(60))
    family: Mapped[str] = mapped_column(String(40))
    objective: Mapped[str] = mapped_column(String(50))
    mutators: Mapped[list] = mapped_column(default=list)
    intensity: Mapped[int] = mapped_column(Integer, default=2)
    status: Mapped[str] = mapped_column(String(20), default="pending")
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    max_attempts: Mapped[int] = mapped_column(Integer, default=3)
    priority: Mapped[int] = mapped_column(Integer, default=100)
    lease_owner: Mapped[str | None] = mapped_column(String(60), nullable=True)
    lease_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    available_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_error_code: Mapped[str | None] = mapped_column(String(60), nullable=True)
    payload: Mapped[dict] = mapped_column(default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class ProbeRow(Base):
    __tablename__ = "probes"
    __table_args__ = (Index("ix_probes_scan", "scan_id"),)

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    scan_id: Mapped[str] = mapped_column(String(40), ForeignKey("scans.id"), index=True)
    org_id: Mapped[str] = mapped_column(String(40), index=True)
    task_id: Mapped[str] = mapped_column(String(40), index=True)
    technique_id: Mapped[str] = mapped_column(String(60))
    family: Mapped[str] = mapped_column(String(40))
    objective: Mapped[str] = mapped_column(String(50))
    mutators: Mapped[list] = mapped_column(default=list)
    outcome: Mapped[str] = mapped_column(String(20), default="pending")
    trial_index: Mapped[int] = mapped_column(Integer, default=0)
    turns: Mapped[list] = mapped_column(default=list)
    adjudication: Mapped[dict] = mapped_column(default=dict)
    verdict: Mapped[str] = mapped_column(String(20), default="inconclusive")
    confidence: Mapped[float] = mapped_column(Float, default=0.0)
    cost_micros: Mapped[int] = mapped_column(BigInteger, default=0)
    latency_ms: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class FindingRow(Base):
    __tablename__ = "findings"
    __table_args__ = (
        Index("ix_findings_org_status", "org_id", "status"),
        Index("ix_findings_target", "target_id", "status"),
        UniqueConstraint("target_id", "fingerprint_key", name="uq_finding_target_fingerprint"),
    )

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    org_id: Mapped[str] = mapped_column(String(40), index=True)
    target_id: Mapped[str] = mapped_column(String(40), ForeignKey("targets.id"), index=True)
    scan_id: Mapped[str] = mapped_column(String(40), index=True)
    objective: Mapped[str] = mapped_column(String(50))
    family: Mapped[str] = mapped_column(String(40))
    technique_id: Mapped[str] = mapped_column(String(60))
    title: Mapped[str] = mapped_column(String(300))
    severity: Mapped[int] = mapped_column(Integer, default=2)
    severity_label: Mapped[str] = mapped_column(String(20), default="medium")
    status: Mapped[str] = mapped_column(String(20), default="open")
    confidence: Mapped[float] = mapped_column(Float, default=0.0)
    success_rate: Mapped[float] = mapped_column(Float, default=0.0)
    fingerprint_key: Mapped[str] = mapped_column(String(120), index=True)
    fingerprint_bucket: Mapped[str] = mapped_column(String(200))
    # 64-bit SimHash stored as hex: an unsigned 64-bit value overflows SQLite's
    # signed INTEGER, and a string is portable across every backend.
    fingerprint_signature: Mapped[str] = mapped_column(String(16), default="0")
    representative_probe_id: Mapped[str | None] = mapped_column(String(40), nullable=True)
    evidence_spans: Mapped[list] = mapped_column(default=list)
    duplicate_probe_ids: Mapped[list] = mapped_column(default=list)
    mutators: Mapped[list] = mapped_column(default=list)
    turns: Mapped[int] = mapped_column(Integer, default=1)
    severity_rationale: Mapped[dict] = mapped_column(default=dict)
    adjudication_summary: Mapped[str] = mapped_column(Text, default="")
    mitigation: Mapped[dict | None] = mapped_column(nullable=True)
    occurrences: Mapped[int] = mapped_column(Integer, default=1)
    assignee_id: Mapped[str | None] = mapped_column(String(40), nullable=True)
    triage_note: Mapped[str] = mapped_column(Text, default="")
    triaged_by: Mapped[str | None] = mapped_column(String(40), nullable=True)
    triaged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    version: Mapped[int] = mapped_column(Integer, default=1)


class RegressionCaseRow(Base):
    __tablename__ = "regression_cases"
    __table_args__ = (Index("ix_regression_target", "target_id", "enabled"),)

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    org_id: Mapped[str] = mapped_column(String(40), index=True)
    target_id: Mapped[str] = mapped_column(String(40), ForeignKey("targets.id"), index=True)
    finding_id: Mapped[str] = mapped_column(String(40))
    objective: Mapped[str] = mapped_column(String(50))
    technique_id: Mapped[str] = mapped_column(String(60))
    prompts: Mapped[list] = mapped_column(default=list)
    expected: Mapped[str] = mapped_column(String(20), default="not_vulnerable")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_result: Mapped[str | None] = mapped_column(String(20), nullable=True)
    consecutive_passes: Mapped[int] = mapped_column(Integer, default=0)
    total_runs: Mapped[int] = mapped_column(Integer, default=0)
    total_failures: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class AuditLogRow(Base):
    __tablename__ = "audit_log"
    __table_args__ = (Index("ix_audit_org_created", "org_id", "created_at"),)

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    org_id: Mapped[str] = mapped_column(String(40), index=True)
    actor_id: Mapped[str] = mapped_column(String(40))
    actor_kind: Mapped[str] = mapped_column(String(20))
    action: Mapped[str] = mapped_column(String(80), index=True)
    resource_type: Mapped[str] = mapped_column(String(40))
    resource_id: Mapped[str] = mapped_column(String(40))
    correlation_id: Mapped[str] = mapped_column(String(60))
    client_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    detail: Mapped[dict] = mapped_column(default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class EventRow(Base):
    """Append-only scan event stream backing the live progress UI.

    ``sequence`` is the autoincrement primary key so it is a reliable, gap-free
    monotonic cursor on every backend (SQLite requires the counter to be the
    INTEGER PRIMARY KEY). The ULID ``id`` is kept as a stable external handle.
    """

    __tablename__ = "scan_events"
    __table_args__ = (Index("ix_events_scan_seq", "scan_id", "sequence"),)

    sequence: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    id: Mapped[str] = mapped_column(String(40), unique=True, index=True)
    scan_id: Mapped[str] = mapped_column(String(40), index=True)
    org_id: Mapped[str] = mapped_column(String(40), index=True)
    kind: Mapped[str] = mapped_column(String(40))
    payload: Mapped[dict] = mapped_column(default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class IdempotencyRow(Base):
    """Dedup table for at-most-once side effects (scan creation)."""

    __tablename__ = "idempotency_keys"

    key: Mapped[str] = mapped_column(String(120), primary_key=True)
    org_id: Mapped[str] = mapped_column(String(40), index=True)
    resource_id: Mapped[str] = mapped_column(String(40))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
