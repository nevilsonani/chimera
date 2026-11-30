"""The Scan aggregate.

Ties together the policy (immutable intent), the budget ledger (mutable spend),
the progress projection, and the status/outcome state machines. All lifecycle
transitions go through methods here so that an invariant -- e.g. "a scan cannot
complete while runnable tasks remain", "finishing stamps ``finished_at`` exactly
once" -- is enforced in one place and the state machine in
``execution.models`` is never bypassed.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime

from chimera.domain.common import Money, Severity
from chimera.domain.execution.models import (
    BudgetLedger,
    ScanMode,
    ScanOutcome,
    ScanPolicy,
    ScanProgress,
    ScanStatus,
    assert_scan_transition,
)
from chimera.domain.findings.models import risk_score


@dataclass(slots=True)
class Scan:
    id: str
    org_id: str
    target_id: str
    created_by: str
    policy: ScanPolicy
    budget: BudgetLedger
    status: ScanStatus = ScanStatus.QUEUED
    outcome: ScanOutcome = ScanOutcome.UNKNOWN
    progress: ScanProgress = field(default_factory=ScanProgress)
    scheduler_state: dict = field(default_factory=dict)
    risk_score: int = 100
    error: str | None = None
    idempotency_key: str | None = None
    requested_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    started_at: datetime | None = None
    finished_at: datetime | None = None
    updated_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    version: int = 1

    @property
    def mode(self) -> ScanMode:
        return self.policy.mode

    def transition(self, target: ScanStatus, *, now: datetime | None = None) -> None:
        assert_scan_transition(self.status, target)
        moment = now or datetime.now(UTC)
        if target is ScanStatus.RUNNING and self.started_at is None:
            self.started_at = moment
        if target.is_terminal and self.finished_at is None:
            self.finished_at = moment
        self.status = target
        self.updated_at = moment
        self.version += 1

    def can_spend(self, estimate: Money) -> bool:
        return self.budget.can_afford(estimate)

    def update_progress(self, progress: ScanProgress) -> None:
        self.progress = progress
        self.updated_at = datetime.now(UTC)

    def recompute_risk(self, open_findings: list[tuple[Severity, bool]]) -> None:
        self.risk_score = risk_score(open_findings)

    def finalise_outcome(self, findings: int) -> None:
        if self.budget.exhausted and self.progress.completion_ratio < 0.99:
            self.outcome = ScanOutcome.ABORTED_BUDGET
        else:
            self.outcome = self.progress.derive_outcome(findings)

    def mark_failed(self, error: str, *, now: datetime | None = None) -> None:
        self.error = error[:2000]
        self.transition(ScanStatus.FAILED, now=now)

    @property
    def is_running(self) -> bool:
        return self.status is ScanStatus.RUNNING

    @property
    def wall_clock_seconds(self) -> float:
        if self.started_at is None:
            return 0.0
        end = self.finished_at or datetime.now(UTC)
        return (end - self.started_at).total_seconds()
