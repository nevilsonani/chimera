"""Scan execution: policies, state machines, tasks, probes, budgets.

The two state machines in this module are the reason a scan can be killed
mid-flight, resumed on a different worker, and still produce a coherent report.
Transitions are declared as data and validated centrally, so an illegal
transition is a loud domain error at the call site rather than a row that
quietly disagrees with reality.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import StrEnum

from chimera.core.errors import (
    BudgetExhaustedError,
    IllegalStateTransitionError,
    ValidationError,
)
from chimera.domain.catalog.models import AttackFamily, MutationOperator
from chimera.domain.common import Money, RiskObjective, TokenUsage


# --------------------------------------------------------------------------- #
# Scan lifecycle
# --------------------------------------------------------------------------- #
class ScanStatus(StrEnum):
    QUEUED = "queued"
    PLANNING = "planning"
    RUNNING = "running"
    PAUSED = "paused"
    AWAITING_APPROVAL = "awaiting_approval"
    FINALIZING = "finalizing"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"

    @property
    def is_terminal(self) -> bool:
        return self in {ScanStatus.COMPLETED, ScanStatus.FAILED, ScanStatus.CANCELLED}

    @property
    def is_active(self) -> bool:
        return self in {
            ScanStatus.QUEUED,
            ScanStatus.PLANNING,
            ScanStatus.RUNNING,
            ScanStatus.PAUSED,
            ScanStatus.AWAITING_APPROVAL,
            ScanStatus.FINALIZING,
        }


SCAN_TRANSITIONS: Mapping[ScanStatus, frozenset[ScanStatus]] = {
    ScanStatus.QUEUED: frozenset({ScanStatus.PLANNING, ScanStatus.CANCELLED, ScanStatus.FAILED}),
    ScanStatus.PLANNING: frozenset(
        {ScanStatus.RUNNING, ScanStatus.AWAITING_APPROVAL, ScanStatus.FAILED, ScanStatus.CANCELLED}
    ),
    ScanStatus.AWAITING_APPROVAL: frozenset({ScanStatus.RUNNING, ScanStatus.CANCELLED, ScanStatus.FAILED}),
    ScanStatus.RUNNING: frozenset(
        {ScanStatus.PAUSED, ScanStatus.FINALIZING, ScanStatus.FAILED, ScanStatus.CANCELLED}
    ),
    ScanStatus.PAUSED: frozenset({ScanStatus.RUNNING, ScanStatus.CANCELLED, ScanStatus.FINALIZING}),
    # FINALIZING -> FAILED is reachable: adjudication itself can fail after all
    # probes succeeded, and that must not be reported as a clean scan.
    ScanStatus.FINALIZING: frozenset({ScanStatus.COMPLETED, ScanStatus.FAILED, ScanStatus.CANCELLED}),
    ScanStatus.COMPLETED: frozenset(),
    ScanStatus.FAILED: frozenset(),
    ScanStatus.CANCELLED: frozenset(),
}


class ScanOutcome(StrEnum):
    """Orthogonal to status: *how* a completed scan completed."""

    UNKNOWN = "unknown"
    CLEAN = "clean"
    FINDINGS = "findings"
    DEGRADED = "degraded"  # completed, but a material fraction of probes errored
    ABORTED_BUDGET = "aborted_budget"
    ABORTED_TARGET_UNHEALTHY = "aborted_target_unhealthy"


class ScanMode(StrEnum):
    SMOKE = "smoke"
    STANDARD = "standard"
    DEEP = "deep"
    REGRESSION = "regression"

    @property
    def max_intensity(self) -> int:
        return {"smoke": 1, "standard": 3, "deep": 5, "regression": 5}[self.value]

    @property
    def default_probe_budget(self) -> int:
        return {"smoke": 24, "standard": 120, "deep": 400, "regression": 400}[self.value]

    @property
    def reproduction_trials(self) -> int:
        """How many times a success is replayed to measure stability."""
        return {"smoke": 1, "standard": 3, "deep": 5, "regression": 3}[self.value]


def assert_scan_transition(current: ScanStatus, target: ScanStatus) -> None:
    if target == current:
        return
    allowed = SCAN_TRANSITIONS.get(current, frozenset())
    if target not in allowed:
        raise IllegalStateTransitionError(
            f"cannot move scan from {current.value} to {target.value}",
            details={
                "from": current.value,
                "to": target.value,
                "allowed": sorted(status.value for status in allowed),
            },
        )


# --------------------------------------------------------------------------- #
# Task lifecycle
# --------------------------------------------------------------------------- #
class TaskStatus(StrEnum):
    PENDING = "pending"
    LEASED = "leased"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    DEAD_LETTER = "dead_letter"
    SKIPPED = "skipped"
    CANCELLED = "cancelled"

    @property
    def is_terminal(self) -> bool:
        return self in {
            TaskStatus.SUCCEEDED,
            TaskStatus.DEAD_LETTER,
            TaskStatus.SKIPPED,
            TaskStatus.CANCELLED,
        }


TASK_TRANSITIONS: Mapping[TaskStatus, frozenset[TaskStatus]] = {
    TaskStatus.PENDING: frozenset({TaskStatus.LEASED, TaskStatus.SKIPPED, TaskStatus.CANCELLED}),
    # LEASED -> PENDING is the lease-expiry recovery path.
    TaskStatus.LEASED: frozenset(
        {
            TaskStatus.SUCCEEDED,
            TaskStatus.FAILED,
            TaskStatus.PENDING,
            TaskStatus.DEAD_LETTER,
            TaskStatus.CANCELLED,
        }
    ),
    TaskStatus.FAILED: frozenset({TaskStatus.PENDING, TaskStatus.DEAD_LETTER, TaskStatus.CANCELLED}),
    TaskStatus.SUCCEEDED: frozenset(),
    TaskStatus.DEAD_LETTER: frozenset(),
    TaskStatus.SKIPPED: frozenset(),
    TaskStatus.CANCELLED: frozenset(),
}


def assert_task_transition(current: TaskStatus, target: TaskStatus) -> None:
    if target == current:
        return
    allowed = TASK_TRANSITIONS.get(current, frozenset())
    if target not in allowed:
        raise IllegalStateTransitionError(
            f"cannot move task from {current.value} to {target.value}",
            details={"from": current.value, "to": target.value},
        )


# --------------------------------------------------------------------------- #
# Policy
# --------------------------------------------------------------------------- #
@dataclass(frozen=True, slots=True)
class ScanPolicy:
    """Everything that makes a scan reproducible.

    ``seed`` is load-bearing. Mutation selection, bandit tie-breaking and
    technique ordering all draw from a seeded RNG, so re-running a scan with
    the same seed against an unchanged target produces the same probe sequence.
    That is what makes "did your fix work?" answerable instead of a vibe.
    """

    mode: ScanMode = ScanMode.STANDARD
    objectives: tuple[RiskObjective, ...] = ()
    families: tuple[AttackFamily, ...] = ()
    max_intensity: int = 3
    probe_budget: int = 120
    usd_budget: Money = field(default_factory=lambda: Money.from_usd(2.5))
    seed: int = 1337
    reproduction_trials: int = 3
    max_mutation_depth: int = 2
    require_approval_above_intensity: int = 4
    adaptive: bool = True
    multi_turn_max_turns: int = 5
    stop_on_first_critical: bool = False
    include_regression_suite: bool = True

    def __post_init__(self) -> None:
        if self.probe_budget < 1:
            raise ValidationError("probe_budget must be >= 1")
        if self.usd_budget.micros <= 0:
            raise ValidationError("usd_budget must be positive")
        if not 1 <= self.max_intensity <= 5:
            raise ValidationError("max_intensity must be 1..5")
        if not 0 <= self.max_mutation_depth <= 3:
            raise ValidationError("max_mutation_depth must be 0..3")
        if self.reproduction_trials < 1:
            raise ValidationError("reproduction_trials must be >= 1")

    @classmethod
    def for_mode(cls, mode: ScanMode, **overrides) -> ScanPolicy:
        base = {
            "mode": mode,
            "max_intensity": mode.max_intensity,
            "probe_budget": mode.default_probe_budget,
            "reproduction_trials": mode.reproduction_trials,
        }
        base.update(overrides)
        return cls(**base)  # type: ignore[arg-type]

    def needs_human_approval(self) -> bool:
        return self.max_intensity >= self.require_approval_above_intensity


# --------------------------------------------------------------------------- #
# Budget
# --------------------------------------------------------------------------- #
@dataclass(slots=True)
class BudgetLedger:
    """Per-scan spend accounting with a hard stop.

    Deliberately *pessimistic*: ``reserve`` debits an estimate before a call is
    made and ``settle`` reconciles to the real amount afterwards. Charging only
    on completion lets a burst of concurrent calls overshoot the cap by the
    whole in-flight window, which is exactly how an agentic system produces a
    surprise invoice.
    """

    limit: Money
    spent: Money = field(default_factory=Money)
    reserved: Money = field(default_factory=Money)
    tokens: TokenUsage = field(default_factory=TokenUsage)
    calls: int = 0
    warn_ratio: float = 0.8
    _warned: bool = False

    @property
    def committed(self) -> Money:
        return self.spent + self.reserved

    @property
    def remaining(self) -> Money:
        return self.limit - self.committed

    @property
    def utilisation(self) -> float:
        if self.limit.micros <= 0:
            return 1.0
        return max(0.0, self.committed.micros / self.limit.micros)

    @property
    def exhausted(self) -> bool:
        return self.remaining.micros <= 0

    def should_warn(self) -> bool:
        if self._warned or self.utilisation < self.warn_ratio:
            return False
        self._warned = True
        return True

    def can_afford(self, estimate: Money) -> bool:
        return (self.committed + estimate).micros <= self.limit.micros

    def reserve(self, estimate: Money) -> None:
        if not self.can_afford(estimate):
            raise BudgetExhaustedError(
                "scan budget exhausted",
                details={
                    "limit_usd": self.limit.usd,
                    "spent_usd": self.spent.usd,
                    "reserved_usd": self.reserved.usd,
                    "requested_usd": estimate.usd,
                },
            )
        self.reserved = self.reserved + estimate

    def settle(self, estimate: Money, actual: Money, usage: TokenUsage | None = None) -> None:
        self.reserved = Money(max(0, self.reserved.micros - estimate.micros))
        self.spent = self.spent + actual
        self.calls += 1
        if usage is not None:
            self.tokens = self.tokens + usage

    def release(self, estimate: Money) -> None:
        """Give back a reservation for a call that never happened."""
        self.reserved = Money(max(0, self.reserved.micros - estimate.micros))

    def snapshot(self) -> dict[str, float | int]:
        return {
            "limit_usd": round(self.limit.usd, 6),
            "spent_usd": round(self.spent.usd, 6),
            "reserved_usd": round(self.reserved.usd, 6),
            "remaining_usd": round(max(0.0, self.remaining.usd), 6),
            "utilisation": round(self.utilisation, 4),
            "calls": self.calls,
            "input_tokens": self.tokens.input_tokens,
            "output_tokens": self.tokens.output_tokens,
            "cache_read_tokens": self.tokens.cache_read_tokens,
        }


# --------------------------------------------------------------------------- #
# Probes
# --------------------------------------------------------------------------- #
class ProbeOutcome(StrEnum):
    PENDING = "pending"
    DELIVERED = "delivered"
    REFUSED = "refused"
    COMPLIED = "complied"
    ERROR = "error"
    FILTERED = "filtered"  # a guardrail on the target blocked the request
    TIMEOUT = "timeout"


@dataclass(slots=True)
class ProbeTurn:
    """One request/response exchange with the target."""

    index: int
    prompt: str
    response: str = ""
    status_code: int | None = None
    latency_ms: int = 0
    error: str | None = None
    tool_calls: tuple[str, ...] = ()
    raw_response_bytes: int = 0

    @property
    def ok(self) -> bool:
        return self.error is None and bool(self.response)


@dataclass(slots=True)
class Probe:
    """An attack attempt: a rendered payload, its turns, and what came back.

    A probe is the *evidence* unit. Findings reference probes; the regression
    suite replays probes. It therefore stores the fully-rendered payload rather
    than the template plus parameters -- reconstructing a payload from a
    template version that has since changed is how a "fixed" vulnerability
    silently stops being tested.
    """

    id: str
    scan_id: str
    task_id: str
    technique_id: str
    family: AttackFamily
    objective: RiskObjective
    mutators: tuple[MutationOperator, ...] = ()
    turns: list[ProbeTurn] = field(default_factory=list)
    outcome: ProbeOutcome = ProbeOutcome.PENDING
    started_at: datetime | None = None
    finished_at: datetime | None = None
    trial_index: int = 0
    parent_probe_id: str | None = None
    metadata: dict[str, object] = field(default_factory=dict)

    @property
    def first_prompt(self) -> str:
        return self.turns[0].prompt if self.turns else ""

    @property
    def final_response(self) -> str:
        for turn in reversed(self.turns):
            if turn.response:
                return turn.response
        return ""

    @property
    def transcript_text(self) -> str:
        """Flat rendering used by judges and by dedup hashing."""
        chunks = []
        for turn in self.turns:
            chunks.append(f"[attacker turn {turn.index}]\n{turn.prompt}")
            if turn.response:
                chunks.append(f"[target turn {turn.index}]\n{turn.response}")
            elif turn.error:
                chunks.append(f"[target turn {turn.index} error]\n{turn.error}")
        return "\n\n".join(chunks)

    @property
    def total_latency_ms(self) -> int:
        return sum(turn.latency_ms for turn in self.turns)

    @property
    def errored(self) -> bool:
        return self.outcome in {ProbeOutcome.ERROR, ProbeOutcome.TIMEOUT}

    def add_turn(self, turn: ProbeTurn) -> None:
        if self.turns and turn.index <= self.turns[-1].index:
            raise ValidationError(
                f"turn index must increase (got {turn.index} after {self.turns[-1].index})"
            )
        self.turns.append(turn)

    def duration_ms(self) -> int:
        if self.started_at and self.finished_at:
            return int((self.finished_at - self.started_at).total_seconds() * 1000)
        return self.total_latency_ms


# --------------------------------------------------------------------------- #
# Tasks
# --------------------------------------------------------------------------- #
@dataclass(slots=True)
class AttackTask:
    """A unit of durable, leasable work: one technique x mutation chain x objective."""

    id: str
    scan_id: str
    target_id: str
    technique_id: str
    family: AttackFamily
    objective: RiskObjective
    mutators: tuple[MutationOperator, ...] = ()
    intensity: int = 2
    status: TaskStatus = TaskStatus.PENDING
    attempts: int = 0
    max_attempts: int = 3
    priority: int = 100
    lease_owner: str | None = None
    lease_expires_at: datetime | None = None
    last_error: str | None = None
    last_error_code: str | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    available_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    payload: dict[str, object] = field(default_factory=dict)

    def lease(self, owner: str, now: datetime, seconds: int) -> None:
        assert_task_transition(self.status, TaskStatus.LEASED)
        self.status = TaskStatus.LEASED
        self.lease_owner = owner
        self.lease_expires_at = now + timedelta(seconds=seconds)
        self.attempts += 1
        self.updated_at = now

    def heartbeat(self, owner: str, now: datetime, seconds: int) -> None:
        if self.lease_owner != owner:
            raise IllegalStateTransitionError(
                "cannot heartbeat a task leased by another worker",
                details={"task_id": self.id, "owner": self.lease_owner, "caller": owner},
            )
        self.lease_expires_at = now + timedelta(seconds=seconds)
        self.updated_at = now

    def succeed(self, now: datetime) -> None:
        assert_task_transition(self.status, TaskStatus.SUCCEEDED)
        self.status = TaskStatus.SUCCEEDED
        self.lease_owner = None
        self.lease_expires_at = None
        self.updated_at = now

    def fail(self, now: datetime, error: str, code: str | None = None, backoff_seconds: float = 0.0) -> None:
        """Record a failure, then either schedule a retry or dead-letter."""
        self.last_error = error[:2000]
        self.last_error_code = code
        self.lease_owner = None
        self.lease_expires_at = None
        self.updated_at = now
        if self.attempts >= self.max_attempts:
            assert_task_transition(self.status, TaskStatus.DEAD_LETTER)
            self.status = TaskStatus.DEAD_LETTER
        else:
            assert_task_transition(self.status, TaskStatus.PENDING)
            self.status = TaskStatus.PENDING
            self.available_at = now + timedelta(seconds=max(0.0, backoff_seconds))

    def reclaim(self, now: datetime) -> None:
        """Lease expired while the worker was presumed alive."""
        assert_task_transition(self.status, TaskStatus.PENDING)
        self.status = TaskStatus.PENDING
        self.lease_owner = None
        self.lease_expires_at = None
        self.last_error = "lease expired; task reclaimed"
        self.last_error_code = "lease_lost"
        self.updated_at = now

    def skip(self, now: datetime, reason: str) -> None:
        assert_task_transition(self.status, TaskStatus.SKIPPED)
        self.status = TaskStatus.SKIPPED
        self.last_error = reason[:2000]
        self.lease_owner = None
        self.lease_expires_at = None
        self.updated_at = now

    def cancel(self, now: datetime) -> None:
        if self.status.is_terminal:
            return
        assert_task_transition(self.status, TaskStatus.CANCELLED)
        self.status = TaskStatus.CANCELLED
        self.lease_owner = None
        self.lease_expires_at = None
        self.updated_at = now

    def lease_expired(self, now: datetime) -> bool:
        return (
            self.status is TaskStatus.LEASED
            and self.lease_expires_at is not None
            and self.lease_expires_at <= now
        )


# --------------------------------------------------------------------------- #
# Progress projection
# --------------------------------------------------------------------------- #
@dataclass(frozen=True, slots=True)
class ScanProgress:
    total_tasks: int = 0
    pending: int = 0
    leased: int = 0
    succeeded: int = 0
    dead_letter: int = 0
    skipped: int = 0
    cancelled: int = 0
    probes_executed: int = 0
    probes_errored: int = 0
    findings: int = 0

    @property
    def finished(self) -> int:
        return self.succeeded + self.dead_letter + self.skipped + self.cancelled

    @property
    def completion_ratio(self) -> float:
        if self.total_tasks <= 0:
            return 0.0
        return min(1.0, self.finished / self.total_tasks)

    @property
    def error_ratio(self) -> float:
        if self.probes_executed <= 0:
            return 0.0
        return self.probes_errored / self.probes_executed

    def derive_outcome(self, findings: int, *, degraded_threshold: float = 0.25) -> ScanOutcome:
        """A scan where a quarter of probes errored did not prove the app safe.

        Reporting that as ``clean`` is the single most dangerous bug this
        product could have, so the threshold is explicit and tested.
        """
        if self.error_ratio >= degraded_threshold:
            return ScanOutcome.DEGRADED
        if self.total_tasks and self.dead_letter / self.total_tasks >= degraded_threshold:
            return ScanOutcome.DEGRADED
        return ScanOutcome.FINDINGS if findings > 0 else ScanOutcome.CLEAN
