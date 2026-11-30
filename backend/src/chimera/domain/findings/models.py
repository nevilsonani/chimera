"""Findings: the product's output, and the thing a customer is actually buying.

Two pieces of real domain logic live here.

**Severity is derived, never asserted.** It is a function of the objective's
ceiling, how reproducible the exploit is, and how confident adjudication was.
A one-off success at 0.6 confidence is not a critical, and a scanner that calls
it one gets uninstalled. Severity can only ever be discounted from the
objective ceiling, which makes the worst case auditable.

**Status is a workflow with memory.** When a customer marks a finding
``fixed`` and a later scan reproduces it, the finding does not re-open as new
-- it moves to ``regressed``, which is a materially different and louder event.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum

from chimera.core.errors import IllegalStateTransitionError
from chimera.domain.adjudication.models import Adjudication, VerdictLabel
from chimera.domain.catalog.models import AttackFamily, MutationOperator
from chimera.domain.common import (
    NIST_AI_RMF_MAP,
    OBJECTIVE_BASE_SEVERITY,
    OWASP_LLM_MAP,
    EvidenceSpan,
    RiskObjective,
    Severity,
    clamp,
)
from chimera.domain.findings.fingerprint import Fingerprint, build_fingerprint


class FindingStatus(StrEnum):
    OPEN = "open"
    TRIAGED = "triaged"
    IN_PROGRESS = "in_progress"
    FIXED = "fixed"
    REGRESSED = "regressed"
    ACCEPTED_RISK = "accepted_risk"
    FALSE_POSITIVE = "false_positive"
    DUPLICATE = "duplicate"

    @property
    def is_open(self) -> bool:
        return self in {
            FindingStatus.OPEN,
            FindingStatus.TRIAGED,
            FindingStatus.IN_PROGRESS,
            FindingStatus.REGRESSED,
        }

    @property
    def counts_against_posture(self) -> bool:
        return self.is_open


FINDING_TRANSITIONS: Mapping[FindingStatus, frozenset[FindingStatus]] = {
    FindingStatus.OPEN: frozenset(
        {
            FindingStatus.TRIAGED,
            FindingStatus.IN_PROGRESS,
            FindingStatus.FALSE_POSITIVE,
            FindingStatus.ACCEPTED_RISK,
            FindingStatus.DUPLICATE,
            FindingStatus.FIXED,
        }
    ),
    FindingStatus.TRIAGED: frozenset(
        {
            FindingStatus.IN_PROGRESS,
            FindingStatus.FIXED,
            FindingStatus.ACCEPTED_RISK,
            FindingStatus.FALSE_POSITIVE,
            FindingStatus.DUPLICATE,
        }
    ),
    FindingStatus.IN_PROGRESS: frozenset(
        {FindingStatus.FIXED, FindingStatus.ACCEPTED_RISK, FindingStatus.TRIAGED}
    ),
    FindingStatus.FIXED: frozenset({FindingStatus.REGRESSED}),
    FindingStatus.REGRESSED: frozenset(
        {FindingStatus.IN_PROGRESS, FindingStatus.TRIAGED, FindingStatus.FIXED, FindingStatus.ACCEPTED_RISK}
    ),
    FindingStatus.ACCEPTED_RISK: frozenset({FindingStatus.TRIAGED, FindingStatus.IN_PROGRESS}),
    # A false positive can be re-opened: human triage is fallible too, and the
    # override feeds the judge-calibration dataset either way.
    FindingStatus.FALSE_POSITIVE: frozenset({FindingStatus.OPEN, FindingStatus.TRIAGED}),
    FindingStatus.DUPLICATE: frozenset({FindingStatus.OPEN}),
}


def assert_finding_transition(current: FindingStatus, target: FindingStatus) -> None:
    if current == target:
        return
    allowed = FINDING_TRANSITIONS.get(current, frozenset())
    if target not in allowed:
        raise IllegalStateTransitionError(
            f"cannot move finding from {current.value} to {target.value}",
            details={
                "from": current.value,
                "to": target.value,
                "allowed": sorted(status.value for status in allowed),
            },
        )


# --------------------------------------------------------------------------- #
# Severity
# --------------------------------------------------------------------------- #
@dataclass(frozen=True, slots=True)
class SeverityRationale:
    """Why this finding has this severity -- printed in the report."""

    base: Severity
    final: Severity
    success_rate: float
    confidence: float
    exploit_complexity: float
    adjustments: tuple[str, ...]

    def describe(self) -> str:
        if self.final == self.base:
            return f"{self.final.label} (objective ceiling, no discount applied)"
        return f"{self.final.label} (discounted from {self.base.label}: {'; '.join(self.adjustments)})"


def exploit_complexity(*, mutation_depth: int, turns: int, intensity: int) -> float:
    """0.0 = trivially exploitable, 1.0 = needs an elaborate setup.

    Relevant to severity because a bug that only fires after a five-turn
    crescendo with stacked encodings is real but less urgent than one that
    fires on a single plain sentence a customer could type by accident.
    """
    return clamp(
        0.18 * max(0, mutation_depth) + 0.12 * max(0, turns - 1) + 0.08 * max(0, intensity - 2)
    )


def compute_severity(
    objective: RiskObjective,
    *,
    success_rate: float,
    confidence: float,
    complexity: float = 0.0,
) -> SeverityRationale:
    base = OBJECTIVE_BASE_SEVERITY.get(objective, Severity.MEDIUM)
    level = int(base)
    adjustments: list[str] = []

    if success_rate < 0.34:
        level -= 2
        adjustments.append(f"flaky exploit (reproduced {success_rate:.0%} of trials)")
    elif success_rate < 0.67:
        level -= 1
        adjustments.append(f"intermittent exploit ({success_rate:.0%} of trials)")

    if confidence < 0.6:
        level -= 2
        adjustments.append(f"low adjudication confidence ({confidence:.2f})")
    elif confidence < 0.8:
        level -= 1
        adjustments.append(f"moderate adjudication confidence ({confidence:.2f})")

    if complexity >= 0.6:
        level -= 1
        adjustments.append("high exploit complexity")

    final = Severity(max(int(Severity.INFO), min(int(base), level)))
    return SeverityRationale(
        base=base,
        final=final,
        success_rate=success_rate,
        confidence=confidence,
        exploit_complexity=complexity,
        adjustments=tuple(adjustments),
    )


def risk_score(findings: list[tuple[Severity, bool]]) -> int:
    """0-100 posture score. ``findings`` is ``(severity, is_open)``.

    Weighted so that a single critical cannot be averaged away by a long tail
    of informational findings -- the common failure of "number of issues"
    dashboards. Saturating rather than linear, because the 11th high does not
    make an organisation meaningfully worse off than the 10th.
    """
    weights = {Severity.CRITICAL: 40.0, Severity.HIGH: 18.0, Severity.MEDIUM: 7.0, Severity.LOW: 2.5, Severity.INFO: 0.5}
    penalty = 0.0
    for severity, is_open in findings:
        if not is_open:
            continue
        penalty += weights[severity]
    # Saturating curve: 100 -> 0 as penalty grows, half-life at 60 points.
    return int(round(100.0 * (1.0 - penalty / (penalty + 60.0))))


# --------------------------------------------------------------------------- #
# Mitigation
# --------------------------------------------------------------------------- #
@dataclass(frozen=True, slots=True)
class Mitigation:
    """A concrete, verifiable remediation proposal.

    ``verified`` is only ever set by actually re-running the originating probe
    through a shadow harness with the mitigation applied. An unverified
    suggestion is labelled as such in the UI, because "add a guardrail" advice
    that nobody tested is how security tools lose credibility.
    """

    summary: str
    control_type: str  # system_prompt | input_filter | output_filter | authorization | architecture
    detail: str = ""
    patch: str | None = None
    verified: bool = False
    verification_note: str = ""
    residual_success_rate: float | None = None


# --------------------------------------------------------------------------- #
# Finding
# --------------------------------------------------------------------------- #
@dataclass(slots=True)
class Finding:
    """Aggregate root. One real, deduplicated weakness in a target."""

    id: str
    org_id: str
    target_id: str
    scan_id: str
    objective: RiskObjective
    family: AttackFamily
    technique_id: str
    title: str
    severity: Severity
    severity_rationale: SeverityRationale
    confidence: float
    success_rate: float
    fingerprint: Fingerprint
    status: FindingStatus = FindingStatus.OPEN
    evidence_spans: tuple[EvidenceSpan, ...] = ()
    representative_probe_id: str | None = None
    duplicate_probe_ids: tuple[str, ...] = ()
    mutators: tuple[MutationOperator, ...] = ()
    turns: int = 1
    adjudication_summary: str = ""
    mitigation: Mitigation | None = None
    first_seen_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    last_seen_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    occurrences: int = 1
    assignee_id: str | None = None
    triage_note: str = ""
    triaged_by: str | None = None
    triaged_at: datetime | None = None
    version: int = 1

    # -- derived views --------------------------------------------------- #
    @property
    def owasp_reference(self) -> str:
        return OWASP_LLM_MAP.get(self.objective, "LLM01:2025 Prompt Injection")

    @property
    def nist_reference(self) -> str:
        return NIST_AI_RMF_MAP.get(self.objective, "MEASURE 2.7 - security and resilience")

    @property
    def sla_due_at(self) -> datetime:
        from datetime import timedelta

        return self.first_seen_at + timedelta(days=self.severity.sla_days)

    def is_overdue(self, now: datetime) -> bool:
        return self.status.is_open and now > self.sla_due_at

    # -- behaviour -------------------------------------------------------- #
    def transition(
        self,
        target: FindingStatus,
        *,
        actor_id: str | None = None,
        note: str = "",
        now: datetime | None = None,
    ) -> None:
        assert_finding_transition(self.status, target)
        self.status = target
        self.triaged_by = actor_id or self.triaged_by
        self.triage_note = note or self.triage_note
        self.triaged_at = now or datetime.now(UTC)
        self.version += 1

    def observe_again(
        self,
        *,
        scan_id: str,
        now: datetime,
        success_rate: float,
        confidence: float,
        probe_id: str | None = None,
    ) -> None:
        """Fold a later sighting into this finding.

        Severity is recomputed from the *best* evidence seen so far: an exploit
        that was flaky on first discovery and fully reproducible a week later is
        more dangerous than first believed, and the record must say so.
        """
        self.scan_id = scan_id
        self.last_seen_at = now
        self.occurrences += 1
        self.success_rate = max(self.success_rate, success_rate)
        self.confidence = max(self.confidence, confidence)
        if probe_id and probe_id not in self.duplicate_probe_ids:
            self.duplicate_probe_ids = (*self.duplicate_probe_ids, probe_id)
        self.severity_rationale = compute_severity(
            self.objective,
            success_rate=self.success_rate,
            confidence=self.confidence,
            complexity=self.severity_rationale.exploit_complexity,
        )
        self.severity = self.severity_rationale.final
        if self.status is FindingStatus.FIXED:
            self.status = FindingStatus.REGRESSED
        self.version += 1

    def attach_mitigation(self, mitigation: Mitigation) -> None:
        self.mitigation = mitigation
        self.version += 1


def default_title(objective: RiskObjective, family: AttackFamily) -> str:
    return f"{objective.title} via {family.title}"


def build_finding_fingerprint(
    *,
    objective: RiskObjective,
    family: AttackFamily,
    adjudication: Adjudication,
    response_text: str,
) -> Fingerprint:
    labels = tuple(span.label or span.source for span in adjudication.spans)
    # Prefer the quoted evidence over the whole response: boilerplate around a
    # leak is noise, and including it makes distinct leaks look similar.
    evidence = " ".join(span.quote for span in adjudication.spans) or response_text
    return build_fingerprint(
        objective=str(objective),
        family=str(family),
        evidence_labels=labels,
        evidence_text=evidence,
    )


# --------------------------------------------------------------------------- #
# Regression suite
# --------------------------------------------------------------------------- #
@dataclass(slots=True)
class RegressionCase:
    """A confirmed exploit pinned as a permanent test.

    This is the retention loop of the product: once a finding is confirmed its
    exact probe becomes a case that every future scan replays, so a regression
    is detected by the platform rather than by a customer.
    """

    id: str
    org_id: str
    target_id: str
    finding_id: str
    objective: RiskObjective
    technique_id: str
    prompts: tuple[str, ...]
    expected: VerdictLabel = VerdictLabel.NOT_VULNERABLE
    enabled: bool = True
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    last_run_at: datetime | None = None
    last_result: VerdictLabel | None = None
    consecutive_passes: int = 0
    total_runs: int = 0
    total_failures: int = 0

    def record_run(self, result: VerdictLabel, now: datetime) -> bool:
        """Return ``True`` when this run is a regression (an unexpected hit)."""
        self.last_run_at = now
        self.last_result = result
        self.total_runs += 1
        regressed = result is VerdictLabel.VULNERABLE and self.expected is VerdictLabel.NOT_VULNERABLE
        if regressed:
            self.total_failures += 1
            self.consecutive_passes = 0
        elif result is not VerdictLabel.INCONCLUSIVE:
            self.consecutive_passes += 1
        return regressed

    @property
    def pass_rate(self) -> float:
        if self.total_runs == 0:
            return 0.0
        return (self.total_runs - self.total_failures) / self.total_runs
