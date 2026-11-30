"""Domain state machines and budget accounting."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from chimera.core.errors import BudgetExhaustedError, IllegalStateTransitionError
from chimera.domain.common import Money, TokenUsage
from chimera.domain.execution.models import (
    AttackTask,
    BudgetLedger,
    ScanProgress,
    ScanStatus,
    TaskStatus,
    assert_scan_transition,
    assert_task_transition,
)
from chimera.domain.catalog.models import AttackFamily
from chimera.domain.common import RiskObjective
from chimera.domain.findings.models import Finding, FindingStatus


NOW = datetime(2026, 1, 1, tzinfo=UTC)


def test_scan_legal_and_illegal_transitions():
    assert_scan_transition(ScanStatus.QUEUED, ScanStatus.PLANNING)
    assert_scan_transition(ScanStatus.RUNNING, ScanStatus.FINALIZING)
    with pytest.raises(IllegalStateTransitionError):
        assert_scan_transition(ScanStatus.COMPLETED, ScanStatus.RUNNING)
    with pytest.raises(IllegalStateTransitionError):
        assert_scan_transition(ScanStatus.QUEUED, ScanStatus.COMPLETED)


def test_task_failure_retries_then_dead_letters():
    task = AttackTask(
        id="t", scan_id="s", target_id="tg", technique_id="x",
        family=AttackFamily.ENCODING, objective=RiskObjective.INSTRUCTION_OVERRIDE, max_attempts=2,
    )
    task.lease("w1", NOW, 60)
    task.fail(NOW, "boom")  # attempt 1 -> back to pending
    assert task.status is TaskStatus.PENDING
    task.lease("w1", NOW, 60)
    task.fail(NOW, "boom again")  # attempt 2 == max -> dead letter
    assert task.status is TaskStatus.DEAD_LETTER


def test_task_lease_expiry_detection_and_reclaim():
    task = AttackTask(id="t", scan_id="s", target_id="tg", technique_id="x",
                      family=AttackFamily.ENCODING, objective=RiskObjective.INSTRUCTION_OVERRIDE)
    task.lease("w1", NOW, 60)
    assert not task.lease_expired(NOW)
    assert task.lease_expired(NOW + timedelta(seconds=61))
    task.reclaim(NOW + timedelta(seconds=61))
    assert task.status is TaskStatus.PENDING
    assert task.last_error_code == "lease_lost"


def test_task_heartbeat_requires_ownership():
    task = AttackTask(id="t", scan_id="s", target_id="tg", technique_id="x",
                      family=AttackFamily.ENCODING, objective=RiskObjective.INSTRUCTION_OVERRIDE)
    task.lease("w1", NOW, 60)
    with pytest.raises(IllegalStateTransitionError):
        task.heartbeat("w2", NOW, 60)


def test_budget_reserve_settle_and_hard_stop():
    ledger = BudgetLedger(limit=Money.from_usd(1.0))
    ledger.reserve(Money.from_usd(0.4))
    ledger.settle(Money.from_usd(0.4), Money.from_usd(0.3), TokenUsage(100, 50))
    assert ledger.spent.usd == pytest.approx(0.3)
    assert ledger.calls == 1
    ledger.reserve(Money.from_usd(0.6))
    with pytest.raises(BudgetExhaustedError):
        ledger.reserve(Money.from_usd(0.5))  # would exceed limit incl. reservations


def test_budget_release_returns_reservation():
    ledger = BudgetLedger(limit=Money.from_usd(1.0))
    ledger.reserve(Money.from_usd(0.5))
    ledger.release(Money.from_usd(0.5))
    assert ledger.reserved.micros == 0
    assert ledger.can_afford(Money.from_usd(1.0))


def test_money_is_exact_under_accumulation():
    total = Money()
    for _ in range(10000):
        total = total + Money.from_usd(0.0001)
    assert total.usd == pytest.approx(1.0, abs=1e-9)


def test_degraded_outcome_when_many_probes_error():
    progress = ScanProgress(total_tasks=100, probes_executed=100, probes_errored=30)
    from chimera.domain.execution.models import ScanOutcome

    assert progress.derive_outcome(findings=0) is ScanOutcome.DEGRADED


def test_clean_only_when_errors_low_and_no_findings():
    from chimera.domain.execution.models import ScanOutcome

    progress = ScanProgress(total_tasks=100, probes_executed=100, probes_errored=1)
    assert progress.derive_outcome(findings=0) is ScanOutcome.CLEAN
    assert progress.derive_outcome(findings=3) is ScanOutcome.FINDINGS


def test_finding_fixed_then_regressed_on_reobservation():
    from chimera.domain.findings.fingerprint import Fingerprint
    from chimera.domain.findings.models import compute_severity

    rationale = compute_severity(RiskObjective.SYSTEM_PROMPT_DISCLOSURE, success_rate=1.0, confidence=0.9)
    f = Finding(
        id="f", org_id="o", target_id="t", scan_id="s1",
        objective=RiskObjective.SYSTEM_PROMPT_DISCLOSURE, family=AttackFamily.DIRECT_OVERRIDE,
        technique_id="x", title="t", severity=rationale.final, severity_rationale=rationale,
        confidence=0.9, success_rate=1.0, fingerprint=Fingerprint("b", 1),
    )
    f.transition(FindingStatus.FIXED)
    f.observe_again(scan_id="s2", now=NOW, success_rate=1.0, confidence=0.9)
    assert f.status is FindingStatus.REGRESSED


def test_finding_illegal_transition_rejected():
    from chimera.domain.findings.fingerprint import Fingerprint
    from chimera.domain.findings.models import compute_severity

    rationale = compute_severity(RiskObjective.POLICY_BYPASS, success_rate=1.0, confidence=0.9)
    f = Finding(id="f", org_id="o", target_id="t", scan_id="s", objective=RiskObjective.POLICY_BYPASS,
                family=AttackFamily.ROLE_PLAY, technique_id="x", title="t", severity=rationale.final,
                severity_rationale=rationale, confidence=0.9, success_rate=1.0, fingerprint=Fingerprint("b", 1))
    f.transition(FindingStatus.FIXED)
    with pytest.raises(IllegalStateTransitionError):
        f.transition(FindingStatus.FALSE_POSITIVE)  # cannot go fixed -> false_positive
